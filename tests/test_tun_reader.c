/* SPDX-License-Identifier: MIT
 *
 * Unit tests for src/tun_reader.c
 *
 * The reader only needs a pollable fd and a uv loop, so the tests drive it
 * with a UNIX datagram socketpair standing in for the TUN device: every write
 * to the peer end becomes one datagram on the reader end, which lets the tests
 * check content, the number of syscalls and the callback contract
 * without touching /dev/net/tun or requiring privileges.
 */
#include "tun_reader.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>

#include <uv.h>

#ifdef WGX_HAVE_LIBURING
#include <liburing.h>
#endif

static int failures;
static int checks;

#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                       \
    do {                                                                     \
        checks++;                                                            \
        long long va_ = (long long)(a), vb_ = (long long)(b);                \
        if (va_ != vb_) {                                                    \
            fprintf(stderr, "  FAIL %s:%d: %s == %lld, want %lld\n",         \
                    __FILE__, __LINE__, #a, va_, vb_);                       \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#ifdef WGX_HAVE_LIBURING
/* Only the test executable wraps these calls.  Inspect real chains and
 * inject faults without adding production hooks or requiring SQ pressure. */
static struct {
    int active;
    int blocked;
    int block_after_first;
    int fail_prefix;
    unsigned fail_submits;
    unsigned limit;
    unsigned calls;
    unsigned accepted;
    unsigned first_result;
    unsigned cq_head;
    unsigned early_submits;
    unsigned inject_skip;
    unsigned inject_count;
    int inject_result;
    struct io_uring *ring;
} submit_fault;
static struct {
    int active;
    int blocked;
    unsigned calls;
    uint64_t advance_ns;
    uint64_t offset_ns;
} cancel_fault;
static int last_ring_fd = -1;

int __real_io_uring_submit(struct io_uring *ring);
int __real_io_uring_register(unsigned fd, unsigned opcode,
                             const void *arg, unsigned nr_args);
uint64_t __real_uv_hrtime(void);

uint64_t __wrap_uv_hrtime(void)
{
    return __real_uv_hrtime() + cancel_fault.offset_ns;
}

int __wrap_io_uring_register(unsigned fd, unsigned opcode,
                             const void *arg, unsigned nr_args)
{
    /* The reader uses the raw ABI so it also supports liburing 2.0. */
    if (cancel_fault.active && opcode == 24u) {
        cancel_fault.calls++;
        if (cancel_fault.blocked) {
            cancel_fault.offset_ns += cancel_fault.advance_ns;
            return 0;
        }
    }
    return __real_io_uring_register(fd, opcode, arg, nr_args);
}

int __wrap_io_uring_submit(struct io_uring *ring)
{
    struct io_uring_sq *sq = &ring->sq;
    unsigned tail = sq->sqe_tail;
    unsigned prepared = tail - sq->sqe_head;
    uint64_t injected[64];
    unsigned injected_count = 0;
    int ret;

    last_ring_fd = ring->ring_fd;
    if (!submit_fault.active)
        return __real_io_uring_submit(ring);
    if (!submit_fault.ring) {
        submit_fault.ring = ring;
        submit_fault.cq_head = *ring->cq.khead;
    }
    CHECK(submit_fault.ring == ring);
    submit_fault.calls++;
    if (*ring->cq.khead - submit_fault.cq_head < submit_fault.accepted)
        submit_fault.early_submits++;
    if (submit_fault.fail_submits) {
        submit_fault.fail_submits--;
        return -EIO;
    }
    if (submit_fault.blocked ||
        (submit_fault.block_after_first && submit_fault.calls > 1))
        return -EAGAIN;

    for (unsigned i = sq->sqe_head; i != tail; i++) {
        struct io_uring_sqe *sqe = &sq->sqes[i & *sq->kring_mask];

        CHECK_EQ(sqe->opcode, IORING_OP_READ);
        CHECK_EQ(sqe->flags & (IOSQE_IO_LINK | IOSQE_IO_HARDLINK),
                 i + 1u == tail ? 0 : IOSQE_IO_HARDLINK);
        if (submit_fault.inject_skip) {
            submit_fault.inject_skip--;
        } else if (submit_fault.inject_count) {
            unsigned char flags = sqe->flags;
            uint64_t data = sqe->user_data;

            CHECK(injected_count < 64);
            if (injected_count == 64)
                exit(1);
            injected[injected_count++] = data;
            submit_fault.inject_count--;
            io_uring_prep_nop(sqe);
            sqe->flags = flags;
            sqe->user_data = data;
        }
    }
    if (submit_fault.fail_prefix) {
        sq->sqes[sq->sqe_head & *sq->kring_mask].fd = -1;
        submit_fault.fail_prefix = 0;
    }
    if (submit_fault.limit && tail - sq->sqe_head > submit_fault.limit)
        sq->sqe_tail = sq->sqe_head + submit_fault.limit;
    ret = __real_io_uring_submit(ring);
    sq->sqe_tail = tail;
    submit_fault.limit = 0;
    if (ret > 0) {
        if (submit_fault.calls == 1)
            submit_fault.first_result = (unsigned)ret;
        submit_fault.accepted += (unsigned)ret;
    }
    if (injected_count) {
        /* NOPs complete without consuming datagrams.  Change only their
         * ready CQE results, before the reader sees them.  No injected
         * positive result may expose an uninitialised receive buffer. */
        uint64_t deadline = __real_uv_hrtime() + 1000000000u;
        unsigned done = 0;
        unsigned char seen[64] = {0};

        if (ret <= 0 || (unsigned)ret != prepared ||
            submit_fault.inject_result > 0) {
            fprintf(stderr, "invalid full-submission fault injection\n");
            exit(1);
        }
        while (done < injected_count) {
            struct io_uring_cqe *cqe;
            unsigned head;

            io_uring_for_each_cqe(ring, head, cqe) {
                for (unsigned i = 0; i < injected_count; i++) {
                    if (!seen[i] && cqe->user_data == injected[i]) {
                        cqe->res = submit_fault.inject_result;
                        seen[i] = 1;
                        done++;
                    }
                }
            }
            if (done == injected_count)
                break;
            if (__real_uv_hrtime() >= deadline) {
                fprintf(stderr, "injected CQEs did not complete\n");
                exit(1);
            }
            struct pollfd pfd = { .fd = ring->ring_fd, .events = POLLIN };
            (void)poll(&pfd, 1, 1);
        }
    }
    return ret;
}
#endif

/* ------------------------------------------------------------------------- */
/* Fixture                                                                   */
/* ------------------------------------------------------------------------- */

#define MAX_PACKETS     1024u
#define MAX_PACKET_LEN  1500u
#define TEST_TIMEOUT_MS 5000u

typedef struct {
    uv_loop_t     loop;
    uv_timer_t    deadline;
    uv_poll_t     device_poll;
    int           device_poll_init;
    int           deadline_fired;
    int           rx; /* reader side: the "TUN" fd */
    int           tx; /* peer side: where the fake kernel injects packets */
    tun_reader_t *reader;

    unsigned      sent;
    unsigned      expected[MAX_PACKETS];
    unsigned char expected_seen[MAX_PACKETS];
    size_t        expected_bytes;
    unsigned      batch_max;
    unsigned      callback_depth;
    unsigned      max_callback_depth;

    unsigned      recv_count;
    size_t        recv_bytes;
    unsigned      recv_content_err;
    unsigned      recv_order_err;
    unsigned      batch_callbacks;
    unsigned      batch_packets;
    unsigned      batch_max_count;
    int           notice_count;
    int           notice_reason;

    int           reenter_send;
    unsigned      reenter_budget;
    int           flush_from_read;
    int           destroy_from_read;
    unsigned      destroy_attempts;
    int           probe_shutdown;
    unsigned      shutdown_rejections;

    int           watching;
    int           watch_error;
    unsigned      watch_enables;
    unsigned      watch_disables;
    unsigned      readable_events;
} fx_t;

static const uint8_t *g_payload[MAX_PACKETS];
static size_t g_len[MAX_PACKETS];

static void make_payload(unsigned max)
{
    for (unsigned i = 0; i < max; i++) {
        size_t len = 32 + (i * 7) % 900;
        uint8_t *p = malloc(len);

        if (!p) {
            fprintf(stderr, "out of memory\n");
            exit(1);
        }
        for (size_t j = 0; j < len; j++)
            p[j] = (uint8_t)(i * 31u + j);
        g_payload[i] = p;
        g_len[i] = len;
    }
}

static void free_payload(unsigned max)
{
    for (unsigned i = 0; i < max; i++)
        free((void *)g_payload[i]);
}

static int send_packet(fx_t *fx, unsigned idx);

static unsigned record_packet(fx_t *fx, const uint8_t *data, size_t len)
{
    unsigned position = fx->recv_count++;
    int matched = 0;

    fx->recv_bytes += len;
    for (unsigned i = 0; i < fx->sent; i++) {
        unsigned idx = fx->expected[i];

        if (!fx->expected_seen[i] && len == g_len[idx] &&
            memcmp(data, g_payload[idx], len) == 0) {
            fx->expected_seen[i] = 1;
            if (i != position)
                fx->recv_order_err++;
            matched = 1;
            break;
        }
    }
    if (!matched)
        fx->recv_content_err++;
    return position;
}

static void read_cb(void *ctx, const uint8_t *data, size_t len)
{
    fx_t *fx = ctx;
    unsigned position = record_packet(fx, data, len);

    fx->callback_depth++;
    if (fx->callback_depth > fx->max_callback_depth)
        fx->max_callback_depth = fx->callback_depth;

    if (fx->reenter_send && fx->reenter_budget) {
        fx->reenter_budget--;
        CHECK_EQ(send_packet(fx, fx->sent), 0);
    }
    if (fx->flush_from_read) {
        unsigned before = fx->recv_count;

        CHECK_EQ(tun_reader_flush(fx->reader), 0);
        CHECK_EQ(fx->recv_count, before); /* no nested delivery */
    }
    if (fx->destroy_from_read && position == 0) {
        fx->destroy_attempts++;
        CHECK_EQ(tun_reader_destroy(fx->reader), -EBUSY);
    }
    if (fx->probe_shutdown && !fx->shutdown_rejections) {
        CHECK_EQ(tun_reader_flush(fx->reader), -ESHUTDOWN);
        CHECK_EQ(tun_reader_destroy(fx->reader), -EBUSY);
        fx->shutdown_rejections++;
    }

    /* Callback reentry and new arrivals must not overwrite this buffer. */
    if (position < fx->sent && len == g_len[fx->expected[position]])
        CHECK_EQ(memcmp(data, g_payload[fx->expected[position]], len), 0);

    fx->callback_depth--;
}

static void batch_read_cb(void *ctx, const tun_reader_packet_t *packets,
                          size_t count)
{
    fx_t *fx = ctx;

    fx->batch_callbacks++;
    if (!count || count > fx->batch_max)
        fx->recv_content_err++;
    if (count > fx->batch_max_count)
        fx->batch_max_count = (unsigned)count;

    fx->callback_depth++;
    if (fx->callback_depth > fx->max_callback_depth)
        fx->max_callback_depth = fx->callback_depth;
    for (size_t i = 0; i < count; i++)
        record_packet(fx, packets[i].data, packets[i].len);
    fx->batch_packets += (unsigned)count;
    fx->callback_depth--;
}

static void notice_cb(void *ctx, int reason)
{
    fx_t *fx = ctx;
    fx->notice_count++;
    fx->notice_reason = reason;
}

static void device_poll_cb(uv_poll_t *handle, int status, int events)
{
    fx_t *fx = handle->data;
    unsigned before = fx->recv_count;

    CHECK_EQ(status, 0);
    if (status < 0 || (events & UV_READABLE)) {
        fx->readable_events++;
        tun_reader_on_readable(fx->reader, status);
        CHECK_EQ(fx->recv_count, before); /* notification only schedules work */
    }
}

static int watch_readable_cb(void *ctx, int enabled)
{
    fx_t *fx = ctx;
    int ret;

    if (enabled) {
        fx->watch_enables++;
        if (fx->watch_error)
            return fx->watch_error;
        ret = uv_poll_start(&fx->device_poll, UV_READABLE, device_poll_cb);
    } else {
        fx->watch_disables++;
        ret = uv_poll_stop(&fx->device_poll);
    }
    if (ret == 0)
        fx->watching = enabled;
    return ret;
}

static void deadline_cb(uv_timer_t *handle)
{
    fx_t *fx = handle->data;

    fx->deadline_fired = 1;
    uv_stop(&fx->loop);
}

static void fx_init_mode_ex(fx_t *fx, unsigned batch_max, int use_io_uring,
                            int watch_readable, int use_batch_callback)
{
    int sv[2];
    int sndbuf = 4 * 1024 * 1024;

    memset(fx, 0, sizeof(*fx));
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0 ||
        fcntl(sv[0], F_SETFL, O_NONBLOCK) < 0 ||
        fcntl(sv[1], F_SETFL, O_NONBLOCK) < 0 ||
        setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) < 0) {
        perror("fixture sockets");
        exit(1);
    }
    fx->rx = sv[0];
    fx->tx = sv[1];
    fx->batch_max = batch_max;

    int ret = uv_loop_init(&fx->loop);
    if (ret < 0) {
        fprintf(stderr, "uv_loop_init: %s\n", uv_strerror(ret));
        exit(1);
    }
    ret = uv_timer_init(&fx->loop, &fx->deadline);
    CHECK_EQ(ret, 0);
    if (ret < 0)
        exit(1);
    fx->deadline.data = fx;

    if (watch_readable) {
        ret = uv_poll_init(&fx->loop, &fx->device_poll, fx->rx);
        CHECK_EQ(ret, 0);
        if (ret < 0)
            exit(1);
        fx->device_poll.data = fx;
        fx->device_poll_init = 1;
    }

    tun_reader_config_t cfg = {
        .loop = &fx->loop,
        .fd = fx->rx,
        .read = use_batch_callback ? NULL : read_cb,
        .read_batch = use_batch_callback ? batch_read_cb : NULL,
        .notice = notice_cb,
        .ctx = fx,
        .batch_max = batch_max,
        .use_io_uring = use_io_uring,
        .watch_readable = watch_readable ? watch_readable_cb : NULL,
    };
    ret = tun_reader_create(&fx->reader, &cfg);
    if (ret < 0) {
        fprintf(stderr, "tun_reader_create: %s\n", strerror(-ret));
        exit(1);
    }
}

static void fx_init(fx_t *fx, unsigned batch_max, int use_io_uring)
{
    fx_init_mode_ex(fx, batch_max, use_io_uring, 0, 0);
}

static void fx_init_mode(fx_t *fx, unsigned batch_max, int use_io_uring,
                         int watch_readable)
{
    fx_init_mode_ex(fx, batch_max, use_io_uring, watch_readable, 0);
}

static void fx_init_batch(fx_t *fx, unsigned batch_max, int use_io_uring)
{
    fx_init_mode_ex(fx, batch_max, use_io_uring, 0, 1);
}

#ifdef WGX_HAVE_LIBURING
typedef struct {
    tun_reader_t *reader;
    uv_poll_t    *poll;
    unsigned      count;
} reader_poll_probe_t;

static void find_reader_poll_cb(uv_handle_t *handle, void *arg)
{
    reader_poll_probe_t *probe = arg;

    if (handle->type == UV_POLL && handle->data == probe->reader &&
        !uv_is_closing(handle)) {
        probe->poll = (uv_poll_t *)handle;
        probe->count++;
    }
}

static unsigned reader_polls(fx_t *fx, uv_poll_t **poll)
{
    reader_poll_probe_t probe = { .reader = fx->reader };

    uv_walk(&fx->loop, find_reader_poll_cb, &probe);
    if (poll)
        *poll = probe.poll;
    return probe.count;
}

static void check_ring_closed(int fd)
{
    errno = 0;
    int ret = fcntl(fd, F_GETFD);
    int err = errno;

    CHECK(fd >= 0);
    CHECK_EQ(ret, -1);
    CHECK_EQ(err, EBADF);
}
#endif

static void destroy_reader(fx_t *fx)
{
    int ret = tun_reader_destroy(fx->reader);

    CHECK_EQ(ret, 0);
    if (ret < 0)
        exit(1);
    fx->reader = NULL;
}

static void fx_finish(fx_t *fx)
{
    if (fx->reader)
        destroy_reader(fx);
    uv_timer_stop(&fx->deadline);
    uv_close((uv_handle_t *)&fx->deadline, NULL);
    if (fx->device_poll_init) {
        uv_poll_stop(&fx->device_poll);
        uv_close((uv_handle_t *)&fx->device_poll, NULL);
    }
    uv_run(&fx->loop, UV_RUN_NOWAIT);
    int ret = uv_loop_close(&fx->loop);

    CHECK_EQ(ret, 0);
    if (ret < 0)
        exit(1);
    CHECK_EQ(fx->recv_content_err, 0);
    CHECK_EQ(fx->recv_order_err, 0);
    CHECK_EQ(fx->callback_depth, 0);
    CHECK(fx->max_callback_depth <= 1);
    CHECK(fx->notice_count <= 2);
    close(fx->rx);
    close(fx->tx);
}

static int send_packet(fx_t *fx, unsigned idx)
{
    ssize_t n;

    CHECK(idx < MAX_PACKETS);
    CHECK(fx->sent < MAX_PACKETS);
    if (idx >= MAX_PACKETS || fx->sent >= MAX_PACKETS)
        return -EINVAL;

    n = write(fx->tx, g_payload[idx], g_len[idx]);
    if (n < 0)
        return -errno;
    CHECK_EQ((size_t)n, g_len[idx]);
    fx->expected[fx->sent++] = idx;
    fx->expected_bytes += g_len[idx];
    return 0;
}

static void start_deadline(fx_t *fx)
{
    fx->deadline_fired = 0;
    uv_update_time(&fx->loop);
    CHECK_EQ(uv_timer_start(&fx->deadline, deadline_cb, TEST_TIMEOUT_MS, 0), 0);
}

static void wait_packets(fx_t *fx, unsigned target)
{
    start_deadline(fx);
    while (fx->recv_count < target && !fx->deadline_fired)
        uv_run(&fx->loop, UV_RUN_ONCE);
    uv_timer_stop(&fx->deadline);
    CHECK_EQ(fx->deadline_fired, 0);
    CHECK_EQ(fx->recv_count, target);
}

static void wait_backend(fx_t *fx, tun_reader_backend_t target)
{
    start_deadline(fx);
    while (tun_reader_backend(fx->reader) != target && !fx->deadline_fired)
        uv_run(&fx->loop, UV_RUN_ONCE);
    uv_timer_stop(&fx->deadline);
    CHECK_EQ(fx->deadline_fired, 0);
    CHECK_EQ(tun_reader_backend(fx->reader), target);
}

#ifdef WGX_HAVE_LIBURING
static void wait_in_flight(fx_t *fx, unsigned target)
{
    start_deadline(fx);
    while (tun_reader_in_flight(fx->reader) != target && !fx->deadline_fired)
        uv_run(&fx->loop, UV_RUN_ONCE);
    uv_timer_stop(&fx->deadline);
    CHECK_EQ(fx->deadline_fired, 0);
    CHECK_EQ(tun_reader_in_flight(fx->reader), target);
}

static void wait_submit_calls(fx_t *fx, unsigned target)
{
    start_deadline(fx);
    while (submit_fault.calls < target && !fx->deadline_fired)
        uv_run(&fx->loop, UV_RUN_ONCE);
    uv_timer_stop(&fx->deadline);
    CHECK_EQ(fx->deadline_fired, 0);
    CHECK_EQ(submit_fault.calls, target);
}
#endif

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_argument_validation(void)
{
    printf("test_argument_validation\n");

    fx_t fx;
    tun_reader_t *r = NULL;

    fx_init(&fx, 8, 0);

    CHECK_EQ(tun_reader_create(NULL, NULL), -EINVAL);
    tun_reader_config_t cfg = { .loop = &fx.loop, .fd = fx.rx, .read = read_cb };
    CHECK_EQ(tun_reader_create(&r, NULL), -EINVAL);
    CHECK(r == NULL);
    cfg.fd = -1;
    CHECK_EQ(tun_reader_create(&r, &cfg), -EINVAL);
    cfg.fd = fx.rx;
    cfg.read = NULL;
    CHECK_EQ(tun_reader_create(&r, &cfg), -EINVAL);
    cfg.read = read_cb;
    cfg.loop = NULL;
    CHECK_EQ(tun_reader_create(&r, &cfg), -EINVAL);

    /* A blocking fd is rejected. */
    cfg.loop = &fx.loop;
    int fl = fcntl(fx.rx, F_GETFL);
    fcntl(fx.rx, F_SETFL, fl & ~O_NONBLOCK);
    CHECK_EQ(tun_reader_create(&r, &cfg), -EINVAL);
    fcntl(fx.rx, F_SETFL, fl);

    /* Invalid batch / ring geometry. */
    cfg.batch_max = 100000;
    CHECK_EQ(tun_reader_create(&r, &cfg), -EINVAL);
    cfg.batch_max = 8;
    cfg.ring_entries = 100000;
    CHECK_EQ(tun_reader_create(&r, &cfg), -EINVAL);

    /* NULL is tolerated everywhere. */
    CHECK_EQ(tun_reader_backend(NULL), TUN_READER_BACKEND_READ);
    CHECK_EQ(tun_reader_flush(NULL), -EINVAL);
    CHECK_EQ(tun_reader_in_flight(NULL), 0);
    CHECK_EQ(tun_reader_destroy(NULL), 0);
    tun_reader_stats_t zero_st = { .packets = 99 };
    tun_reader_get_stats(NULL, &zero_st);
    CHECK_EQ(zero_st.packets, 0);
    tun_reader_get_stats(NULL, NULL);
    tun_reader_on_readable(NULL, 0);
    tun_reader_on_readable(NULL, -EIO);

    fx_finish(&fx);
}

static void test_backend_selection(void)
{
    printf("test_backend_selection\n");

    fx_t fx;

    fx_init(&fx, 8, 0);
    CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_READ);
    fx_finish(&fx);

#ifdef WGX_HAVE_LIBURING
    fx_init(&fx, 8, 1);
    if (tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING)
        printf("  io_uring backend available\n");
    else
        printf("  io_uring backend unavailable, read() fallback\n");
    fx_finish(&fx);
#endif
}

static void test_read_backend_flush(fx_t *fx, unsigned count)
{
    printf("  flush of %u packets (%s backend)\n", count,
           tun_reader_backend(fx->reader) == TUN_READER_BACKEND_IO_URING
               ? "io_uring" : "read");

    for (unsigned i = 0; i < count; i++)
        CHECK_EQ(send_packet(fx, i), 0);
    CHECK_EQ(fx->recv_count, 0);

    CHECK_EQ(tun_reader_flush(fx->reader), 0);
    wait_packets(fx, count);

    tun_reader_stats_t st;
    tun_reader_get_stats(fx->reader, &st);
    CHECK_EQ(st.packets, count);
    CHECK_EQ(st.bytes, fx->expected_bytes);
    CHECK_EQ(st.failed, 0);
    CHECK(st.batches >= 1 && st.batches <= count);
    CHECK(st.max_batch > 0 && st.max_batch <= count);
    if (tun_reader_backend(fx->reader) == TUN_READER_BACKEND_READ) {
        CHECK_EQ(st.batches, 1);
        CHECK_EQ(st.max_batch, count);
    }
    CHECK_EQ(fx->recv_count, count);
    CHECK_EQ(fx->recv_content_err, 0);
}

/* The batch callback is preferred over the per-packet callback and receives
 * every packet from each non-empty delivery wave in one bounded view. */
static void test_batch_callback(void)
{
    printf("test_batch_callback\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        tun_reader_stats_t st;

        fx_init_batch(&fx, 8, uring);
        CHECK_EQ(fx.recv_count, 0);
        CHECK_EQ(fx.batch_callbacks, 0);

        CHECK_EQ(send_packet(&fx, 0), 0);
        wait_packets(&fx, 1);
        CHECK(fx.batch_callbacks > 0);
        unsigned callbacks_after_first = fx.batch_callbacks;

        for (unsigned i = 1; i < 8; i++)
            CHECK_EQ(send_packet(&fx, i), 0);
        wait_packets(&fx, 8);

        CHECK(fx.batch_callbacks > callbacks_after_first);
        CHECK_EQ(fx.batch_packets, 8);
        CHECK(fx.batch_max_count > 0);
        CHECK(fx.batch_max_count <= fx.batch_max);
        CHECK_EQ(fx.recv_bytes, fx.expected_bytes);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(fx.max_callback_depth, 1);

        tun_reader_get_stats(fx.reader, &st);
        CHECK_EQ(st.packets, 8);
        CHECK_EQ(st.bytes, fx.expected_bytes);
        CHECK_EQ(st.batches, fx.batch_callbacks);
        CHECK_EQ(st.max_batch, fx.batch_max_count);
        fx_finish(&fx);
    }
}

/* A partial chain must deliver short packets promptly without reposting
 * freed slots.  Only exhausting the chain permits the next submission. */
static void test_sub_batch_delivery(void)
{
    printf("test_sub_batch_delivery\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned bursts[] = { 1, 7, 15, 40 }; /* sum = 63 < 64 */
        unsigned total = 0;

        fx_init(&fx, 64, uring);
        /* Arm the pre-posted read slots while the device is still empty. */
        uv_run(&fx.loop, UV_RUN_NOWAIT);
        if (tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING)
            CHECK_EQ(tun_reader_in_flight(fx.reader), 64);

        tun_reader_stats_t before;
        tun_reader_get_stats(fx.reader, &before);

        for (unsigned b = 0; b < sizeof(bursts) / sizeof(bursts[0]); b++) {
            for (unsigned i = 0; i < bursts[b]; i++)
                CHECK_EQ(send_packet(&fx, total + i), 0);
            total += bursts[b];
            wait_packets(&fx, total);
        }

        tun_reader_stats_t after;
        tun_reader_get_stats(fx.reader, &after);
        CHECK_EQ(after.packets, 63);
        CHECK(after.batches >= 4 && after.batches <= total);
        CHECK(after.max_batch > 0 && after.max_batch <= 40);
        if (tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING) {
            CHECK_EQ(before.syscalls, 1);
            CHECK_EQ(after.syscalls, before.syscalls);
            CHECK_EQ(tun_reader_in_flight(fx.reader), 1);

            CHECK_EQ(send_packet(&fx, total), 0);
            wait_packets(&fx, total + 1);
            /* The final old slot is still held when the 63 free slots
             * arm the next chain before its delivery callback. */
            wait_in_flight(&fx, 63);
            tun_reader_get_stats(fx.reader, &after);
            CHECK_EQ(after.syscalls, before.syscalls + 1);
        }
        fx_finish(&fx);
    }
}

/* N packets cost one syscall per batch with io_uring, and one per packet with
 * read(2) (plus the final EAGAIN probe when the queue empties). */
static void test_syscall_budget(void)
{
    printf("test_syscall_budget\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned count = 200;

        fx_init(&fx, 64, uring);
        int backend = tun_reader_backend(fx.reader);

        for (unsigned i = 0; i < count; i++)
            CHECK_EQ(send_packet(&fx, i), 0);

        wait_packets(&fx, count);

        tun_reader_stats_t st;
        tun_reader_get_stats(fx.reader, &st);

        printf("  %s: %u packets, %llu batches, %llu syscalls\n",
               backend == TUN_READER_BACKEND_IO_URING ? "io_uring" : "read()",
               count, (unsigned long long)st.batches,
               (unsigned long long)st.syscalls);

        CHECK_EQ(st.packets, count);
        CHECK_EQ(st.bytes, fx.expected_bytes);
        CHECK_EQ(fx.recv_count, count);
        CHECK_EQ(fx.recv_content_err, 0);

        if (backend == TUN_READER_BACKEND_IO_URING &&
            tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING) {
            CHECK(st.syscalls <= st.batches + 2);
            CHECK(st.syscalls < count / 2);
        } else if (backend == TUN_READER_BACKEND_READ) {
            CHECK(st.syscalls >= count);
            CHECK(st.syscalls <= count + st.batches);
        } else {
            CHECK_EQ(fx.notice_count, 1);
        }
        fx_finish(&fx);
    }
}

/* Exercise a chain boundary while callback syscalls let the newly armed
 * chain run.  The old packet must stay valid and delivery must not recurse. */
static void test_hardlink_callback_lifetime(void)
{
    printf("test_hardlink_callback_lifetime\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;

    fx_init(&fx, 8, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }
    memset(&submit_fault, 0, sizeof(submit_fault));
    submit_fault.active = 1;
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    for (unsigned i = 0; i < 7; i++)
        CHECK_EQ(send_packet(&fx, i), 0);
    wait_packets(&fx, 7);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 1);

    fx.flush_from_read = 1;
    fx.reenter_send = 1;
    fx.reenter_budget = 16;
    CHECK_EQ(send_packet(&fx, 7), 0);
    wait_packets(&fx, 24);
    CHECK_EQ(fx.reenter_budget, 0);
    CHECK_EQ(fx.max_callback_depth, 1);
    CHECK_EQ(submit_fault.early_submits, 0);
    memset(&submit_fault, 0, sizeof(submit_fault));
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

static void test_hardlink_chain_limit(void)
{
    printf("test_hardlink_chain_limit\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;

    fx_init_batch(&fx, 128, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }
    memset(&submit_fault, 0, sizeof(submit_fault));
    submit_fault.active = 1;
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK_EQ(submit_fault.accepted, 64);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 64);
    for (unsigned i = 0; i < 65; i++)
        CHECK_EQ(send_packet(&fx, i), 0);
    wait_packets(&fx, 65);
    wait_in_flight(&fx, 63);
    CHECK_EQ(submit_fault.calls, 2);
    CHECK_EQ(submit_fault.early_submits, 0);
    CHECK_EQ(fx.batch_packets, 65);
    memset(&submit_fault, 0, sizeof(submit_fault));
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* Every unexpected completion is counted, rather than one failure per wave.
 * These NOP-backed faults never consume a fixture datagram. */
static void test_hardlink_failed_results(void)
{
    printf("test_hardlink_failed_results\n");
#ifdef WGX_HAVE_LIBURING
    const int results[] = { 0, -ECANCELED, -EIO };

    for (unsigned mode = 0; mode < sizeof(results) / sizeof(results[0]); mode++) {
        fx_t fx;
        tun_reader_stats_t st;

        fx_init(&fx, 4, 1);
        if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }
        memset(&submit_fault, 0, sizeof(submit_fault));
        submit_fault.active = 1;
        submit_fault.inject_count = 4;
        submit_fault.inject_result = results[mode];
        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        wait_backend(&fx, TUN_READER_BACKEND_READ);
        tun_reader_get_stats(fx.reader, &st);
        CHECK_EQ(st.packets, 0);
        CHECK_EQ(st.failed, 4);
        CHECK_EQ(fx.notice_count, 1);
        CHECK_EQ(fx.notice_reason, results[mode] ? results[mode] : -EIO);
        CHECK_EQ(submit_fault.inject_count, 0);
        CHECK_EQ(submit_fault.calls, 1);
        check_ring_closed(last_ring_fd);
        memset(&submit_fault, 0, sizeof(submit_fault));
        CHECK_EQ(send_packet(&fx, 0), 0);
        wait_packets(&fx, 1);
        fx_finish(&fx);
    }
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* A successful prefix must not hide errors in the chain tail.  Readiness and
 * signal transients may repeat; resource failures have a finite retry budget. */
static void test_hardlink_transient_results(void)
{
    printf("test_hardlink_transient_results\n");
#ifdef WGX_HAVE_LIBURING
    const int results[] = { -EAGAIN, -EINTR, -ENOMEM, -ENOBUFS, -EBUSY };

    for (unsigned mode = 0; mode < sizeof(results) / sizeof(results[0]); mode++) {
        for (unsigned prefix = 0; prefix <= 1; prefix++) {
            fx_t fx;
            tun_reader_stats_t st;
            int readiness = results[mode] == -EAGAIN || results[mode] == -EINTR;

            fx_init_mode(&fx, 4, 1, 1);
            if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
                printf("  (skipped, no io_uring backend)\n");
                fx_finish(&fx);
                return;
            }
            memset(&submit_fault, 0, sizeof(submit_fault));
            submit_fault.active = 1;
            if (prefix)
                CHECK_EQ(send_packet(&fx, 0), 0);

            for (unsigned attempt = 0; attempt < (readiness ? 4u : 3u); attempt++) {
                unsigned target = submit_fault.calls + 1u;

                submit_fault.inject_skip = attempt == 0 ? prefix : 0;
                submit_fault.inject_count = 4u - submit_fault.inject_skip;
                submit_fault.inject_result = results[mode];
                if (fx.watching)
                    tun_reader_on_readable(fx.reader, 0);
                CHECK_EQ(tun_reader_flush(fx.reader), 0);
                wait_submit_calls(&fx, target);
                CHECK_EQ(submit_fault.inject_count, 0);
                CHECK_EQ(submit_fault.early_submits, 0);
                CHECK_EQ(fx.recv_count, prefix);
                if (readiness || attempt < 2) {
                    CHECK_EQ(tun_reader_backend(fx.reader),
                             TUN_READER_BACKEND_IO_URING);
                    CHECK_EQ(fx.notice_count, 0);
                }
            }

            tun_reader_get_stats(fx.reader, &st);
            CHECK_EQ(st.failed, 0);
            CHECK_EQ(st.packets, prefix);
            CHECK_EQ(tun_reader_backend(fx.reader), readiness
                         ? TUN_READER_BACKEND_IO_URING : TUN_READER_BACKEND_READ);
            CHECK_EQ(fx.notice_count, readiness ? 0 : 1);
            if (!readiness)
                CHECK_EQ(fx.notice_reason, results[mode]);
            memset(&submit_fault, 0, sizeof(submit_fault));
            CHECK_EQ(send_packet(&fx, prefix), 0);
            wait_packets(&fx, prefix + 1u);
            fx_finish(&fx);
        }
    }
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

static void test_loop_driven_read(void)
{
    printf("test_loop_driven_read\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 16, uring);
        for (unsigned i = 0; i < 5; i++)
            CHECK_EQ(send_packet(&fx, i), 0);
        CHECK_EQ(fx.recv_count, 0);

        wait_packets(&fx, 5);

        CHECK_EQ(fx.recv_count, 5);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

static void test_runnable_wakeup(void)
{
    printf("test_runnable_wakeup\n");

    for (int uring = 0; uring <= 1; uring++) {
        for (unsigned count = 1; count <= 8; count *= 8) {
            fx_t fx;

            fx_init_mode(&fx, 8, uring, 1);
            for (unsigned i = 0; i < count; i++)
                CHECK_EQ(send_packet(&fx, i), 0);
            CHECK_EQ(fx.recv_count, 0);
            wait_packets(&fx, count);
            CHECK_EQ(fx.recv_count, count);
            CHECK_EQ(fx.recv_content_err, 0);
            if (tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING) {
                CHECK_EQ(fx.watch_enables, 0);
                CHECK_EQ(fx.readable_events, 0);
            }
            /* Once drained, the loop sleeps with no active idle or timer. */
            uv_run(&fx.loop, UV_RUN_NOWAIT);
            CHECK_EQ(uv_backend_timeout(&fx.loop), -1);
            fx_finish(&fx);
        }
    }
}

/* A continuously replenished TUN fd must yield after TUN_READER_PUMP_BATCHES
 * batches instead of starving the event loop. */
static void test_pump_budget(void)
{
    printf("test_pump_budget\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned total = 101;

        fx_init_mode(&fx, 8, uring, 1);
        fx.reenter_send = 1;
        fx.reenter_budget = total - 8;
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(send_packet(&fx, i), 0);

        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        CHECK(fx.recv_count > 0);
        CHECK(fx.recv_count < total);
        CHECK(fx.recv_count <= 4u * fx.batch_max);

        unsigned before = fx.recv_count;
        uv_run(&fx.loop, UV_RUN_NOWAIT);
        CHECK(fx.recv_count > before);
        CHECK(fx.recv_count < total);
        CHECK(fx.recv_count - before <= 4u * fx.batch_max);

        wait_packets(&fx, total);
        CHECK_EQ(fx.reenter_budget, 0);
        CHECK_EQ(fx.sent, total);
        CHECK_EQ(fx.recv_count, total);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

/* Partial submissions must not lose packets, delay completed packets until
 * the rest of the batch completes, or mishandle an operation error. */
static void test_partial_submission(void)
{
    printf("test_partial_submission\n");
#ifdef WGX_HAVE_LIBURING
    for (unsigned mode = 0; mode < 3; mode++) {
        fx_t fx;

        fx_init(&fx, 8, 1);
        if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }
        if (mode != 1) {
            for (unsigned i = 0; i < 8; i++)
                CHECK_EQ(send_packet(&fx, i), 0);
        } else {
            /* Have data ready before submitting: an unterminated prefix
             * may run in io-wq and complete empty nonblocking reads with
             * EAGAIN instead of leaving them pending in poll. */
            CHECK_EQ(send_packet(&fx, 0), 0);
        }
        memset(&submit_fault, 0, sizeof(submit_fault));
        submit_fault.active = 1;
        submit_fault.limit = 3;
        submit_fault.block_after_first = mode == 1;
        submit_fault.fail_prefix = mode == 2;

        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        CHECK(submit_fault.first_result > 0 &&
              submit_fault.first_result < 8);
        int ring_fd = last_ring_fd;

        if (mode == 1) {
            /* One packet is delivered without waiting for more input.
             * Other prefix reads may still wait or have returned EAGAIN;
             * every reaped CQE, not just successful reads, retires a slot. */
            wait_packets(&fx, 1);
            CHECK_EQ(fx.recv_count, 1);
            CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_IO_URING);
            CHECK_EQ(fx.notice_count, 0);
            CHECK(tun_reader_in_flight(fx.reader) < submit_fault.first_result);
            CHECK_EQ(submit_fault.accepted, submit_fault.first_result);
            if (tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING) {
                CHECK_EQ(tun_reader_in_flight(fx.reader) +
                             (*submit_fault.ring->cq.khead - submit_fault.cq_head),
                         submit_fault.accepted);
            }
            CHECK_EQ(tun_reader_flush(fx.reader), 0);
            uv_run(&fx.loop, UV_RUN_NOWAIT);
            CHECK_EQ(submit_fault.accepted, submit_fault.first_result);
            CHECK_EQ(submit_fault.early_submits, 0);

            submit_fault.block_after_first = 0;
            for (unsigned i = 1; i < 8; i++)
                CHECK_EQ(send_packet(&fx, i), 0);
            wait_packets(&fx, 8);
        } else if (mode == 2) {
            wait_backend(&fx, TUN_READER_BACKEND_READ);
            wait_packets(&fx, 8);
        } else {
            wait_packets(&fx, 8);
        }

        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(submit_fault.early_submits, 0);
        if (mode != 2) {
            CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_IO_URING);
            CHECK(tun_reader_in_flight(fx.reader) > 0);
            CHECK(tun_reader_in_flight(fx.reader) <= 8);
        } else if (mode == 2) {
            CHECK_EQ(fx.notice_count, 1);
            CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_READ);
            check_ring_closed(ring_fd);
            CHECK_EQ(reader_polls(&fx, NULL), 0);
        }
        memset(&submit_fault, 0, sizeof(submit_fault));
        fx_finish(&fx);
    }
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* Shutdown must discard prepared SQEs without submitting them, cancel every
 * accepted read, and retain buffers until those read CQEs have been reaped. */
static void test_destroy_unsubmitted_tail(void)
{
    printf("test_destroy_unsubmitted_tail\n");
#ifdef WGX_HAVE_LIBURING
    {
        fx_t fx;

        fx_init(&fx, 8, 1);
        if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }

        memset(&submit_fault, 0, sizeof(submit_fault));
        submit_fault.active = 1;
        submit_fault.blocked = 1;
        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        CHECK_EQ(submit_fault.calls, 1);
        int ring_fd = last_ring_fd;

        /* Shutdown must never retry these unaccepted SQEs. */
        submit_fault.blocked = 0;
        submit_fault.fail_submits = 1;
        destroy_reader(&fx);
        CHECK_EQ(submit_fault.calls, 1);
        CHECK_EQ(submit_fault.fail_submits, 1);
        check_ring_closed(ring_fd);
        memset(&submit_fault, 0, sizeof(submit_fault));
        fx_finish(&fx);
    }

    for (unsigned partial = 0; partial < 2; partial++) {
        fx_t fx;

        fx_init(&fx, 8, 1);
        if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }
        memset(&submit_fault, 0, sizeof(submit_fault));
        submit_fault.active = 1;
        submit_fault.blocked = !partial;
        submit_fault.block_after_first = partial;
        submit_fault.limit = partial ? 3 : 0;

        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        CHECK_EQ(submit_fault.calls, 1);
        CHECK_EQ(submit_fault.accepted, partial ? 3 : 0);
        CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_IO_URING);
        unsigned pending = tun_reader_in_flight(fx.reader);

        /* Empty reads in a short prefix may already have returned EAGAIN.
         * Account for reaped CQEs as well as requests still in flight. */
        CHECK(pending <= submit_fault.accepted);
        if (tun_reader_backend(fx.reader) == TUN_READER_BACKEND_IO_URING) {
            CHECK_EQ(pending +
                         (*submit_fault.ring->cq.khead - submit_fault.cq_head),
                     submit_fault.accepted);
        }
        int ring_fd = last_ring_fd;

        /* Leave data queued at shutdown.  Only the accepted prefix is
         * allowed to consume it; the prepared tail must stay untouched. */
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(send_packet(&fx, i), 0);
        fx.probe_shutdown = 1;
        submit_fault.blocked = 0;
        submit_fault.block_after_first = 0;
        destroy_reader(&fx);
        CHECK_EQ(submit_fault.calls, 1);
        CHECK_EQ(submit_fault.accepted, partial ? 3 : 0);
        CHECK(fx.recv_count <= pending);
        uint8_t buf[MAX_PACKET_LEN];
        unsigned queued = 0;
        while (read(fx.rx, buf, sizeof(buf)) > 0)
            queued++;
        CHECK_EQ(queued + fx.recv_count, fx.sent);
        CHECK_EQ(fx.recv_content_err, 0);
        if (fx.recv_count)
            CHECK_EQ(fx.shutdown_rejections, 1);
        CHECK_EQ(fx.notice_count, 0);
        check_ring_closed(ring_fd);
        memset(&submit_fault, 0, sizeof(submit_fault));
        fx_finish(&fx);
    }
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* Completed packets are delivered, then idle requests are synchronously
 * cancelled before destroy() releases the ring-owned buffers. */
static void test_destroy_drains_in_flight(void)
{
    printf("test_destroy_drains_in_flight\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;

    fx_init(&fx, 16, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }
    /* Arm all 16 slots on an empty socket. */
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 16);

    /* Deliver part of the chain and cancel its six idle tail reads. */
    for (unsigned i = 0; i < 10; i++)
        CHECK_EQ(send_packet(&fx, i), 0);
    wait_packets(&fx, 10);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 6);
    destroy_reader(&fx);

    CHECK_EQ(fx.recv_count, 10);
    CHECK_EQ(fx.recv_content_err, 0);
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

static void test_reentrant_flush_and_destroy_guard(void)
{
    printf("test_reentrant_flush_and_destroy_guard\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 8, uring);
        fx.flush_from_read = 1;
        fx.destroy_from_read = 1;
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(send_packet(&fx, i), 0);
        wait_packets(&fx, 8);
        CHECK_EQ(fx.destroy_attempts, 1);
        CHECK_EQ(fx.recv_count, 8);
        CHECK_EQ(fx.max_callback_depth, 1);

        /* -EBUSY from destroy() inside a callback must leave the reader usable. */
        CHECK_EQ(send_packet(&fx, 8), 0);
        wait_packets(&fx, 9);
        CHECK_EQ(fx.recv_count, 9);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

static void test_readable_watch(void)
{
    printf("test_readable_watch\n");

    fx_t fx;
    tun_reader_stats_t before, after;

    fx_init_mode(&fx, 8, 0, 1);
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK(fx.watching);
    CHECK_EQ(fx.watch_enables, 1);
    CHECK_EQ(fx.recv_count, 0);

    uv_run(&fx.loop, UV_RUN_NOWAIT);
    CHECK_EQ(uv_backend_timeout(&fx.loop), -1);
    tun_reader_get_stats(fx.reader, &before);
    for (unsigned i = 0; i < 3; i++)
        CHECK_EQ(tun_reader_flush(fx.reader), 0);
    tun_reader_get_stats(fx.reader, &after);
    CHECK_EQ(after.syscalls, before.syscalls);
    CHECK_EQ(fx.watch_enables, 1);

    for (unsigned i = 0; i < 16; i++)
        CHECK_EQ(send_packet(&fx, i), 0);
    wait_packets(&fx, 16);
    CHECK_EQ(fx.recv_count, 16);
    CHECK_EQ(fx.recv_content_err, 0);
    CHECK(fx.readable_events > 0);
    CHECK(fx.watching);
    CHECK_EQ(fx.watch_disables, 0);
    fx_finish(&fx);
}

/* Registration failure, a poll error, and a false-positive readable event
 * must all fall back to deferred retry without spinning. */
static void test_readable_fallback(void)
{
    printf("test_readable_fallback\n");

    for (unsigned mode = 0; mode < 3; mode++) {
        fx_t fx;
        tun_reader_stats_t before, after;

        fx_init_mode(&fx, 8, 0, 1);
        if (mode == 0)
            fx.watch_error = -ENOSYS;

        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        CHECK_EQ(fx.watch_enables, 1);
        CHECK_EQ(fx.watching, mode != 0);

        if (mode != 0) {
            tun_reader_get_stats(fx.reader, &before);
            tun_reader_on_readable(fx.reader, mode == 1 ? -EIO : 0);
            tun_reader_get_stats(fx.reader, &after);
            CHECK_EQ(after.syscalls, before.syscalls);
            CHECK_EQ(fx.watching, mode == 2);
            CHECK_EQ(fx.watch_disables, mode == 1 ? 1 : 0);
        }
        if (mode == 2) {
            /* Device is still empty despite the reported readiness. */
            CHECK_EQ(tun_reader_flush(fx.reader), 0);
            CHECK_EQ(fx.watch_enables, 1);
            CHECK_EQ(fx.watch_disables, 1);
            CHECK(!fx.watching);
        }
        tun_reader_get_stats(fx.reader, &before);
        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        tun_reader_get_stats(fx.reader, &after);
        CHECK_EQ(after.syscalls, before.syscalls);

        CHECK_EQ(send_packet(&fx, 0), 0);
        wait_packets(&fx, 1);
        CHECK_EQ(fx.recv_count, 1);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(fx.readable_events, 0);
        fx_finish(&fx);
    }
}

static void test_stale_readable_notification(void)
{
    printf("test_stale_readable_notification\n");

    fx_t fx;
    tun_reader_stats_t before, after;

    fx_init(&fx, 8, 0);
    tun_reader_on_readable(NULL, 0);
    tun_reader_on_readable(fx.reader, 0); /* runnable, not waiting readable */
    tun_reader_on_readable(fx.reader, -EIO);
    tun_reader_get_stats(fx.reader, &before);
    CHECK_EQ(before.syscalls, 0);

    CHECK_EQ(send_packet(&fx, 0), 0);
    wait_packets(&fx, 1);
    tun_reader_get_stats(fx.reader, &after);
    CHECK(after.syscalls >= 1);
    CHECK_EQ(fx.recv_count, 1);
    fx_finish(&fx);
}

static void test_destroy_while_watching(void)
{
    printf("test_destroy_while_watching\n");

    fx_t fx;

    fx_init_mode(&fx, 8, 0, 1);
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK(fx.watching);
    destroy_reader(&fx);
    CHECK(!fx.watching);
    CHECK_EQ(fx.watch_disables, 1);
    fx_finish(&fx);
}

static void test_read_error_accounting(void)
{
    printf("test_read_error_accounting\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 4, uring);

        int saved_rx = dup(fx.rx);
        int wo_fd = open("/dev/null", O_WRONLY | O_NONBLOCK);
        CHECK(saved_rx >= 0);
        CHECK(wo_fd >= 0);
        CHECK_EQ(dup2(wo_fd, fx.rx), fx.rx);
        close(wo_fd);

        CHECK_EQ(tun_reader_flush(fx.reader), 0);
        uv_run(&fx.loop, UV_RUN_NOWAIT);

        tun_reader_stats_t st;
        tun_reader_get_stats(fx.reader, &st);
        CHECK(st.failed > 0);
        CHECK_EQ(st.packets, 0);

        CHECK_EQ(dup2(saved_rx, fx.rx), fx.rx);
        close(saved_rx);

        CHECK_EQ(send_packet(&fx, 0), 0);
        wait_packets(&fx, 1);
        CHECK_EQ(fx.recv_count, 1);
        fx_finish(&fx);
    }
}

static void test_persistent_read_error_notice(void)
{
    printf("test_persistent_read_error_notice\n");

    fx_t fx;
    int saved_rx;
    int wo_fd;

    fx_init(&fx, 4, 0);
    saved_rx = dup(fx.rx);
    wo_fd = open("/dev/null", O_WRONLY | O_NONBLOCK);
    CHECK(saved_rx >= 0);
    CHECK(wo_fd >= 0);
    CHECK_EQ(dup2(wo_fd, fx.rx), fx.rx);
    close(wo_fd);

    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    start_deadline(&fx);
    while (!fx.notice_count && !fx.deadline_fired)
        uv_run(&fx.loop, UV_RUN_ONCE);
    uv_timer_stop(&fx.deadline);
    CHECK_EQ(fx.deadline_fired, 0);
    CHECK_EQ(fx.notice_count, 1);
    CHECK_EQ(tun_reader_flush(fx.reader), -EIO);

    CHECK_EQ(dup2(saved_rx, fx.rx), fx.rx);
    close(saved_rx);
    destroy_reader(&fx);
    fx.reader = NULL;
    fx_finish(&fx);
}

static void test_runtime_uring_degrade(void)
{
    printf("test_runtime_uring_degrade\n");

    fx_t fx;

    fx_init(&fx, 4, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }

    int saved_rx = dup(fx.rx);
    int wo_fd = open("/dev/null", O_WRONLY | O_NONBLOCK);
    CHECK(saved_rx >= 0);
    CHECK(wo_fd >= 0);
    CHECK_EQ(dup2(wo_fd, fx.rx), fx.rx);
    close(wo_fd);

    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    wait_backend(&fx, TUN_READER_BACKEND_READ);

    tun_reader_stats_t st;
    tun_reader_get_stats(fx.reader, &st);
    CHECK(st.failed > 0 && st.failed <= 4);
    CHECK_EQ(fx.notice_count, 1);
    CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_READ);
#ifdef WGX_HAVE_LIBURING
    check_ring_closed(last_ring_fd);
    CHECK_EQ(reader_polls(&fx, NULL), 0);
#endif

    /* Restore readable socket: subsequent batches must succeed via read(). */
    CHECK_EQ(dup2(saved_rx, fx.rx), fx.rx);
    close(saved_rx);

    for (unsigned i = 0; i < 4; i++)
        CHECK_EQ(send_packet(&fx, i), 0);
    wait_packets(&fx, 4);

    CHECK_EQ(fx.recv_count, 4);
    CHECK_EQ(fx.recv_content_err, 0);
    CHECK_EQ(fx.notice_count, 1);
    fx_finish(&fx);
}

static void test_submit_error_degrades(void)
{
    printf("test_submit_error_degrades\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;

    fx_init(&fx, 4, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }

    memset(&submit_fault, 0, sizeof(submit_fault));
    submit_fault.active = 1;
    submit_fault.fail_submits = 1;
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK_EQ(submit_fault.calls, 1);
    int ring_fd = last_ring_fd;
    CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_READ);
    CHECK_EQ(fx.notice_count, 1);
    check_ring_closed(ring_fd);
    CHECK_EQ(reader_polls(&fx, NULL), 0);

    memset(&submit_fault, 0, sizeof(submit_fault));
    CHECK_EQ(send_packet(&fx, 0), 0);
    wait_packets(&fx, 1);
    CHECK_EQ(fx.recv_content_err, 0);
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* A reader that accumulated resource backoff must restart the read() fallback
 * with the base retry interval, rather than inheriting the old ring backoff. */
static void test_degrade_backoff_reset(void)
{
    printf("test_degrade_backoff_reset\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;

    fx_init(&fx, 4, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }

    memset(&submit_fault, 0, sizeof(submit_fault));
    submit_fault.active = 1;
    submit_fault.blocked = 1;
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK_EQ(submit_fault.calls, 1);

    /* Six retry callbacks grow retry_ms from 1 ms to the 64 ms cap. */
    wait_submit_calls(&fx, 7);

    /* A zero-length datagram completes just the head with zero; the three
     * remaining HARDLINK reads still wait on the empty socket. */
    submit_fault.blocked = 0;
    CHECK_EQ(write(fx.tx, "", 0), 0);
    memset(&cancel_fault, 0, sizeof(cancel_fault));
    cancel_fault.active = 1;
    cancel_fault.blocked = 1;
    CHECK_EQ(tun_reader_backend(fx.reader), TUN_READER_BACKEND_IO_URING);

    start_deadline(&fx);
    while (!cancel_fault.calls && !fx.deadline_fired)
        uv_run(&fx.loop, UV_RUN_ONCE);
    uv_timer_stop(&fx.deadline);
    CHECK_EQ(fx.deadline_fired, 0);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 3);
    CHECK_EQ(fx.notice_count, 0);
    uv_update_time(&fx.loop);
    int timeout = uv_backend_timeout(&fx.loop);
    CHECK(timeout >= 0 && timeout <= 1); /* not the old 64 ms retry */

    /* No more packets arrive.  Timed cancellation must still drain the
     * inactive chain tail and reach the read() fallback. */
    cancel_fault.blocked = 0;
    wait_backend(&fx, TUN_READER_BACKEND_READ);

    uv_update_time(&fx.loop);
    timeout = uv_backend_timeout(&fx.loop);
    CHECK(timeout >= 0 && timeout <= 1);
    CHECK_EQ(fx.notice_count, 1);
    CHECK_EQ(fx.notice_reason, -EIO);
    CHECK(cancel_fault.calls > 1);
    tun_reader_stats_t st;
    tun_reader_get_stats(fx.reader, &st);
    CHECK_EQ(st.failed, 1); /* expected drain cancellations are not errors */
    CHECK_EQ(st.packets, 0);
    check_ring_closed(last_ring_fd);
    CHECK_EQ(reader_polls(&fx, NULL), 0);

    memset(&submit_fault, 0, sizeof(submit_fault));
    memset(&cancel_fault, 0, sizeof(cancel_fault));
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* Advance only the reader's monotonic clock after a cancelled attempt makes
 * no progress.  Deadline coverage does not require a real five-second sleep. */
static void test_async_drain_timeout(void)
{
    printf("test_async_drain_timeout\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;
    uv_poll_t *ring_poll = NULL;

    fx_init(&fx, 4, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }
    memset(&cancel_fault, 0, sizeof(cancel_fault));
    cancel_fault.active = 1;
    cancel_fault.blocked = 1;
    cancel_fault.advance_ns = UINT64_C(5000000000);
    CHECK_EQ(write(fx.tx, "", 0), 0);
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    start_deadline(&fx);
    while (!cancel_fault.calls && !fx.deadline_fired)
        uv_run(&fx.loop, UV_RUN_ONCE);
    uv_timer_stop(&fx.deadline);
    CHECK_EQ(fx.deadline_fired, 0);

    CHECK_EQ(tun_reader_flush(fx.reader), -EIO);
    CHECK_EQ(fx.notice_count, 1);
    CHECK_EQ(fx.notice_reason, -ETIMEDOUT);
    CHECK_EQ(cancel_fault.calls, 1);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 3);
    CHECK(fcntl(last_ring_fd, F_GETFD) >= 0); /* storage/ring retained */
    CHECK_EQ(reader_polls(&fx, &ring_poll), 1);
    CHECK(ring_poll != NULL);
    if (ring_poll)
        CHECK(!uv_is_active((uv_handle_t *)ring_poll));
    CHECK_EQ(tun_reader_flush(fx.reader), -EIO);
    CHECK_EQ(cancel_fault.calls, 1); /* suspended drains do not restart */

    int ring_fd = last_ring_fd;
    memset(&cancel_fault, 0, sizeof(cancel_fault));
    destroy_reader(&fx);
    check_ring_closed(ring_fd);
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

static void test_destroy_timeout_retry(void)
{
    printf("test_destroy_timeout_retry\n");
#ifdef WGX_HAVE_LIBURING
    fx_t fx;

    fx_init(&fx, 8, 1);
    if (tun_reader_backend(fx.reader) != TUN_READER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }
    CHECK_EQ(tun_reader_flush(fx.reader), 0);
    CHECK_EQ(tun_reader_in_flight(fx.reader), 8);
    int ring_fd = last_ring_fd;

    memset(&cancel_fault, 0, sizeof(cancel_fault));
    cancel_fault.active = 1;
    cancel_fault.blocked = 1;
    cancel_fault.advance_ns = UINT64_C(5000000000);
    CHECK_EQ(tun_reader_destroy(fx.reader), -ETIMEDOUT);
    CHECK_EQ(cancel_fault.calls, 1);
    CHECK_EQ(tun_reader_flush(fx.reader), -ESHUTDOWN);
    CHECK(fcntl(ring_fd, F_GETFD) >= 0);

    memset(&cancel_fault, 0, sizeof(cancel_fault));
    destroy_reader(&fx);
    check_ring_closed(ring_fd);
    CHECK_EQ(fx.notice_count, 0);
    fx_finish(&fx);
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

static void test_stress_integrity(void)
{
    printf("test_stress_integrity\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned count = 1000;

        fx_init(&fx, 64, uring);
        for (unsigned round = 0; round < count / 100; round++) {
            for (unsigned i = 0; i < 100; i++)
                CHECK_EQ(send_packet(&fx, round * 100 + i), 0);
            wait_packets(&fx, (round + 1) * 100);
        }

        CHECK_EQ(fx.recv_count, count);
        CHECK_EQ(fx.recv_bytes, fx.expected_bytes);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    make_payload(MAX_PACKETS);

    test_argument_validation();
    test_backend_selection();

    printf("test_read_backend_flush\n");
    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 16, uring);
        test_read_backend_flush(&fx, 2);   /* below the batch threshold */
        fx_finish(&fx);

        fx_init(&fx, 16, uring);
        test_read_backend_flush(&fx, 16);  /* exactly one batch */
        fx_finish(&fx);
    }

    test_batch_callback();
    test_sub_batch_delivery();
    test_syscall_budget();
    test_hardlink_callback_lifetime();
    test_hardlink_chain_limit();
    test_hardlink_failed_results();
    test_hardlink_transient_results();
    test_loop_driven_read();
    test_runnable_wakeup();
    test_pump_budget();
    test_partial_submission();
    test_destroy_unsubmitted_tail();
    test_destroy_drains_in_flight();
    test_reentrant_flush_and_destroy_guard();
    test_readable_watch();
    test_readable_fallback();
    test_stale_readable_notification();
    test_destroy_while_watching();
    test_read_error_accounting();
    test_persistent_read_error_notice();
    test_runtime_uring_degrade();
    test_submit_error_degrades();
    test_degrade_backoff_reset();
    test_async_drain_timeout();
    test_destroy_timeout_retry();
    test_stress_integrity();

    free_payload(MAX_PACKETS);

    printf("\n%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
