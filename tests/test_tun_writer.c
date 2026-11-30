/* SPDX-License-Identifier: MIT
 *
 * Unit tests for src/tun_writer.c
 *
 * The writer only needs a pollable fd and a uv loop, so the tests drive it
 * with a UNIX datagram socketpair standing in for the TUN device: every write
 * becomes one datagram, which lets the tests check content, ordering, the
 * number of syscalls and the ownership contract without touching /dev/net/tun
 * or requiring privileges.
 *
 * Build and run with `make test` (or `ctest` in a CMake build).
 */
#include "tun_writer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/uio.h>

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
/* Only the test executable wraps submit.  Limit the first real submission
 * without changing production APIs or depending on kernel SQ pressure. */
static struct {
    int active;
    int blocked;
    int fail_prefix;
    unsigned limit;
    unsigned calls;
    unsigned accepted;
    unsigned cq_head;
    unsigned early_submits;
    struct io_uring *ring;
} submit_fault;
static int last_ring_fd = -1;

int __real_io_uring_submit(struct io_uring *ring);

int __wrap_io_uring_submit(struct io_uring *ring)
{
    struct io_uring_sq *sq = &ring->sq;
    unsigned tail = sq->sqe_tail;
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
    if (submit_fault.blocked)
        return -EAGAIN;

    if (submit_fault.fail_prefix) {
        sq->sqes[sq->sqe_head & *sq->kring_mask].fd = -1;
        submit_fault.fail_prefix = 0;
    }
    if (submit_fault.limit && tail - sq->sqe_head > submit_fault.limit)
        sq->sqe_tail = sq->sqe_head + submit_fault.limit;
    ret = __real_io_uring_submit(ring);
    sq->sqe_tail = tail;
    submit_fault.limit = 0;
    if (ret > 0)
        submit_fault.accepted += (unsigned)ret;
    return ret;
}
#endif

/* ------------------------------------------------------------------------- */
/* Fixture                                                                   */
/* ------------------------------------------------------------------------- */

#define MAX_PACKETS 1024
#define MAX_PACKET_LEN 1500
#define TEST_TIMEOUT_MS 5000u
#define MAX_FILLERS 4096u
#define FILLER_LEN 32u /* no larger than the smallest writer packet */

typedef struct {
    uv_loop_t   loop;
    uv_timer_t  deadline;
    uv_poll_t   receive_poll;
    uv_poll_t   device_poll;
    int         device_poll_init;
    int         deadline_fired;
    int         tx;         /* writer side: the "TUN" fd */
    int         rx;         /* peer side: what the kernel would receive */
    tun_writer_t *writer;

    unsigned    enqueued;
    unsigned    expected[MAX_PACKETS]; /* accepted packet IDs, in FIFO order */
    unsigned    queue_len;
    unsigned    batch_max;
    unsigned    enqueue_depth;
    unsigned    early_done;
    unsigned    callback_depth;
    unsigned    max_callback_depth;

    unsigned    done_count;
    unsigned    done_order_err;
    unsigned    cancelled;
    unsigned    failed;
    unsigned    recv_count;
    unsigned    recv_order_err;
    unsigned    recv_content_err;
    int         last_result_err;
    int         notice_count;

    int         reenter;
    unsigned    reenter_budget;
    unsigned    reenter_burst;
    unsigned    reenter_burst_base;
    unsigned    reenter_enobufs;
    int         flush_from_done;
    int         destroy_from_done;
    unsigned    destroy_attempts;
    int         probe_shutdown;
    unsigned    shutdown_rejections;

    int         watching;
    int         watch_error;
    unsigned    watch_enables;
    unsigned    watch_disables;
    unsigned    writable_events;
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

static int enqueue_packet(fx_t *fx, unsigned idx);

static void done_cb(void *ctx, void *packet, int result)
{
    fx_t *fx = ctx;
    unsigned idx = (unsigned)(uintptr_t)packet;
    unsigned position = fx->done_count++;

    if (fx->enqueue_depth)
        fx->early_done++;
    fx->callback_depth++;
    if (fx->callback_depth > fx->max_callback_depth)
        fx->max_callback_depth = fx->callback_depth;
    if (position >= fx->enqueued || fx->expected[position] != idx)
        fx->done_order_err++;

    if (fx->reenter && fx->reenter_budget && result >= 0) {
        fx->reenter_budget--;
        CHECK_EQ(enqueue_packet(fx, fx->enqueued), 0);
    }
    if (fx->reenter_burst && position == 0 && result >= 0) {
        for (unsigned j = 0; j < fx->reenter_burst; j++) {
            int ret = enqueue_packet(fx, fx->reenter_burst_base + j);

            if (ret == -ENOBUFS)
                fx->reenter_enobufs++;
            else
                CHECK_EQ(ret, 0);
        }
    }
    if (fx->flush_from_done) {
        unsigned before = fx->done_count;

        CHECK_EQ(tun_writer_flush(fx->writer), 0);
        CHECK_EQ(fx->done_count, before); /* no nested completion delivery */
    }
    if (fx->destroy_from_done && position == 0) {
        fx->destroy_attempts++;
        CHECK_EQ(tun_writer_destroy(fx->writer), -EBUSY);
    }
    if (fx->probe_shutdown && position == 0) {
        CHECK_EQ(enqueue_packet(fx, MAX_PACKETS - 1), -ESHUTDOWN);
        CHECK_EQ(tun_writer_flush(fx->writer), -ESHUTDOWN);
        fx->shutdown_rejections++;
    }

    if (result == -ECANCELED) {
        fx->cancelled++;
    } else if (result < 0) {
        fx->failed++;
        fx->last_result_err = result;
    } else if (idx >= MAX_PACKETS || (size_t)result != g_len[idx]) {
        fx->done_order_err++;
    }
    fx->callback_depth--;
}

static void notice_cb(void *ctx, int reason)
{
    fx_t *fx = ctx;
    (void)reason;
    fx->notice_count++;
}

/* Read whatever the "device" received so far and verify it in order. */
static void drain_rx(fx_t *fx)
{
    static uint8_t buf[MAX_PACKET_LEN + 64];

    for (;;) {
        ssize_t n = read(fx->rx, buf, sizeof(buf));

        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            fprintf(stderr, "  FAIL read: %s\n", strerror(errno));
            fx->recv_content_err++;
            return;
        }
        if (fx->recv_count >= fx->enqueued) {
            fx->recv_order_err++;   /* more packets than were queued */
            continue;
        }
        unsigned idx = fx->expected[fx->recv_count];
        if ((size_t)n != g_len[idx] ||
            memcmp(buf, g_payload[idx], (size_t)n) != 0)
            fx->recv_content_err++;
        fx->recv_count++;
    }
}

/* No sender writes to tx from its peer, so UV_READABLE is a deliberately
 * quiet I/O source.  Runnable work must wake the loop independently of it. */
static void device_poll_cb(uv_poll_t *handle, int status, int events)
{
    fx_t *fx = handle->data;
    unsigned before = fx->done_count;

    CHECK_EQ(status, 0); /* deliberate poll errors are injected explicitly */
    if (status < 0 || (events & UV_WRITABLE)) {
        fx->writable_events++;
        tun_writer_on_writable(fx->writer, status);
        CHECK_EQ(fx->done_count, before); /* notification only schedules work */
    }
}

static int watch_writable_cb(void *ctx, int enabled)
{
    fx_t *fx = ctx;
    int ret;

    if (enabled) {
        fx->watch_enables++;
        if (fx->watch_error)
            return fx->watch_error;
    } else {
        fx->watch_disables++;
    }
    ret = uv_poll_start(&fx->device_poll,
                        UV_READABLE | (enabled ? UV_WRITABLE : 0),
                        device_poll_cb);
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

/* Let the fake kernel receive while an asynchronous batch is in flight.
 * This poll is only active during wait_pending(), never during a pressure
 * setup or a shutdown assertion that deliberately keeps the device full. */
static void receive_poll_cb(uv_poll_t *handle, int status, int events)
{
    fx_t *fx = handle->data;

    CHECK_EQ(status, 0);
    if (status < 0) {
        uv_poll_stop(handle);
        return;
    }
    if (events & UV_READABLE)
        drain_rx(fx);
}

static void fx_init_mode(fx_t *fx, unsigned queue_len, unsigned batch_max,
                         int use_io_uring, int watch_writable)
{
    int sv[2];
    int sndbuf = 4 * 1024 * 1024;

    memset(fx, 0, sizeof(*fx));
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0 ||
        fcntl(sv[0], F_SETFL, O_NONBLOCK) < 0 ||
        fcntl(sv[1], F_SETFL, O_NONBLOCK) < 0 ||
        setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) < 0) {
        perror("fixture sockets");
        exit(1);
    }
    fx->tx = sv[0];
    fx->rx = sv[1];
    fx->queue_len = queue_len;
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
    ret = uv_poll_init(&fx->loop, &fx->receive_poll, fx->rx);
    CHECK_EQ(ret, 0);
    if (ret < 0)
        exit(1);
    fx->receive_poll.data = fx;
    if (watch_writable) {
        ret = uv_poll_init(&fx->loop, &fx->device_poll, fx->tx);
        CHECK_EQ(ret, 0);
        if (ret < 0)
            exit(1);
        fx->device_poll.data = fx;
        fx->device_poll_init = 1;
        ret = uv_poll_start(&fx->device_poll, UV_READABLE, device_poll_cb);
        CHECK_EQ(ret, 0);
        if (ret < 0)
            exit(1);
    }

    tun_writer_config_t cfg = {
        .loop = &fx->loop,
        .fd = fx->tx,
        .done = done_cb,
        .notice = notice_cb,
        .ctx = fx,
        .queue_len = queue_len,
        .batch_max = batch_max,
        .use_io_uring = use_io_uring,
        .drain_timeout_ms = 1000,
        .watch_writable = watch_writable ? watch_writable_cb : NULL,
    };
    ret = tun_writer_create(&fx->writer, &cfg);
    if (ret < 0) {
        fprintf(stderr, "tun_writer_create: %s\n", strerror(-ret));
        exit(1);
    }
}

static void fx_init(fx_t *fx, unsigned queue_len, unsigned batch_max,
                    int use_io_uring)
{
    fx_init_mode(fx, queue_len, batch_max, use_io_uring, 0);
}

#ifdef WGX_HAVE_LIBURING
typedef struct {
    tun_writer_t *writer;
    uv_poll_t *poll;
    unsigned count;
} writer_poll_probe_t;

static void find_writer_poll_cb(uv_handle_t *handle, void *arg)
{
    writer_poll_probe_t *probe = arg;

    if (handle->type == UV_POLL && handle->data == probe->writer &&
        !uv_is_closing(handle)) {
        probe->poll = (uv_poll_t *)handle;
        probe->count++;
    }
}

static unsigned writer_polls(fx_t *fx, uv_poll_t **poll)
{
    writer_poll_probe_t probe = { .writer = fx->writer };

    uv_walk(&fx->loop, find_writer_poll_cb, &probe);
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

static void destroy_writer(fx_t *fx)
{
    int ret = tun_writer_destroy(fx->writer);

    CHECK_EQ(ret, 0);
    if (ret < 0)
        exit(1); /* unknown kernel ownership: do not release payloads */
    fx->writer = NULL;
}

static void fx_finish(fx_t *fx)
{
    if (fx->writer)
        destroy_writer(fx);
    uv_timer_stop(&fx->deadline);
    uv_close((uv_handle_t *)&fx->deadline, NULL);
    uv_poll_stop(&fx->receive_poll);
    uv_close((uv_handle_t *)&fx->receive_poll, NULL);
    if (fx->device_poll_init) {
        uv_poll_stop(&fx->device_poll);
        uv_close((uv_handle_t *)&fx->device_poll, NULL);
    }
    /* Close callbacks need one nonblocking iteration.  A leaked active
     * handle is reported by uv_loop_close instead of hanging cleanup. */
    uv_run(&fx->loop, UV_RUN_NOWAIT);
    int ret = uv_loop_close(&fx->loop);

    CHECK_EQ(ret, 0);
    if (ret < 0)
        exit(1);
    CHECK_EQ(fx->done_count, fx->enqueued);
    CHECK_EQ(fx->done_order_err, 0);
    CHECK_EQ(fx->recv_order_err, 0);
    CHECK_EQ(fx->recv_content_err, 0);
    CHECK_EQ(fx->recv_count + fx->cancelled + fx->failed, fx->enqueued);
    CHECK_EQ(fx->early_done, 0);
    CHECK_EQ(fx->callback_depth, 0);
    CHECK(fx->max_callback_depth <= 1);
    CHECK(fx->notice_count <= 1);
    close(fx->tx);
    close(fx->rx);
}

static int enqueue_packet(fx_t *fx, unsigned idx)
{
    int ret;

    CHECK(idx < MAX_PACKETS);
    CHECK(fx->enqueued < MAX_PACKETS);
    if (idx >= MAX_PACKETS || fx->enqueued >= MAX_PACKETS)
        return -EINVAL;
    fx->enqueue_depth++;
    ret = tun_writer_enqueue(fx->writer, g_payload[idx], g_len[idx],
                             (void *)(uintptr_t)idx);
    fx->enqueue_depth--;
    if (ret == 0)
        fx->expected[fx->enqueued++] = idx;
    tun_writer_stats_t st;
    tun_writer_get_stats(fx->writer, &st);
    CHECK_EQ(st.packets, fx->enqueued);
    CHECK_EQ(st.packets, st.completed + tun_writer_pending(fx->writer));
    CHECK(tun_writer_pending(fx->writer) <= fx->queue_len);
    return ret;
}

static void run_loop(fx_t *fx)
{
    uv_run(&fx->loop, UV_RUN_NOWAIT);
    drain_rx(fx);
}

static void start_deadline(fx_t *fx)
{
    fx->deadline_fired = 0;
    uv_update_time(&fx->loop);
    CHECK_EQ(uv_timer_start(&fx->deadline, deadline_cb, TEST_TIMEOUT_MS, 0), 0);
}

/* Blocking loop iterations exercise actual wakeups.  The watchdog turns a
 * missing wakeup into a failure instead of an indefinitely hanging test. */
static void wait_pending(fx_t *fx)
{
    start_deadline(fx);
    CHECK_EQ(uv_poll_start(&fx->receive_poll, UV_READABLE, receive_poll_cb), 0);
    while (tun_writer_pending(fx->writer) && !fx->deadline_fired) {
        drain_rx(fx);
        uv_run(&fx->loop, UV_RUN_ONCE);
    }
    uv_poll_stop(&fx->receive_poll);
    uv_timer_stop(&fx->deadline);
    drain_rx(fx);
    CHECK_EQ(fx->deadline_fired, 0);
    CHECK_EQ(tun_writer_pending(fx->writer), 0);
}

static void small_send_buffer(fx_t *fx)
{
    int small = 1024;

    CHECK_EQ(setsockopt(fx->tx, SOL_SOCKET, SO_SNDBUF,
                        &small, sizeof(small)), 0);
}

/* Prefill with distinguishable datagrams and require a real EAGAIN before
 * enqueueing writer packets.  SO_RCVBUF has no effect on AF_UNIX sockets. */
static unsigned fill_device(fx_t *fx)
{
    uint8_t filler[FILLER_LEN];
    unsigned n = 0;

    memset(filler, 0xa5, sizeof(filler));
    small_send_buffer(fx);
    for (unsigned attempt = 0; attempt < MAX_FILLERS; attempt++) {
        ssize_t ret = write(fx->tx, filler, sizeof(filler));

        if (ret < 0 && errno == EINTR)
            continue;
        if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            CHECK(n > 0);
            return n;
        }
        CHECK_EQ(ret, sizeof(filler));
        if (ret != (ssize_t)sizeof(filler))
            return n;
        n++;
    }
    CHECK(0); /* bounded fill loop never observed backpressure */
    return n;
}

static void release_fillers(fx_t *fx, unsigned count)
{
    uint8_t expected[FILLER_LEN];
    uint8_t received[FILLER_LEN];

    memset(expected, 0xa5, sizeof(expected));
    for (unsigned i = 0; i < count; i++) {
        ssize_t ret = read(fx->rx, received, sizeof(received));

        CHECK_EQ(ret, sizeof(expected));
        if (ret != (ssize_t)sizeof(expected))
            return;
        CHECK_EQ(memcmp(received, expected, sizeof(expected)), 0);
    }
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_argument_validation(void)
{
    printf("test_argument_validation\n");

    fx_t fx;
    tun_writer_t *w = NULL;

    fx_init(&fx, 8, 8, 0);

    /* create() rejects incomplete configurations */
    CHECK_EQ(tun_writer_create(NULL, NULL), -EINVAL);
    tun_writer_config_t cfg = { .loop = &fx.loop, .fd = fx.tx, .done = done_cb };
    CHECK_EQ(tun_writer_create(&w, NULL), -EINVAL);
    CHECK(w == NULL);
    cfg.fd = -1;
    CHECK_EQ(tun_writer_create(&w, &cfg), -EINVAL);
    cfg.fd = fx.tx;
    cfg.done = NULL;
    CHECK_EQ(tun_writer_create(&w, &cfg), -EINVAL);
    cfg.done = done_cb;
    cfg.loop = NULL;
    CHECK_EQ(tun_writer_create(&w, &cfg), -EINVAL);

    /* a blocking fd is a programming error, not silently accepted */
    cfg.loop = &fx.loop;
    int fl = fcntl(fx.tx, F_GETFL);
    fcntl(fx.tx, F_SETFL, fl & ~O_NONBLOCK);
    CHECK_EQ(tun_writer_create(&w, &cfg), -EINVAL);
    fcntl(fx.tx, F_SETFL, fl);

    /* invalid queue geometry */
    cfg.queue_len = 100000;
    CHECK_EQ(tun_writer_create(&w, &cfg), -EINVAL);
    cfg.queue_len = 8;
    cfg.batch_max = 100000;
    CHECK_EQ(tun_writer_create(&w, &cfg), -EINVAL);

    /* enqueue() argument checks */
    w = fx.writer;
    CHECK_EQ(tun_writer_enqueue(NULL, g_payload[0], 10, NULL), -EINVAL);
    CHECK_EQ(tun_writer_enqueue(w, NULL, 10, NULL), -EINVAL);
    CHECK_EQ(tun_writer_enqueue(w, g_payload[0], 0, NULL), -EINVAL);
    CHECK_EQ(tun_writer_enqueue(w, g_payload[0], 1600,
                                NULL), -EMSGSIZE);
    CHECK_EQ(fx.done_count, 0);

    /* NULL is tolerated everywhere */
    CHECK_EQ(tun_writer_backend(NULL), TUN_WRITER_BACKEND_WRITE);
    CHECK_EQ(tun_writer_flush(NULL), -EINVAL);
    CHECK_EQ(tun_writer_pending(NULL), 0);
    CHECK_EQ(tun_writer_destroy(NULL), 0);
    tun_writer_stats_t zero_st = { .packets = 99 };
    tun_writer_get_stats(NULL, &zero_st);
    CHECK_EQ(zero_st.packets, 0);
    tun_writer_get_stats(NULL, NULL);
    tun_writer_on_writable(NULL, 0);
    tun_writer_on_writable(NULL, -EIO);

    fx_finish(&fx);
}

static void test_backend_selection(void)
{
    printf("test_backend_selection\n");

    fx_t fx;

    fx_init(&fx, 8, 8, 0);
    CHECK_EQ(tun_writer_backend(fx.writer), TUN_WRITER_BACKEND_WRITE);
    fx_finish(&fx);

#ifdef WGX_HAVE_LIBURING
    fx_init(&fx, 8, 8, 1);
    if (tun_writer_backend(fx.writer) == TUN_WRITER_BACKEND_IO_URING)
        printf("  io_uring backend available\n");
    else
        printf("  io_uring backend unavailable, write() fallback\n");
    fx_finish(&fx);
#endif
}

/* Queue a few packets, flush explicitly, check content and order. */
static void test_write_backend_flush(fx_t *fx, unsigned count)
{
    printf("  flush of %u packets (%s backend)\n", count,
           tun_writer_backend(fx->writer) == TUN_WRITER_BACKEND_IO_URING
               ? "io_uring" : "write");

    for (unsigned i = 0; i < count; i++)
        CHECK_EQ(enqueue_packet(fx, i), 0);
    drain_rx(fx);
    CHECK_EQ(fx->recv_count, 0);
    CHECK_EQ(fx->done_count, 0);
    CHECK_EQ(tun_writer_pending(fx->writer), count);

    CHECK_EQ(tun_writer_flush(fx->writer), 0);
    wait_pending(fx); /* submitted io_uring writes need not finish inline */

    tun_writer_stats_t st;
    tun_writer_get_stats(fx->writer, &st);
    CHECK_EQ(st.packets, count);
    CHECK_EQ(st.completed, count);
    CHECK_EQ(st.failed, 0);
    CHECK_EQ(st.batches, 1);
    CHECK_EQ(st.max_batch, count);
    CHECK_EQ(fx->done_count, count);
    CHECK_EQ(fx->done_order_err, 0);
    CHECK_EQ(fx->recv_count, count);
    CHECK_EQ(fx->recv_order_err, 0);
    CHECK_EQ(fx->recv_content_err, 0);
}

/* The point of the rewrite: N packets cost one syscall per batch with
 * io_uring, and one syscall per packet without it. */
static void test_syscall_budget(void)
{
    printf("test_syscall_budget\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned count = 200;

        fx_init(&fx, 256, 64, uring);
        int backend = tun_writer_backend(fx.writer);

        for (unsigned i = 0; i < count; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);

        wait_pending(&fx);

        tun_writer_stats_t st;
        tun_writer_get_stats(fx.writer, &st);

        printf("  %s: %u packets, %llu batches, %llu syscalls\n",
               backend == TUN_WRITER_BACKEND_IO_URING ? "io_uring" : "write()",
               count, (unsigned long long)st.batches,
               (unsigned long long)st.syscalls);

        CHECK_EQ(st.packets, count);
        CHECK_EQ(st.completed, count);
        CHECK_EQ(fx.recv_count, count);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(fx.done_order_err, 0);

        if (backend == TUN_WRITER_BACKEND_IO_URING &&
            tun_writer_backend(fx.writer) == TUN_WRITER_BACKEND_IO_URING) {
            /* Allow a few partial-submission retries; poll waits are not writes. */
            CHECK(st.syscalls <= st.batches + 4);
            CHECK(st.syscalls < count / 2);
        } else if (backend == TUN_WRITER_BACKEND_WRITE) {
            CHECK_EQ(st.syscalls, count);
        } else {
            /* Runtime opcode/fd rejection is a supported fallback, not a
             * promise that the initial io_uring syscall budget still holds. */
            CHECK_EQ(fx.notice_count, 1);
        }
        fx_finish(&fx);
    }
}

/* Packets queued below the batch threshold are flushed by the loop itself. */
static void test_loop_driven_flush(void)
{
    printf("test_loop_driven_flush\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 32, 16, uring);
        for (unsigned i = 0; i < 5; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(fx.done_count, 0);

        /* The loop drives submission and asynchronous CQ delivery. */
        wait_pending(&fx);

        CHECK_EQ(fx.done_count, 5);
        CHECK_EQ(fx.recv_count, 5);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

/* Even a full batch is only queued until the loop or an explicit flush. */
static void test_enqueue_defers_submission(void)
{
    printf("test_enqueue_defers_submission\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        tun_writer_stats_t st;

        fx_init(&fx, 64, 8, uring);
        for (unsigned i = 0; i < 8; i++) {
            unsigned before = fx.done_count;

            CHECK_EQ(enqueue_packet(&fx, i), 0);
            CHECK_EQ(fx.done_count, before);
        }
        drain_rx(&fx);
        tun_writer_get_stats(fx.writer, &st);
        CHECK_EQ(fx.recv_count, 0);
        CHECK_EQ(fx.done_count, 0);
        CHECK_EQ(st.batches, 0);
        CHECK_EQ(st.syscalls, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 8);

        wait_pending(&fx);
        tun_writer_get_stats(fx.writer, &st);
        CHECK_EQ(fx.done_count, 8);
        CHECK_EQ(fx.recv_count, 8);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(st.batches, 1);
        CHECK_EQ(st.max_batch, 8);
        fx_finish(&fx);
    }
}

/* Packets still queued when the writer is destroyed are written
 * synchronously, not cancelled, and the caller's buffers are handed back
 * exactly once. */
static void test_destroy_drains_queue(void)
{
    printf("test_destroy_drains_queue\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 32, 16, uring);
        for (unsigned i = 0; i < 7; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(fx.done_count, 0);
        fx.probe_shutdown = 1;

        destroy_writer(&fx);

        CHECK_EQ(fx.done_count, 7);
        CHECK_EQ(fx.shutdown_rejections, 1);
        CHECK_EQ(fx.cancelled, 0);
        CHECK_EQ(fx.failed, 0);
        drain_rx(&fx);
        CHECK_EQ(fx.recv_count, 7);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);

        fx_finish(&fx);
    }
}

static void restore_send_buffer(fx_t *fx)
{
    int big = 4 * 1024 * 1024;

    CHECK_EQ(setsockopt(fx->tx, SOL_SOCKET, SO_SNDBUF, &big, sizeof(big)), 0);
}

/* With space available at shutdown, handle either pending CQEs or a batch
 * already requeued after EAGAIN.  Neither outcome depends on CQ timing. */
static void test_destroy_drains_in_flight(void)
{
    printf("test_destroy_drains_in_flight\n");

    for (unsigned mode = 0; mode < 2; mode++) {
        fx_t fx;
        tun_writer_stats_t st;
        unsigned fillers = 0;

        fx_init(&fx, 64, 16, 1);
        if (tun_writer_backend(fx.writer) != TUN_WRITER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }
        if (mode > 0)
            fillers = fill_device(&fx);
        for (unsigned i = 0; i < 16; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(fx.done_count, 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0); /* actually submit the batch */
        tun_writer_get_stats(fx.writer, &st);
        CHECK_EQ(st.batches, 1);

        if (mode == 1) {
            /* Release pressure before shutdown, regardless of whether the
             * kernel retained the requests or completed them with EAGAIN. */
            restore_send_buffer(&fx);
            release_fillers(&fx, fillers);
        }

        destroy_writer(&fx);

        CHECK_EQ(fx.done_count, 16);
        CHECK_EQ(fx.cancelled, 0);
        CHECK_EQ(fx.failed, 0);
        drain_rx(&fx);
        CHECK_EQ(fx.recv_count, 16);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

#ifdef WGX_HAVE_LIBURING
static void partial_flush_cb(uv_timer_t *timer)
{
    fx_t *fx = timer->data;

    CHECK_EQ(tun_writer_flush(fx->writer), 0);
}
#endif

/* Delay completion delivery after a real short submission.  A retry must
 * reap the accepted prefix before it submits any tail, even without a poll
 * callback to do that first.  Cover pressure and a broken prefix link too. */
static void test_partial_submission(void)
{
    printf("test_partial_submission\n");
#ifdef WGX_HAVE_LIBURING
    for (unsigned mode = 0; mode < 3; mode++) {
        fx_t fx;
        uv_poll_t *ring_poll = NULL;
        uv_timer_t flush_timer;
        unsigned fillers = 0;

        fx_init(&fx, 32, 8, 1);
        if (tun_writer_backend(fx.writer) != TUN_WRITER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }
        if (mode == 1)
            fillers = fill_device(&fx);
        memset(&submit_fault, 0, sizeof(submit_fault));
        submit_fault.active = 1;
        submit_fault.limit = 3;
        submit_fault.fail_prefix = mode == 2;
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        CHECK_EQ(submit_fault.calls, 1);
        CHECK(submit_fault.accepted > 0 && submit_fault.accepted < 8);
        CHECK_EQ(fx.done_count, 0);
        int ring_fd = last_ring_fd;

        CHECK_EQ(writer_polls(&fx, &ring_poll), 1);
        if (!ring_poll)
            exit(1);
        CHECK_EQ(uv_poll_stop(ring_poll), 0);

        if (mode == 1) {
            restore_send_buffer(&fx);
            release_fillers(&fx, fillers);
        }
        /* The earlier resource retry, if incorrectly armed, can fire before
         * this timer.  Explicit flushes then exercise CQ reaping themselves. */
        CHECK_EQ(uv_timer_init(&fx.loop, &flush_timer), 0);
        flush_timer.data = &fx;
        CHECK_EQ(uv_timer_start(&flush_timer, partial_flush_cb, 20, 1), 0);
        wait_pending(&fx);
        uv_timer_stop(&flush_timer);
        uv_close((uv_handle_t *)&flush_timer, NULL);

        CHECK_EQ(submit_fault.early_submits, 0);
        CHECK_EQ(fx.done_count, 8);
        CHECK_EQ(fx.recv_count, 8);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.cancelled, 0);
        if (mode == 0) {
            CHECK_EQ(submit_fault.accepted, 8);
            CHECK_EQ(submit_fault.calls, 2);
            CHECK_EQ(tun_writer_backend(fx.writer), TUN_WRITER_BACKEND_IO_URING);
        } else if (mode == 2) {
            CHECK_EQ(submit_fault.calls, 1);
            CHECK_EQ(fx.notice_count, 1);
            CHECK_EQ(tun_writer_backend(fx.writer), TUN_WRITER_BACKEND_WRITE);
            check_ring_closed(ring_fd);
            CHECK_EQ(writer_polls(&fx, NULL), 0);
        }
        memset(&submit_fault, 0, sizeof(submit_fault));
        fx_finish(&fx);
    }
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* Shutdown must discard unsubmitted SQEs after reaping only the accepted
 * prefix, and must not time out just because submit made zero progress. */
static void test_destroy_unsubmitted_tail(void)
{
    printf("test_destroy_unsubmitted_tail\n");
#ifdef WGX_HAVE_LIBURING
    for (unsigned partial = 0; partial < 2; partial++) {
        fx_t fx;

        fx_init(&fx, 32, 8, 1);
        if (tun_writer_backend(fx.writer) != TUN_WRITER_BACKEND_IO_URING) {
            printf("  (skipped, no io_uring backend)\n");
            fx_finish(&fx);
            return;
        }
        memset(&submit_fault, 0, sizeof(submit_fault));
        submit_fault.active = 1;
        submit_fault.blocked = !partial;
        submit_fault.limit = partial ? 3 : 0;
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        CHECK_EQ(submit_fault.calls, 1);
        CHECK_EQ(fx.done_count, 0);
        int ring_fd = last_ring_fd;

        destroy_writer(&fx);
        CHECK_EQ(submit_fault.calls, 1); /* no submission from ring_drain */
        CHECK_EQ(submit_fault.early_submits, 0);
        CHECK_EQ(fx.done_count, 8);
        CHECK_EQ(fx.cancelled, 0);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.notice_count, 0);
        check_ring_closed(ring_fd);
        drain_rx(&fx);
        CHECK_EQ(fx.recv_count, 8);
        memset(&submit_fault, 0, sizeof(submit_fault));
        fx_finish(&fx);
    }
#else
    printf("  (skipped, built without io_uring)\n");
#endif
}

/* Enqueueing must not be able to starve: a full queue returns -ENOBUFS and
 * hands ownership back instead of dropping the packet silently. */
static void test_queue_saturation(void)
{
    printf("test_queue_saturation\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 8, 8, uring);
        for (unsigned round = 0; round < 5; round++) {
            unsigned base = round * 8;
            tun_writer_stats_t st;

            for (unsigned i = 0; i < 8; i++)
                CHECK_EQ(enqueue_packet(&fx, base + i), 0);
            CHECK_EQ(enqueue_packet(&fx, base + 8), -ENOBUFS);
            CHECK_EQ(fx.done_count, base); /* rejection never runs a callback */
            CHECK_EQ(fx.enqueued, base + 8);
            tun_writer_get_stats(fx.writer, &st);
            CHECK_EQ(st.packets, base + 8);
            CHECK_EQ(st.completed, base);
            CHECK_EQ(st.packets, st.completed + tun_writer_pending(fx.writer));
            CHECK_EQ(tun_writer_pending(fx.writer), 8);
            wait_pending(&fx); /* the rejected ID is accepted in the next round */
        }
        CHECK_EQ(fx.done_count, 40);
        CHECK_EQ(fx.recv_count, 40);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

/* A device that refuses writes surfaces per-packet errors and keeps going. */
static void test_write_error_accounting(void)
{
    printf("test_write_error_accounting\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 16, 4, uring);

        /* Force a hard write error while keeping the fd valid for cleanup. */
        shutdown(fx.tx, SHUT_RDWR);

        for (unsigned i = 0; i < 4; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(fx.done_count, 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        if (uring)
            wait_pending(&fx);

        tun_writer_stats_t st;
        tun_writer_get_stats(fx.writer, &st);
        CHECK_EQ(st.packets, 4);
        CHECK_EQ(st.completed, 4);
        CHECK_EQ(st.failed, 4);
        CHECK(fx.last_result_err < 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);

        /* The writer still accepts packets after failures. */
        CHECK_EQ(enqueue_packet(&fx, 10), 0);
        fx_finish(&fx);
    }
}

/* Runtime fatal io_uring op error degrades cleanly to write() and notifies once. */
static void test_runtime_uring_degrade(void)
{
    printf("test_runtime_uring_degrade\n");

    fx_t fx;

    fx_init(&fx, 32, 4, 1);
    if (tun_writer_backend(fx.writer) != TUN_WRITER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }

    int saved_tx = dup(fx.tx);
    int ro_fd = open("/dev/null", O_RDONLY | O_NONBLOCK);
    CHECK(saved_tx >= 0);
    CHECK(ro_fd >= 0);
    CHECK_EQ(dup2(ro_fd, fx.tx), fx.tx);
    close(ro_fd);

    for (unsigned i = 0; i < 4; i++)
        CHECK_EQ(enqueue_packet(&fx, i), 0);
    CHECK_EQ(tun_writer_flush(fx.writer), 0);
    wait_pending(&fx);

    CHECK_EQ(fx.done_count, 4);
    CHECK_EQ(fx.failed, 4);
    CHECK_EQ(fx.last_result_err, -EBADF);
    CHECK_EQ(fx.notice_count, 1);
    CHECK_EQ(tun_writer_backend(fx.writer), TUN_WRITER_BACKEND_WRITE);
#ifdef WGX_HAVE_LIBURING
    /* Check while the writer is still alive: destroy() must not be what
     * finally releases a degraded ring and its initialized poll handle. */
    check_ring_closed(last_ring_fd);
    CHECK_EQ(writer_polls(&fx, NULL), 0);
#endif

    /* Restore writable socket: subsequent batches must succeed via write(). */
    CHECK_EQ(dup2(saved_tx, fx.tx), fx.tx);
    close(saved_tx);

    for (unsigned i = 0; i < 4; i++)
        CHECK_EQ(enqueue_packet(&fx, i), 0);
    wait_pending(&fx);

    CHECK_EQ(fx.done_count, 8);
    CHECK_EQ(fx.recv_count, 4);
    CHECK_EQ(fx.failed, 4);
    CHECK_EQ(fx.notice_count, 1);
    fx_finish(&fx);
}

/* Done callbacks are allowed to enqueue more packets. */
static void test_reentrant_enqueue(void)
{
    printf("test_reentrant_enqueue\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 64, 8, uring);
        fx.reenter = 1;
        fx.reenter_budget = 100;      /* each delivery adds one more packet */

        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);

        wait_pending(&fx);

        /* 8 initial + 100 re-enqueued during delivery */
        CHECK_EQ(fx.done_count, 108);
        CHECK_EQ(fx.enqueued, 108);
        CHECK_EQ(fx.recv_count, 108);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

/* A completion that enqueues a full batch at once must not corrupt the
 * batch still being delivered. */
static void test_reentrant_burst(void)
{
    printf("test_reentrant_burst\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 64, 8, uring);
        fx.reenter_burst = 8;
        fx.reenter_burst_base = 8;

        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);

        wait_pending(&fx);

        /* 8 initial + 8 burst-enqueued during the first delivery */
        CHECK_EQ(fx.done_count, 16);
        CHECK_EQ(fx.enqueued, 16);
        CHECK_EQ(fx.recv_count, 16);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.done_order_err, 0);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

/* Small re-entrant bursts fit the current round budget.  Larger or
 * continuously replenished queues are tested separately for yielding. */
static void test_reentrant_flush_immediate(void)
{
    printf("test_reentrant_flush_immediate\n");

    /* 1) Single-packet flush whose callback enqueues a full batch. */
    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 64, 8, uring);
        fx.reenter_burst = 8;
        fx.reenter_burst_base = 1;

        CHECK_EQ(enqueue_packet(&fx, 0), 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        if (uring == 0)
            CHECK_EQ(fx.done_count, 9); /* fits in two write() batch steps */

        /* The io_uring batch (1..8) may still be in flight; reap it if so. */
        wait_pending(&fx);

        drain_rx(&fx);
        CHECK_EQ(fx.done_count, 9);
        CHECK_EQ(fx.enqueued, 9);
        CHECK_EQ(fx.recv_count, 9);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.done_order_err, 0);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }

    /* 2) One check_cb() tick on write() backend must drain re-entrant bursts
     *    in the same loop iteration without stranding them until the next
     *    epoll_wait wakeup. */
    {
        fx_t fx;

        fx_init(&fx, 64, 8, 0);
        fx.reenter_burst = 8;
        fx.reenter_burst_base = 7;

        for (unsigned i = 0; i < 7; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(fx.done_count, 0);

        run_loop(&fx);

        CHECK_EQ(fx.done_count, 15);
        CHECK_EQ(fx.enqueued, 15);
        CHECK_EQ(fx.recv_count, 15);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.done_order_err, 0);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

/* Filling the queue from inside a completion callback must return -ENOBUFS
 * cleanly instead of triggering a nested flush or corrupting the batch. */
static void test_reentrant_queue_full_enobufs(void)
{
    printf("test_reentrant_queue_full_enobufs\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 16, 8, uring);
        fx.reenter_burst = 20;
        fx.reenter_burst_base = 8;

        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);

        wait_pending(&fx);

        drain_rx(&fx);
        /* The first done frees one slot; seven older packets still own
         * capacity, so only nine of the twenty new requests fit. */
        CHECK_EQ(fx.enqueued, 17);
        CHECK_EQ(fx.reenter_enobufs, 11);
        CHECK_EQ(fx.done_count, 17);
        CHECK_EQ(fx.recv_count, 17);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.done_order_err, 0);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

/* When the device is full (EAGAIN) and no other loop I/O arrives, the retry
 * timer must wake UV_RUN_ONCE and drain the remaining packets once the device
 * becomes writable again. */
static void test_backpressure_retry_wakeup(void)
{
    printf("test_backpressure_retry_wakeup\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        tun_writer_stats_t before, after;

        fx_init(&fx, 64, 8, uring); /* no writable hook: must use backoff */
        unsigned fillers = fill_device(&fx);

        CHECK_EQ(enqueue_packet(&fx, 0), 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        CHECK_EQ(fx.done_count, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 1);
        tun_writer_get_stats(fx.writer, &before);
        CHECK_EQ(before.syscalls, 1); /* the one-packet path observed EAGAIN */
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        tun_writer_get_stats(fx.writer, &after);
        CHECK_EQ(after.syscalls, before.syscalls); /* wait survives flush */

        release_fillers(&fx, fillers);
        wait_pending(&fx); /* blocking iterations must be woken by backoff */
        CHECK_EQ(fx.done_count, 1);
        CHECK_EQ(fx.recv_count, 1);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.cancelled, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

/* Destroying a writer while the device is full must write what fits and
 * cancel the rest with -ECANCELED, never losing a completion callback. */
static void test_destroy_drains_partial_backpressure(void)
{
    printf("test_destroy_drains_partial_backpressure\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 128, 16, uring);
        small_send_buffer(&fx);
        for (unsigned i = 0; i < 64; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        CHECK_EQ(fx.done_count, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 64);
        /* Queued work uses synchronous shutdown writes for either backend;
         * no kernel-side request needs a concurrent receiver to finish. */
        destroy_writer(&fx);

        drain_rx(&fx);
        CHECK_EQ(fx.done_count, 64);
        CHECK_EQ(fx.failed, 0);
        CHECK(fx.recv_count > 0);
        CHECK(fx.cancelled > 0); /* evidence that partial drain was exercised */
        CHECK_EQ(fx.recv_count + fx.cancelled, 64);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

/* The writer keeps working when the device queue is full: transient EAGAIN
 * must be retried, not reported as a packet failure. */
static void test_transient_backpressure(void)
{
    printf("test_transient_backpressure\n");

    fx_t fx;

    fx_init_mode(&fx, 256, 32, 1, 1);
    if (tun_writer_backend(fx.writer) != TUN_WRITER_BACKEND_IO_URING) {
        printf("  (skipped, no io_uring backend)\n");
        fx_finish(&fx);
        return;
    }
    unsigned fillers = fill_device(&fx);

    for (unsigned i = 0; i < 128; i++)
        CHECK_EQ(enqueue_packet(&fx, i), 0);
    CHECK_EQ(tun_writer_flush(fx.writer), 0);
    /* Kernel timing is unspecified: the full socket may keep the batch in
     * flight or report EAGAIN.  Neither path may complete packets early. */
    CHECK_EQ(fx.done_count, 0);
    CHECK_EQ(tun_writer_pending(fx.writer), 128);

    release_fillers(&fx, fillers);
    wait_pending(&fx);
    CHECK_EQ(fx.done_count, 128);
    CHECK_EQ(fx.recv_count, 128);
    CHECK_EQ(fx.failed, 0);
    CHECK_EQ(fx.cancelled, 0);
    CHECK_EQ(fx.recv_order_err, 0);
    CHECK_EQ(fx.recv_content_err, 0);
    CHECK(!fx.watching);
    fx_finish(&fx);
}

/* A quiet I/O handle makes a missing idle wakeup observable.  The only
 * timer is a failure watchdog, not a periodic source that drives progress. */
static void test_runnable_wakeup(void)
{
    printf("test_runnable_wakeup\n");

    for (int uring = 0; uring <= 1; uring++) {
        for (unsigned count = 1; count <= 8; count *= 8) {
            fx_t fx;

            fx_init_mode(&fx, 64, 8, uring, 1);
            for (unsigned i = 0; i < count; i++)
                CHECK_EQ(enqueue_packet(&fx, i), 0);
            CHECK_EQ(fx.done_count, 0);
            wait_pending(&fx);
            CHECK_EQ(fx.done_count, count);
            CHECK_EQ(fx.recv_count, count);
            CHECK_EQ(fx.recv_content_err, 0);
            if (uring == 0 || count == 1) {
                CHECK_EQ(fx.watch_enables, 0);
                CHECK_EQ(fx.writable_events, 0);
            }
            /* Apply pending poll-mask changes, then verify that an empty
             * writer leaves neither an idle spin nor a retry timer armed. */
            uv_run(&fx.loop, UV_RUN_NOWAIT);
            CHECK_EQ(uv_backend_timeout(&fx.loop), -1);
            fx_finish(&fx);
        }
    }
}

/* A finite but long producer detects an unbounded drain without deliberately
 * hanging the process.  Both explicit flush and check_cb must yield. */
static void test_pump_budget(void)
{
    printf("test_pump_budget\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned total = 101;

        fx_init_mode(&fx, 64, 8, uring, 1);
        fx.reenter = 1;
        fx.reenter_budget = total - 1;
        CHECK_EQ(enqueue_packet(&fx, 0), 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        CHECK(fx.done_count > 0);
        CHECK(fx.done_count < total);
        CHECK_EQ(tun_writer_pending(fx.writer), 1);

        unsigned before = fx.done_count;
        run_loop(&fx);
        CHECK(fx.done_count > before);
        CHECK(fx.done_count < total);
        CHECK_EQ(tun_writer_pending(fx.writer), 1);
        wait_pending(&fx);
        CHECK_EQ(fx.reenter_budget, 0);
        CHECK_EQ(fx.enqueued, total);
        CHECK_EQ(fx.done_count, total);
        CHECK_EQ(fx.recv_count, total);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

static void test_reentrant_flush_guard(void)
{
    printf("test_reentrant_flush_guard\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 64, 8, uring);
        fx.reenter_burst = 8;
        fx.reenter_burst_base = 8;
        fx.flush_from_done = 1;
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        wait_pending(&fx);
        CHECK_EQ(fx.done_count, 16);
        CHECK_EQ(fx.recv_count, 16);
        CHECK_EQ(fx.max_callback_depth, 1);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

static void test_destroy_from_callback(void)
{
    printf("test_destroy_from_callback\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 64, 8, uring);
        fx.destroy_from_done = 1;
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);
        wait_pending(&fx);
        CHECK_EQ(fx.destroy_attempts, 1);
        CHECK_EQ(fx.done_count, 8);
        /* -EBUSY must leave a usable writer, not mark it as stopping. */
        CHECK_EQ(enqueue_packet(&fx, 8), 0);
        wait_pending(&fx);
        CHECK_EQ(fx.done_count, 9);
        CHECK_EQ(fx.recv_count, 9);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        fx_finish(&fx);
    }
}

static void test_writable_backpressure(void)
{
    printf("test_writable_backpressure\n");

    fx_t fx;
    tun_writer_stats_t before, after;

    fx_init_mode(&fx, 64, 8, 0, 1);
    unsigned fillers = fill_device(&fx);

    for (unsigned i = 0; i < 16; i++)
        CHECK_EQ(enqueue_packet(&fx, i), 0);
    CHECK_EQ(tun_writer_flush(fx.writer), 0);
    CHECK(fx.watching);
    CHECK_EQ(fx.watch_enables, 1);
    CHECK_EQ(fx.done_count, 0);
    CHECK_EQ(tun_writer_pending(fx.writer), 16);
    uv_run(&fx.loop, UV_RUN_NOWAIT); /* apply interest without freeing space */
    CHECK_EQ(uv_backend_timeout(&fx.loop), -1); /* genuinely waits for I/O */
    tun_writer_get_stats(fx.writer, &before);
    for (unsigned i = 0; i < 3; i++)
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
    tun_writer_get_stats(fx.writer, &after);
    CHECK_EQ(after.syscalls, before.syscalls);
    CHECK_EQ(fx.watch_enables, 1); /* do not repeatedly rearm interest */

    release_fillers(&fx, fillers);
    wait_pending(&fx);
    CHECK_EQ(fx.done_count, 16);
    CHECK_EQ(fx.recv_count, 16);
    CHECK_EQ(fx.failed, 0);
    CHECK_EQ(fx.cancelled, 0);
    CHECK_EQ(fx.recv_content_err, 0);
    CHECK(fx.writable_events > 0);
    CHECK(fx.watch_disables > 0);
    CHECK(!fx.watching);
    fx_finish(&fx);
}

/* Registration failure, a poll error, and a false-positive writable event
 * must all fall back to deferred retry, without a synchronous retry loop. */
static void test_writable_fallback(void)
{
    printf("test_writable_fallback\n");

    for (unsigned mode = 0; mode < 3; mode++) {
        fx_t fx;
        tun_writer_stats_t before, after;

        fx_init_mode(&fx, 64, 8, 0, 1);
        if (mode == 0)
            fx.watch_error = -ENOSYS;
        unsigned fillers = fill_device(&fx);

        CHECK_EQ(enqueue_packet(&fx, 0), 0);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        CHECK_EQ(fx.done_count, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 1);
        CHECK_EQ(fx.watch_enables, 1);
        CHECK_EQ(fx.watching, mode != 0);

        if (mode != 0) {
            tun_writer_get_stats(fx.writer, &before);
            tun_writer_on_writable(fx.writer, mode == 1 ? -EIO : 0);
            tun_writer_get_stats(fx.writer, &after);
            CHECK_EQ(after.syscalls, before.syscalls);
            CHECK_EQ(fx.done_count, 0);
            CHECK(!fx.watching);
            CHECK_EQ(fx.watch_disables, 1);
        }
        if (mode == 2) {
            /* The device is still full despite the reported readiness. */
            CHECK_EQ(tun_writer_flush(fx.writer), 0);
            CHECK_EQ(fx.watch_enables, 1);
            CHECK_EQ(fx.done_count, 0);
        }
        tun_writer_get_stats(fx.writer, &before);
        CHECK_EQ(tun_writer_flush(fx.writer), 0);
        tun_writer_get_stats(fx.writer, &after);
        CHECK_EQ(after.syscalls, before.syscalls);

        release_fillers(&fx, fillers);
        wait_pending(&fx);
        CHECK_EQ(fx.done_count, 1);
        CHECK_EQ(fx.recv_count, 1);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(fx.writable_events, 0); /* only backoff can resume this work */
        CHECK_EQ(fx.watch_enables, 1);
        CHECK(!fx.watching);
        fx_finish(&fx);
    }
}

static void test_stale_writable_notification(void)
{
    printf("test_stale_writable_notification\n");

    fx_t fx;
    tun_writer_stats_t before, after;

    fx_init(&fx, 64, 8, 0);
    tun_writer_on_writable(NULL, 0);
    tun_writer_on_writable(fx.writer, 0);
    tun_writer_on_writable(fx.writer, -EIO);
    CHECK_EQ(enqueue_packet(&fx, 0), 0);
    tun_writer_on_writable(fx.writer, 0); /* runnable, not waiting writable */
    CHECK_EQ(fx.done_count, 0);
    tun_writer_get_stats(fx.writer, &before);
    CHECK_EQ(before.syscalls, 0);
    wait_pending(&fx);
    tun_writer_get_stats(fx.writer, &before);
    tun_writer_on_writable(fx.writer, 0); /* already idle */
    tun_writer_on_writable(fx.writer, -EIO);
    tun_writer_get_stats(fx.writer, &after);
    CHECK_EQ(after.syscalls, before.syscalls);
    CHECK_EQ(fx.done_count, 1);
    CHECK_EQ(fx.recv_count, 1);
    CHECK_EQ(fx.failed, 0);
    CHECK_EQ(fx.recv_content_err, 0);
    fx_finish(&fx);
}

static void test_destroy_while_watching(void)
{
    printf("test_destroy_while_watching\n");

    fx_t fx;

    fx_init_mode(&fx, 64, 8, 0, 1);
    unsigned fillers = fill_device(&fx);

    CHECK_EQ(enqueue_packet(&fx, 0), 0);
    CHECK_EQ(tun_writer_flush(fx.writer), 0);
    CHECK(fx.watching);
    destroy_writer(&fx);
    CHECK(!fx.watching);
    CHECK_EQ(fx.watch_disables, 1);
    CHECK_EQ(fx.done_count, 1);
    CHECK_EQ(fx.cancelled, 1);
    CHECK_EQ(fx.failed, 0);
    release_fillers(&fx, fillers);
    drain_rx(&fx);
    CHECK_EQ(fx.recv_count, 0);
    fx_finish(&fx);
}

/* A big replay: mixed sizes, several loop iterations, strict ordering. */
static void test_stress_order_and_integrity(void)
{
    printf("test_stress_order_and_integrity\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;
        const unsigned count = 1000;

        fx_init(&fx, 256, 64, uring);
        for (unsigned round = 0; round < count / 100; round++) {
            for (unsigned i = 0; i < 100; i++)
                CHECK_EQ(enqueue_packet(&fx, round * 100 + i), 0);
            wait_pending(&fx);
        }

        CHECK_EQ(fx.done_count, count);
        CHECK_EQ(fx.recv_count, count);
        CHECK_EQ(fx.done_order_err, 0);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(fx.failed, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN); /* error-accounting tests inspect EPIPE */
    make_payload(MAX_PACKETS);

    test_argument_validation();
    test_backend_selection();

    printf("test_write_backend_flush\n");
    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 32, 16, uring);
        test_write_backend_flush(&fx, 2);   /* below the batch threshold */
        fx_finish(&fx);

        fx_init(&fx, 32, 16, uring);
        test_write_backend_flush(&fx, 16);  /* exactly one batch */
        fx_finish(&fx);
    }

    test_syscall_budget();
    test_loop_driven_flush();
    test_runnable_wakeup();
    test_pump_budget();
    test_enqueue_defers_submission();
    test_destroy_drains_queue();
    test_destroy_drains_in_flight();
    test_partial_submission();
    test_destroy_unsubmitted_tail();
    test_queue_saturation();
    test_reentrant_enqueue();
    test_reentrant_burst();
    test_reentrant_flush_guard();
    test_destroy_from_callback();
    test_reentrant_flush_immediate();
    test_reentrant_queue_full_enobufs();
    test_transient_backpressure();
    test_backpressure_retry_wakeup();
    test_writable_backpressure();
    test_writable_fallback();
    test_stale_writable_notification();
    test_destroy_while_watching();
    test_destroy_drains_partial_backpressure();
    test_write_error_accounting();
    test_runtime_uring_degrade();
    test_stress_order_and_integrity();

    free_payload(MAX_PACKETS);

    printf("\n%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
