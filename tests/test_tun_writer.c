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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/uio.h>

#include <uv.h>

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

/* ------------------------------------------------------------------------- */
/* Fixture                                                                   */
/* ------------------------------------------------------------------------- */

#define MAX_PACKETS 1024
#define MAX_PACKET_LEN 1500

typedef struct {
    uv_loop_t   loop;
    int         tx;         /* writer side: the "TUN" fd */
    int         rx;         /* peer side: what the kernel would receive */
    tun_writer_t *writer;

    /* expectations mirrored from the enqueue side */
    unsigned    enqueued;
    unsigned    queue_len;
    unsigned    batch_max;

    /* observations */
    unsigned    done_count;
    unsigned    done_order_err;
    unsigned    cancelled;
    unsigned    failed;
    unsigned    recv_count;
    unsigned    recv_order_err;
    unsigned    recv_content_err;
    int         last_result_err;
    int         notice_count;

    /* re-entrancy test: enqueue one more packet from every completion */
    int         reenter;
    unsigned    reenter_budget;
    /* re-entrancy burst: first completion enqueues a full batch at once */
    int         reenter_burst;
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

static void done_cb(void *ctx, void *packet, int result)
{
    fx_t *fx = ctx;
    unsigned idx = (unsigned)(uintptr_t)packet;

    fx->done_count++;
    if (fx->reenter && fx->reenter_budget && result >= 0) {
        /* Enqueue from inside the completion callback: the writer must accept
         * it and the new packet must still be delivered. */
        fx->reenter_budget--;
        unsigned next = (fx->done_count + fx->reenter_budget) % MAX_PACKETS;
        if (tun_writer_enqueue(fx->writer, g_payload[next], g_len[next],
                               (void *)(uintptr_t)next) == 0)
            fx->enqueued++;
    }
    if (fx->reenter_burst && fx->done_count == 1 && result >= 0) {
        /* First completion enqueues a full batch at once.  A nested flush
         * must not overwrite the batch still being delivered. */
        for (unsigned j = 0; j < 8; j++) {
            unsigned next = 8 + j;

            if (tun_writer_enqueue(fx->writer, g_payload[next], g_len[next],
                                   (void *)(uintptr_t)next) == 0)
                fx->enqueued++;
        }
    }
    if (result == -ECANCELED) {
        fx->cancelled++;
        return;
    }
    if (result < 0) {
        fx->failed++;
        fx->last_result_err = result;
        return;
    }
    if ((size_t)result != g_len[idx])
        fx->done_order_err++;   /* wrong length reported */
    if (idx != fx->done_count - fx->cancelled - 1)
        fx->done_order_err++;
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
        unsigned idx = fx->recv_count;
        if ((size_t)n != g_len[idx] ||
            memcmp(buf, g_payload[idx], (size_t)n) != 0)
            fx->recv_content_err++;
        fx->recv_count++;
    }
}

static void fx_init(fx_t *fx, unsigned queue_len, unsigned batch_max,
                    int use_io_uring)
{
    int sv[2];

    memset(fx, 0, sizeof(*fx));
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) {
        perror("socketpair");
        exit(1);
    }
    fcntl(sv[0], F_SETFL, O_NONBLOCK);
    fcntl(sv[1], F_SETFL, O_NONBLOCK);
    /* Large receive buffer so a burst never hits EAGAIN in the fake device. */
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    fx->tx = sv[0];
    fx->rx = sv[1];
    fx->queue_len = queue_len;
    fx->batch_max = batch_max;

    int ret = uv_loop_init(&fx->loop);
    if (ret < 0) {
        fprintf(stderr, "uv_loop_init: %s\n", uv_strerror(ret));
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
    };
    ret = tun_writer_create(&fx->writer, &cfg);
    if (ret < 0) {
        fprintf(stderr, "tun_writer_create: %s\n", strerror(-ret));
        exit(1);
    }
}

static void fx_finish(fx_t *fx)
{
    if (fx->writer) {
        tun_writer_destroy(fx->writer);
        fx->writer = NULL;
        /* Let the writer's close callbacks run so its memory is released. */
        uv_run(&fx->loop, UV_RUN_DEFAULT);
    }
    uv_loop_close(&fx->loop);
    close(fx->tx);
    close(fx->rx);
}

static int enqueue_packet(fx_t *fx, unsigned idx)
{
    int ret = tun_writer_enqueue(fx->writer, g_payload[idx], g_len[idx],
                                 (void *)(uintptr_t)idx);

    if (ret == 0) {
        fx->enqueued++;
        /* Keep the fake device drained: the default socket buffer only holds
         * a few hundred datagrams, far less than a stress run produces. */
        drain_rx(fx);
    }
    return ret;
}

static void run_loop(fx_t *fx)
{
    uv_run(&fx->loop, UV_RUN_NOWAIT);
    drain_rx(fx);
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

    /* enqueue() argument checks */
    w = fx.writer;
    CHECK_EQ(tun_writer_enqueue(NULL, g_payload[0], 10, NULL), -EINVAL);
    CHECK_EQ(tun_writer_enqueue(w, NULL, 10, NULL), -EINVAL);
    CHECK_EQ(tun_writer_enqueue(w, g_payload[0], 0, NULL), -EINVAL);
    CHECK_EQ(tun_writer_enqueue(w, g_payload[0], 1600,
                                NULL), -EMSGSIZE);
    CHECK_EQ(fx.done_count, 0);

    /* NULL is tolerated everywhere */
    CHECK_EQ(tun_writer_flush(NULL), -EINVAL);
    CHECK_EQ(tun_writer_pending(NULL), 0);
    CHECK_EQ(tun_writer_destroy(NULL), 0);
    tun_writer_get_stats(NULL, NULL);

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

    /* Fewer packets than a batch: nothing is submitted until the flush. */
    if (count < fx->batch_max) {
        drain_rx(fx);
        CHECK_EQ(fx->recv_count, 0);
        CHECK_EQ(fx->done_count, 0);
        CHECK_EQ(tun_writer_pending(fx->writer), count);
    }

    CHECK_EQ(tun_writer_flush(fx->writer), 0);
    drain_rx(fx);

    tun_writer_stats_t st;
    tun_writer_get_stats(fx->writer, &st);
    CHECK_EQ(st.packets, count);
    CHECK_EQ(st.completed, count);
    CHECK_EQ(st.failed, 0);
    CHECK_EQ(st.batches, 1);          /* one batch, whatever its size */
    CHECK_EQ(st.max_batch, count);
    CHECK_EQ(tun_writer_pending(fx->writer), 0);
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

        run_loop(&fx);
        if (fx.done_count < count)
            run_loop(&fx);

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

        if (backend == TUN_WRITER_BACKEND_IO_URING) {
            /* At most one io_uring_enter per batch plus a few drain syscalls. */
            CHECK(st.syscalls <= st.batches + 4);
            CHECK(st.syscalls < count / 2);
        } else {
            CHECK_EQ(st.syscalls, count);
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

        /* The embedded uv_check handle flushes at the end of the iteration. */
        run_loop(&fx);

        CHECK_EQ(fx.done_count, 5);
        CHECK_EQ(fx.recv_count, 5);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);
        fx_finish(&fx);
    }
}

/* A full batch triggers a submission without any explicit flush. */
static void test_batch_threshold(void)
{
    printf("test_batch_threshold\n");

    for (int uring = 0; uring <= 1; uring++) {
        fx_t fx;

        fx_init(&fx, 64, 8, uring);
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);

        drain_rx(&fx);
        CHECK_EQ(fx.recv_count, 8);
        CHECK_EQ(tun_writer_pending(fx.writer), 0);

        tun_writer_stats_t st;
        tun_writer_get_stats(fx.writer, &st);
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

        CHECK_EQ(tun_writer_destroy(fx.writer), 0);
        fx.writer = NULL;

        CHECK_EQ(fx.done_count, 7);
        CHECK_EQ(fx.cancelled, 0);
        CHECK_EQ(fx.failed, 0);
        drain_rx(&fx);
        CHECK_EQ(fx.recv_count, 7);
        CHECK_EQ(fx.recv_order_err, 0);
        CHECK_EQ(fx.recv_content_err, 0);

        uv_run(&fx.loop, UV_RUN_DEFAULT);
        uv_loop_close(&fx.loop);
        close(fx.tx);
        close(fx.rx);
    }
}

/* An in-flight batch is drained during destroy, not cancelled. */
static void test_destroy_drains_in_flight(void)
{
    printf("test_destroy_drains_in_flight\n");

    fx_t fx;

    fx_init(&fx, 64, 16, 1);
    for (unsigned i = 0; i < 16; i++)
        CHECK_EQ(enqueue_packet(&fx, i), 0);   /* full batch submitted */

    CHECK_EQ(tun_writer_destroy(fx.writer), 0);
    fx.writer = NULL;

    CHECK_EQ(fx.done_count, 16);
    CHECK_EQ(fx.cancelled, 0);
    CHECK_EQ(fx.failed, 0);
    drain_rx(&fx);
    CHECK_EQ(fx.recv_count, 16);
    CHECK_EQ(fx.recv_order_err, 0);
    CHECK_EQ(fx.recv_content_err, 0);

    uv_run(&fx.loop, UV_RUN_DEFAULT);
    uv_loop_close(&fx.loop);
    close(fx.tx);
    close(fx.rx);
}

/* Enqueueing must not be able to starve: a full queue returns -ENOBUFS and
 * hands ownership back instead of dropping the packet silently. */
static void test_queue_saturation(void)
{
    printf("test_queue_saturation\n");

    fx_t fx;

    /* batch_max == queue_len: the queue can only fill while a batch is in
     * flight, which the write() backend never does.  So check the accounting
     * invariant instead: packets == completed + pending at all times. */
    fx_init(&fx, 8, 8, 0);
    for (unsigned i = 0; i < 40; i++) {
        CHECK_EQ(enqueue_packet(&fx, i), 0);
        tun_writer_stats_t st;
        tun_writer_get_stats(fx.writer, &st);
        CHECK_EQ(st.packets, st.completed + tun_writer_pending(fx.writer));
        drain_rx(&fx);
    }
    run_loop(&fx);
    CHECK_EQ(fx.recv_count, 40);
    CHECK_EQ(fx.recv_order_err, 0);
    CHECK_EQ(fx.recv_content_err, 0);
    fx_finish(&fx);
}

/* A device that refuses writes surfaces per-packet errors and keeps going. */
static void test_write_error_accounting(void)
{
    printf("test_write_error_accounting\n");

    fx_t fx;

    fx_init(&fx, 16, 4, 0);

    /* Closing the peer end makes the fake device reject packets with EPIPE.
     * SOCK_DGRAM socketpair ends are still writable but the datagram is
     * dropped, so instead shut the writer's fd down to force a hard error. */
    shutdown(fx.tx, SHUT_RDWR);

    for (unsigned i = 0; i < 4; i++)
        CHECK_EQ(enqueue_packet(&fx, i), 0);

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

        for (int i = 0; i < 200 && tun_writer_pending(fx.writer); i++)
            run_loop(&fx);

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
        fx.reenter_burst = 1;

        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(enqueue_packet(&fx, i), 0);

        for (int i = 0; i < 200 && tun_writer_pending(fx.writer); i++)
            run_loop(&fx);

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

/* The writer keeps working when the device queue is full: transient EAGAIN
 * must be retried, not reported as a packet failure. */
static void test_transient_backpressure(void)
{
    printf("test_transient_backpressure\n");

    fx_t fx;

    fx_init(&fx, 256, 32, 1);
    if (tun_writer_backend(fx.writer) != TUN_WRITER_BACKEND_IO_URING) {
        fx_finish(&fx);
        printf("  (skipped, no io_uring backend)\n");
        return;
    }

    /* Shrink the fake device queue to a few datagrams and stop draining it
     * while a burst is submitted: the kernel then answers EAGAIN. */
    int small = 1024;
    setsockopt(fx.rx, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));

    for (unsigned i = 0; i < 128; i++)
        CHECK_EQ(tun_writer_enqueue(fx.writer, g_payload[i], g_len[i],
                                    (void *)(uintptr_t)i), 0);

    /* Let the writer settle: every packet is either written or retried. */
    for (int i = 0; i < 200 && tun_writer_pending(fx.writer); i++)
        run_loop(&fx);

    CHECK_EQ(tun_writer_pending(fx.writer), 0);
    CHECK_EQ(fx.done_count, 128);
    /* Retries use write(2), which the small socket buffer also accepts, so
     * nothing may be lost. */
    CHECK_EQ(fx.failed, 0);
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
            run_loop(&fx);
        }
        for (int i = 0; i < 8 && fx.done_count < count; i++)
            run_loop(&fx);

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
    test_batch_threshold();
    test_destroy_drains_queue();
    test_destroy_drains_in_flight();
    test_queue_saturation();
    test_reentrant_enqueue();
    test_reentrant_burst();
    test_transient_backpressure();
    test_write_error_accounting();
    test_stress_order_and_integrity();

    free_payload(MAX_PACKETS);

    printf("\n%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
