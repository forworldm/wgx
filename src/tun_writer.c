/* SPDX-License-Identifier: MIT
 *
 * Batched, asynchronous writes to a Linux TUN file descriptor.
 *
 * Layout of a writer:
 *
 *   queue[]  ring buffer holding packets accepted by tun_writer_enqueue()
 *   batch[]  up to batch_max packets handed to the backend, not completed yet
 *
 * Why batch at all
 *   A TUN character device consumes the *whole* write()/writev() iovec as one
 *   packet (tun_get_user() treats the complete iov_iter as a single skb), so
 *   several packets cannot share one write(2) call.  The only way to get more
 *   than one packet per syscall is io_uring: several write requests are
 *   submitted by a single io_uring_enter(2).  The write() backend therefore
 *   costs one syscall per packet, the io_uring backend one per batch.
 *
 * Why no RWF_NOWAIT
 *   TUN implements ->write_iter without IOCB_NOWAIT support and rejects the
 *   flag with -EOPNOTSUPP, which would disable batching altogether.  Blocking
 *   is avoided differently: the fd is O_NONBLOCK, so a write returns -EAGAIN
 *   when the device queue is full and io-wq never parks a worker thread.
 *
 * Ordering
 *   An io_uring batch is submitted as one IOSQE_IO_LINK chain, so packets reach
 *   the TUN device in decryption order.  When a packet fails, the rest of the
 *   chain is cancelled; those packets are then retried with write(2) in order.
 *   Links do not span submissions: a partially submitted prefix must complete
 *   successfully before its tail is submitted.  A packet is delivered to the
 *   done callback only after its completion is known, never speculatively.
 *
 * Everything runs on the owning libuv loop; no call blocks the loop except the
 * bounded drain in tun_writer_destroy().
 */
#include "tun_writer.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/socket.h>

#include <uv.h>

#ifdef WGX_HAVE_LIBURING
#include <liburing.h>
#endif

/* Largest packet accepted; matches WG_MAX_MESSAGE_SIZE in wg.h. */
#define TUN_WRITER_MAX_PACKET 1500u

#define TUN_WRITER_MAX_QUEUE      4096u
#define TUN_WRITER_DEFAULT_QUEUE   256u
#define TUN_WRITER_DEFAULT_BATCH    64u
#define TUN_WRITER_DEFAULT_DRAIN_MS 5000u
#define TUN_WRITER_RETRY_MS           1u
#define TUN_WRITER_RETRY_MAX_MS      64u
#define TUN_WRITER_PUMP_BATCHES       4u

/* Receive buffer requested for the ring fd: one epoll wakeup can then carry
 * many completion events instead of one wakeup per packet. */
#define TUN_WRITER_RING_RCVBUF (256 * 1024)

typedef struct {
    const uint8_t *data;
    size_t         len;
    void          *packet;
    int            result; /* bytes written, or negative errno */
    int            reaped; /* completion picked up from the CQ */
} tun_wr_req_t;

typedef enum {
    TUN_WR_IDLE,
    TUN_WR_RUNNABLE,
    TUN_WR_WAIT_CQ,
    TUN_WR_WAIT_WRITABLE,
    TUN_WR_WAIT_RESOURCE,
    TUN_WR_SUSPENDED,
    TUN_WR_STOPPING,
} tun_wr_state_t;

struct tun_writer {
    uv_check_t           check;
    uv_idle_t            idle;
    uv_timer_t           retry;
    int                  fd;
    void                *ctx;
    tun_writer_done_cb   done;
    tun_writer_notice_cb notice;
    tun_writer_watch_cb  watch_writable;

    tun_writer_backend_t backend;
    tun_wr_state_t       state;
    tun_writer_stats_t   stats;

    tun_wr_req_t *queue;
    tun_wr_req_t *batch;

    unsigned queue_len;   /* power of two */
    unsigned queue_mask;
    unsigned batch_max;   /* power of two, <= queue_len */

    unsigned head;        /* queue head */
    unsigned count;       /* packets waiting in queue */

    unsigned batch_count; /* packets in batch */
    unsigned submitted;   /* batch packets handed to the kernel */
    unsigned reaped;      /* batch packets with a completion */

    int      degraded;    /* io_uring abandoned, use write() */
    int      pumping;     /* one bounded processing round is active */
    int      delivering;  /* inside a done callback wave: defer flushes */
    int      watching;    /* caller has enabled TUN writable interest */
    int      writable_retry; /* next attempt follows a writable notification */
    int      notice_sent;
    unsigned handles;     /* initialized uv handles, including closing ones */
    unsigned drain_ms;
    unsigned retry_ms;

#ifdef WGX_HAVE_LIBURING
    struct io_uring ring;
    uv_poll_t       ring_poll;
    int             ring_active;
    int             ring_init;
    int             ring_poll_init;
    int             ring_prepared;
#endif
};

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static tun_wr_req_t *queue_at(const tun_writer_t *w, unsigned i)
{
    return &w->queue[(w->head + i) & w->queue_mask];
}

static unsigned round_up_pow2(unsigned v)
{
    unsigned p = 1;

    while (p < v)
        p <<= 1;
    return p;
}

/* A TUN write is all or nothing; a short return truncated the packet. */
static int normalize(int result, size_t len)
{
    if (result < 0)
        return result;
    return (size_t)result == len ? (int)len : -EIO;
}

/* The device queue or the submission ring is full: retry later. */
static int is_transient(int err)
{
    return err == -EAGAIN || err == -ENOBUFS || err == -EBUSY ||
           err == -ENOMEM || err == -EINTR;
}

#ifdef WGX_HAVE_LIBURING
/* The kernel will not take io_uring writes at all: stop batching. */
static int is_fatal_op(int err)
{
    return err == -EOPNOTSUPP || err == -ENOSYS || err == -EINVAL ||
           err == -EPERM || err == -ENOTTY || err == -EBADF;
}
#endif

static void deliver(tun_writer_t *w, const tun_wr_req_t *req, int result)
{
    w->stats.completed++;
    if (result < 0)
        w->stats.failed++;
    w->done(w->ctx, req->packet, result);
}

static void check_stop(tun_writer_t *w)
{
    if (uv_is_active((const uv_handle_t *)&w->check))
        uv_check_stop(&w->check);
}

static void handle_closed(uv_handle_t *handle)
{
    tun_writer_t *w = handle->data;

    if (--w->handles == 0)
        free(w);
}

static void retry_cb(uv_timer_t *handle);
static void check_cb(uv_check_t *handle);

static void idle_cb(uv_idle_t *handle)
{
    (void)handle; /* Keep poll nonblocking; check_cb does the actual work. */
}

/* This is the only place that arms normal processing and wait sources. */
static void update_schedule(tun_writer_t *w)
{
    if (w->state != TUN_WR_STOPPING && w->state != TUN_WR_SUSPENDED &&
        !w->count && !w->batch_count)
        w->state = TUN_WR_IDLE;

    int watch = w->state == TUN_WR_WAIT_WRITABLE;

    if (watch != w->watching) {
        int delivering = w->delivering;
        int ret;

        w->watching = watch;
        w->delivering = 1;
        ret = w->watch_writable(w->ctx, watch);
        w->delivering = delivering;
        if (ret < 0 && watch) {
            w->watching = 0;
            w->state = TUN_WR_WAIT_RESOURCE;
        }
    }

    if (w->state == TUN_WR_RUNNABLE) {
        if (!uv_is_active((const uv_handle_t *)&w->check))
            uv_check_start(&w->check, check_cb);
        if (!uv_is_active((const uv_handle_t *)&w->idle))
            uv_idle_start(&w->idle, idle_cb);
    } else {
        check_stop(w);
        if (uv_is_active((const uv_handle_t *)&w->idle))
            uv_idle_stop(&w->idle);
    }

    if (w->state == TUN_WR_WAIT_RESOURCE) {
        if (!uv_is_active((const uv_handle_t *)&w->retry))
            uv_timer_start(&w->retry, retry_cb, w->retry_ms, 0);
    } else if (uv_is_active((const uv_handle_t *)&w->retry)) {
        uv_timer_stop(&w->retry);
    }
}

/* Only an actual TUN write EAGAIN can wait for device writability.  A
 * readiness notification followed by EAGAIN uses backoff to avoid spinning. */
static void wait_for_write(tun_writer_t *w, int result)
{
    if (w->state == TUN_WR_STOPPING)
        return;
    if (result == -EAGAIN && w->watch_writable && !w->writable_retry)
        w->state = TUN_WR_WAIT_WRITABLE;
    else
        w->state = TUN_WR_WAIT_RESOURCE;
    w->writable_retry = 0;
}

static void write_progress(tun_writer_t *w)
{
    w->retry_ms = TUN_WRITER_RETRY_MS;
    w->writable_retry = 0;
}

/* One write(2) for a single packet. */
static int write_now(tun_writer_t *w, const tun_wr_req_t *req)
{
    ssize_t ret;

    w->stats.syscalls++;
    ret = write(w->fd, req->data, req->len);

    if (ret < 0)
        return -errno;
    return normalize((int)ret, req->len);
}

static void note_batch(tun_writer_t *w, unsigned n)
{
    w->stats.batches++;
    if (n > w->stats.max_batch)
        w->stats.max_batch = n;
}

/* Move the next n queue entries into the batch and advance the queue.
 * Done before any callback, so user code running from a done callback always
 * sees a consistent queue. */
static void batch_take(tun_writer_t *w, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        w->batch[i] = *queue_at(w, i);
        w->batch[i].reaped = 0;
        w->batch[i].result = 0;
    }
    w->head = (w->head + n) & w->queue_mask;
    w->count -= n;
    w->batch_count = n;
    w->submitted = 0;
    w->reaped = 0;
#ifdef WGX_HAVE_LIBURING
    w->ring_prepared = 0;
#endif
}

static void batch_reset(tun_writer_t *w)
{
    w->batch_count = 0;
    w->submitted = 0;
    w->reaped = 0;
#ifdef WGX_HAVE_LIBURING
    w->ring_prepared = 0;
#endif
}

/* Put packets back at the head of the queue, keeping their order, so a busy
 * device is retried on a later loop iteration instead of dropping packets.
 * Whatever does not fit is reported as -ENOBUFS. */
static void requeue(tun_writer_t *w, const tun_wr_req_t *reqs, unsigned n)
{
    unsigned room = w->queue_len - w->count;
    unsigned keep = n < room ? n : room;

    w->head = (w->head - keep) & w->queue_mask;
    for (unsigned i = 0; i < keep; i++)
        w->queue[(w->head + i) & w->queue_mask] = reqs[i];
    w->count += keep;

    for (unsigned i = keep; i < n; i++)
        deliver(w, &reqs[i], -ENOBUFS);
}

/* ------------------------------------------------------------------------- */
/* write() backend                                                           */
/* ------------------------------------------------------------------------- */

/* Emit one batch of up to batch_max queued packets, one write(2) each. */
static void write_backend_emit_one(tun_writer_t *w)
{
    unsigned n = w->count < w->batch_max ? w->count : w->batch_max;

    if (!n)
        return;

    batch_take(w, n);
    note_batch(w, n);

    /* From here on, done callbacks (via requeue excess or delivery) may
     * enqueue again.  Defer flushes until the wave is done so a nested
     * batch_take cannot overwrite the batch array being walked. */
    w->delivering = 1;

    for (unsigned i = 0; i < n; i++) {
        w->batch[i].result = write_now(w, &w->batch[i]);
        if (is_transient(w->batch[i].result)) {
            /* Device is full: put this packet and the rest back, in order. */
            wait_for_write(w, w->batch[i].result);
            requeue(w, &w->batch[i], n - i);
            n = i;
            break;
        }
        if (w->batch[i].result >= 0)
            write_progress(w);
    }

    /* Detach before delivering: a done callback may enqueue new packets.
     * Delivery still happens after every write, so ordering is preserved. */
    batch_reset(w);

    for (unsigned i = 0; i < n; i++)
        deliver(w, &w->batch[i], w->batch[i].result);

    w->delivering = 0;
}

/* ------------------------------------------------------------------------- */
/* io_uring backend                                                          */
/* ------------------------------------------------------------------------- */

#ifdef WGX_HAVE_LIBURING

static void ring_teardown(tun_writer_t *w);

/* Abandon io_uring and report why, at most once per writer. */
static void degrade(tun_writer_t *w, int reason)
{
    if (w->degraded)
        return;
    w->degraded = 1;
    w->backend = TUN_WRITER_BACKEND_WRITE;
    w->ring_prepared = 0;
    ring_teardown(w);
    if (w->notice && !w->notice_sent && w->state != TUN_WR_STOPPING) {
        int delivering = w->delivering;

        w->notice_sent = 1;
        w->delivering = 1;
        w->notice(w->ctx, reason);
        w->delivering = delivering;
    }
}

/* Pick up every completion currently in the CQ.  Returns the count. */
static unsigned ring_reap(tun_writer_t *w)
{
    struct io_uring_cqe *cqe;
    unsigned head, n = 0;

    io_uring_for_each_cqe(&w->ring, head, cqe) {
        tun_wr_req_t *req = (tun_wr_req_t *)(uintptr_t)cqe->user_data;

        if (req && !req->reaped) {
            req->result = cqe->res;
            req->reaped = 1;
            w->reaped++;
        }
        n++;
    }
    if (n)
        io_uring_cq_advance(&w->ring, n);
    return n;
}

/* Shutdown only: wait for accepted requests, using one deadline for the whole
 * in-flight prefix.  Teardown discards unsubmitted SQEs before write() handles
 * the tail; submitting that tail here could overtake a failed predecessor. */
static int ring_drain(tun_writer_t *w)
{
    struct timespec start;

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        struct timespec now;
        struct pollfd pfd = { .fd = w->ring.ring_fd, .events = POLLIN };
        long long elapsed, left;
        int ret, timeout;

        ring_reap(w);
        if (w->reaped == w->submitted)
            return 0;

        clock_gettime(CLOCK_MONOTONIC, &now);
        elapsed = (long long)(now.tv_sec - start.tv_sec) * 1000LL +
                  (now.tv_nsec - start.tv_nsec) / 1000000L;
        left = (long long)w->drain_ms - elapsed;
        if (left <= 0)
            return -ETIMEDOUT;

        timeout = left > INT_MAX ? INT_MAX : (int)left;
        ret = poll(&pfd, 1, timeout);
        if (ret < 0 && errno != EINTR)
            return -errno;
        if (ret > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
            return -EIO;
    }
}

/* Prepare a linked chain once, then retain any unconsumed SQEs.  The caller
 * waits for the accepted prefix before submitting another part of the chain.
 * Published but unconsumed SQEs must never be replaced by another batch. */
static int ring_submit_batch(tun_writer_t *w, unsigned n)
{
    int ret;

    if (!w->ring_prepared) {
        if (io_uring_sq_space_left(&w->ring) < n)
            return -EBUSY;

        for (unsigned i = 0; i < n; i++) {
            struct io_uring_sqe *sqe = io_uring_get_sqe(&w->ring);

            io_uring_prep_write(sqe, w->fd, w->batch[i].data,
                                (unsigned int)w->batch[i].len, 0);
            if (i + 1 < n)
                sqe->flags |= IOSQE_IO_LINK;
            io_uring_sqe_set_data(sqe, &w->batch[i]);
        }
        w->ring_prepared = 1;
    }

    w->stats.syscalls++;
    ret = io_uring_submit(&w->ring);
    if (ret < 0)
        return ret;
    if ((unsigned)ret > n - w->submitted) {
        w->submitted = n;
        w->state = TUN_WR_SUSPENDED;
        return -EIO;
    }
    w->submitted += (unsigned)ret;
    return w->submitted == n ? 0 : -EAGAIN;
}

/* Complete a known batch in order.  The caller has already reaped every
 * submitted request; the hot path never waits for kernel completion here. */
static void ring_finish_batch(tun_writer_t *w)
{
    unsigned n = w->batch_count;
    unsigned submitted = w->submitted;
    int fatal = 0;

    batch_reset(w);
    w->delivering = 1;

    for (unsigned i = 0; i < n; i++) {
        tun_wr_req_t *req = &w->batch[i];
        int result;

        if (i >= submitted) {
            result = write_now(w, req);
        } else if (req->result >= 0) {
            result = normalize(req->result, req->len);
        } else if (is_transient(req->result)) {
            wait_for_write(w, req->result);
            requeue(w, req, n - i);
            n = i;
            break;
        } else {
            /* A broken link cancels its tail.  Retry that tail in order. */
            if (is_fatal_op(req->result))
                fatal = req->result;
            result = write_now(w, req);
        }

        req->result = result;
        if (is_transient(result)) {
            wait_for_write(w, result);
            requeue(w, req, n - i);
            n = i;
            break;
        }
        if (result >= 0)
            write_progress(w);
    }

    for (unsigned i = 0; i < n; i++)
        deliver(w, &w->batch[i], w->batch[i].result);

    w->delivering = 0;
    if (fatal)
        degrade(w, fatal);
}

/* One bounded backend step: prepare/submit, reap, or finish one batch. */
static void ring_step(tun_writer_t *w)
{
    if (!w->batch_count) {
        unsigned n = w->count < w->batch_max ? w->count : w->batch_max;

        if (n == 1) {
            write_backend_emit_one(w);
            return;
        }
        batch_take(w, n);
        note_batch(w, n);
    }

    ring_reap(w);
    if (w->reaped < w->submitted) {
        w->state = TUN_WR_WAIT_CQ;
        return;
    }

    if (w->submitted < w->batch_count) {
        /* IOSQE_IO_LINK ends at a submission boundary.  Resolve an errored
         * prefix before its unsubmitted tail can reach the device.  Discard
         * the retained SQEs first, so fallback may safely retry the batch. */
        for (unsigned i = 0; i < w->submitted; i++) {
            int result = normalize(w->batch[i].result, w->batch[i].len);

            if (result < 0) {
                degrade(w, result);
                ring_finish_batch(w);
                return;
            }
        }

        int ret = ring_submit_batch(w, w->batch_count);

        if (ret < 0) {
            if (w->state == TUN_WR_SUSPENDED)
                return;
            if (is_transient(ret)) {
                /* A short submission must wait for its accepted prefix;
                 * only zero progress retries submission after backoff. */
                w->state = w->reaped < w->submitted ? TUN_WR_WAIT_CQ
                                                   : TUN_WR_WAIT_RESOURCE;
            } else if (w->reaped == w->submitted) {
                /* No kernel owner: discard published SQEs before fallback. */
                degrade(w, ret);
            } else {
                /* Never return buffers whose completion is still unknown. */
                w->state = TUN_WR_SUSPENDED;
            }
            return;
        }
    }

    ring_reap(w);
    if (w->reaped < w->submitted) {
        w->state = TUN_WR_WAIT_CQ;
        return;
    }
    ring_finish_batch(w);
}

static void ring_poll_cb(uv_poll_t *handle, int status, int events)
{
    tun_writer_t *w = handle->data;
    (void)events;

    if (w->state == TUN_WR_STOPPING)
        return;

    ring_reap(w);
    if (status < 0) {
        if (w->reaped < w->submitted) {
            w->state = TUN_WR_SUSPENDED;
        } else {
            degrade(w, status);
            w->state = TUN_WR_RUNNABLE;
        }
    } else if (w->state == TUN_WR_WAIT_CQ && w->reaped == w->submitted) {
        w->state = TUN_WR_RUNNABLE;
    }
    update_schedule(w);
}

static int ring_setup(tun_writer_t *w, unsigned entries)
{
    int ret = io_uring_queue_init(entries, &w->ring, 0);

    if (ret < 0)
        return ret;
    w->ring_init = 1;

    struct io_uring_probe *probe = io_uring_get_probe_ring(&w->ring);
    int supported = probe && io_uring_opcode_supported(probe, IORING_OP_WRITE);

    io_uring_free_probe(probe);
    if (!supported)
        return -EOPNOTSUPP;

    /* Bigger receive buffer on the ring fd: fewer epoll wakeups per batch. */
    int rcvbuf = TUN_WRITER_RING_RCVBUF;
    (void)setsockopt(w->ring.ring_fd, SOL_SOCKET, SO_RCVBUF,
                     &rcvbuf, sizeof(rcvbuf));

    ret = uv_poll_init(w->check.loop, &w->ring_poll, w->ring.ring_fd);
    if (ret < 0)
        return ret;
    w->ring_poll.data = w;
    w->ring_poll_init = 1;
    w->handles++;

    ret = uv_poll_start(&w->ring_poll, UV_READABLE, ring_poll_cb);
    if (ret < 0)
        return ret;
    w->ring_active = 1;
    return 0;
}

static void ring_teardown(tun_writer_t *w)
{
    if (w->ring_active) {
        uv_poll_stop(&w->ring_poll);
        w->ring_active = 0;
    }
    if (w->ring_poll_init) {
        uv_close((uv_handle_t *)&w->ring_poll, handle_closed);
        w->ring_poll_init = 0;
    }
    if (w->ring_init) {
        io_uring_queue_exit(&w->ring);
        w->ring_init = 0;
    }
}

#endif /* WGX_HAVE_LIBURING */

/* ------------------------------------------------------------------------- */
/* Flush dispatch                                                            */
/* ------------------------------------------------------------------------- */

/* Both backends enter here.  Completion callbacks may enqueue and request a
 * flush, but cannot nest this pump or extend its per-call batch budget. */
static void pump(tun_writer_t *w)
{
    if (w->pumping || w->delivering)
        return;

    w->pumping = 1;
#ifdef WGX_HAVE_LIBURING
    /* An explicit flush may precede the queued ring poll callback.  Reap
     * ready CQEs without waiting before deciding that the batch must wait. */
    if (w->state == TUN_WR_WAIT_CQ) {
        ring_reap(w);
        if (w->reaped == w->submitted)
            w->state = TUN_WR_RUNNABLE;
    }
#endif
    for (unsigned step = 0; step < TUN_WRITER_PUMP_BATCHES &&
         w->state == TUN_WR_RUNNABLE; step++) {
        if (!w->count && !w->batch_count)
            break;
#ifdef WGX_HAVE_LIBURING
        if (w->backend == TUN_WRITER_BACKEND_IO_URING) {
            ring_step(w);
        } else if (w->batch_count) {
            /* A failed submission was discarded before degrading. */
            ring_finish_batch(w);
        } else
#endif
        {
            write_backend_emit_one(w);
        }
    }
    w->pumping = 0;
    update_schedule(w);
}

static void retry_cb(uv_timer_t *handle)
{
    tun_writer_t *w = handle->data;

    if (w->state != TUN_WR_WAIT_RESOURCE)
        return;
    if (w->retry_ms < TUN_WRITER_RETRY_MAX_MS)
        w->retry_ms *= 2;
    w->state = TUN_WR_RUNNABLE;
    update_schedule(w);
}

static void check_cb(uv_check_t *handle)
{
    tun_writer_t *w = handle->data;

    pump(w);
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

int tun_writer_create(tun_writer_t **out, const tun_writer_config_t *cfg)
{
    tun_writer_t *w;
    unsigned batch_max, queue_len;
    size_t size;
    int ret;

    if (!out)
        return -EINVAL;
    *out = NULL;
    if (!cfg || !cfg->loop || cfg->fd < 0 || !cfg->done)
        return -EINVAL;

    int flags = fcntl(cfg->fd, F_GETFL);

    if (flags < 0)
        return -errno;
    if (!(flags & O_NONBLOCK))
        return -EINVAL;

    batch_max = cfg->batch_max ? cfg->batch_max : TUN_WRITER_DEFAULT_BATCH;
    queue_len = cfg->queue_len ? cfg->queue_len : TUN_WRITER_DEFAULT_QUEUE;
    if (batch_max > TUN_WRITER_MAX_QUEUE || queue_len > TUN_WRITER_MAX_QUEUE)
        return -EINVAL;

    batch_max = round_up_pow2(batch_max);
    if (queue_len < batch_max)
        queue_len = batch_max;
    queue_len = round_up_pow2(queue_len);

    size = sizeof(tun_writer_t) +
           (size_t)(queue_len + batch_max) * sizeof(tun_wr_req_t);
    w = calloc(1, size);
    if (!w)
        return -ENOMEM;

    w->fd = cfg->fd;
    w->ctx = cfg->ctx;
    w->done = cfg->done;
    w->notice = cfg->notice;
    w->watch_writable = cfg->watch_writable;
    w->retry_ms = TUN_WRITER_RETRY_MS;
    w->queue_len = queue_len;
    w->queue_mask = queue_len - 1u;
    w->batch_max = batch_max;
    w->drain_ms = cfg->drain_timeout_ms ? cfg->drain_timeout_ms
                                        : TUN_WRITER_DEFAULT_DRAIN_MS;
    w->queue = (tun_wr_req_t *)(w + 1);
    w->batch = w->queue + queue_len;
    w->backend = TUN_WRITER_BACKEND_WRITE;

    ret = uv_check_init(cfg->loop, &w->check);
    if (ret < 0) {
        free(w);
        return ret;
    }
    w->check.data = w;
    w->handles++;

    ret = uv_idle_init(cfg->loop, &w->idle);
    if (ret < 0)
        goto fail_check;
    w->idle.data = w;
    w->handles++;

    ret = uv_timer_init(cfg->loop, &w->retry);
    if (ret < 0)
        goto fail_idle;
    w->retry.data = w;
    w->handles++;

#ifdef WGX_HAVE_LIBURING
    if (cfg->use_io_uring) {
        unsigned entries = cfg->ring_entries ? cfg->ring_entries : batch_max;

        if (entries < batch_max)
            entries = batch_max;
        entries = round_up_pow2(entries);
        /* A failed setup is not fatal: io_uring is optional and the write()
         * backend has the same semantics, just without syscall batching. */
        if (ring_setup(w, entries) == 0)
            w->backend = TUN_WRITER_BACKEND_IO_URING;
        else
            ring_teardown(w);
    }
#else
    (void)cfg->ring_entries;
#endif

    *out = w;
    return 0;

fail_idle:
    uv_close((uv_handle_t *)&w->idle, handle_closed);
fail_check:
    uv_close((uv_handle_t *)&w->check, handle_closed);
    return ret;
}

tun_writer_backend_t tun_writer_backend(const tun_writer_t *writer)
{
    return writer ? writer->backend : TUN_WRITER_BACKEND_WRITE;
}

int tun_writer_enqueue(tun_writer_t *w, const uint8_t *data, size_t len,
                       void *packet)
{
    tun_wr_req_t *req;

    if (!w || !data || !len)
        return -EINVAL;
    if (len > TUN_WRITER_MAX_PACKET)
        return -EMSGSIZE;
    if (w->state == TUN_WR_STOPPING)
        return -ESHUTDOWN;
    if (w->state == TUN_WR_SUSPENDED)
        return -EIO;

    /* Reserve space for in-flight and not-yet-delivered packets too, so
     * requeueing older packets never has to evict them for newer arrivals. */
    if (w->stats.packets - w->stats.completed >= w->queue_len)
        return -ENOBUFS;

    req = queue_at(w, w->count);
    req->data = data;
    req->len = len;
    req->packet = packet;
    req->result = 0;
    req->reaped = 0;
    w->count++;
    w->stats.packets++;

    if (w->state == TUN_WR_IDLE) {
        w->state = TUN_WR_RUNNABLE;
        if (!w->pumping && !w->delivering)
            update_schedule(w);
    }

    return 0;
}

int tun_writer_flush(tun_writer_t *w)
{
    if (!w)
        return -EINVAL;
    if (w->state == TUN_WR_STOPPING)
        return -ESHUTDOWN;
    pump(w);
    return w->state == TUN_WR_SUSPENDED ? -EIO : 0;
}

void tun_writer_on_writable(tun_writer_t *w, int status)
{
    if (!w || w->pumping || w->delivering || w->state != TUN_WR_WAIT_WRITABLE)
        return;
    w->writable_retry = status >= 0;
    w->state = status < 0 ? TUN_WR_WAIT_RESOURCE : TUN_WR_RUNNABLE;
    update_schedule(w);
}

unsigned tun_writer_pending(const tun_writer_t *writer)
{
    if (!writer || writer->stats.packets <= writer->stats.completed)
        return 0;
    return (unsigned)(writer->stats.packets - writer->stats.completed);
}

void tun_writer_get_stats(const tun_writer_t *writer, tun_writer_stats_t *out)
{
    if (!out)
        return;
    if (!writer) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = writer->stats;
}

int tun_writer_destroy(tun_writer_t *w)
{
    if (!w)
        return 0;
    if (w->pumping || w->delivering)
        return -EBUSY;
    if (w->state == TUN_WR_STOPPING)
        return -ESHUTDOWN;

    w->pumping = 1;
    w->state = TUN_WR_STOPPING;
    update_schedule(w);

#ifdef WGX_HAVE_LIBURING
    if (w->batch_count && w->ring_init) {
        int ret = ring_drain(w);

        if (ret < 0) {
            /* Outstanding requests still own their buffers.  Leave all
             * storage alive, stop notifications, and let the caller exit. */
            if (w->ring_active) {
                uv_poll_stop(&w->ring_poll);
                w->ring_active = 0;
            }
            w->state = TUN_WR_STOPPING;
            w->pumping = 0;
            return ret;
        }
    }
    /* No more submissions: discard any unused SQEs before callbacks can
     * release buffers and before synchronous fallback writes are attempted. */
    ring_teardown(w);
    if (w->batch_count)
        ring_finish_batch(w);
#endif

    /* New enqueues are refused, so this shutdown drain has finite work.
     * Stop as soon as the device makes no progress, then cancel the tail. */
    while (w->count) {
        unsigned before = w->count;

        write_backend_emit_one(w);
        if (w->count == before)
            break;
    }

    while (w->count) {
        tun_wr_req_t req = *queue_at(w, 0);

        w->head = (w->head + 1) & w->queue_mask;
        w->count--;
        deliver(w, &req, -ECANCELED);
    }

    w->backend = TUN_WRITER_BACKEND_WRITE;
    w->queue = NULL;
    w->batch = NULL;
    uv_close((uv_handle_t *)&w->retry, handle_closed);
    uv_close((uv_handle_t *)&w->idle, handle_closed);
    uv_close((uv_handle_t *)&w->check, handle_closed);
    return 0;
}
