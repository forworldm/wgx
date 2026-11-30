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
 *   chain is cancelled; those packets are then retried with write(2) in order,
 *   so a retry never overtakes its predecessor.  A packet is delivered to the
 *   done callback only after its completion is known, never speculatively.
 *
 * Everything runs on the owning libuv loop; no call blocks the loop except the
 * bounded drain in tun_writer_destroy().
 */
#include "tun_writer.h"

#include <errno.h>
#include <fcntl.h>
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

struct tun_writer {
    uv_check_t           check;
    int                  fd;
    void                *ctx;
    tun_writer_done_cb   done;
    tun_writer_notice_cb notice;

    tun_writer_backend_t backend;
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

    int      stopping;    /* destroy() started: refuse new work */
    int      degraded;    /* io_uring abandoned, use write() */
    int      suspended;   /* completions lost: no more kernel writes */
    int      blocked;     /* device was busy: stop this flush round */
    int      delivering;  /* inside a done callback wave: defer flushes */
    int      notice_sent;
    unsigned closing;     /* outstanding uv handles */
    unsigned drain_ms;

#ifdef WGX_HAVE_LIBURING
    struct io_uring ring;
    uv_poll_t       ring_poll;
    int             ring_active;
    int             ring_init;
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
    return err == -EAGAIN || err == -ENOBUFS || err == -EBUSY;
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

    if (--w->closing == 0)
        free(w);
}

/* One write(2) for a single packet. */
static int write_now(tun_writer_t *w, const tun_wr_req_t *req)
{
    ssize_t ret;

    w->stats.syscalls++;
    do {
        ret = write(w->fd, req->data, req->len);
    } while (ret < 0 && errno == EINTR);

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
}

static void batch_reset(tun_writer_t *w)
{
    w->batch_count = 0;
    w->submitted = 0;
    w->reaped = 0;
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

    w->blocked = 1;
}

/* ------------------------------------------------------------------------- */
/* write() backend                                                           */
/* ------------------------------------------------------------------------- */

/* Emit up to batch_max queued packets, one write(2) each. */
static void write_backend_emit(tun_writer_t *w)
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
            requeue(w, &w->batch[i], n - i);
            n = i;
            break;
        }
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

/* Abandon io_uring and report why, at most once per writer. */
static void degrade(tun_writer_t *w, int reason)
{
    if (w->degraded)
        return;
    w->degraded = 1;
    w->backend = TUN_WRITER_BACKEND_WRITE;
    if (w->ring_active) {
        uv_poll_stop(&w->ring_poll);
        w->ring_active = 0;
    }
    if (w->notice && !w->notice_sent) {
        w->notice_sent = 1;
        w->notice(w->ctx, reason);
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

/* Wait, bounded by drain_ms, until every submitted packet completed.
 * Returns 0, -ETIMEDOUT, or another negative errno. */
static int ring_drain(tun_writer_t *w)
{
    struct timespec start;

    if (w->reaped >= w->submitted)
        return 0;
    clock_gettime(CLOCK_MONOTONIC, &start);

    while (w->reaped < w->submitted) {
        struct timespec now;
        struct pollfd pfd = { .fd = w->ring.ring_fd, .events = POLLIN };
        long long elapsed, left;
        int ret;

        clock_gettime(CLOCK_MONOTONIC, &now);
        elapsed = (long long)(now.tv_sec - start.tv_sec) * 1000LL +
                  (now.tv_nsec - start.tv_nsec) / 1000000L;
        left = (long long)w->drain_ms - elapsed;
        if (left <= 0)
            return -ETIMEDOUT;

        w->stats.syscalls++;
        ret = poll(&pfd, 1, (int)left);
        if (ret == 0)
            return -ETIMEDOUT;
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        ring_reap(w);
    }
    return 0;
}

/* Submit the current batch as one linked chain.
 *
 * On return *submitted holds how many entries the kernel accepted; entries at
 * or above it were never handed over.  A negative return value means the
 * submission failed as a whole. */
static int ring_submit_batch(tun_writer_t *w, unsigned n)
{
    int ret;

    w->submitted = 0;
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

    w->stats.syscalls++;
    do {
        ret = io_uring_submit(&w->ring);
    } while (ret == -EINTR);

    if (ret < 0)
        return ret;

    w->submitted = (unsigned)ret;
    return ret == (int)n ? 0 : -EIO;
}

/* Hand the completed batch to the caller, in order.  The batch is released
 * before the first callback runs, so a done callback may enqueue again (which
 * can submit a new batch) without corrupting the wave being delivered.
 *
 * Requires every submitted entry to have a completion; when one is missing the
 * batch is drained first, and if that fails the writer is suspended because the
 * kernel may still reference those buffers (see tun_writer_destroy()). */
static int ring_finish_batch(tun_writer_t *w, int reason)
{
    int fatal = 0;

    if (w->reaped < w->submitted) {
        int ret = ring_drain(w);
        if (ret < 0) {
            w->suspended = 1;
            return ret;
        }
    }

    unsigned n = w->batch_count;
    unsigned submitted = w->submitted;

    /* Detach the batch first: callbacks may enqueue packets again.  Defer
     * flushes until the wave is done so a nested batch_take cannot overwrite
     * the batch array being walked. */
    batch_reset(w);
    w->delivering = 1;

    for (unsigned i = 0; i < n; i++) {
        tun_wr_req_t *req = &w->batch[i];
        int result;

        if (i >= submitted) {
            /* The kernel never got this one. */
            result = write_now(w, req);
        } else if (req->result >= 0) {
            result = normalize(req->result, req->len);
        } else if (is_transient(req->result)) {
            /* Device queue full: a write() now would fail the same way.
             * Keep this packet and the rest for a later round. */
            requeue(w, &w->batch[i], n - i);
            break;
        } else {
            /* -ECANCELED: the tail of a link broken by an earlier failure.
             * Everything else is a real error.  All are retried once, in
             * order. */
            if (is_fatal_op(req->result))
                fatal = req->result;
            result = write_now(w, req);
        }

        if (is_transient(result)) {
            /* Still full: keep this packet and the rest for a later round. */
            requeue(w, &w->batch[i], n - i);
            break;
        }
        deliver(w, req, result);
    }

    w->delivering = 0;

    if (reason && is_fatal_op(reason))
        fatal = fatal ? fatal : reason;

    if (fatal)
        degrade(w, fatal);
    return 0;
}

/* Drain the queue through io_uring while completions arrive without waiting.
 * A batch still in flight when this returns is completed by the ring poll. */
static void ring_flush(tun_writer_t *w)
{
    if (w->suspended)
        return;

    ring_reap(w);

    if (w->batch_count) {
        if (w->reaped < w->submitted)
            return; /* in flight */
        if (ring_finish_batch(w, 0) < 0)
            return;
        if (w->degraded) {
            write_backend_emit(w);
            return;
        }
    }

    while (w->count && !w->blocked) {
        unsigned n = w->count < w->batch_max ? w->count : w->batch_max;
        int ret;

        /* A lone packet gains nothing from io_uring (one enter either way)
         * but pays SQE preparation and reap.  Write it directly. */
        if (n == 1) {
            write_backend_emit(w);
            return;
        }

        batch_take(w, n);
        note_batch(w, n);

        ret = ring_submit_batch(w, n);
        if (ret < 0) {
            /* Not submitted: the packets stay in the batch, so they can be
             * requeued (transient) or written directly (fatal). */
            if (ring_finish_batch(w, ret) < 0)
                return;
            if (w->degraded)
                write_backend_emit(w);
            return;
        }

        ring_reap(w);
        if (w->reaped < w->submitted)
            return; /* completion comes through the ring poll */
        if (ring_finish_batch(w, 0) < 0)
            return;
        if (w->degraded) {
            write_backend_emit(w);
            return;
        }
    }
}

static void ring_poll_cb(uv_poll_t *handle, int status, int events)
{
    tun_writer_t *w = handle->data;
    (void)events;

    if (w->stopping)
        return;

    if (status < 0) {
        /* The ring fd itself failed.  Salvage what the kernel reports, then
         * continue with write() so packets are not stranded. */
        ring_reap(w);
        if (w->reaped < w->submitted && ring_drain(w) < 0) {
            w->suspended = 1;
            return;
        }
        ring_finish_batch(w, status);
        write_backend_emit(w);
        return;
    }
    ring_flush(w);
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

    ret = uv_poll_start(&w->ring_poll, UV_READABLE, ring_poll_cb);
    if (ret < 0) {
        w->closing++;
        uv_close((uv_handle_t *)&w->ring_poll, handle_closed);
        return ret;
    }
    w->ring_active = 1;
    return 0;
}

static void ring_teardown(tun_writer_t *w)
{
    if (w->ring_active) {
        uv_poll_stop(&w->ring_poll);
        w->closing++;
        uv_close((uv_handle_t *)&w->ring_poll, handle_closed);
        w->ring_active = 0;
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

static void flush_pending(tun_writer_t *w)
{
    /* While delivering completions, a done callback may enqueue again.  The
     * batch array is still being walked, so defer the flush until the wave
     * is done; the next loop iteration (or the caller's flush) picks it up. */
    if (w->stopping || w->suspended || w->delivering || !w->count)
        return;

    /* A blocked flag only limits one flush round: the next loop iteration
     * retries the packets that hit a full device. */
    w->blocked = 0;

    if (w->backend == TUN_WRITER_BACKEND_WRITE || w->degraded) {
        write_backend_emit(w);
        return;
    }

#ifdef WGX_HAVE_LIBURING
    ring_flush(w);
#endif
}

static void check_cb(uv_check_t *handle)
{
    tun_writer_t *w = handle->data;

    /* End of the loop iteration: whatever was decrypted during this iteration
     * is now queued, which is exactly the batch worth submitting. */
    if (!w->stopping && !w->suspended && w->count)
        flush_pending(w);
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

    ret = uv_check_start(&w->check, check_cb);
    if (ret < 0) {
        w->closing = 1;
        uv_close((uv_handle_t *)&w->check, handle_closed);
#ifdef WGX_HAVE_LIBURING
        ring_teardown(w);
#endif
        return ret;
    }

    *out = w;
    return 0;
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
    if (w->stopping)
        return -ESHUTDOWN;
    if (w->suspended)
        return -EIO;

    if (w->count == w->queue_len) {
        /* Try to make room first; this also bounds queueing latency. */
        flush_pending(w);
        if (w->count == w->queue_len)
            return -ENOBUFS;
    }

    req = queue_at(w, w->count);
    req->data = data;
    req->len = len;
    req->packet = packet;
    req->result = 0;
    req->reaped = 0;
    w->count++;
    w->stats.packets++;

    if (w->count >= w->batch_max)
        flush_pending(w);

    return 0;
}

int tun_writer_flush(tun_writer_t *w)
{
    if (!w)
        return -EINVAL;
    if (w->stopping)
        return -ESHUTDOWN;
    flush_pending(w);
    return w->suspended ? -EIO : 0;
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

    w->stopping = 1;
    check_stop(w);

#ifdef WGX_HAVE_LIBURING
    if (w->batch_count && !w->suspended) {
        int ret = ring_finish_batch(w, 0);

        if (ret < 0) {
            /* The kernel may still reference the buffers of the in-flight
             * batch.  Keep the writer alive and let the caller exit the
             * process instead of handing those buffers back to its pool. */
            if (w->ring_active) {
                uv_poll_stop(&w->ring_poll);
                w->ring_active = 0;
            }
            return ret;
        }
    }
    ring_teardown(w);
#endif

    /* Drain what is still queued through write(2) so shutdown does not drop
     * packets that were never submitted.  If the device is full, the emit
     * makes no progress and the remainder is cancelled below. */
    if (!w->suspended) {
        while (w->count) {
            unsigned before = w->count;

            write_backend_emit(w);
            if (w->count == before)
                break;
        }
    }

    /* Packets that could not be written are cancelled: the device is going
     * away, so writing them would be pointless work. */
    while (w->count) {
        tun_wr_req_t req = *queue_at(w, 0);

        w->head = (w->head + 1) & w->queue_mask;
        w->count--;
        deliver(w, &req, -ECANCELED);
    }

    w->backend = TUN_WRITER_BACKEND_WRITE;
    w->queue = NULL;
    w->batch = NULL;
    w->closing++;
    uv_close((uv_handle_t *)&w->check, handle_closed);
    return 0;
}
