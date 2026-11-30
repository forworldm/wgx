/* SPDX-License-Identifier: MIT
 *
 * Batched, asynchronous reads from a Linux TUN file descriptor.
 *
 * Layout of a reader:
 *
 *   slots[]       batch_max receive slot descriptors
 *   bufs[]        batch_max * TUN_READER_MAX_PACKET contiguous packet buffers
 *   free_queue[]  indices of slots owned by userspace and ready to post
 *   prep_queue[]  indices of slots prepared in SQEs, awaiting submission
 *   reap_queue[]  indices of slots whose CQEs completed, in CQE FIFO order
 *
 * Why pre-posted unlinked IORING_OP_READ
 *   A TUN character device delivers one packet per read(2) call.  Because IP
 *   packets have variable length (<= MTU), nearly every read returns fewer
 *   bytes than the buffer capacity; IOSQE_IO_LINK treats a short read as an
 *   unsatisfied chain link and cancels the remaining SQEs with -ECANCELED.
 *   Independent, unlinked reads can remain pending concurrently.  Their
 *   completion order is not guaranteed to match TUN dequeue order.
 */
#include "tun_reader.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <uv.h>

#ifdef WGX_HAVE_LIBURING
#include <liburing.h>
#endif

/* Largest packet buffer per slot; matches WG_MAX_MESSAGE_SIZE in wg.h. */
#define TUN_READER_MAX_PACKET       1500u

#define TUN_READER_MAX_BATCH        4096u
#define TUN_READER_DEFAULT_BATCH      64u
#define TUN_READER_RETRY_MS            1u
#define TUN_READER_RETRY_MAX_MS       64u
#define TUN_READER_PUMP_BATCHES        4u
#define TUN_READER_ERROR_RETRIES       3u
#define TUN_READER_DESTROY_TIMEOUT_MS 5000u

typedef enum {
    TUN_RD_SLOT_FREE = 0,
    TUN_RD_SLOT_PREPARED = 1,
    TUN_RD_SLOT_SUBMITTED = 2,
    TUN_RD_SLOT_REAPED = 3,
} tun_rd_slot_state_t;

typedef struct {
    uint8_t            *buf;
    unsigned            idx;
    int                 result;
    tun_rd_slot_state_t state;
} tun_rd_slot_t;

typedef enum {
    TUN_RD_RUNNABLE,
    TUN_RD_WAIT_CQ,
    TUN_RD_WAIT_READABLE,
    TUN_RD_WAIT_RESOURCE,
    TUN_RD_SUSPENDED,
    TUN_RD_STOPPING,
} tun_rd_state_t;

#ifdef WGX_HAVE_LIBURING
typedef enum {
    TUN_RD_DRAIN_NONE,
    TUN_RD_DRAIN_DEGRADE,
    TUN_RD_DRAIN_DESTROY,
} tun_rd_drain_t;
#endif

struct tun_reader {
    uv_check_t           check;
    uv_idle_t            idle;
    uv_timer_t           retry;
    int                  fd;
    void                *ctx;
    tun_reader_read_cb   read;
    tun_reader_batch_read_cb read_batch;
    tun_reader_notice_cb notice;
    tun_reader_watch_cb  watch_readable;

    tun_reader_backend_t backend;
    tun_rd_state_t       state;
    tun_reader_stats_t   stats;

    tun_rd_slot_t *slots;
    unsigned      *free_queue;
    unsigned      *prep_queue;
    unsigned      *reap_queue;
    unsigned      *deliver_batch;
    tun_reader_packet_t *packet_batch;
    uint8_t       *bufs;

    unsigned batch_max;  /* power of two */
    unsigned slot_mask;

    unsigned free_head;
    unsigned free_count;
    unsigned prep_head;
    unsigned prep_count;
    unsigned reap_head;
    unsigned reap_count;
    unsigned submitted;  /* slots currently owned by the kernel */

    int      degraded;
    int      pumping;
    int      delivering;
    int      watching;
    int      readable_retry;
    int      notice_sent;
    int      failure_sent;
    unsigned hard_errors;
    unsigned handles;
    unsigned retry_ms;

#ifdef WGX_HAVE_LIBURING
    struct io_uring ring;
    uv_poll_t       ring_poll;
    int             ring_active;
    int             ring_init;
    int             ring_poll_init;
    tun_rd_drain_t  drain_mode;
    int             drain_reason;
    int             drain_backoff;
#endif
};

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static unsigned round_up_pow2(unsigned v)
{
    unsigned p = 1;

    while (p < v)
        p <<= 1;
    return p;
}

static int is_transient(int err)
{
    return err == -EAGAIN || err == -EWOULDBLOCK || err == -ENOBUFS ||
           err == -EBUSY || err == -ENOMEM || err == -EINTR;
}

#ifdef WGX_HAVE_LIBURING
static int is_fatal_op(int err)
{
    return err < 0 && !is_transient(err) && err != -ECANCELED;
}
#endif

static void free_push(tun_reader_t *r, unsigned idx)
{
    r->slots[idx].state = TUN_RD_SLOT_FREE;
    r->slots[idx].result = 0;
    r->free_queue[(r->free_head + r->free_count) & r->slot_mask] = idx;
    r->free_count++;
}

#ifdef WGX_HAVE_LIBURING
static unsigned free_pop(tun_reader_t *r)
{
    unsigned idx = r->free_queue[r->free_head & r->slot_mask];

    r->free_head = (r->free_head + 1u) & r->slot_mask;
    r->free_count--;
    return idx;
}

static void prep_push(tun_reader_t *r, unsigned idx)
{
    r->slots[idx].state = TUN_RD_SLOT_PREPARED;
    r->prep_queue[(r->prep_head + r->prep_count) & r->slot_mask] = idx;
    r->prep_count++;
}

static unsigned prep_pop(tun_reader_t *r)
{
    unsigned idx = r->prep_queue[r->prep_head & r->slot_mask];

    r->prep_head = (r->prep_head + 1u) & r->slot_mask;
    r->prep_count--;
    return idx;
}

static void reap_push(tun_reader_t *r, unsigned idx)
{
    r->slots[idx].state = TUN_RD_SLOT_REAPED;
    r->reap_queue[(r->reap_head + r->reap_count) & r->slot_mask] = idx;
    r->reap_count++;
}

static unsigned reap_pop(tun_reader_t *r)
{
    unsigned idx = r->reap_queue[r->reap_head & r->slot_mask];

    r->reap_head = (r->reap_head + 1u) & r->slot_mask;
    r->reap_count--;
    return idx;
}

/* Prepared slots have not been accepted by the kernel.  During drain their
 * slot bookkeeping can be released while accepted requests are reaped. */
static void discard_prepared(tun_reader_t *r)
{
    while (r->prep_count)
        free_push(r, prep_pop(r));
}
#endif

static void deliver_packets(tun_reader_t *r, size_t count)
{
    if (r->read_batch) {
        for (size_t i = 0; i < count; i++) {
            r->stats.packets++;
            r->stats.bytes += r->packet_batch[i].len;
        }
        r->read_batch(r->ctx, r->packet_batch, count);
        return;
    }

    for (size_t i = 0; i < count; i++) {
        r->stats.packets++;
        r->stats.bytes += r->packet_batch[i].len;
        r->read(r->ctx, r->packet_batch[i].data, r->packet_batch[i].len);
    }
}

static void report_reader_failure(tun_reader_t *r, int reason)
{
    if (r->notice && !r->failure_sent) {
        int delivering = r->delivering;

        r->failure_sent = 1;
        r->delivering = 1;
        r->notice(r->ctx, reason);
        r->delivering = delivering;
    }
}

static void note_batch(tun_reader_t *r, unsigned n)
{
    r->stats.batches++;
    if (n > r->stats.max_batch)
        r->stats.max_batch = n;
}

static void check_stop(tun_reader_t *r)
{
    if (uv_is_active((const uv_handle_t *)&r->check))
        uv_check_stop(&r->check);
}

static void handle_closed(uv_handle_t *handle)
{
    tun_reader_t *r = handle->data;

    if (--r->handles == 0)
        free(r);
}

static void retry_cb(uv_timer_t *handle);
static void check_cb(uv_check_t *handle);

static void idle_cb(uv_idle_t *handle)
{
    (void)handle; /* Keep poll nonblocking; check_cb does the actual work. */
}

/* This is the only place that arms normal processing and wait sources. */
static void update_schedule(tun_reader_t *r)
{
    int watch = r->state == TUN_RD_WAIT_READABLE ||
                (r->state == TUN_RD_RUNNABLE && r->watching);

    if (watch != r->watching) {
        int delivering = r->delivering;
        int ret;

        r->watching = watch;
        r->delivering = 1;
        ret = r->watch_readable(r->ctx, watch);
        r->delivering = delivering;
        if (ret < 0 && watch) {
            r->watching = 0;
            r->state = TUN_RD_WAIT_RESOURCE;
        }
    }

    if (r->state == TUN_RD_RUNNABLE) {
        if (!uv_is_active((const uv_handle_t *)&r->check))
            uv_check_start(&r->check, check_cb);
        if (!uv_is_active((const uv_handle_t *)&r->idle))
            uv_idle_start(&r->idle, idle_cb);
    } else {
        check_stop(r);
        if (uv_is_active((const uv_handle_t *)&r->idle))
            uv_idle_stop(&r->idle);
    }

    if (r->state == TUN_RD_WAIT_RESOURCE) {
        if (!uv_is_active((const uv_handle_t *)&r->retry))
            uv_timer_start(&r->retry, retry_cb, r->retry_ms, 0);
    } else if (uv_is_active((const uv_handle_t *)&r->retry)) {
        uv_timer_stop(&r->retry);
    }
}

/* Only an actual TUN read EAGAIN can wait for device readability.  A
 * readiness notification followed by EAGAIN uses backoff to avoid spinning. */
static void wait_for_read(tun_reader_t *r, int result)
{
    if (r->state == TUN_RD_STOPPING)
        return;
    if ((result == -EAGAIN || result == -EWOULDBLOCK) &&
        r->watch_readable && !r->readable_retry)
        r->state = TUN_RD_WAIT_READABLE;
    else
        r->state = TUN_RD_WAIT_RESOURCE;
    r->readable_retry = 0;
}

static void read_progress(tun_reader_t *r)
{
    r->retry_ms = TUN_READER_RETRY_MS;
    r->readable_retry = 0;
    r->hard_errors = 0;
}

static int read_now(tun_reader_t *r, uint8_t *buf, size_t len)
{
    ssize_t ret;

    r->stats.syscalls++;
    ret = read(r->fd, buf, len);
    if (ret < 0)
        return -errno;
    if (ret == 0)
        return -EAGAIN;
    return (int)ret;
}

/* ------------------------------------------------------------------------- */
/* read() backend                                                            */
/* ------------------------------------------------------------------------- */

static void read_backend_step(tun_reader_t *r)
{
    unsigned n = 0;
    int terminal_error = 0;

    for (unsigned i = 0; i < r->batch_max; i++) {
        int res = read_now(r, r->slots[i].buf, TUN_READER_MAX_PACKET);

        if (res > 0) {
            r->slots[i].result = res;
            r->deliver_batch[n++] = i;
            read_progress(r);
            continue;
        }
        if (is_transient(res)) {
            wait_for_read(r, res);
            break;
        }
        r->stats.failed++;
        if (++r->hard_errors >= TUN_READER_ERROR_RETRIES) {
            terminal_error = res;
            r->state = TUN_RD_SUSPENDED;
        } else {
            r->state = TUN_RD_WAIT_RESOURCE;
        }
        break;
    }

    if (!n) {
        if (terminal_error)
            report_reader_failure(r, terminal_error);
        return;
    }

    note_batch(r, n);
    r->delivering = 1;
    for (unsigned i = 0; i < n; i++) {
        unsigned idx = r->deliver_batch[i];
        r->packet_batch[i].data = r->slots[idx].buf;
        r->packet_batch[i].len = (size_t)r->slots[idx].result;
    }
    deliver_packets(r, n);
    r->delivering = 0;
    if (terminal_error)
        report_reader_failure(r, terminal_error);
}

/* ------------------------------------------------------------------------- */
/* io_uring backend                                                          */
/* ------------------------------------------------------------------------- */

#ifdef WGX_HAVE_LIBURING

static void ring_teardown(tun_reader_t *r);
static int ring_drain_progress(tun_reader_t *r);

static void finish_degrade(tun_reader_t *r, int reason)
{
    ring_teardown(r);
    r->drain_mode = TUN_RD_DRAIN_NONE;
    r->backend = TUN_READER_BACKEND_READ;
    if (r->drain_backoff) {
        /* Do not carry io_uring resource backoff into the read() fallback. */
        uv_timer_stop(&r->retry);
        r->retry_ms = TUN_READER_RETRY_MS;
        r->state = TUN_RD_WAIT_RESOURCE;
    } else {
        r->state = TUN_RD_RUNNABLE;
    }
    r->drain_backoff = 0;

    if (r->notice && !r->notice_sent) {
        int delivering = r->delivering;

        r->notice_sent = 1;
        r->delivering = 1;
        r->notice(r->ctx, reason);
        r->delivering = delivering;
    }
}

static void degrade(tun_reader_t *r, int reason)
{
    int ret;

    if (r->degraded || r->drain_mode != TUN_RD_DRAIN_NONE ||
        !r->ring_init)
        return;
    r->degraded = 1;
    r->drain_mode = TUN_RD_DRAIN_DEGRADE;
    r->drain_reason = reason;
    ret = ring_drain_progress(r);
    if (ret > 0) {
        finish_degrade(r, reason);
    } else if (ret < 0) {
        if (is_transient(ret)) {
            r->state = TUN_RD_WAIT_RESOURCE;
        } else {
            r->state = TUN_RD_SUSPENDED;
            report_reader_failure(r, ret);
        }
    } else {
        r->state = (r->prep_count || !r->ring_active)
                       ? TUN_RD_WAIT_RESOURCE : TUN_RD_WAIT_CQ;
    }
    update_schedule(r);
}

static unsigned ring_reap(tun_reader_t *r)
{
    struct io_uring_cqe *cqe;
    unsigned head, n = 0;

    if (!r->ring_init)
        return 0;

    io_uring_for_each_cqe(&r->ring, head, cqe) {
        tun_rd_slot_t *slot =
            (tun_rd_slot_t *)(uintptr_t)cqe->user_data;

        if (slot && slot->state == TUN_RD_SLOT_SUBMITTED) {
            slot->result = cqe->res;
            r->submitted--;
            reap_push(r, slot->idx);
        }
        n++;
    }
    if (n)
        io_uring_cq_advance(&r->ring, n);
    return n;
}

/* Prepare free slots once per submission wave. */
static int ring_submit_slots(tun_reader_t *r)
{
    int ret;
    unsigned accepted;

    if (!r->prep_count) {
        if (!r->free_count)
            return 0;
        if (io_uring_sq_space_left(&r->ring) < r->free_count)
            return -EBUSY;

        while (r->free_count) {
            unsigned idx = free_pop(r);
            struct io_uring_sqe *sqe = io_uring_get_sqe(&r->ring);

            io_uring_prep_read(sqe, r->fd, r->slots[idx].buf,
                               TUN_READER_MAX_PACKET, 0);
            io_uring_sqe_set_data(sqe, &r->slots[idx]);
            prep_push(r, idx);
        }
    }

    r->stats.syscalls++;
    ret = io_uring_submit(&r->ring);
    if (ret < 0)
        return ret;
    if ((unsigned)ret > r->prep_count)
        return -EIO;
    accepted = (unsigned)ret;
    for (unsigned i = 0; i < (unsigned)ret; i++) {
        unsigned idx = prep_pop(r);
        r->slots[idx].state = TUN_RD_SLOT_SUBMITTED;
        r->submitted++;
    }
    if (r->prep_count)
        return accepted ? 1 : -EAGAIN;
    return 0;
}

/* Deliver the packets from this completion wave.  Detached slot indices are
 * only returned to free_queue after the callback wave completes, so callbacks
 * never see a buffer that is already re-posted to the kernel. */
static void ring_finish_reaped(tun_reader_t *r)
{
    unsigned count = r->reap_count;
    unsigned valid = 0;
    int fatal = 0;

    for (unsigned i = 0; i < count; i++)
        r->deliver_batch[i] = reap_pop(r);

    r->delivering = 1;
    for (unsigned i = 0; i < count; i++) {
        unsigned idx = r->deliver_batch[i];
        int res = r->slots[idx].result;

        if (res > 0)
            valid++;
    }
    if (valid)
        note_batch(r, valid);

    valid = 0;
    for (unsigned i = 0; i < count; i++) {
        unsigned idx = r->deliver_batch[i];
        int res = r->slots[idx].result;

        if (res > 0) {
            read_progress(r);
            r->packet_batch[valid].data = r->slots[idx].buf;
            r->packet_batch[valid].len = (size_t)res;
            valid++;
        } else if (res == 0 || is_transient(res) || res == -ECANCELED) {
            /* The slot is returned below and resubmitted by ring_step(). */
        } else {
            r->stats.failed++;
            if (is_fatal_op(res) && !fatal)
                fatal = res;
        }
    }
    if (valid)
        deliver_packets(r, valid);
    r->delivering = 0;

    for (unsigned i = 0; i < count; i++)
        free_push(r, r->deliver_batch[i]);

    if (fatal && r->drain_mode == TUN_RD_DRAIN_NONE) {
        r->drain_backoff = !valid;
        degrade(r, fatal);
        return;
    }
}

/* Submit only the prepared tail while draining.  Do not create new read
 * requests; the tail must be accepted before sync-cancel can match every
 * operation associated with this ring. */
static int ring_submit_prepared(tun_reader_t *r, int *submit_failed)
{
    int ret;
    unsigned accepted;

    *submit_failed = 0;
    if (!r->prep_count)
        return 0;

    r->stats.syscalls++;
    ret = io_uring_submit(&r->ring);
    if (ret < 0) {
        *submit_failed = 1;
        return ret;
    }
    if ((unsigned)ret > r->prep_count)
        return -EIO;

    accepted = (unsigned)ret;
    for (unsigned i = 0; i < accepted; i++) {
        unsigned idx = prep_pop(r);
        r->slots[idx].state = TUN_RD_SLOT_SUBMITTED;
        r->submitted++;
    }
    return r->prep_count ? (accepted ? 1 : -EAGAIN) : 0;
}

#define TUN_IORING_REGISTER_SYNC_CANCEL 24u
#define TUN_IORING_ASYNC_CANCEL_ALL    (1u << 0)
#define TUN_IORING_ASYNC_CANCEL_FD     (1u << 1)
#define TUN_IORING_ASYNC_CANCEL_ANY    (1u << 2)

struct tun_io_uring_sync_cancel_reg {
    uint64_t addr;
    int32_t fd;
    uint32_t flags;
    struct {
        int64_t tv_sec;
        int64_t tv_nsec;
    } timeout;
    uint8_t opcode;
    uint8_t pad[7];
    uint64_t pad2[3];
};

/* Synchronous registration cancellation returns after matching operations
 * are cancelled or the short timeout expires. */
static int ring_cancel_reads(tun_reader_t *r)
{
    struct tun_io_uring_sync_cancel_reg reg;

    memset(&reg, 0, sizeof(reg));
    reg.fd = r->fd;
    reg.flags = TUN_IORING_ASYNC_CANCEL_ALL | TUN_IORING_ASYNC_CANCEL_FD;
    reg.timeout.tv_nsec = 1000000;
    return io_uring_register(r->ring.ring_fd,
                             TUN_IORING_REGISTER_SYNC_CANCEL, &reg, 1);
}

static int ring_probe_sync_cancel(tun_reader_t *r)
{
    struct tun_io_uring_sync_cancel_reg reg;
    int ret;

    memset(&reg, 0, sizeof(reg));
    reg.fd = -1;
    reg.flags = TUN_IORING_ASYNC_CANCEL_ALL | TUN_IORING_ASYNC_CANCEL_ANY;
    reg.timeout.tv_sec = -1;
    reg.timeout.tv_nsec = -1;
    ret = io_uring_register(r->ring.ring_fd,
                            TUN_IORING_REGISTER_SYNC_CANCEL, &reg, 1);
    return ret == -ENOENT ? 0 : ret;
}

/* Returns 1 after every read request is complete and 0 while CQEs or
 * cancellation progress are still pending.  The short synchronous cancel
 * timeout bounds event-loop stalls; callers retry without releasing buffers. */
static int ring_drain_progress(tun_reader_t *r)
{
    int ret;
    int submit_failed;

    if (!r->ring_init)
        return 1;

    ring_reap(r);
    if (r->reap_count)
        ring_finish_reaped(r);

    if (r->prep_count) {
        ret = ring_submit_prepared(r, &submit_failed);
        if (ret < 0) {
            if (!submit_failed || is_transient(ret))
                return ret;
            /* A failed submit did not transfer the prepared tail to the
             * kernel.  Drop it and continue draining accepted requests. */
            discard_prepared(r);
        }
        if (r->prep_count)
            return 0;
    }

    if (r->submitted) {
        ret = ring_cancel_reads(r);
        ring_reap(r);
        if (r->reap_count)
            ring_finish_reaped(r);
        if (r->submitted)
            return ret < 0 && ret != -ETIME && ret != -ENOENT ? ret : 0;
    }

    if (r->reap_count) {
        ring_finish_reaped(r);
        if (r->reap_count)
            return 0;
    }
    return 1;
}

static void ring_drain_async(tun_reader_t *r)
{
    int ret = ring_drain_progress(r);

    if (ret > 0) {
        if (r->drain_mode == TUN_RD_DRAIN_DEGRADE)
            finish_degrade(r, r->drain_reason);
        update_schedule(r);
        return;
    }
    if (ret < 0 && !is_transient(ret)) {
        r->state = TUN_RD_SUSPENDED;
        report_reader_failure(r, ret);
    } else if (ret < 0 || r->prep_count ||
               !r->ring_active) {
        r->state = TUN_RD_WAIT_RESOURCE;
    } else {
        r->state = TUN_RD_WAIT_CQ;
    }
    update_schedule(r);
}

static void ring_step(tun_reader_t *r)
{
    int ret;

    if (r->drain_mode != TUN_RD_DRAIN_NONE)
        return;

    ring_reap(r);
    if (r->reap_count) {
        ring_finish_reaped(r);
        if (r->drain_mode != TUN_RD_DRAIN_NONE ||
            r->backend != TUN_READER_BACKEND_IO_URING ||
            r->state != TUN_RD_RUNNABLE)
            return;
    }

    if (r->prep_count ||
        (r->free_count && r->submitted <= r->batch_max / 2u)) {
        ret = ring_submit_slots(r);
        if (ret > 0) {
            r->state = TUN_RD_RUNNABLE;
            return;
        }
        if (ret < 0) {
            if (is_transient(ret))
                r->state = TUN_RD_WAIT_RESOURCE;
            else
                degrade(r, ret);
            return;
        }
    }

    ring_reap(r);
    if (r->reap_count) {
        ring_finish_reaped(r);
        if (r->drain_mode != TUN_RD_DRAIN_NONE ||
            r->backend != TUN_READER_BACKEND_IO_URING ||
            r->state != TUN_RD_RUNNABLE)
            return;
    }

    if (r->prep_count ||
        (r->free_count && r->submitted <= r->batch_max / 2u))
        r->state = TUN_RD_RUNNABLE;
    else
        r->state = r->submitted ? TUN_RD_WAIT_CQ : TUN_RD_WAIT_RESOURCE;
}

static void ring_poll_cb(uv_poll_t *handle, int status, int events)
{
    tun_reader_t *r = handle->data;
    (void)events;

    if (r->state == TUN_RD_STOPPING)
        return;

    if (r->drain_mode != TUN_RD_DRAIN_NONE) {
        if (status < 0 && r->ring_active) {
            uv_poll_stop(&r->ring_poll);
            r->ring_active = 0;
        }
        ring_drain_async(r);
        return;
    }

    ring_reap(r);
    if (status < 0) {
        if (r->ring_active) {
            uv_poll_stop(&r->ring_poll);
            r->ring_active = 0;
        }
        degrade(r, status);
    } else if (r->reap_count) {
        r->state = TUN_RD_RUNNABLE;
    }
    update_schedule(r);
}

static int ring_setup(tun_reader_t *r, unsigned entries)
{
    int ret = io_uring_queue_init(entries, &r->ring, 0);

    if (ret < 0)
        return ret;
    r->ring_init = 1;

    struct io_uring_probe *probe = io_uring_get_probe_ring(&r->ring);
    int supported = probe && io_uring_opcode_supported(probe, IORING_OP_READ);

    io_uring_free_probe(probe);
    if (!supported)
        return -EOPNOTSUPP;
    ret = ring_probe_sync_cancel(r);
    if (ret < 0)
        return ret == -EINVAL || ret == -ENOSYS || ret == -EPERM
                   ? -EOPNOTSUPP : ret;
    ret = uv_poll_init(r->check.loop, &r->ring_poll, r->ring.ring_fd);
    if (ret < 0)
        return ret;
    r->ring_poll.data = r;
    r->ring_poll_init = 1;
    r->handles++;

    ret = uv_poll_start(&r->ring_poll, UV_READABLE, ring_poll_cb);
    if (ret < 0)
        return ret;
    r->ring_active = 1;
    return 0;
}

static void ring_teardown(tun_reader_t *r)
{
    if (r->ring_active) {
        uv_poll_stop(&r->ring_poll);
        r->ring_active = 0;
    }
    if (r->ring_poll_init) {
        uv_close((uv_handle_t *)&r->ring_poll, handle_closed);
        r->ring_poll_init = 0;
    }
    if (r->ring_init) {
        io_uring_queue_exit(&r->ring);
        r->ring_init = 0;
    }
}

#endif /* WGX_HAVE_LIBURING */

/* ------------------------------------------------------------------------- */
/* Flush dispatch                                                            */
/* ------------------------------------------------------------------------- */

static void pump(tun_reader_t *r)
{
    if (r->pumping || r->delivering)
        return;

    r->pumping = 1;
#ifdef WGX_HAVE_LIBURING
    if (r->drain_mode != TUN_RD_DRAIN_NONE)
        ring_drain_async(r);
    if (r->drain_mode == TUN_RD_DRAIN_NONE &&
        r->state == TUN_RD_WAIT_CQ) {
        ring_reap(r);
        if (r->reap_count)
            r->state = TUN_RD_RUNNABLE;
    }
#endif
    for (unsigned step = 0; step < TUN_READER_PUMP_BATCHES &&
         r->state == TUN_RD_RUNNABLE
#ifdef WGX_HAVE_LIBURING
         && r->drain_mode == TUN_RD_DRAIN_NONE
#endif
         ; step++) {
#ifdef WGX_HAVE_LIBURING
        if (r->backend == TUN_READER_BACKEND_IO_URING) {
            ring_step(r);
        } else if (r->reap_count) {
            ring_finish_reaped(r);
        } else
#endif
        {
            read_backend_step(r);
        }
    }
    r->pumping = 0;
    update_schedule(r);
}

static void retry_cb(uv_timer_t *handle)
{
    tun_reader_t *r = handle->data;

    if (r->state != TUN_RD_WAIT_RESOURCE)
        return;
    if (r->retry_ms < TUN_READER_RETRY_MAX_MS)
        r->retry_ms *= 2;
#ifdef WGX_HAVE_LIBURING
    if (r->drain_mode != TUN_RD_DRAIN_NONE) {
        if (!r->ring_active && r->ring_init) {
            struct pollfd pfd = { .fd = r->ring.ring_fd, .events = POLLIN };
            (void)poll(&pfd, 1, 0);
        }
    }
#endif
    r->state = TUN_RD_RUNNABLE;
    update_schedule(r);
}

static void check_cb(uv_check_t *handle)
{
    tun_reader_t *r = handle->data;

    pump(r);
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

int tun_reader_create(tun_reader_t **out, const tun_reader_config_t *cfg)
{
    tun_reader_t *r;
    unsigned batch_max;
    size_t slots_bytes, idx_bytes, packet_bytes, bufs_bytes, total_size;
    uint8_t *mem;
    int ret;

    if (!out)
        return -EINVAL;
    *out = NULL;
    if (!cfg || !cfg->loop || cfg->fd < 0 ||
        (!cfg->read && !cfg->read_batch))
        return -EINVAL;

    int flags = fcntl(cfg->fd, F_GETFL);
    if (flags < 0)
        return -errno;
    if (!(flags & O_NONBLOCK))
        return -EINVAL;

    batch_max = cfg->batch_max ? cfg->batch_max : TUN_READER_DEFAULT_BATCH;
    if (batch_max > TUN_READER_MAX_BATCH ||
        cfg->ring_entries > TUN_READER_MAX_BATCH)
        return -EINVAL;
    batch_max = round_up_pow2(batch_max);

    slots_bytes = (size_t)batch_max * sizeof(tun_rd_slot_t);
    idx_bytes = (size_t)batch_max * sizeof(unsigned);
    packet_bytes = (size_t)batch_max * sizeof(tun_reader_packet_t);
    bufs_bytes = (size_t)batch_max * TUN_READER_MAX_PACKET;
    total_size = sizeof(tun_reader_t) + slots_bytes + 4u * idx_bytes +
                 packet_bytes + bufs_bytes;

    r = calloc(1, total_size);
    if (!r)
        return -ENOMEM;

    mem = (uint8_t *)(r + 1);
    r->slots = (tun_rd_slot_t *)mem;
    mem += slots_bytes;
    r->free_queue = (unsigned *)mem;
    mem += idx_bytes;
    r->prep_queue = (unsigned *)mem;
    mem += idx_bytes;
    r->reap_queue = (unsigned *)mem;
    mem += idx_bytes;
    r->deliver_batch = (unsigned *)mem;
    mem += idx_bytes;
    r->packet_batch = (tun_reader_packet_t *)mem;
    mem += packet_bytes;
    r->bufs = mem;

    r->fd = cfg->fd;
    r->ctx = cfg->ctx;
    r->read = cfg->read;
    r->read_batch = cfg->read_batch;
    r->notice = cfg->notice;
    r->watch_readable = cfg->watch_readable;
    r->retry_ms = TUN_READER_RETRY_MS;
    r->batch_max = batch_max;
    r->slot_mask = batch_max - 1u;
    r->backend = TUN_READER_BACKEND_READ;
    r->state = TUN_RD_RUNNABLE;

    for (unsigned i = 0; i < batch_max; i++) {
        r->slots[i].buf = r->bufs + (size_t)i * TUN_READER_MAX_PACKET;
        r->slots[i].idx = i;
        free_push(r, i);
    }

    ret = uv_check_init(cfg->loop, &r->check);
    if (ret < 0) {
        free(r);
        return ret;
    }
    r->check.data = r;
    r->handles++;

    ret = uv_idle_init(cfg->loop, &r->idle);
    if (ret < 0)
        goto fail_check;
    r->idle.data = r;
    r->handles++;

    ret = uv_timer_init(cfg->loop, &r->retry);
    if (ret < 0)
        goto fail_idle;
    r->retry.data = r;
    r->handles++;

#ifdef WGX_HAVE_LIBURING
    if (cfg->use_io_uring) {
        unsigned entries = cfg->ring_entries ? cfg->ring_entries : batch_max;

        if (entries < batch_max)
            entries = batch_max;
        entries = round_up_pow2(entries);
        if (ring_setup(r, entries) == 0)
            r->backend = TUN_READER_BACKEND_IO_URING;
        else
            ring_teardown(r);
    }
#else
    (void)cfg->ring_entries;
#endif

    update_schedule(r);
    *out = r;
    return 0;

fail_idle:
    uv_close((uv_handle_t *)&r->idle, handle_closed);
fail_check:
    uv_close((uv_handle_t *)&r->check, handle_closed);
    return ret;
}

tun_reader_backend_t tun_reader_backend(const tun_reader_t *reader)
{
    return reader ? reader->backend : TUN_READER_BACKEND_READ;
}

int tun_reader_flush(tun_reader_t *r)
{
    if (!r)
        return -EINVAL;
    if (r->state == TUN_RD_STOPPING)
        return -ESHUTDOWN;
    pump(r);
    return r->state == TUN_RD_SUSPENDED ? -EIO : 0;
}

void tun_reader_on_readable(tun_reader_t *r, int status)
{
    if (!r || r->pumping || r->delivering || r->state != TUN_RD_WAIT_READABLE)
        return;
    r->readable_retry = status >= 0;
    r->state = status < 0 ? TUN_RD_WAIT_RESOURCE : TUN_RD_RUNNABLE;
    update_schedule(r);
}

unsigned tun_reader_in_flight(const tun_reader_t *reader)
{
    if (!reader || reader->state == TUN_RD_STOPPING)
        return 0;
    return reader->submitted;
}

void tun_reader_get_stats(const tun_reader_t *reader, tun_reader_stats_t *out)
{
    if (!out)
        return;
    if (!reader) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = reader->stats;
}

int tun_reader_destroy(tun_reader_t *r)
{
    if (!r)
        return 0;
    if (r->pumping || r->delivering)
        return -EBUSY;
#ifdef WGX_HAVE_LIBURING
    if (r->state == TUN_RD_STOPPING &&
        r->drain_mode != TUN_RD_DRAIN_DESTROY)
#else
    if (r->state == TUN_RD_STOPPING)
#endif
        return -ESHUTDOWN;

    r->pumping = 1;
    r->state = TUN_RD_STOPPING;
#ifdef WGX_HAVE_LIBURING
    r->drain_mode = TUN_RD_DRAIN_DESTROY;
#endif
    update_schedule(r);

#ifdef WGX_HAVE_LIBURING
    if (r->ring_init) {
        uint64_t deadline = uv_hrtime() / 1000000u +
                            TUN_READER_DESTROY_TIMEOUT_MS;
        struct pollfd pfd = { .fd = r->ring.ring_fd, .events = POLLIN };

        if (r->ring_active) {
            uv_poll_stop(&r->ring_poll);
            r->ring_active = 0;
        }
        for (;;) {
            int ret = ring_drain_progress(r);

            if (ret > 0)
                break;
            if (ret < 0 && !is_transient(ret)) {
                r->pumping = 0;
                return ret;
            }
            if (uv_hrtime() / 1000000u >= deadline) {
                r->pumping = 0;
                return -ETIMEDOUT;
            }
            ret = poll(&pfd, 1, 10);
            if (ret < 0 && errno != EINTR) {
                r->pumping = 0;
                return -errno;
            }
        }
        ring_teardown(r);
    }
    if (r->reap_count)
        ring_finish_reaped(r);
#endif

    r->backend = TUN_READER_BACKEND_READ;
#ifdef WGX_HAVE_LIBURING
    r->drain_mode = TUN_RD_DRAIN_NONE;
#endif
    uv_close((uv_handle_t *)&r->retry, handle_closed);
    uv_close((uv_handle_t *)&r->idle, handle_closed);
    uv_close((uv_handle_t *)&r->check, handle_closed);
    return 0;
}
