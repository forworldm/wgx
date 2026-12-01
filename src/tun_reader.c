/* SPDX-License-Identifier: MIT
 *
 * Batched, asynchronous reads from a Linux TUN file descriptor.
 *
 * Layout of a reader:
 *
 *   slots[]       batch_max receive slot descriptors
 *   bufs[]        batch_max * max_packet contiguous packet buffers
 *   free_queue[]  indices of slots owned by userspace and ready to post
 *   prep_queue[]  indices of slots prepared in SQEs, awaiting submission
 *   reap_queue[]  indices of slots whose CQEs completed, in CQE FIFO order
 *
 * Why one pre-posted HARDLINK chain of IORING_OP_READ
 *   A TUN character device delivers one packet per read(2) call.  Because IP
 *   packets have variable length (<= MTU), nearly every read returns fewer
 *   bytes than the buffer capacity; IOSQE_IO_LINK treats a short read as an
 *   unsatisfied chain link and cancels the remaining SQEs with -ECANCELED.
 *   IOSQE_IO_HARDLINK preserves the chain across short reads while allowing
 *   only one read to execute or poll at a time.  Independent reads would all
 *   wake on the same packet and retry, consuming the submitter's task_work.
 *   Links do not span submissions: an accepted prefix must finish before
 *   its prepared tail is submitted.  Completed packets are delivered without
 *   waiting for the rest of the chain.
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

/* Default packet buffer per slot; matches WG_MAX_MESSAGE_SIZE in wg.h.
 * GSO-enabled TUN devices may configure up to 65536 + vnet_hdr_sz bytes. */
#define TUN_READER_DEFAULT_PACKET   1500u
#define TUN_READER_MAX_PACKET_CAP  65600u

#define TUN_READER_MAX_BATCH        4096u
#define TUN_READER_DEFAULT_BATCH      64u
#define TUN_READER_CHAIN_MAX          64u
#define TUN_READER_RETRY_MS            1u
#define TUN_READER_RETRY_MAX_MS       64u
#define TUN_READER_PUMP_BATCHES        4u
#define TUN_READER_ERROR_RETRIES       3u
#define TUN_READER_DRAIN_STEPS         4u
#define TUN_READER_DRAIN_RETRY_MS      1u
#define TUN_READER_DRAIN_BUDGET_NS 1000000u
#define TUN_READER_DRAIN_TIMEOUT_MS 5000u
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

/* Negative results are errno values; only DONE permits ring teardown. */
enum {
    TUN_RD_DRAIN_WAIT,
    TUN_RD_DRAIN_PROGRESSED,
    TUN_RD_DRAIN_DONE,
};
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
    size_t   max_packet;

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
    uint64_t        drain_deadline;
    int             completion_error; /* last error after the latest packet */
    unsigned        completion_retries;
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

/* Release prepared slots only after ring teardown has removed all SQ
 * references.  Draining never submits their pending READ SQEs. */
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

#ifdef WGX_HAVE_LIBURING
    if (r->drain_mode != TUN_RD_DRAIN_NONE)
        watch = 0;
#endif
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
        unsigned retry_ms = r->retry_ms;

#ifdef WGX_HAVE_LIBURING
        if (r->drain_mode != TUN_RD_DRAIN_NONE)
            retry_ms = TUN_READER_DRAIN_RETRY_MS;
#endif
        if (!uv_is_active((const uv_handle_t *)&r->retry))
            uv_timer_start(&r->retry, retry_cb, retry_ms, 0);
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
        int res = read_now(r, r->slots[i].buf, r->max_packet);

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
static void ring_drain_async(tun_reader_t *r);

static void finish_degrade(tun_reader_t *r, int reason)
{
    ring_teardown(r);
    r->drain_mode = TUN_RD_DRAIN_NONE;
    r->drain_deadline = 0;
    r->backend = TUN_READER_BACKEND_READ;
    /* Do not carry submission or cancellation backoff into read(). */
    uv_timer_stop(&r->retry);
    r->retry_ms = TUN_READER_RETRY_MS;
    if (r->drain_backoff) {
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
    if (r->degraded || r->drain_mode != TUN_RD_DRAIN_NONE ||
        !r->ring_init)
        return;
    r->degraded = 1;
    r->drain_mode = TUN_RD_DRAIN_DEGRADE;
    r->drain_reason = reason;
    r->drain_deadline = uv_hrtime() +
                        (uint64_t)TUN_READER_DRAIN_TIMEOUT_MS * 1000000u;
    uv_timer_stop(&r->retry);
    r->retry_ms = TUN_READER_RETRY_MS;
    ring_drain_async(r);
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

/* Keep only one accepted chain active.  A short submission terminates its
 * chain, so the pending SQ tail must wait until that prefix is reaped. */
static int ring_submit_slots(tun_reader_t *r)
{
    int ret;
    unsigned accepted;

    if (r->drain_mode != TUN_RD_DRAIN_NONE)
        return -ESHUTDOWN;
    if (r->submitted || r->reap_count || r->delivering)
        return -EBUSY;

    if (!r->prep_count) {
        unsigned n = r->free_count;

        if (!n)
            return 0;
        if (n > TUN_READER_CHAIN_MAX)
            n = TUN_READER_CHAIN_MAX;
        if (io_uring_sq_space_left(&r->ring) < n)
            return -EBUSY;

        for (unsigned i = 0; i < n; i++) {
            unsigned idx = free_pop(r);
            struct io_uring_sqe *sqe = io_uring_get_sqe(&r->ring);

            io_uring_prep_read(sqe, r->fd, r->slots[idx].buf,
                               (unsigned)r->max_packet, 0);
            if (i + 1u < n)
                sqe->flags |= IOSQE_IO_HARDLINK;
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
    for (unsigned i = 0; i < accepted; i++) {
        unsigned idx = prep_pop(r);
        r->slots[idx].state = TUN_RD_SLOT_SUBMITTED;
        r->submitted++;
    }
    if (accepted)
        r->completion_error = 0;
    return accepted ? 0 : -EAGAIN;
}

/* Keep detached slots out of free_queue until delivery finishes, so their
 * buffers and any new requests together never exceed the slot pool.  At a chain
 * boundary, existing free slots can arm the next chain before the expensive
 * callback.  Reap that submission once to coalesce immediately ready packets,
 * without waiting or repeatedly submitting through a partial-submit loop. */
static void ring_finish_reaped(tun_reader_t *r)
{
    unsigned count = 0;
    unsigned valid = 0;
    unsigned zero_results = 0;
    unsigned cancelled_results = 0;
    int fatal = 0;
    int unexpected = 0;
    int submit_error = 0;
    int refilled = 0;

    for (;;) {
        while (r->reap_count) {
            unsigned idx = reap_pop(r);
            int res = r->slots[idx].result;

            r->deliver_batch[count++] = idx;
            if (res > 0) {
                read_progress(r);
                r->completion_error = 0;
                r->completion_retries = 0;
                r->packet_batch[valid].data = r->slots[idx].buf;
                r->packet_batch[valid].len = (size_t)res;
                valid++;
            } else if (is_transient(res)) {
                r->completion_error = res;
            } else if (res == 0 || res == -ECANCELED) {
                /* Neither EOF nor an unsolicited cancellation means that
                 * a TUN packet is merely waiting to arrive. */
                if (r->drain_mode == TUN_RD_DRAIN_NONE) {
                    if (res == 0) {
                        zero_results++;
                        unexpected = -EIO;
                    } else {
                        cancelled_results++;
                        if (!unexpected)
                            unexpected = res;
                    }
                }
            } else {
                r->stats.failed++;
                if (is_fatal_op(res) && !fatal)
                    fatal = res;
            }
        }

        if (refilled || fatal || unexpected || r->completion_error ||
            r->drain_mode != TUN_RD_DRAIN_NONE ||
            r->backend != TUN_READER_BACKEND_IO_URING ||
            r->state != TUN_RD_RUNNABLE || r->submitted ||
            (!r->prep_count && !r->free_count))
            break;

        refilled = 1;
        submit_error = ring_submit_slots(r);
        if (submit_error < 0)
            break;
        ring_reap(r);
    }

    if (valid) {
        if (r->drain_mode == TUN_RD_DRAIN_DEGRADE)
            r->drain_backoff = 0;
        note_batch(r, valid);
        r->delivering = 1;
        deliver_packets(r, valid);
        r->delivering = 0;
    }

    for (unsigned i = 0; i < count; i++)
        free_push(r, r->deliver_batch[i]);

    if (r->drain_mode != TUN_RD_DRAIN_NONE)
        return;
    /* A preparation/resource failure can cancel its dependent tail even
     * with HARDLINK.  Retain the actual error's retry policy in that case. */
    if (unexpected == -ECANCELED && r->completion_error)
        unexpected = 0;
    r->stats.failed += zero_results;
    if (!fatal && !r->completion_error)
        r->stats.failed += cancelled_results;
    if (!fatal && unexpected)
        fatal = unexpected;
    if (!fatal && submit_error < 0 && !is_transient(submit_error))
        fatal = submit_error;
    if (fatal) {
        r->drain_backoff = !valid;
        degrade(r, fatal);
        return;
    }
    if (submit_error < 0) {
        r->state = TUN_RD_WAIT_RESOURCE;
        return;
    }

    /* An earlier packet must not hide errors at the end of this chain.
     * Readiness/signal transients wait for readable/timer without degrading;
     * repeated allocation/resource errors degrade to read(). */
    if (!r->submitted && r->completion_error) {
        if (r->completion_error == -EAGAIN ||
            r->completion_error == -EWOULDBLOCK ||
            r->completion_error == -EINTR) {
            r->completion_retries = 0;
            wait_for_read(r, r->completion_error);
        } else if (++r->completion_retries >= TUN_READER_ERROR_RETRIES) {
            r->drain_backoff = 1;
            degrade(r, r->completion_error);
        } else {
            wait_for_read(r, r->completion_error);
        }
    }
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

/* Drain only accepted requests.  With no SQPOLL and no further READ submits,
 * prepared SQEs cannot execute; teardown will discard them without reading
 * more packets.  HARDLINK cancellation can advance another waiting head, so
 * callers must keep cancelling even after the previous CQE was consumed. */
static int ring_drain_progress(tun_reader_t *r)
{
    int ret;
    unsigned before = r->submitted;

    if (!r->ring_init)
        return TUN_RD_DRAIN_DONE;

    ring_reap(r);
    if (r->reap_count)
        ring_finish_reaped(r);

    if (!r->submitted)
        return TUN_RD_DRAIN_DONE;

    ret = ring_cancel_reads(r);
    ring_reap(r);
    if (r->reap_count)
        ring_finish_reaped(r);
    if (!r->submitted)
        return TUN_RD_DRAIN_DONE;
    if (ret < 0 && ret != -ETIME && ret != -ENOENT && ret != -EALREADY &&
        !is_transient(ret))
        return ret;
    if (r->submitted < before)
        return TUN_RD_DRAIN_PROGRESSED;
    return is_transient(ret) ? ret : TUN_RD_DRAIN_WAIT;
}

static void ring_drain_failed(tun_reader_t *r, int reason)
{
    /* Preserve all outstanding slots for destroy() to retry.  Stop both
     * normal scheduling and ring notifications so a failed drain cannot
     * keep restarting or spin on CQ readiness after its deadline. */
    r->state = TUN_RD_SUSPENDED;
    if (r->ring_active) {
        uv_poll_stop(&r->ring_poll);
        r->ring_active = 0;
    }
    report_reader_failure(r, reason);
}

static void ring_drain_async(tun_reader_t *r)
{
    uint64_t deadline = uv_hrtime() + TUN_READER_DRAIN_BUDGET_NS;

    if (r->state == TUN_RD_SUSPENDED || r->state == TUN_RD_STOPPING)
        return;

    for (unsigned step = 0; step < TUN_READER_DRAIN_STEPS; step++) {
        int ret;

        if (uv_hrtime() >= r->drain_deadline) {
            ring_drain_failed(r, -ETIMEDOUT);
            break;
        }
        ret = ring_drain_progress(r);

        if (ret == TUN_RD_DRAIN_DONE) {
            if (r->drain_mode == TUN_RD_DRAIN_DEGRADE)
                finish_degrade(r, r->drain_reason);
            break;
        }
        if (ret == TUN_RD_DRAIN_PROGRESSED) {
            uv_timer_stop(&r->retry);
            r->state = TUN_RD_RUNNABLE;
            if (uv_hrtime() >= deadline)
                break;
            continue;
        }
        if (ret < 0 && !is_transient(ret)) {
            ring_drain_failed(r, ret);
        } else {
            /* A newly activated chain head can wait on an empty TUN with
             * no CQE forthcoming.  Always retain a timed retry, even when
             * the ring's readable poll handle is still active. */
            r->state = TUN_RD_WAIT_RESOURCE;
        }
        break;
    }
    update_schedule(r);
}

static void ring_step(tun_reader_t *r)
{
    int ret;

    if (r->drain_mode != TUN_RD_DRAIN_NONE)
        return;

    ring_reap(r);
    if (!r->reap_count && !r->submitted && (r->prep_count || r->free_count)) {
        ret = ring_submit_slots(r);
        if (ret < 0) {
            if (is_transient(ret))
                r->state = TUN_RD_WAIT_RESOURCE;
            else
                degrade(r, ret);
            return;
        }
        ring_reap(r);
    }

    if (r->reap_count) {
        ring_finish_reaped(r);
        if (r->drain_mode != TUN_RD_DRAIN_NONE ||
            r->backend != TUN_READER_BACKEND_IO_URING ||
            r->state != TUN_RD_RUNNABLE)
            return;
    }

    /* Finish a full delivery with a read armed before yielding, including
     * the last pump step.  The slots were released by the callback above. */
    if (!r->submitted && (r->prep_count || r->free_count)) {
        ret = ring_submit_slots(r);
        if (ret < 0) {
            if (is_transient(ret))
                r->state = TUN_RD_WAIT_RESOURCE;
            else
                degrade(r, ret);
            return;
        }
    }

    if (io_uring_cq_ready(&r->ring))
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
    discard_prepared(r);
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
#ifdef WGX_HAVE_LIBURING
    if (r->drain_mode != TUN_RD_DRAIN_NONE) {
        r->state = TUN_RD_RUNNABLE;
        update_schedule(r);
        return;
    }
#endif
    if (r->retry_ms < TUN_READER_RETRY_MAX_MS)
        r->retry_ms *= 2;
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
    size_t max_packet;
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
    max_packet = cfg->max_packet ? cfg->max_packet : TUN_READER_DEFAULT_PACKET;
    if (batch_max > TUN_READER_MAX_BATCH ||
        cfg->ring_entries > TUN_READER_MAX_BATCH ||
        max_packet > TUN_READER_MAX_PACKET_CAP)
        return -EINVAL;
    batch_max = round_up_pow2(batch_max);

    slots_bytes = (size_t)batch_max * sizeof(tun_rd_slot_t);
    idx_bytes = (size_t)batch_max * sizeof(unsigned);
    packet_bytes = (size_t)batch_max * sizeof(tun_reader_packet_t);
    bufs_bytes = (size_t)batch_max * max_packet;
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
    r->max_packet = max_packet;
    r->backend = TUN_READER_BACKEND_READ;
    r->state = TUN_RD_RUNNABLE;

    for (unsigned i = 0; i < batch_max; i++) {
        r->slots[i].buf = r->bufs + (size_t)i * max_packet;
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
            uint64_t now = uv_hrtime() / 1000000u;
            int ret, timeout;

            if (now >= deadline) {
                r->pumping = 0;
                return -ETIMEDOUT;
            }
            ret = ring_drain_progress(r);
            if (ret == TUN_RD_DRAIN_DONE)
                break;
            if (ret < 0 && !is_transient(ret)) {
                r->pumping = 0;
                return ret;
            }
            now = uv_hrtime() / 1000000u;
            if (now >= deadline) {
                r->pumping = 0;
                return -ETIMEDOUT;
            }
            if (ret == TUN_RD_DRAIN_PROGRESSED)
                continue;
            timeout = (int)(deadline - now);
            if (timeout > (int)TUN_READER_RETRY_MS)
                timeout = (int)TUN_READER_RETRY_MS;
            ret = poll(&pfd, 1, timeout);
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
