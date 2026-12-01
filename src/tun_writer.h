/* SPDX-License-Identifier: MIT
 *
 * Batched, asynchronous writes to a Linux TUN file descriptor.
 *
 * The writer exists to cut the number of TUN related syscalls in the fast
 * path.  Decrypted packets are queued by the WireGuard receive path and
 * drained in bounded rounds after the loop's I/O phase.  A drained batch is
 * handed to one of two backends:
 *
 *   - write(2), one syscall per packet             (always available)
 *   - io_uring IORING_OP_WRITE, one syscall per batch   (liburing >= 2.0)
 *
 * Only the io_uring backend can batch: a TUN character device consumes exactly
 * one packet per write(2)/writev(2) call (tun_get_user() treats the whole
 * iov_iter as a single skb), so N packets cost N syscalls without io_uring and
 * a single io_uring_enter(2) with it.  Packets are never copied; their buffers
 * are owned by the writer from a successful enqueue until completion.
 *
 * Ownership rules
 *   - tun_writer_enqueue() takes ownership of `packet` only when it returns 0.
 *     The matching done callback then runs exactly once, and always *after*
 *     enqueue() returned, so a caller may keep using `packet` until then.
 *   - The caller's `data` pointer must stay valid and unmodified until the
 *     completion callback runs.
 *
 * All calls must run on the libuv loop that owns the writer.  The writer never
 * blocks that loop: it does not wait for TUN writability and never performs a
 * blocking wait except during tun_writer_destroy(), which is off the hot path.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

struct uv_loop_s;

typedef struct tun_writer tun_writer_t;

/* result is the number of bytes written, or a negative errno.  `packet` is
 * the value passed to tun_writer_enqueue(). */
typedef void (*tun_writer_done_cb)(void *ctx, void *packet, int result);

/* Reporting hook for backend degradation, called at most once per writer when
 * io_uring is abandoned at runtime.  The writer keeps working through write(). */
typedef void (*tun_writer_notice_cb)(void *ctx, int reason);

/* Enable/disable writable interest on the caller's existing TUN poll handle.
 * Return 0 or a negative error.  Only change poll interest in this hook; do
 * not call writer APIs or run the loop here.  Call tun_writer_on_writable()
 * later from the poll callback.  Without this optional hook,
 * device backpressure is retried with bounded exponential backoff. */
typedef int (*tun_writer_watch_cb)(void *ctx, int enabled);

/* Backend actually in use. */
typedef enum {
    TUN_WRITER_BACKEND_WRITE = 0,     /* one write(2) per packet */
    TUN_WRITER_BACKEND_IO_URING = 1,  /* one io_uring_enter(2) per batch */
} tun_writer_backend_t;

typedef struct tun_writer_stats {
    uint64_t packets;    /* packets accepted by enqueue */
    uint64_t completed;  /* done callbacks run */
    uint64_t failed;     /* done callbacks with a negative result */
    uint64_t batches;    /* batches handed to a backend */
    uint64_t syscalls;   /* write(2) + io_uring_enter(2) calls made */
    uint64_t max_batch;  /* largest batch handed to a backend */
} tun_writer_stats_t;

typedef struct tun_writer_config {
    struct uv_loop_s    *loop;
    int                  fd;              /* TUN fd, must be O_NONBLOCK */
    tun_writer_done_cb   done;            /* required */
    tun_writer_notice_cb notice;          /* optional */
    void                *ctx;             /* passed to both callbacks */
    unsigned             queue_len;       /* 0 -> 256; max outstanding packets */
    unsigned             batch_max;       /* 0 -> 64 */
    unsigned             max_packet;      /* 0 -> 1500; max packet bytes */
    unsigned             ring_entries;    /* 0 -> batch_max (rounded up) */
    int                  use_io_uring;    /* 0 -> force the write() backend */
    unsigned             drain_timeout_ms;/* 0 -> 5000; destroy() drain budget */
    tun_writer_watch_cb  watch_writable;  /* optional, uses ctx */
} tun_writer_config_t;

/* Create a writer.
 *
 * Returns 0 and stores the writer in *out on success, a negative errno on
 * failure (*out is then NULL).  A missing liburing, a kernel without io_uring
 * and an unsupported opcode are not errors: the writer falls back to the
 * write() backend and reports it through tun_writer_backend(). */
int tun_writer_create(tun_writer_t **out, const tun_writer_config_t *cfg);

/* Backend in use, or TUN_WRITER_BACKEND_WRITE for a destroyed writer. */
tun_writer_backend_t tun_writer_backend(const tun_writer_t *writer);

/* Queue a packet of `len` bytes and schedule processing.  This call never
 * writes packets or delivers completion callbacks.
 *
 * Returns 0 when the packet was accepted, in which case the done callback is
 * guaranteed to run exactly once (possibly during a later tun_writer_flush()
 * or while the loop runs).  Returns a negative errno otherwise, and the caller
 * keeps ownership of `packet` in every error case:
 *   -EINVAL     writer, data or len is invalid
 *   -EMSGSIZE   len exceeds the maximum IP packet size
 *   -ESHUTDOWN  the writer is being destroyed
 *   -EIO        the backend is suspended after a failure
 *   -ENOBUFS    the queue is full; retry after the loop drained it */
int tun_writer_enqueue(tun_writer_t *writer, const uint8_t *data, size_t len,
                       void *packet);

/* Run one bounded processing round for queued packets and completions.
 *
 * Normally an embedded uv_check handle drives the writer; an idle handle
 * prevents the loop from sleeping while runnable work remains.  This entry
 * point requests immediate progress without bypassing backpressure waits.
 * Completions may run inside this call.  Calls from a completion callback do
 * not recurse.  Remaining work is scheduled for a later loop iteration.
 * Returns 0, or a negative errno from a failing backend. */
int tun_writer_flush(tun_writer_t *writer);

/* Report a writable event (status == 0) or poll error (negative status) from
 * the handle managed by watch_writable.  Only schedules work; never writes or
 * delivers completions inside the notification. */
void tun_writer_on_writable(tun_writer_t *writer, int status);

/* Number of packets queued or in flight, i.e. not yet completed. */
unsigned tun_writer_pending(const tun_writer_t *writer);

/* Snapshot the counters. */
void tun_writer_get_stats(const tun_writer_t *writer, tun_writer_stats_t *out);

/* Destroy the writer.
 *
 * In-flight io_uring writes are drained with a bounded budget of
 * `drain_timeout_ms`, and packets still queued are written synchronously so
 * shutdown does not drop them.  Only packets that cannot be written (device
 * full) are completed with -ECANCELED.  No kernel request outlives the
 * writer and every completion callback has run when this function returns.
 * The caller may release buffers and close the TUN fd afterwards.  The
 * writer object itself is released from the loop's close callbacks; the
 * pointer must not be used again.
 *
 * Must not be called from a writer callback (-EBUSY, with no side effects).
 * Returns 0 on success and a negative errno if the kernel side drain failed
 * (-ETIMEDOUT when the budget expired).  In that case completions for the
 * still in-flight packets were *not* delivered: their buffers may still be
 * referenced by the kernel, so the caller must let the process exit instead of
 * freeing them. */
int tun_writer_destroy(tun_writer_t *writer);
