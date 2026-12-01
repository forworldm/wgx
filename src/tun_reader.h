/* SPDX-License-Identifier: MIT
 *
 * Batched, asynchronous reads from a Linux TUN file descriptor.
 *
 * The reader exists to cut the number of TUN related syscalls on the outbound
 * (TUN -> WireGuard) fast path.  A TUN character device delivers exactly one
 * IP packet per read(2)/readv(2) call (tun_do_read() dequeues a single skb
 * into the caller's iov_iter), and recvmmsg(2) is unavailable (-ENOTSOCK).
 * Batching therefore uses one of two backends:
 *
 *   - read(2), one syscall per packet              (always available)
 *   - io_uring IORING_OP_READ, one pre-posted HARDLINK chain
 *
 * With the io_uring backend, up to min(batch_max, 64) IORING_OP_READ requests
 * are submitted as one sequential HARDLINK chain.  Only one read executes
 * or waits for readability at a time; short reads do not break the chain.
 * A partially accepted chain must complete before its tail is submitted.
 * Successful reads retain this reader's dequeue order and are delivered as
 * they complete, without waiting for the rest of the chain.  A new chain is
 * posted only after all accepted reads and any prepared tail have finished.
 * At a chain boundary, free slots may post the next chain before delivery;
 * immediately ready packets may share the same delivery wave.
 *
 * Ownership rules
 *   - Packet buffers are owned by the reader.  The `data` pointer passed to
 *     `tun_reader_read_cb` is valid for the duration of that callback.
 *   - A slot buffer being delivered is never re-submitted to the kernel until
 *     the current delivery wave has finished.
 *
 * All calls must run on the libuv loop that owns the reader.  The reader
 * never waits for normal reads and yields after a bounded number of batches
 * per processing round.  Runtime degradation uses short synchronous cancel
 * attempts with a bounded number of attempts per round and a soft time budget.
 * Drain retries use a separate short interval and a five-second deadline;
 * failure suspends processing and retains storage for a later destroy retry.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

struct uv_loop_s;

typedef struct tun_reader tun_reader_t;

typedef struct tun_reader_packet {
    const uint8_t *data;
    size_t         len;
} tun_reader_packet_t;

/* Invoked once for each packet read from the TUN device.  `data` is valid
 * until the callback returns; `len` is the packet size in bytes (> 0). */
typedef void (*tun_reader_read_cb)(void *ctx, const uint8_t *data, size_t len);

/* Invoked once for each non-empty delivery wave.  Packet data is valid until
 * the callback returns.  The io_uring backend delivers successful reads in
 * this reader's dequeue order, without waiting for a full chain. */
typedef void (*tun_reader_batch_read_cb)(void *ctx,
                                         const tun_reader_packet_t *packets,
                                         size_t count);

/* Reporting hook for runtime backend degradation and terminal reader errors.
 * A degradation notification may be followed by a separate terminal error. */
typedef void (*tun_reader_notice_cb)(void *ctx, int reason);

/* Enable/disable readable interest on the caller's existing TUN poll handle.
 * Return 0 or a negative error.  Only change poll interest in this hook; do
 * not call reader APIs or run the loop here.  Call tun_reader_on_readable()
 * later from the poll callback.  Without this optional hook, empty-device
 * waits are retried with bounded exponential backoff. */
typedef int (*tun_reader_watch_cb)(void *ctx, int enabled);

/* Backend actually in use. */
typedef enum {
    TUN_READER_BACKEND_READ = 0,     /* one read(2) per packet */
    TUN_READER_BACKEND_IO_URING = 1, /* one sequential HARDLINK READ chain */
} tun_reader_backend_t;

typedef struct tun_reader_stats {
    uint64_t packets;   /* packets delivered through either read callback */
    uint64_t bytes;     /* total packet bytes delivered */
    uint64_t failed;    /* non-transient errors or unexpected EOF/cancellation */
    uint64_t batches;   /* delivery rounds with at least one packet */
    uint64_t syscalls;  /* read(2) + io_uring_enter(2) calls made */
    uint64_t max_batch; /* largest packet batch delivered in one step */
} tun_reader_stats_t;

typedef struct tun_reader_config {
    struct uv_loop_s    *loop;
    int                  fd;             /* TUN fd, must be O_NONBLOCK */
    tun_reader_read_cb   read;           /* required unless read_batch is set */
    tun_reader_batch_read_cb read_batch; /* optional; preferred over read */
    tun_reader_notice_cb notice;         /* optional */
    void                *ctx;            /* passed to callbacks */
    unsigned             batch_max;      /* 0 -> 64; slot pool / read() batch */
    unsigned             max_packet;     /* 0 -> 1500; per-slot buffer bytes */
    unsigned             ring_entries;   /* 0 -> batch_max (rounded up) */
    int                  use_io_uring;   /* 0 -> force the read() backend */
    tun_reader_watch_cb  watch_readable; /* optional, uses ctx */
} tun_reader_config_t;

/* Create a reader.
 *
 * Returns 0 and stores the reader in *out on success, a negative errno on
 * failure (*out is then NULL).  A missing liburing, a kernel without the
 * required cancellation support, or an unsupported opcode are not errors:
 * the reader falls back to the read() backend and reports it through
 * tun_reader_backend(). */
int tun_reader_create(tun_reader_t **out, const tun_reader_config_t *cfg);

/* Backend in use, or TUN_READER_BACKEND_READ for a destroyed reader. */
tun_reader_backend_t tun_reader_backend(const tun_reader_t *reader);

/* Run one bounded processing round for ready completions or readable data.
 *
 * Normally embedded libuv handles drive the reader.  This entry point requests
 * immediate progress without bypassing empty-device waits.  Calls from a
 * reader callback do not recurse.  Returns 0, or -EIO if a terminal reader
 * error has suspended processing. */
int tun_reader_flush(tun_reader_t *reader);

/* Report a readable event (status == 0) or poll error (negative status) from
 * the handle managed by watch_readable.  Only schedules work; never reads or
 * delivers packets inside the notification. */
void tun_reader_on_readable(tun_reader_t *reader, int status);

/* Number of accepted io_uring reads whose CQEs have not yet been reaped.
 * Includes inactive chain members, not just the single executing read. */
unsigned tun_reader_in_flight(const tun_reader_t *reader);

/* Snapshot the counters. */
void tun_reader_get_stats(const tun_reader_t *reader, tun_reader_stats_t *out);

/* Destroy the reader.
 *
 * Remaining io_uring requests are explicitly cancelled and reaped before
 * their buffers or reader storage are released.  This shutdown-only operation
 * may wait up to five seconds for cancellation to finish.  Prepared reads
 * that were never accepted are discarded after the ring is closed.
 * On failure it returns an error and retains storage
 * so the caller can retry or terminate safely.  Must not be called from a
 * reader callback (-EBUSY, with no side effects). */
int tun_reader_destroy(tun_reader_t *reader);
