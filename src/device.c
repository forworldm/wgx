/* SPDX-License-Identifier: MIT
 * WireGuard device lifecycle and packet processing
 */
#include "device.h"
#include "ip_gso.h"
#include "tun.h"
#include "tun_reader.h"
#include "tun_writer.h"
#include "timers.h"
#include "uapi.h"
#if !defined(WGX_ANDROID) && !defined(WGX_WINDOWS)
#define WGX_WITH_USERSOCKET_MODES 1
#endif
#ifdef WGX_WITH_USERSOCKET_MODES
#include "tcpstack.h"
#include "tcp_worker.h"
#include "socks5.h"
#endif
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <sys/socket.h>
#include <sys/stat.h>

#define WG_UDP_SOCKET_BUFFER_SIZE (4 * 1024 * 1024)

/* Keep outbound TUN reads and UDP sends in 16-packet batches (or 8 GSO
 * slots when VNET offload is active) to limit bursts and retransmits.
 * Inbound TUN writes use batches of 64; the write queue absorbs receive
 * bursts while a batch is in flight. */
#define TUN_READ_BATCH_MAX  16u
#define TUN_READ_GSO_BATCH_MAX 8u
#define WG_UDP_SEND_BATCH_MAX 16u
#define TUN_WRITE_BATCH_MAX 64u
#define TUN_WRITE_QUEUE_LEN 256u
#define WG_UDP_ASYNC_SEND_MAX WG_UDP_SEND_REQ_POOL_SIZE

typedef struct {
    wg_udp_send_req_t *req;
    wg_peer_t         *peer;
    struct sockaddr_storage addr;
    size_t              len;
} udp_send_batch_item_t;

typedef struct {
    unsigned             count;
    udp_send_batch_item_t items[WG_UDP_SEND_BATCH_MAX];
} udp_send_batch_t;

/* ---- Logging ---- */
void wg_log(wg_device_t *dev, int level, const char *fmt, ...) {
    if (!dev || level > dev->log_level) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    localtime_r(&ts.tv_sec, &tm);
    char tbuf[32];
    strftime(tbuf, sizeof(tbuf), "%H:%M:%S", &tm);
    fprintf(stderr, "[%s.%03ld] (%s) ", tbuf, ts.tv_nsec / 1000000, dev->ifname);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* Pick the correct UDP socket based on address family */
static uv_udp_t *udp_for_family(wg_device_t *dev, sa_family_t family) {
    if (family == AF_INET6 && dev->udp6_active)
        return &dev->udp6;
    return &dev->udp4;
}

static void configure_udp_socket_buffers(wg_device_t *dev, uv_udp_t *udp,
                                         const char *label) {
    uv_os_fd_t fd;
    if (uv_fileno((const uv_handle_t *)udp, &fd) < 0)
        return;

    int size = WG_UDP_SOCKET_BUFFER_SIZE;
#ifdef WGX_WINDOWS
    if (setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDBUF,
                   (const char *)&size, sizeof(size)) < 0) {
        wg_dbg(dev, "%s SO_SNDBUF set failed", label);
    }
    if (setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVBUF,
                   (const char *)&size, sizeof(size)) < 0) {
        wg_dbg(dev, "%s SO_RCVBUF set failed", label);
    }
#else
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) < 0) {
        wg_dbg(dev, "%s SO_SNDBUF set failed", label);
    }
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) < 0) {
        wg_dbg(dev, "%s SO_RCVBUF set failed", label);
    }
#endif
}

static wg_tx_buffer_t *tx_buffer_acquire(wg_device_t *dev) {
    pthread_mutex_lock(&dev->tx_buffer_pool_lock);
    wg_tx_buffer_t *buf = dev->tx_buffer_pool;
    if (buf)
        dev->tx_buffer_pool = buf->next;
    pthread_mutex_unlock(&dev->tx_buffer_pool_lock);

    if (buf) {
        buf->next = NULL;
        return buf;
    }

    buf = calloc(1, sizeof(*buf));
    if (!buf)
        return NULL;
    buf->pooled = 0;
    return buf;
}

static void tx_buffer_release(wg_device_t *dev, wg_tx_buffer_t *buf) {
    if (!buf)
        return;
    if (!buf->pooled) {
        free(buf);
        return;
    }

    pthread_mutex_lock(&dev->tx_buffer_pool_lock);
    buf->next = dev->tx_buffer_pool;
    dev->tx_buffer_pool = buf;
    pthread_mutex_unlock(&dev->tx_buffer_pool_lock);
}

static wg_udp_send_req_t *udp_send_req_acquire(wg_device_t *dev) {
    pthread_mutex_lock(&dev->udp_send_req_pool_lock);
    wg_udp_send_req_t *req = dev->udp_send_req_pool;
    if (req)
        dev->udp_send_req_pool = req->next;
    pthread_mutex_unlock(&dev->udp_send_req_pool_lock);

    if (req) {
        req->next = NULL;
        return req;
    }

    req = calloc(1, sizeof(*req));
    if (!req)
        return NULL;
    req->pooled = 0;
    return req;
}

static void udp_send_req_release(wg_device_t *dev, wg_udp_send_req_t *req) {
    if (!req)
        return;
    req->buf.base = NULL;
    req->buf.len = 0;
    if (!req->pooled) {
        free(req);
        return;
    }

    pthread_mutex_lock(&dev->udp_send_req_pool_lock);
    req->next = dev->udp_send_req_pool;
    dev->udp_send_req_pool = req;
    pthread_mutex_unlock(&dev->udp_send_req_pool_lock);
}

static int udp_send_queue_reserve(wg_device_t *dev) {
    int reserved = 0;

    pthread_mutex_lock(&dev->udp_send_req_pool_lock);
    if (dev->udp_send_req_queued < WG_UDP_ASYNC_SEND_MAX) {
        dev->udp_send_req_queued++;
        reserved = 1;
    }
    pthread_mutex_unlock(&dev->udp_send_req_pool_lock);
    return reserved ? 0 : UV_ENOBUFS;
}

static void udp_send_queue_release(wg_device_t *dev) {
    pthread_mutex_lock(&dev->udp_send_req_pool_lock);
    if (dev->udp_send_req_queued)
        dev->udp_send_req_queued--;
    pthread_mutex_unlock(&dev->udp_send_req_pool_lock);
}

static void udp_send_done(uv_udp_send_t *req, int status) {
    wg_udp_send_req_t *sreq =
        (wg_udp_send_req_t *)((char *)req - offsetof(wg_udp_send_req_t, req));
    (void)status;
    wg_device_t *dev = req->handle->data;
    udp_send_queue_release(dev);
    udp_send_req_release(dev, sreq);
}

static int udp_send_queue_owned(wg_device_t *dev,
                                const struct sockaddr *addr,
                                sa_family_t family,
                                wg_udp_send_req_t *sreq, size_t len) {
    int ret = udp_send_queue_reserve(dev);
    if (ret < 0) {
        udp_send_req_release(dev, sreq);
        return ret;
    }

    sreq->buf.base = (char *)sreq->data;
    sreq->buf.len = len;
    ret = uv_udp_send(&sreq->req, udp_for_family(dev, family),
                      &sreq->buf, 1, addr, udp_send_done);
    if (ret < 0) {
        udp_send_queue_release(dev);
        udp_send_req_release(dev, sreq);
    }
    return ret;
}

static wg_rx_buffer_t *rx_buffer_from_data(char *base) {
    return (wg_rx_buffer_t *)(base - offsetof(wg_rx_buffer_t, data));
}

static wg_rx_buffer_t *rx_buffer_acquire(wg_device_t *dev) {
    pthread_mutex_lock(&dev->rx_buffer_pool_lock);
    wg_rx_buffer_t *buf = dev->rx_buffer_pool;
    if (buf)
        dev->rx_buffer_pool = buf->next;
    pthread_mutex_unlock(&dev->rx_buffer_pool_lock);

    if (buf) {
        buf->next = NULL;
        return buf;
    }

    buf = calloc(1, sizeof(*buf));
    if (!buf)
        return NULL;
    buf->pooled = 0;
    return buf;
}

static void rx_buffer_release(wg_device_t *dev, wg_rx_buffer_t *buf) {
    if (!buf)
        return;
    if (!buf->pooled) {
        free(buf);
        return;
    }

    pthread_mutex_lock(&dev->rx_buffer_pool_lock);
    buf->next = dev->rx_buffer_pool;
    dev->rx_buffer_pool = buf;
    pthread_mutex_unlock(&dev->rx_buffer_pool_lock);
}

/* Completion of one queued TUN write: the receive buffer can go back to the
 * pool now.  Runs on the device loop, possibly from inside tx_to_tun(). */
static void tun_write_done(void *ctx, void *packet, int result) {
    wg_device_t *dev = ctx;

    if (result == -ECANCELED)
        dev->tun_write_cancelled++;
    else if (result < 0) {
        dev->tun_write_errors++;
        wg_dbg(dev, "TUN write error: %s", strerror(-result));
    }
    rx_buffer_release(dev, packet);
}

/* Report reader degradation or a terminal read failure. */
static void tun_read_notice(void *ctx, int reason) {
    wg_device_t *dev = ctx;
    wg_err(dev, "TUN reader error: %s", strerror(-reason));
}

/* The writer dropped io_uring at runtime; it keeps working through write(2). */
static void tun_write_notice(void *ctx, int reason) {
    wg_device_t *dev = ctx;
    wg_err(dev, "TUN io_uring disabled (%s), using write()", strerror(-reason));
}

static void on_tun_readable(uv_poll_t *handle, int status, int events);

static int update_tun_poll(wg_device_t *dev, int flag, int enabled) {
    int events = enabled ? (dev->tun_poll_events | flag)
                         : (dev->tun_poll_events & ~flag);
    int ret;

    if (events == dev->tun_poll_events)
        return 0;
    if (events == 0)
        ret = uv_poll_stop(&dev->tun_poll);
    else
        ret = uv_poll_start(&dev->tun_poll, events, on_tun_readable);
    if (ret == 0)
        dev->tun_poll_events = events;
    return ret;
}

/* Share the existing TUN poll handle between reader and writer fallback paths. */
static int tun_read_watch(void *ctx, int enabled) {
    return update_tun_poll(ctx, UV_READABLE, enabled);
}

static int tun_write_watch(void *ctx, int enabled) {
    return update_tun_poll(ctx, UV_WRITABLE, enabled);
}

/* Hand one decrypted packet to the TUN device.
 *
 * When the writer accepts the packet it owns `buf` until the done callback
 * releases it, so the caller must not touch it afterwards.  On rejection,
 * `buf` stays with the caller.  Never bypass older queued or in-flight writes.
 * Returns 1 when ownership moved to the writer, -1 when it was dropped. */
static int tx_to_tun(wg_device_t *dev, wg_rx_buffer_t *buf, size_t len) {
    const uint8_t *data = buf->data;
    size_t write_len = len;

    if (dev->tun_vnet_hdr_sz > 0) {
        memset(buf->data, 0, dev->tun_vnet_hdr_sz);
        write_len += dev->tun_vnet_hdr_sz;
    }

    int ret = tun_writer_enqueue(dev->tun_writer, data, write_len, buf);

    if (ret == -ENOBUFS) {
        /* Queue full: drain it, then retry so the packet keeps its place in
         * the packet order. */
        dev->tun_write_pressure++;
        tun_writer_flush(dev->tun_writer);
        ret = tun_writer_enqueue(dev->tun_writer, data, write_len, buf);
    }
    if (ret == 0)
        return 1;
    if (ret == -EIO)
        dev->tun_write_errors++;
    dev->tun_write_dropped++;
    wg_dbg(dev, "Dropped TUN packet: %s", strerror(-ret));
    return -1;
}

/* Consumes sreq on every path; queued sends release it in udp_send_done. */
static int udp_send_owned(wg_device_t *dev, const struct sockaddr *addr,
                          sa_family_t family, wg_udp_send_req_t *sreq, size_t len) {
    uv_buf_t uvbuf = uv_buf_init((char *)sreq->data, (unsigned int)len);
    int ret = uv_udp_try_send(udp_for_family(dev, family), &uvbuf, 1, addr);
    if (ret == UV_EAGAIN)
        return udp_send_queue_owned(dev, addr, family, sreq, len);

    udp_send_req_release(dev, sreq);
    return ret >= 0 ? 0 : ret;
}

static int udp_send_copy(wg_device_t *dev, const struct sockaddr *addr,
                         sa_family_t family, const uint8_t *data, size_t len) {
    uv_buf_t uvbuf = uv_buf_init((char *)data, (unsigned int)len);
    int ret = uv_udp_try_send(udp_for_family(dev, family), &uvbuf, 1, addr);
    if (ret >= 0)
        return 0;
    if (ret != UV_EAGAIN)
        return ret;

    if (len > WG_TX_BUFFER_SIZE)
        return UV_EMSGSIZE;

    wg_udp_send_req_t *sreq = udp_send_req_acquire(dev);
    if (!sreq)
        return UV_ENOMEM;

    memcpy(sreq->data, data, len);
    ret = udp_send_queue_owned(dev, addr, family, sreq, len);
    return ret;
}

static void udp_send_batch_add(udp_send_batch_t *batch, wg_peer_t *peer,
                               wg_udp_send_req_t *req,
                               const struct sockaddr_storage *addr,
                               size_t len) {
    udp_send_batch_item_t *item = &batch->items[batch->count++];

    item->req = req;
    item->peer = peer;
    item->addr = *addr;
    item->len = len;
}

static void udp_send_batch_flush_family(wg_device_t *dev,
                                        udp_send_batch_t *batch,
                                        sa_family_t family) {
    udp_send_batch_item_t *entries[WG_UDP_SEND_BATCH_MAX];
    uv_buf_t buffers[WG_UDP_SEND_BATCH_MAX];
    uv_buf_t *bufs[WG_UDP_SEND_BATCH_MAX];
    unsigned int nbufs[WG_UDP_SEND_BATCH_MAX];
    struct sockaddr *addrs[WG_UDP_SEND_BATCH_MAX];
    unsigned count = 0;
    unsigned sent = 0;

    for (unsigned i = 0; i < batch->count; i++) {
        udp_send_batch_item_t *item = &batch->items[i];

        if (!item->req || item->addr.ss_family != family)
            continue;
        entries[count] = item;
        buffers[count] = uv_buf_init((char *)item->req->data,
                                     (unsigned int)item->len);
        bufs[count] = &buffers[count];
        nbufs[count] = 1;
        addrs[count] = (struct sockaddr *)&item->addr;
        count++;
    }
    if (!count)
        return;

#if defined(UV_VERSION_HEX) && UV_VERSION_HEX >= 0x013200
    while (sent < count) {
        unsigned remaining = count - sent;
        int ret = uv_udp_try_send2(udp_for_family(dev, family), remaining,
                                   bufs + sent, nbufs + sent,
                                   addrs + sent, 0);
        if (ret < 0) {
            if (ret != UV_EAGAIN)
                wg_dbg(dev, "UDP batch send error: %s", uv_strerror(ret));
            break;
        }
        if (ret == 0)
            break;
        if ((unsigned)ret > remaining)
            ret = (int)remaining;
        sent += (unsigned)ret;
    }
#endif

    for (unsigned i = 0; i < count; i++) {
        udp_send_batch_item_t *item = entries[i];
        int ret;

        if (i < sent) {
            ret = 0;
            udp_send_req_release(dev, item->req);
        } else {
            ret = udp_send_owned(dev, (const struct sockaddr *)&item->addr,
                                 family, item->req, item->len);
        }
        item->req = NULL;
        if (ret < 0) {
            wg_dbg(dev, "UDP send error: %s", uv_strerror(ret));
        } else {
            atomic_fetch_add(&item->peer->tx_bytes, item->len);
        }
    }
}

static void udp_send_batch_flush(wg_device_t *dev, udp_send_batch_t *batch) {
    udp_send_batch_flush_family(dev, batch, AF_INET);
    udp_send_batch_flush_family(dev, batch, AF_INET6);
    for (unsigned i = 0; i < batch->count; i++) {
        udp_send_batch_item_t *item = &batch->items[i];
        if (!item->req)
            continue;

        int ret = udp_send_owned(dev, (const struct sockaddr *)&item->addr,
                                 item->addr.ss_family, item->req, item->len);
        item->req = NULL;
        if (ret < 0)
            wg_dbg(dev, "UDP send error: %s", uv_strerror(ret));
        else
            atomic_fetch_add(&item->peer->tx_bytes, item->len);
    }
    batch->count = 0;
}

/* ---- Peer management ---- */
wg_peer_t *device_add_peer(wg_device_t *dev, const uint8_t pk[WG_KEY_LEN]) {
    /* Check duplicate */
    if (device_find_peer(dev, pk)) return NULL;

    wg_peer_t *peer = calloc(1, sizeof(*peer));
    if (!peer) return NULL;

    memcpy(peer->public_key, pk, WG_KEY_LEN);
    peer->device = dev;

    pthread_mutex_init(&peer->handshake.mutex, NULL);
    pthread_mutex_init(&peer->keypairs_lock, NULL);
    pthread_mutex_init(&peer->endpoint_lock, NULL);
    pthread_mutex_init(&peer->staged_lock, NULL);

    uint8_t zero_psk[WG_PSK_LEN] = {0};
    noise_handshake_init(&peer->handshake, pk, zero_psk);
    cookie_gen_init(&peer->cookie, pk);
    allowedips_init(&peer->allowedips);

    atomic_init(&peer->tx_bytes, 0);
    atomic_init(&peer->rx_bytes, 0);
    atomic_init(&peer->last_handshake_ns, 0);
    atomic_init(&peer->persistent_keepalive_ms, 0);
    atomic_init(&peer->handshake_attempts, 0);
    atomic_init(&peer->need_another_keepalive, 0);
    atomic_init(&peer->sent_last_minute_handshake, 0);

    /* Precompute static-static DH */
    noise_precompute_static_static(dev, peer);

    /* Initialize timers */
    timers_init(dev, peer);

    pthread_rwlock_wrlock(&dev->peers_lock);
    peer->next  = dev->peers;
    dev->peers  = peer;
    dev->peer_count++;
    pthread_rwlock_unlock(&dev->peers_lock);

    return peer;
}

wg_peer_t *device_find_peer(wg_device_t *dev, const uint8_t pk[WG_KEY_LEN]) {
    pthread_rwlock_rdlock(&dev->peers_lock);
    wg_peer_t *p = dev->peers;
    while (p) {
        if (wg_ct_equal(p->public_key, pk, WG_KEY_LEN)) break;
        p = p->next;
    }
    pthread_rwlock_unlock(&dev->peers_lock);
    return p;
}

/* Called when all 5 timer handles for a peer have been closed by libuv */
static void peer_close_cb(uv_handle_t *h) {
    wg_peer_t *peer = (wg_peer_t *)h->data;
    if (--peer->timer_close_count == 0) {
        pthread_mutex_destroy(&peer->handshake.mutex);
        pthread_mutex_destroy(&peer->keypairs_lock);
        pthread_mutex_destroy(&peer->endpoint_lock);
        pthread_mutex_destroy(&peer->staged_lock);
        pthread_mutex_destroy(&peer->cookie.mutex);
        free(peer);
    }
}

/* Shared peer teardown: free device-level resources, then async-close timer handles */
static void peer_teardown(wg_device_t *dev, wg_peer_t *peer) {
    timers_stop(peer);
    allowedips_remove_peer(&dev->allowedips, peer);

    pthread_mutex_lock(&peer->keypairs_lock);
    if (peer->current_keypair) { keypair_free(dev, peer->current_keypair); peer->current_keypair = NULL; }
    if (peer->next_keypair)    { keypair_free(dev, peer->next_keypair);    peer->next_keypair = NULL; }
    if (peer->prev_keypair)    { keypair_free(dev, peer->prev_keypair);    peer->prev_keypair = NULL; }
    pthread_mutex_unlock(&peer->keypairs_lock);

    pthread_mutex_lock(&peer->handshake.mutex);
    index_table_delete(&dev->index_table, peer->handshake.local_index);
    pthread_mutex_unlock(&peer->handshake.mutex);

    allowedips_free(&peer->allowedips);

    /* Close timer handles; peer_close_cb frees the peer when all 5 are done */
    timers_close(peer, peer_close_cb);
}

void device_remove_peer(wg_device_t *dev, wg_peer_t *peer) {
    pthread_rwlock_wrlock(&dev->peers_lock);
    wg_peer_t **pp = &dev->peers;
    while (*pp && *pp != peer) pp = &(*pp)->next;
    if (*pp) { *pp = peer->next; dev->peer_count--; }
    pthread_rwlock_unlock(&dev->peers_lock);

    peer_teardown(dev, peer);
    /* peer freed asynchronously in peer_close_cb */
}

void device_remove_all_peers(wg_device_t *dev) {
    pthread_rwlock_wrlock(&dev->peers_lock);
    wg_peer_t *p = dev->peers;
    dev->peers = NULL;
    dev->peer_count = 0;
    pthread_rwlock_unlock(&dev->peers_lock);
    while (p) {
        wg_peer_t *next = p->next;
        peer_teardown(dev, p);
        /* peer freed asynchronously in peer_close_cb */
        p = next;
    }
}

void keypair_free(wg_device_t *dev, wg_keypair_t *kp) {
    if (!kp) return;
    index_table_delete(&dev->index_table, kp->local_index);
    wg_memzero(kp->send_key, WG_KEY_LEN);
    wg_memzero(kp->recv_key, WG_KEY_LEN);
    free(kp);
}

wg_keypair_t *peer_get_current_keypair(wg_peer_t *peer) {
    pthread_mutex_lock(&peer->keypairs_lock);
    wg_keypair_t *kp = peer->current_keypair;
    pthread_mutex_unlock(&peer->keypairs_lock);
    return kp;
}

size_t device_pad_packet(size_t pktlen) {
    if (pktlen == 0) return 0;
    size_t padded = ((pktlen + PADDING_MULTIPLE - 1) / PADDING_MULTIPLE) * PADDING_MULTIPLE;
    if (padded > WG_DEFAULT_MTU) padded = WG_DEFAULT_MTU;
    return padded;
}

static void peer_stage_packet(wg_peer_t *peer, const uint8_t *pkt, size_t pktlen) {
    if (!pkt || pktlen == 0 || pktlen > WG_DEFAULT_MTU)
        return;

    pthread_mutex_lock(&peer->staged_lock);
    if (peer->staged_count < PEER_QUEUE_SIZE) {
        int tail = peer->staged_tail;
        memcpy(peer->staged_pkts[tail], pkt, pktlen);
        peer->staged_lens[tail] = pktlen;
        peer->staged_tail = (tail + 1) % PEER_QUEUE_SIZE;
        peer->staged_count++;
    }
    pthread_mutex_unlock(&peer->staged_lock);
}

/* ---- Packet encryption & send ---- */
static int device_encrypt_and_batch(wg_device_t *dev, wg_peer_t *peer,
                                    wg_keypair_t *kp, uint64_t nonce,
                                    const struct sockaddr_storage *ep,
                                    wg_udp_send_req_t *sreq, size_t pktlen,
                                    udp_send_batch_t *batch) {
    size_t padded = device_pad_packet(pktlen);
    size_t total  = MSG_TRANSPORT_HDR_SIZE + padded + WG_AEAD_TAG_LEN;
    uint8_t *buf  = sreq->data;

    msg_transport_hdr_t *hdr = (msg_transport_hdr_t *)buf;
    hdr->type     = wg_make_message_type(MSG_TRANSPORT, dev->client_id);
    hdr->receiver = wg_cpu_to_le32(kp->remote_index);
    hdr->counter  = wg_cpu_to_le64(nonce);

    uint8_t *plaintext = buf + MSG_TRANSPORT_HDR_SIZE;
    if (padded > pktlen)
        memset(plaintext + pktlen, 0, padded - pktlen);

    uint8_t nonce_bytes[WG_NONCE_LEN] = {0};
    uint64_t nonce_le = wg_cpu_to_le64(nonce);
    memcpy(nonce_bytes + 4, &nonce_le, 8);

    if (wg_chacha20poly1305_encrypt(plaintext, kp->send_key, nonce_bytes,
                                    plaintext, padded,
                                    NULL, 0) < 0) {
        udp_send_req_release(dev, sreq);
        return -1;
    }

    if (batch) {
        if (batch->count == WG_UDP_SEND_BATCH_MAX)
            udp_send_batch_flush(dev, batch);
        udp_send_batch_add(batch, peer, sreq, ep, total);
    } else {
        int sent = udp_send_owned(dev, (const struct sockaddr *)ep,
                                  ep->ss_family, sreq, total);
        if (sent < 0)
            wg_dbg(dev, "UDP send error: %s", uv_strerror(sent));
        else
            atomic_fetch_add(&peer->tx_bytes, total);
    }
    return 0;
}

static int device_send_to_peer_batch(wg_device_t *dev, wg_peer_t *peer,
                                     const uint8_t *pkt, size_t pktlen,
                                     udp_send_batch_t *batch) {
    if (pktlen > WG_DEFAULT_MTU) {
        wg_dbg(dev, "Dropping oversized outbound packet: %zu > MTU %u",
               pktlen, WG_DEFAULT_MTU);
        return -1;
    }

    pthread_mutex_lock(&peer->keypairs_lock);
    wg_keypair_t *kp = peer->current_keypair;
    if (!kp) {
        /* Try next_keypair (already negotiated by responder) */
        kp = peer->next_keypair;
    }
    pthread_mutex_unlock(&peer->keypairs_lock);

    if (!kp) {
        peer_stage_packet(peer, pkt, pktlen);
        device_initiate_handshake(dev, peer);
        return 0;
    }

    /* Check keypair validity */
    uint64_t now_ms = uv_now(dev->loop);
    if ((now_ms - kp->created_at_ms) >= REJECT_AFTER_TIME_MS) {
        peer_stage_packet(peer, pkt, pktlen);
        timers_handshake_begin(dev, peer);
        return 0;
    }

    /* Get and increment nonce */
    uint64_t nonce = atomic_fetch_add(&kp->send_nonce, 1);
    if (nonce >= REJECT_AFTER_MESSAGES) {
        peer_stage_packet(peer, pkt, pktlen);
        timers_handshake_begin(dev, peer);
        return 0;
    }
    if (nonce >= REKEY_AFTER_MESSAGES)
        timers_handshake_begin(dev, peer);

    /* Get peer endpoint */
    pthread_mutex_lock(&peer->endpoint_lock);
    struct sockaddr_storage ep;
    socklen_t ep_len = peer->endpoint_len;
    if (ep_len > 0 && ep_len <= sizeof(ep))
        memcpy(&ep, &peer->endpoint, ep_len);
    else
        ep_len = 0;
    pthread_mutex_unlock(&peer->endpoint_lock);

    if (ep_len == 0)
        return -1;

    wg_udp_send_req_t *sreq = udp_send_req_acquire(dev);
    if (!sreq) return -1;

    if (pktlen > 0)
        memcpy(sreq->data + MSG_TRANSPORT_HDR_SIZE, pkt, pktlen);

    if (device_encrypt_and_batch(dev, peer, kp, nonce, &ep, sreq, pktlen, batch) < 0)
        return -1;

    /* Trigger timer: sent data → start keepalive timer */
    timers_data_sent(dev, peer);
    if (nonce >= REKEY_AFTER_MESSAGES)
        timers_handshake_begin(dev, peer);

    return 0;
}

int device_send_to_peer(wg_device_t *dev, wg_peer_t *peer,
                        const uint8_t *pkt, size_t pktlen) {
    return device_send_to_peer_batch(dev, peer, pkt, pktlen, NULL);
}

int device_send_keepalive(wg_device_t *dev, wg_peer_t *peer) {
    /* Send empty transport message (keepalive = zero-length plaintext) */
    return device_send_to_peer(dev, peer, NULL, 0);
}

int device_send_ip_packet(wg_device_t *dev, const uint8_t *pkt, size_t len) {
#ifdef WGX_WITH_USERSOCKET_MODES
    if (dev->socks5_mode && dev->tcp_worker)
        return tcp_worker_enqueue_outbound(dev->tcp_worker, pkt, len);
#endif
    if (len < 20)
        return -1;

    int version = pkt[0] >> 4;
    wg_peer_t *peer = NULL;
    if (version == 4) {
        struct in_addr dst;
        memcpy(&dst, pkt + 16, 4);
        peer = allowedips_lookup_v4(&dev->allowedips, &dst);
        if (!peer) {
            wg_dbg(dev, "device_send_ip_packet: no peer for dst %s",
                   inet_ntoa(dst));
            return -1;
        }
    } else if (version == 6) {
        if (len < 40)
            return -1;
        struct in6_addr dst;
        char dst_str[INET6_ADDRSTRLEN];
        memcpy(&dst, pkt + 24, sizeof(dst));
        peer = allowedips_lookup_v6(&dev->allowedips, &dst);
        if (!peer) {
            inet_ntop(AF_INET6, &dst, dst_str, sizeof(dst_str));
            wg_dbg(dev, "device_send_ip_packet: no peer for dst %s", dst_str);
            return -1;
        }
    } else {
        return -1;
    }
    if (!peer) {
        return -1;
    }
    return device_send_to_peer(dev, peer, pkt, len);
}

static int device_initiate_handshake_inner(wg_device_t *dev, wg_peer_t *peer,
                                           int force) {
    uint64_t now_ms = uv_now(dev->loop);

    pthread_mutex_lock(&peer->handshake.mutex);
    if (!force &&
        (now_ms - peer->handshake.last_sent_handshake_ms) < REKEY_TIMEOUT_MS) {
        pthread_mutex_unlock(&peer->handshake.mutex);
        return 0;  /* already in progress */
    }
    peer->handshake.last_sent_handshake_ms = now_ms;
    pthread_mutex_unlock(&peer->handshake.mutex);

    msg_initiation_t msg;
    if (noise_create_initiation(dev, peer, &msg) < 0) {
        wg_err(dev, "Failed to create handshake initiation");
        return -1;
    }

    /* Send to peer's endpoint */
    pthread_mutex_lock(&peer->endpoint_lock);
    if (peer->endpoint_len == 0) {
        pthread_mutex_unlock(&peer->endpoint_lock);
        wg_dbg(dev, "No endpoint for peer, cannot send handshake");
        return -1;
    }
    struct sockaddr_storage ep;
    socklen_t ep_len = peer->endpoint_len;
    memcpy(&ep, &peer->endpoint, ep_len);
    pthread_mutex_unlock(&peer->endpoint_lock);

    int ret = udp_send_copy(dev, (const struct sockaddr *)&ep, ep.ss_family,
                            (const uint8_t *)&msg, MSG_INITIATION_SIZE);
    if (ret < 0)
        wg_err(dev, "Handshake send error: %s", uv_strerror(ret));
    else
        wg_dbg(dev, "Sent handshake initiation (our_idx=0x%08x)",
               wg_le32_to_cpu(msg.sender));

    /* Start retransmit timer */
    timers_handshake_initiated(dev, peer);
    return ret < 0 ? -1 : 0;
}

int device_initiate_handshake(wg_device_t *dev, wg_peer_t *peer) {
    return device_initiate_handshake_inner(dev, peer, 0);
}

int device_initiate_handshake_force(wg_device_t *dev, wg_peer_t *peer) {
    return device_initiate_handshake_inner(dev, peer, 1);
}

/* ---- Inbound UDP packet dispatch ---- */
static void handle_initiation(wg_device_t *dev,
                               const struct sockaddr_storage *src,
                               uint8_t *buf, size_t len) {
    if (len != MSG_INITIATION_SIZE) return;
    msg_initiation_t *msg = (msg_initiation_t *)buf;

    /* Validate MACs */
    uint64_t now_ms = uv_now(dev->loop);
    int under_load = (now_ms < atomic_load(&dev->under_load_until_ms));
    int mac_ret = cookie_validate_macs(&dev->cookie_checker, src, buf, len,
                                        offsetof(msg_initiation_t, mac1),
                                        offsetof(msg_initiation_t, mac2),
                                        now_ms, under_load);
    if (mac_ret < 0) { wg_dbg(dev, "Invalid MAC on initiation"); return; }
    if (mac_ret == 1) {
        /* Send cookie reply */
        msg_cookie_reply_t reply;
        cookie_create_reply(&dev->cookie_checker, src,
                             msg->mac1, wg_le32_to_cpu(msg->sender), &reply, now_ms);
        udp_send_copy(dev, (const struct sockaddr *)src, src->ss_family,
                      (const uint8_t *)&reply, MSG_COOKIE_REPLY_SIZE);
        return;
    }

    wg_peer_t *peer = noise_consume_initiation(dev, msg);
    if (!peer) { wg_dbg(dev, "Failed to consume initiation"); return; }

    /* Update peer endpoint */
    pthread_mutex_lock(&peer->endpoint_lock);
    memcpy(&peer->endpoint, src, sizeof(*src));
    peer->endpoint_len = (src->ss_family == AF_INET) ?
                          sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    pthread_mutex_unlock(&peer->endpoint_lock);

    /* Send response */
    msg_response_t resp;
    if (noise_create_response(dev, peer, &resp) < 0) {
        wg_err(dev, "Failed to create response");
        return;
    }

    udp_send_copy(dev, (const struct sockaddr *)src, src->ss_family,
                  (const uint8_t *)&resp, MSG_RESPONSE_SIZE);
    wg_dbg(dev, "Sent handshake response");

    /* Derive session keys (responder side) */
    if (noise_begin_session(dev, peer) < 0) {
        wg_err(dev, "begin_session failed");
        return;
    }

    timers_handshake_complete(dev, peer);
    /* Send any queued packets */
    pthread_mutex_lock(&peer->staged_lock);
    while (peer->staged_count > 0) {
        int head = peer->staged_head;
        uint8_t *pkt = peer->staged_pkts[head];
        size_t   pktlen = peer->staged_lens[head];
        peer->staged_head = (head + 1) % PEER_QUEUE_SIZE;
        peer->staged_count--;
        pthread_mutex_unlock(&peer->staged_lock);
        device_send_to_peer(dev, peer, pkt, pktlen);
        pthread_mutex_lock(&peer->staged_lock);
    }
    pthread_mutex_unlock(&peer->staged_lock);
}

static void handle_response(wg_device_t *dev,
                              const struct sockaddr_storage *src,
                              uint8_t *buf, size_t len) {
    if (len != MSG_RESPONSE_SIZE) {
        wg_dbg(dev, "Response wrong size: %zu (expected %d)", len, MSG_RESPONSE_SIZE);
        return;
    }
    msg_response_t *msg = (msg_response_t *)buf;

    uint64_t now_ms = uv_now(dev->loop);
    int under_load = (now_ms < atomic_load(&dev->under_load_until_ms));
    int mac_ret = cookie_validate_macs(&dev->cookie_checker, src, buf, len,
                                        offsetof(msg_response_t, mac1),
                                        offsetof(msg_response_t, mac2),
                                        now_ms, under_load);
    if (mac_ret < 0) {
        wg_dbg(dev, "Invalid MAC1 on response (receiver=0x%08x)",
               wg_le32_to_cpu(msg->receiver));
        return;
    }

    wg_peer_t *peer = noise_consume_response(dev, msg);
    if (!peer) {
        wg_dbg(dev, "Failed to consume response (receiver=0x%08x, sender=0x%08x)",
               wg_le32_to_cpu(msg->receiver), wg_le32_to_cpu(msg->sender));
        return;
    }

    /* Update endpoint */
    pthread_mutex_lock(&peer->endpoint_lock);
    memcpy(&peer->endpoint, src, sizeof(*src));
    peer->endpoint_len = (src->ss_family == AF_INET) ?
                          sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    pthread_mutex_unlock(&peer->endpoint_lock);

    if (noise_begin_session(dev, peer) < 0) {
        wg_err(dev, "begin_session failed after response");
        return;
    }
    wg_dbg(dev, "Session established (initiator)");

    timers_handshake_complete(dev, peer);

    /* Flush staged queue, or send a keepalive to confirm the new session. */
    int flushed = 0;
    pthread_mutex_lock(&peer->staged_lock);
    while (peer->staged_count > 0) {
        int head = peer->staged_head;
        uint8_t *pkt = peer->staged_pkts[head];
        size_t   pktlen = peer->staged_lens[head];
        peer->staged_head = (head + 1) % PEER_QUEUE_SIZE;
        peer->staged_count--;
        pthread_mutex_unlock(&peer->staged_lock);
        flushed = 1;
        device_send_to_peer(dev, peer, pkt, pktlen);
        pthread_mutex_lock(&peer->staged_lock);
    }
    pthread_mutex_unlock(&peer->staged_lock);
    if (!flushed)
        device_send_keepalive(dev, peer);
}

static void handle_cookie_reply(wg_device_t *dev,
                                 const struct sockaddr_storage *src,
                                 uint8_t *buf, size_t len) {
    (void)src;
    if (len != MSG_COOKIE_REPLY_SIZE) return;
    msg_cookie_reply_t *msg = (msg_cookie_reply_t *)buf;

    /* Find peer by receiver index */
    uint32_t receiver = wg_le32_to_cpu(msg->receiver);
    index_entry_t *entry = index_table_lookup(&dev->index_table, receiver);
    if (!entry) return;
    wg_peer_t *peer = entry->peer;
    if (!peer) return;

    uint64_t now_ms = uv_now(dev->loop);
    cookie_consume_reply(&peer->cookie, msg, now_ms);
}

static int transport_plaintext_len(const uint8_t *plaintext, size_t padded_len,
                                   size_t *inner_len) {
    if (padded_len == 0) {
        *inner_len = 0;
        return 0;
    }

    uint8_t version = (plaintext[0] >> 4) & 0xf;
    if (version == 4) {
        if (padded_len < sizeof(struct iphdr))
            return -1;
        size_t ihl = (size_t)(plaintext[0] & 0x0f) * 4;
        uint16_t total_len;
        memcpy(&total_len, plaintext + 2, sizeof(total_len));
        total_len = ntohs(total_len);
        if (ihl < sizeof(struct iphdr) || total_len < ihl || total_len > padded_len)
            return -1;
        *inner_len = total_len;
        return 0;
    }

    if (version == 6) {
        if (padded_len < sizeof(struct ip6_hdr))
            return -1;
        uint16_t payload_len;
        memcpy(&payload_len, plaintext + 4, sizeof(payload_len));
        size_t total_len = sizeof(struct ip6_hdr) + ntohs(payload_len);
        if (total_len > padded_len)
            return -1;
        *inner_len = total_len;
        return 0;
    }

    return -1;
}

static void handle_transport(wg_device_t *dev,
                               const struct sockaddr_storage *src,
                               uint8_t *buf, size_t len) {
    if (len < MSG_TRANSPORT_SIZE) return;
    if (len - MSG_TRANSPORT_SIZE > WG_DEFAULT_MTU) {
        wg_dbg(dev, "Dropping oversized inbound packet: %zu > MTU %u",
               len - MSG_TRANSPORT_SIZE, WG_DEFAULT_MTU);
        return;
    }
    msg_transport_hdr_t *hdr = (msg_transport_hdr_t *)buf;

    uint32_t receiver = wg_le32_to_cpu(hdr->receiver);
    index_entry_t *entry = index_table_lookup(&dev->index_table, receiver);
    if (!entry || entry->type != IDX_KEYPAIR || !entry->keypair) return;

    wg_keypair_t *kp   = entry->keypair;
    wg_peer_t    *peer = entry->peer;

    uint64_t counter  = wg_le64_to_cpu(hdr->counter);
    size_t   datalen  = len - MSG_TRANSPORT_HDR_SIZE;

    /* Check anti-replay before decrypting, but only commit after AEAD succeeds. */
    if (!replay_check(&kp->replay, counter, REJECT_AFTER_MESSAGES))
        return;

    /* Decrypt */
    uint8_t nonce_bytes[WG_NONCE_LEN] = {0};
    uint64_t counter_le = wg_cpu_to_le64(counter);
    memcpy(nonce_bytes + 4, &counter_le, 8);

    size_t ptlen = datalen - WG_AEAD_TAG_LEN;
    wg_rx_buffer_t *ptbuf = rx_buffer_acquire(dev);
    if (!ptbuf) return;
    uint8_t *plaintext = ptbuf->data + dev->tun_vnet_hdr_sz;

    if (wg_chacha20poly1305_decrypt(plaintext, kp->recv_key, nonce_bytes,
                                     buf + MSG_TRANSPORT_HDR_SIZE, datalen,
                                     NULL, 0) < 0) {
        rx_buffer_release(dev, ptbuf);
        wg_dbg(dev, "Decrypt failed");
        return;
    }

    if (!replay_commit(&kp->replay, counter, REJECT_AFTER_MESSAGES)) {
        rx_buffer_release(dev, ptbuf);
        return;
    }

    if (transport_plaintext_len(plaintext, ptlen, &ptlen) < 0) {
        rx_buffer_release(dev, ptbuf);
        wg_dbg(dev, "Dropped packet from peer: incorrect inner packet size");
        return;
    }

    atomic_fetch_add(&peer->rx_bytes, len);
    timers_data_received(dev, peer);

    /* If next_keypair was used, rotate */
    pthread_mutex_lock(&peer->keypairs_lock);
    if (peer->next_keypair == kp) {
        wg_keypair_t *old = peer->prev_keypair;
        peer->prev_keypair   = peer->current_keypair;
        peer->current_keypair = kp;
        peer->next_keypair    = NULL;
        if (old) keypair_free(dev, old);
    }
    pthread_mutex_unlock(&peer->keypairs_lock);

    /* Update source endpoint (roaming) */
    pthread_mutex_lock(&peer->endpoint_lock);
    memcpy(&peer->endpoint, src, sizeof(*src));
    peer->endpoint_len = (src->ss_family == AF_INET) ?
                          sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    pthread_mutex_unlock(&peer->endpoint_lock);

    /* Deliver plaintext if non-empty */
    if (ptlen > 0) {
#ifdef WGX_WITH_USERSOCKET_MODES
        if (dev->socks5_mode && dev->tcp_worker) {
            tcp_worker_enqueue_inbound(dev->tcp_worker, plaintext, ptlen);
        } else if (dev->socks5_mode && dev->tcpstack) {
            /* Legacy single-loop SOCKS5 mode */
            tcpstack_input(dev->tcpstack, plaintext, ptlen);
        } else {
#endif
            /* TUN mode: verify allowed IPs then write to TUN */
            int allowed = 0;
            if (ptlen >= 1) {
                uint8_t version = (plaintext[0] >> 4) & 0xf;
                if (version == 4 && ptlen >= sizeof(struct iphdr)) {
                    struct in_addr dst;
                    memcpy(&dst, plaintext + offsetof(struct iphdr, saddr),
                           sizeof(dst));
                    if (allowedips_lookup_v4(&peer->allowedips, &dst) == peer ||
                        allowedips_lookup_v4(&dev->allowedips, &dst) == peer)
                        allowed = 1;
                } else if (version == 6 && ptlen >= sizeof(struct ip6_hdr)) {
                    struct in6_addr dst;
                    memcpy(&dst, plaintext + offsetof(struct ip6_hdr, ip6_src),
                           sizeof(dst));
                    if (allowedips_lookup_v6(&peer->allowedips, &dst) == peer ||
                        allowedips_lookup_v6(&dev->allowedips, &dst) == peer)
                        allowed = 1;
                }
            }
            if (allowed) {
                if (tx_to_tun(dev, ptbuf, ptlen) > 0)
                    return; /* writer owns ptbuf; completion releases it */
            } else
                wg_dbg(dev, "Dropped packet from peer: not in allowed IPs");
#ifdef WGX_WITH_USERSOCKET_MODES
        }
#endif
    } else {
        /* Keepalive received */
        timers_keepalive_received(dev, peer);
    }

    rx_buffer_release(dev, ptbuf);
}


/* ---- UDP receive callback ---- */
static void on_udp_recv(uv_udp_t *handle,
                         ssize_t nread,
                         const uv_buf_t *buf,
                         const struct sockaddr *addr,
                         unsigned flags) {
    wg_device_t *dev = handle->data;

    if (nread < 0) {
        wg_dbg(dev, "UDP recv error: %s", uv_strerror((int)nread));
        return;
    }
    if (nread == 0 || !addr)
        return;
    if (flags & UV_UDP_PARTIAL) {
        wg_dbg(dev, "Dropping truncated UDP packet");
        return;
    }

    struct sockaddr_storage src;
    memset(&src, 0, sizeof(src));
    char srcstr[INET6_ADDRSTRLEN + 8] = "?";
    if (addr->sa_family == AF_INET) {
        memcpy(&src, addr, sizeof(struct sockaddr_in));
        inet_ntop(AF_INET, &((struct sockaddr_in *)addr)->sin_addr, srcstr, sizeof(srcstr));
    } else {
        memcpy(&src, addr, sizeof(struct sockaddr_in6));
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)addr)->sin6_addr, srcstr, sizeof(srcstr));
    }
    src.ss_family = addr->sa_family;

    uint8_t *data = (uint8_t *)buf->base;
    size_t   len  = (size_t)nread;

    if (len < 4) {
        wg_dbg(dev, "UDP recv: short packet (%zu bytes) from %s", len, srcstr);
        return;
    }
    uint32_t msg_type;
    memcpy(&msg_type, data, 4);
    msg_type = wg_get_message_type(msg_type);
    wg_dbg(dev, "UDP recv: type=%u len=%zu from %s", msg_type, len, srcstr);

    switch (msg_type) {
    case MSG_INITIATION:   handle_initiation(dev, &src, data, len);   break;
    case MSG_RESPONSE:     handle_response(dev, &src, data, len);     break;
    case MSG_COOKIE_REPLY: handle_cookie_reply(dev, &src, data, len); break;
    case MSG_TRANSPORT:    handle_transport(dev, &src, data, len);    break;
    default:
        wg_dbg(dev, "Unknown message type: %u from %s", msg_type, srcstr);
        break;
    }
}

static void on_udp_alloc(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf) {
    (void)suggested_size;
    wg_device_t *dev = handle->data;
    /* Device-owned storage is reused after libuv finishes the receive batch. */
    buf->base = dev->udp_recv_buffer;
    buf->len  = WG_UDP_RECV_BUFFER_SIZE;
}

/* ---- TUN read & poll callbacks ---- */

/* Segment an outbound TCP GSO frame into MTU-sized WireGuard packets, writing
 * each slice directly into a send request buffer on the active keypair path. */
static void device_send_tcp_gso(wg_device_t *dev, wg_peer_t *peer,
                                const uint8_t *ip, size_t iplen,
                                int is_v6, uint16_t gso_size,
                                udp_send_batch_t *batch) {
    ip_tcp_gso_info_t info;

    if (ip_tcp_gso_prepare(ip, iplen, is_v6, gso_size,
                           WG_DEFAULT_MTU, &info) < 0)
        return;

    pthread_mutex_lock(&peer->keypairs_lock);
    wg_keypair_t *kp = peer->current_keypair;
    if (!kp)
        kp = peer->next_keypair;
    pthread_mutex_unlock(&peer->keypairs_lock);

    uint64_t now_ms = uv_now(dev->loop);
    int need_rekey = 0;
    uint64_t base_nonce = 0;
    int fast_path = 0;

    if (kp && (now_ms - kp->created_at_ms) < REJECT_AFTER_TIME_MS) {
        base_nonce = atomic_fetch_add(&kp->send_nonce, info.num_segs);
        if (base_nonce < REJECT_AFTER_MESSAGES &&
            info.num_segs <= REJECT_AFTER_MESSAGES - base_nonce) {
            fast_path = 1;
            if (base_nonce + info.num_segs - 1u >= REKEY_AFTER_MESSAGES)
                need_rekey = 1;
        }
    }

    struct sockaddr_storage ep;
    socklen_t ep_len = 0;
    if (fast_path) {
        pthread_mutex_lock(&peer->endpoint_lock);
        ep_len = peer->endpoint_len;
        if (ep_len > 0 && ep_len <= sizeof(ep))
            memcpy(&ep, &peer->endpoint, ep_len);
        else
            ep_len = 0;
        pthread_mutex_unlock(&peer->endpoint_lock);
        if (ep_len == 0)
            return;
    }

    for (size_t s = 0, off = 0; s < info.num_segs; s++, off += info.mss) {
        size_t seg_len = info.payload_total - off;
        if (seg_len > info.mss)
            seg_len = info.mss;
        size_t pktlen = info.hdr_total + seg_len;

        if (!fast_path) {
            uint8_t seg_buf[WG_DEFAULT_MTU];
            ip_tcp_gso_build_segment(seg_buf, ip, &info, off, seg_len, s);
            device_send_to_peer_batch(dev, peer, seg_buf, pktlen, batch);
            continue;
        }

        wg_udp_send_req_t *sreq = udp_send_req_acquire(dev);
        if (!sreq)
            break;

        ip_tcp_gso_build_segment(sreq->data + MSG_TRANSPORT_HDR_SIZE,
                                 ip, &info, off, seg_len, s);
        device_encrypt_and_batch(dev, peer, kp, base_nonce + s, &ep,
                                 sreq, pktlen, batch);
    }

    if (fast_path) {
        timers_data_sent(dev, peer);
        if (need_rekey)
            timers_handshake_begin(dev, peer);
    }
}

static void tun_read_packets(void *ctx, const tun_reader_packet_t *packets,
                             size_t count) {
    wg_device_t *dev = ctx;
    udp_send_batch_t batch = {0};
    int has_vnet = dev->tun_vnet_hdr_sz > 0;

    for (size_t i = 0; i < count; i++) {
        const uint8_t *buf = packets[i].data;
        size_t pktlen = packets[i].len;
        wg_vnet_hdr_t vhdr = {0};
        wg_peer_t *peer = NULL;

        if (has_vnet) {
            if (pktlen <= dev->tun_vnet_hdr_sz)
                continue;
            memcpy(&vhdr, buf, sizeof(vhdr));
            buf += dev->tun_vnet_hdr_sz;
            pktlen -= dev->tun_vnet_hdr_sz;
        }

        if (pktlen >= 1) {
            uint8_t version = (buf[0] >> 4) & 0xf;
            if (version == 4 && pktlen >= sizeof(struct iphdr)) {
                struct in_addr dst;
                memcpy(&dst, buf + offsetof(struct iphdr, daddr), sizeof(dst));
                peer = allowedips_lookup_v4(&dev->allowedips, &dst);
            } else if (version == 6 && pktlen >= sizeof(struct ip6_hdr)) {
                struct in6_addr dst;
                memcpy(&dst, buf + offsetof(struct ip6_hdr, ip6_dst), sizeof(dst));
                peer = allowedips_lookup_v6(&dev->allowedips, &dst);
            }
        }
        if (!peer)
            continue;

        uint8_t gso_type = vhdr.gso_type & (uint8_t)~WG_VNET_GSO_ECN;
        if (has_vnet && (gso_type == WG_VNET_GSO_TCPV4 ||
                         gso_type == WG_VNET_GSO_TCPV6)) {
            device_send_tcp_gso(dev, peer, buf, pktlen,
                                gso_type == WG_VNET_GSO_TCPV6,
                                vhdr.gso_size, &batch);
            continue;
        }
        if (has_vnet && gso_type != WG_VNET_GSO_NONE)
            continue;

        if (has_vnet && (vhdr.flags & WG_VNET_HDR_F_NEEDS_CSUM)) {
            if (pktlen > WG_DEFAULT_MTU) {
                wg_dbg(dev, "Dropping oversized outbound packet: %zu > MTU %u",
                       pktlen, WG_DEFAULT_MTU);
                continue;
            }
            uint8_t csum_buf[WG_DEFAULT_MTU];
            memcpy(csum_buf, buf, pktlen);
            if (ip_finish_vnet_csum(csum_buf, pktlen, &vhdr) < 0)
                continue;
            device_send_to_peer_batch(dev, peer, csum_buf, pktlen, &batch);
        } else {
            device_send_to_peer_batch(dev, peer, buf, pktlen, &batch);
        }
    }
    udp_send_batch_flush(dev, &batch);
}

static void on_tun_readable(uv_poll_t *handle, int status, int events) {
    wg_device_t *dev = handle->data;
    if (status < 0 || (events & UV_WRITABLE))
        tun_writer_on_writable(dev->tun_writer, status);
    if (status < 0 || (events & UV_READABLE))
        tun_reader_on_readable(dev->tun_reader, status);
}

/* ---- Device init/start ---- */
int device_init(wg_device_t *dev, const char *ifname, uv_loop_t *loop) {
    memset(dev, 0, sizeof(*dev));
    dev->loop      = loop;
    dev->log_level = LOG_ERROR;
    dev->tun_fd    = -1;
    dev->uapi_fd   = -1;

    pthread_rwlock_init(&dev->identity_lock, NULL);
    pthread_rwlock_init(&dev->peers_lock, NULL);
    pthread_mutex_init(&dev->cookie_checker.mutex, NULL);
    pthread_mutex_init(&dev->tx_buffer_pool_lock, NULL);
    pthread_mutex_init(&dev->udp_send_req_pool_lock, NULL);
    pthread_mutex_init(&dev->rx_buffer_pool_lock, NULL);

    dev->tx_buffer_nodes = calloc(WG_TX_BUFFER_POOL_SIZE, sizeof(*dev->tx_buffer_nodes));
    if (!dev->tx_buffer_nodes)
        return -1;
    for (size_t i = 0; i < WG_TX_BUFFER_POOL_SIZE; i++) {
        dev->tx_buffer_nodes[i].pooled = 1;
        dev->tx_buffer_nodes[i].next = dev->tx_buffer_pool;
        dev->tx_buffer_pool = &dev->tx_buffer_nodes[i];
    }

    dev->udp_send_req_nodes = calloc(WG_UDP_SEND_REQ_POOL_SIZE,
                                     sizeof(*dev->udp_send_req_nodes));
    if (!dev->udp_send_req_nodes)
        return -1;
    for (size_t i = 0; i < WG_UDP_SEND_REQ_POOL_SIZE; i++) {
        dev->udp_send_req_nodes[i].pooled = 1;
        dev->udp_send_req_nodes[i].next = dev->udp_send_req_pool;
        dev->udp_send_req_pool = &dev->udp_send_req_nodes[i];
    }

    dev->rx_buffer_nodes = calloc(WG_RX_BUFFER_POOL_SIZE, sizeof(*dev->rx_buffer_nodes));
    if (!dev->rx_buffer_nodes)
        return -1;
    for (size_t i = 0; i < WG_RX_BUFFER_POOL_SIZE; i++) {
        dev->rx_buffer_nodes[i].pooled = 1;
        dev->rx_buffer_nodes[i].next = dev->rx_buffer_pool;
        dev->rx_buffer_pool = &dev->rx_buffer_nodes[i];
    }

    index_table_init(&dev->index_table);
    allowedips_init(&dev->allowedips);
    noise_init_device(dev);

    if (ifname)
        strncpy(dev->ifname, ifname, sizeof(dev->ifname) - 1);

    return 0;
}

int device_start(wg_device_t *dev) {
    /* Open TUN (skipped in SOCKS5 mode) */
    if (!dev->socks5_mode) {
        if (dev->tun_fd < 0) {
            dev->tun_fd = tun_open(dev->ifname, dev->ifname);
            if (dev->tun_fd < 0) {
                wg_err(dev, "Failed to open TUN device");
                return -1;
            }
        }
        tun_set_mtu(dev->ifname, WG_DEFAULT_MTU);
        tun_bring_up(dev->ifname);
    }

    /* Bind IPv4 UDP socket */
    uv_udp_init_ex(dev->loop, &dev->udp4, UV_UDP_RECVMMSG);
    dev->udp4.data = dev;
    {
        struct sockaddr_in b4;
        memset(&b4, 0, sizeof(b4));
        b4.sin_family = AF_INET;
        b4.sin_port   = htons(dev->listen_port);
        int ret4 = uv_udp_bind(&dev->udp4, (const struct sockaddr *)&b4,
                                UV_UDP_REUSEADDR);
        if (ret4 < 0) {
            wg_err(dev, "IPv4 UDP bind error: %s", uv_strerror(ret4));
            return -1;
        }
        configure_udp_socket_buffers(dev, &dev->udp4, "udp4");
        /* Get actual port (if 0 was passed) */
        struct sockaddr_storage local;
        int namelen = sizeof(local);
        uv_udp_getsockname(&dev->udp4, (struct sockaddr *)&local, &namelen);
        dev->listen_port = ntohs(((struct sockaddr_in *)&local)->sin_port);
        uv_udp_recv_start(&dev->udp4, on_udp_alloc, on_udp_recv);
    }

    /* Bind IPv6 UDP socket (best-effort: skip if no IPv6 support) */
    uv_udp_init_ex(dev->loop, &dev->udp6, UV_UDP_RECVMMSG);
    dev->udp6.data = dev;
    {
        struct sockaddr_in6 b6;
        memset(&b6, 0, sizeof(b6));
        b6.sin6_family = AF_INET6;
        b6.sin6_port   = htons(dev->listen_port);
        int ret6 = uv_udp_bind(&dev->udp6, (const struct sockaddr *)&b6,
                                UV_UDP_IPV6ONLY | UV_UDP_REUSEADDR);
        if (ret6 < 0) {
            wg_dbg(dev, "IPv6 UDP bind failed (no IPv6?): %s", uv_strerror(ret6));
            dev->udp6_active = 0;
            uv_close((uv_handle_t *)&dev->udp6, NULL);
        } else {
            dev->udp6_active = 1;
            configure_udp_socket_buffers(dev, &dev->udp6, "udp6");
            uv_udp_recv_start(&dev->udp6, on_udp_alloc, on_udp_recv);
        }
    }

    /* Set up cookie checker */
    pthread_rwlock_rdlock(&dev->identity_lock);
    cookie_checker_init(&dev->cookie_checker, dev->public_key);
    pthread_rwlock_unlock(&dev->identity_lock);

    /* Start TUN reader/writer (skipped in SOCKS5 mode) */
    if (!dev->socks5_mode) {
        const char *gso_env = getenv("WGX_TUN_GSO");
        int enable_gso = !(gso_env && strcmp(gso_env, "0") == 0);
        if (tun_configure_offload(dev->tun_fd, enable_gso,
                                  &dev->tun_vnet_hdr_sz,
                                  &dev->tun_offload_flags) < 0) {
            wg_err(dev, "Invalid TUN virtio_net_hdr configuration");
            return -EINVAL;
        }

        uv_poll_init(dev->loop, &dev->tun_poll, dev->tun_fd);
        dev->tun_poll.data = dev;
        dev->tun_poll_events = 0;

        /* Use read() by default; WGX_TUN_READER=io_uring enables the
         * experimental io_uring reader for A/B measurements. */
        const char *reader_mode = getenv("WGX_TUN_READER");
        unsigned reader_batch = dev->tun_offload_flags ? TUN_READ_GSO_BATCH_MAX
                                                       : TUN_READ_BATCH_MAX;
        unsigned reader_max_pkt = 0;
        if (dev->tun_vnet_hdr_sz > 0) {
            reader_max_pkt = (unsigned)(dev->tun_vnet_hdr_sz +
                (dev->tun_offload_flags ? 65536u : WG_MAX_MESSAGE_SIZE));
        }
        tun_reader_config_t rcfg = {
            .loop = dev->loop,
            .fd = dev->tun_fd,
            .read_batch = tun_read_packets,
            .notice = tun_read_notice,
            .ctx = dev,
            .batch_max = reader_batch,
            .max_packet = reader_max_pkt,
            .use_io_uring = reader_mode && strcmp(reader_mode, "io_uring") == 0,
            .watch_readable = tun_read_watch,
        };
        int rret = tun_reader_create(&dev->tun_reader, &rcfg);
        if (rret < 0) {
            wg_err(dev, "Failed to create TUN reader: %s", strerror(-rret));
            return rret;
        }
        wg_dbg(dev, "TUN reader ready (%s, batch=%u, vnet=%zu, offload=0x%x)",
               tun_reader_backend(dev->tun_reader) == TUN_READER_BACKEND_IO_URING
                   ? "io_uring" : "read",
               reader_batch, dev->tun_vnet_hdr_sz, dev->tun_offload_flags);

        /* Batching needs io_uring; WGX_TUN_WRITER=write forces the plain
         * write() path, which is useful for A/B measurements. */
        const char *writer_mode = getenv("WGX_TUN_WRITER");
        unsigned writer_max_pkt = dev->tun_vnet_hdr_sz
            ? (unsigned)(dev->tun_vnet_hdr_sz + WG_MAX_MESSAGE_SIZE)
            : 0u;
        tun_writer_config_t wcfg = {
            .loop = dev->loop,
            .fd = dev->tun_fd,
            .done = tun_write_done,
            .notice = tun_write_notice,
            .ctx = dev,
            .queue_len = TUN_WRITE_QUEUE_LEN,
            .batch_max = TUN_WRITE_BATCH_MAX,
            .max_packet = writer_max_pkt,
            .use_io_uring = !(writer_mode && strcmp(writer_mode, "write") == 0),
            .watch_writable = tun_write_watch,
        };
        int ret = tun_writer_create(&dev->tun_writer, &wcfg);
        if (ret < 0) {
            /* The writer is the only TX path to the TUN device, so this is
             * fatal rather than a silent degradation. */
            rret = tun_reader_destroy(dev->tun_reader);
            if (rret < 0) {
                wg_err(dev, "Failed to stop TUN reader: %s", strerror(-rret));
                return rret;
            }
            dev->tun_reader = NULL;
            wg_err(dev, "Failed to create TUN writer: %s", strerror(-ret));
            return ret;
        }
        wg_dbg(dev, "TUN writer ready (%s, batch=%u)",
               tun_writer_backend(dev->tun_writer) == TUN_WRITER_BACKEND_IO_URING
                   ? "io_uring" : "write",
               TUN_WRITE_BATCH_MAX);
    }

    /* Start UAPI server (skipped in SOCKS5 mode and Android JNI mode) */
#ifdef WGX_WITH_USERSOCKET_MODES
    if (!dev->socks5_mode) {
        snprintf(dev->uapi_path, sizeof(dev->uapi_path),
                 "/var/run/wireguard/%s.sock", dev->ifname);
        uapi_start(dev);
    }
#endif

    wg_dbg(dev, "Device started on port %u (IPv6: %s)",
           dev->listen_port, dev->udp6_active ? "yes" : "no");
    return 0;
}

int device_stop(wg_device_t *dev) {
    if (!dev->socks5_mode) {
        if (dev->tun_reader) {
            tun_reader_stats_t rst;
            tun_reader_get_stats(dev->tun_reader, &rst);
            wg_dbg(dev, "TUN reader: %llu packets in %llu batches, %llu syscalls",
                   (unsigned long long)rst.packets,
                   (unsigned long long)rst.batches,
                   (unsigned long long)rst.syscalls);
            int rret = tun_reader_destroy(dev->tun_reader);
            if (rret < 0) {
                wg_err(dev, "Failed to stop TUN reader: %s", strerror(-rret));
                return rret;
            }
            dev->tun_reader = NULL;
        }
        /* Flush whatever is still queued so it is not dropped on the floor,
         * then drain and release the writer. */
        if (dev->tun_writer) {
            tun_writer_flush(dev->tun_writer);
            tun_writer_stats_t st;
            tun_writer_get_stats(dev->tun_writer, &st);
            wg_dbg(dev, "TUN writer: %llu packets in %llu batches, %llu syscalls",
                   (unsigned long long)st.packets,
                   (unsigned long long)st.batches,
                   (unsigned long long)st.syscalls);
        }
        int ret = tun_writer_destroy(dev->tun_writer);
        if (ret < 0) {
            /* Buffers of in-flight writes may still be kernel-owned, so the
             * writer stays alive; the caller exits the process instead of
             * returning those buffers to the pool. */
            wg_err(dev, "Failed to drain TUN writes: %s", strerror(-ret));
            return ret;
        }
        dev->tun_writer = NULL;
        if (dev->tun_poll.data == NULL)
            wg_err(dev, "BUG: TUN poll handle was not initialized");
        uv_poll_stop(&dev->tun_poll);
        dev->tun_poll_events = 0;
        uv_close((uv_handle_t *)&dev->tun_poll, NULL);
        if (dev->tun_fd >= 0) {
            tun_close(dev->tun_fd);
            dev->tun_fd = -1;
        }
    }
    uv_udp_recv_stop(&dev->udp4);
    uv_close((uv_handle_t *)&dev->udp4, NULL);
    if (dev->udp6_active) {
        uv_udp_recv_stop(&dev->udp6);
        uv_close((uv_handle_t *)&dev->udp6, NULL);
    }
#ifdef WGX_WITH_USERSOCKET_MODES
    if (!dev->socks5_mode)
        uapi_stop(dev);
#endif

#ifdef WGX_WITH_USERSOCKET_MODES
    if (dev->socks5_mode && dev->tcp_worker) {
        tcp_worker_stop(dev->tcp_worker);
    }
    if (dev->socks5_mode && dev->socks5_server) {
        socks5_stop(dev->socks5_server);
        free(dev->socks5_server);
        dev->socks5_server = NULL;
    }
    if (dev->socks5_mode && dev->tcpstack) {
        tcpstack_free(dev->tcpstack);
        free(dev->tcpstack);
        dev->tcpstack = NULL;
    }
#endif
    return 0;
}

void device_free(wg_device_t *dev) {
    device_remove_all_peers(dev);
    allowedips_free(&dev->allowedips);
    index_table_free(&dev->index_table);
    free(dev->rx_buffer_nodes);
    free(dev->udp_send_req_nodes);
    free(dev->tx_buffer_nodes);
    pthread_mutex_destroy(&dev->cookie_checker.mutex);
    pthread_mutex_destroy(&dev->rx_buffer_pool_lock);
    pthread_mutex_destroy(&dev->udp_send_req_pool_lock);
    pthread_mutex_destroy(&dev->tx_buffer_pool_lock);
    pthread_rwlock_destroy(&dev->identity_lock);
    pthread_rwlock_destroy(&dev->peers_lock);
}
