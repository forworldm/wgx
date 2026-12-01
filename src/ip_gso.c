/* SPDX-License-Identifier: MIT
 * Pure IPv4/IPv6 checksum completion and TCP GSO segmentation helpers.
 */
#include "ip_gso.h"

#include <string.h>
#include <netinet/in.h>

#define IP_TCP_FLAG_FIN 0x01u
#define IP_TCP_FLAG_PSH 0x08u
#define IP_TCP_FLAG_CWR 0x80u

static inline uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static inline uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t csum_add(const uint8_t *p, size_t len, uint32_t sum) {
    while (len >= 2) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len)
        sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffu);
}

/* Find TCP behind the IPv6 extension headers that Linux permits on TCP GSO
 * packets.  Fragment and AH headers cannot be segmented without breaking
 * fragment or authentication semantics, so reject them. */
static int ipv6_tcp_header_offset(const uint8_t *ip, size_t iplen,
                                  size_t *tcp_offset,
                                  uint32_t *pseudo_base) {
    uint8_t next = ip[6];
    const uint8_t *pseudo_dst = ip + 24;
    size_t offset = 40;

    while (next != IPPROTO_TCP) {
        size_t ext_len;
        if (offset > iplen || iplen - offset < 2)
            return -1;

        switch (next) {
        case IPPROTO_HOPOPTS:
        case IPPROTO_DSTOPTS:
            ext_len = ((size_t)ip[offset + 1] + 1u) * 8u;
            break;
        case IPPROTO_ROUTING: {
            ext_len = ((size_t)ip[offset + 1] + 1u) * 8u;
            if (ext_len > iplen - offset)
                return -1;

            if (ip[offset + 3] != 0) {
                switch (ip[offset + 2]) {
                case 0: /* Deprecated Type 0 routing header. */
                    if (ext_len < 24)
                        return -1;
                    pseudo_dst = ip + offset + ext_len - 16;
                    break;
                case 2: /* Mobile IPv6 Type 2 routing header. */
                    if (ext_len < 24)
                        return -1;
                    pseudo_dst = ip + offset + 8;
                    break;
                case 4: { /* Segment Routing Header. */
                    size_t segments = (size_t)ip[offset + 4] + 1u;
                    if (segments > (ext_len - 8u) / 16u)
                        return -1;
                    pseudo_dst = ip + offset + 8;
                    break;
                }
                default:
                    return -1;
                }
            }
            break;
        }
        case IPPROTO_AH:
        case IPPROTO_FRAGMENT:
        default:
            return -1;
        }

        if (ext_len > iplen - offset)
            return -1;
        next = ip[offset];
        offset += ext_len;
    }

    if (offset > iplen || iplen - offset < 20)
        return -1;
    *tcp_offset = offset;
    *pseudo_base = csum_add(ip + 8, 16,
                            csum_add(pseudo_dst, 16, (uint32_t)IPPROTO_TCP));
    return 0;
}

static int ipv6_is_udp_at(const uint8_t *pkt, size_t len, size_t start) {
    uint8_t next;
    size_t offset = 40;

    if (len < 40 || start < 40 || start > len)
        return 0;

    next = pkt[6];
    while (offset < start) {
        size_t ext_len;

        if (len - offset < 2)
            return 0;

        switch (next) {
        case IPPROTO_HOPOPTS:
        case IPPROTO_ROUTING:
        case IPPROTO_DSTOPTS:
            ext_len = ((size_t)pkt[offset + 1] + 1u) * 8u;
            break;
        case IPPROTO_AH:
            ext_len = ((size_t)pkt[offset + 1] + 2u) * 4u;
            break;
        case IPPROTO_FRAGMENT:
            if (len - offset < 8)
                return 0;
            /* Only the first fragment (offset 0) carries the UDP header. */
            if ((read_be16(pkt + offset + 2) & 0xfff8u) != 0)
                return 0;
            ext_len = 8u;
            break;
        default:
            return 0;
        }

        if (ext_len > start - offset)
            return 0;
        next = pkt[offset];
        offset += ext_len;
    }

    return offset == start && next == IPPROTO_UDP;
}

int ip_finish_vnet_csum(uint8_t *pkt, size_t len, const wg_vnet_hdr_t *vhdr) {
    size_t start;
    size_t off;
    uint16_t sum;

    if (!pkt || !vhdr)
        return -1;
    start = vhdr->csum_start;
    off = vhdr->csum_offset;
    if (start > len || off > len - start || len - start - off < 2)
        return -1;

    sum = csum_fold(csum_add(pkt + start, len - start, 0));
    if (sum == 0) {
        uint8_t ver = (pkt[0] >> 4) & 0x0fu;
        int is_udp = (ver == 4 && len >= 20 && pkt[9] == IPPROTO_UDP) ||
                     (ver == 6 && ipv6_is_udp_at(pkt, len, start));
        if (is_udp)
            sum = 0xffffu;
    }
    write_be16(pkt + start + off, sum);
    return 0;
}

int ip_tcp_gso_prepare(const uint8_t *ip, size_t iplen, int is_v6,
                       uint16_t gso_size, size_t max_mtu,
                       ip_tcp_gso_info_t *info) {
    size_t ip_hlen;
    size_t tcp_hlen;
    size_t hdr_total;
    size_t max_mss;
    size_t mss;
    size_t payload_total;
    uint32_t pseudo_base;

    if (!ip || !info || gso_size == 0)
        return -1;

    if (!is_v6) {
        if (iplen < 20 || (ip[0] >> 4) != 4)
            return -1;
        ip_hlen = (size_t)(ip[0] & 0x0fu) * 4u;
        if (ip_hlen < 20 || ip_hlen + 20 > iplen || ip[9] != IPPROTO_TCP)
            return -1;
        pseudo_base = csum_add(ip + 12, 8, (uint32_t)IPPROTO_TCP);
    } else {
        if (iplen < 40 || (ip[0] >> 4) != 6 ||
            ipv6_tcp_header_offset(ip, iplen, &ip_hlen, &pseudo_base) < 0)
            return -1;
    }

    tcp_hlen = (size_t)((ip[ip_hlen + 12] >> 4) & 0x0fu) * 4u;
    if (tcp_hlen < 20 || ip_hlen + tcp_hlen > iplen)
        return -1;

    hdr_total = ip_hlen + tcp_hlen;
    if (hdr_total >= max_mtu)
        return -1;

    max_mss = max_mtu - hdr_total;
    mss = (size_t)gso_size;
    if (mss > max_mss)
        mss = max_mss;

    payload_total = iplen - hdr_total;

    info->ip_hlen = ip_hlen;
    info->tcp_hlen = tcp_hlen;
    info->hdr_total = hdr_total;
    info->mss = mss;
    info->payload_total = payload_total;
    info->num_segs = payload_total ? (payload_total + mss - 1u) / mss : 1u;
    info->pseudo_base = pseudo_base;
    info->is_v6 = is_v6;
    return 0;
}

void ip_tcp_gso_build_segment(uint8_t *dst, const uint8_t *ip,
                              const ip_tcp_gso_info_t *info,
                              size_t seg_offset, size_t seg_len,
                              size_t seg_idx) {
    size_t hdr_total = info->hdr_total;
    size_t seg_iplen = hdr_total + seg_len;
    size_t tcp_seg_len = info->tcp_hlen + seg_len;
    uint8_t *tcp;
    uint32_t tcp_sum;

    memcpy(dst, ip, hdr_total);
    if (seg_len > 0)
        memcpy(dst + hdr_total, ip + hdr_total + seg_offset, seg_len);

    if (!info->is_v6) {
        uint16_t ip_id = (uint16_t)(read_be16(dst + 4) + (uint16_t)seg_idx);
        write_be16(dst + 2, (uint16_t)seg_iplen);
        write_be16(dst + 4, ip_id);
        dst[10] = 0;
        dst[11] = 0;
        write_be16(dst + 10, csum_fold(csum_add(dst, info->ip_hlen, 0)));
    } else {
        write_be16(dst + 4,
                   (uint16_t)(info->ip_hlen - 40u + tcp_seg_len));
    }

    tcp = dst + info->ip_hlen;
    write_be32(tcp + 4, read_be32(tcp + 4) + (uint32_t)seg_offset);
    if (seg_idx > 0)
        tcp[13] &= (uint8_t)~IP_TCP_FLAG_CWR;
    if (seg_idx + 1u < info->num_segs)
        tcp[13] &= (uint8_t)~(IP_TCP_FLAG_FIN | IP_TCP_FLAG_PSH);
    tcp[16] = 0;
    tcp[17] = 0;

    tcp_sum = info->pseudo_base + (uint32_t)tcp_seg_len;
    tcp_sum = csum_add(tcp, tcp_seg_len, tcp_sum);
    write_be16(tcp + 16, csum_fold(tcp_sum));
}
