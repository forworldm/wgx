/* SPDX-License-Identifier: MIT
 * Pure IPv4/IPv6 checksum completion and TCP GSO segmentation helpers.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define WG_VNET_HDR_F_NEEDS_CSUM 1u
#define WG_VNET_GSO_NONE         0u
#define WG_VNET_GSO_TCPV4        1u
#define WG_VNET_GSO_TCPV6        4u
#define WG_VNET_GSO_ECN          0x80u

typedef struct wg_vnet_hdr {
    uint8_t  flags;
    uint8_t  gso_type;
    uint16_t hdr_len;
    uint16_t gso_size;
    uint16_t csum_start;
    uint16_t csum_offset;
} wg_vnet_hdr_t;

typedef struct ip_tcp_gso_info {
    size_t   ip_hlen;
    size_t   tcp_hlen;
    size_t   hdr_total;
    size_t   mss;
    size_t   payload_total;
    size_t   num_segs;
    uint32_t pseudo_base;
    int      is_v6;
} ip_tcp_gso_info_t;

/* Complete a partial checksum in `pkt` as described by `vhdr`.
 * Returns 0 on success, or -1 if offsets fall outside `pkt`. */
int ip_finish_vnet_csum(uint8_t *pkt, size_t len, const wg_vnet_hdr_t *vhdr);

/* Validate an outbound IPv4/IPv6 TCP GSO packet and compute segmentation
 * parameters clamped to `max_mtu`.  Returns 0 on success, or -1 if malformed
 * or containing unsupported headers (such as IPv6 Fragment or AH). */
int ip_tcp_gso_prepare(const uint8_t *ip, size_t iplen, int is_v6,
                       uint16_t gso_size, size_t max_mtu,
                       ip_tcp_gso_info_t *info);

/* Emit segment `seg_idx` (`seg_offset`, `seg_len`) directly into `dst`,
 * updating IP length/ID/checksum, TCP sequence/flags, and TCP checksum. */
void ip_tcp_gso_build_segment(uint8_t *dst, const uint8_t *ip,
                              const ip_tcp_gso_info_t *info,
                              size_t seg_offset, size_t seg_len,
                              size_t seg_idx);
