/* SPDX-License-Identifier: MIT
 * Linux TUN device management
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>  /* ssize_t */

/* Create and configure a TUN device.
 * Returns fd on success, -1 on error.
 * Sets ifname to the actual interface name. */
int tun_open(const char *name, char ifname[16]);

/* Close the TUN device */
void tun_close(int fd);

/* Read a packet from TUN. Returns bytes read, 0 when the device has no more
 * packets queued (non-blocking fd), or -1 on a real error. */
ssize_t tun_read(int fd, uint8_t *buf, size_t len);

/* Write a single packet to TUN. Returns bytes written or -1.
 * A TUN device takes exactly one packet per call, so batching several packets
 * requires the writer in tun_writer.h. */
ssize_t tun_write(int fd, const uint8_t *buf, size_t len);

/* Get/set MTU */
int tun_get_mtu(const char *ifname);
int tun_set_mtu(const char *ifname, int mtu);

/* Bring interface up */
int tun_bring_up(const char *ifname);

/* Probe IFF_VNET_HDR on `fd` and configure TUNSETOFFLOAD when `enable_gso` is
 * non-zero.  Sets *vnet_hdr_sz (0 if IFF_VNET_HDR is absent) and
 * *offload_flags to the active TUN_F_* mask.  Returns 0 or -errno. */
int tun_configure_offload(int fd, int enable_gso, size_t *vnet_hdr_sz,
                          unsigned int *offload_flags);
