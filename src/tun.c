/* SPDX-License-Identifier: MIT
 * Linux TUN device
 */
#include "tun.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>
#include <arpa/inet.h>

static int tun_set_iff(int fd, const char *name, unsigned short flags,
                       char ifname[16]) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = flags;
    if (name && name[0])
        strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    if (ioctl(fd, TUNSETIFF, &ifr) < 0)
        return -1;

    strncpy(ifname, ifr.ifr_name, 16);
    ifname[15] = '\0';
    return 0;
}

int tun_open(const char *name, char ifname[16]) {
    const char *gso = getenv("WGX_TUN_GSO");
    int want_vnet = !(gso && strcmp(gso, "0") == 0);
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;

    if (want_vnet) {
        if (tun_set_iff(fd, name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR,
                        ifname) == 0)
            return fd;
        close(fd);
        fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) return -1;
    }

    if (tun_set_iff(fd, name, IFF_TUN | IFF_NO_PI, ifname) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int tun_configure_offload(int fd, int enable_gso, size_t *vnet_hdr_sz,
                          unsigned int *offload_flags) {
    struct ifreq ifr;
    int hdr_sz = 0;

    if (vnet_hdr_sz) *vnet_hdr_sz = 0;
    if (offload_flags) *offload_flags = 0;
    if (fd < 0) return -EINVAL;

    memset(&ifr, 0, sizeof(ifr));
    if (ioctl(fd, TUNGETIFF, &ifr) < 0)
        return errno == EBADF ? -EBADF : 0;
    if (!(ifr.ifr_flags & IFF_VNET_HDR))
        return 0;

    if (ioctl(fd, TUNGETVNETHDRSZ, &hdr_sz) < 0)
        return -errno;
    if (hdr_sz < (int)sizeof(struct virtio_net_hdr))
        return -EINVAL;
    if (hdr_sz > 64)
        return -EINVAL;

    if (!enable_gso) {
        if (ioctl(fd, TUNSETOFFLOAD, 0UL) < 0)
            return -errno;
        if (vnet_hdr_sz)
            *vnet_hdr_sz = (size_t)hdr_sz;
        return 0;
    }

    if (vnet_hdr_sz)
        *vnet_hdr_sz = (size_t)hdr_sz;

    static const unsigned int candidates[] = {
        TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN,
        TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6,
        TUN_F_CSUM | TUN_F_TSO4,
        TUN_F_CSUM,
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (ioctl(fd, TUNSETOFFLOAD, (unsigned long)candidates[i]) == 0) {
            if (offload_flags)
                *offload_flags = candidates[i];
            break;
        }
    }
    return 0;
}

void tun_close(int fd) {
    if (fd >= 0) close(fd);
}

ssize_t tun_read(int fd, uint8_t *buf, size_t len) {
    ssize_t n = read(fd, buf, len);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return 0;
    return n;
}

ssize_t tun_write(int fd, const uint8_t *buf, size_t len) {
    return write(fd, buf, len);
}

static int iface_ioctl(const char *ifname, unsigned long req, struct ifreq *ifr) {
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return -1;
    memset(ifr, 0, sizeof(*ifr));
    strncpy(ifr->ifr_name, ifname, IFNAMSIZ - 1);
    int ret = ioctl(sock, req, ifr);
    close(sock);
    return ret;
}

int tun_get_mtu(const char *ifname) {
    struct ifreq ifr;
    if (iface_ioctl(ifname, SIOCGIFMTU, &ifr) < 0) return -1;
    return ifr.ifr_mtu;
}

int tun_set_mtu(const char *ifname, int mtu) {
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    ifr.ifr_mtu = mtu;
    int ret = ioctl(sock, SIOCSIFMTU, &ifr);
    close(sock);
    return ret;
}

int tun_bring_up(const char *ifname) {
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) { close(sock); return -1; }
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    int ret = ioctl(sock, SIOCSIFFLAGS, &ifr);
    close(sock);
    return ret;
}
