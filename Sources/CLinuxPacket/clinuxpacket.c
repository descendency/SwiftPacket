#include "include/clinuxpacket.h"

#ifdef __linux__

#include <arpa/inet.h>  // htons / ntohs
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int swiftpacket_afpacket_open(const char *interface_name,
                              int promiscuous,
                              int *hardware_type_out) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        return -errno;
    }

    unsigned int ifindex = if_nametoindex(interface_name);
    if (ifindex == 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct sockaddr_ll address;
    memset(&address, 0, sizeof(address));
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = (int)ifindex;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (promiscuous) {
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.mr_ifindex = (int)ifindex;
        mreq.mr_type = PACKET_MR_PROMISC;
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
            int err = -errno;
            close(fd);
            return err;
        }
    }

    int enable = 1;
    // Best effort: without it, recv falls back to the wall clock.
    (void)setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &enable, sizeof(enable));
    // Best effort: without it, recv cannot tell a packet's VLAN tag, nor its
    // length before a filter cut it.
    (void)setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &enable, sizeof(enable));

    if (hardware_type_out != NULL) {
        struct ifreq request;
        memset(&request, 0, sizeof(request));
        strncpy(request.ifr_name, interface_name, IFNAMSIZ - 1);
        if (ioctl(fd, SIOCGIFHWADDR, &request) == 0) {
            *hardware_type_out = request.ifr_hwaddr.sa_family;
        } else {
            *hardware_type_out = -1;
        }
    }

    return fd;
}

int swiftpacket_afpacket_set_fanout(int fd, uint16_t group_id, uint16_t mode) {
    int argument = (int)group_id | ((int)mode << 16);
    if (setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &argument, sizeof(argument)) < 0) {
        return -errno;
    }
    return 0;
}

int swiftpacket_afpacket_attach_filter(int fd, const void *insns, uint16_t count) {
    // libpcap's bpf_insn and the kernel's sock_filter share one layout:
    // { u16 code; u8 jt; u8 jf; u32 k; }.
    struct sock_fprog program;
    program.len = count;
    program.filter = (struct sock_filter *)(uintptr_t)insns;
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) < 0) {
        return -errno;
    }
    return 0;
}

/// Notes the 802.1Q tag that the kernel took out of a packet.
static void set_vlan_tag(swiftpacket_frame *frame, uint32_t status, uint32_t tci, uint16_t tpid) {
    if ((status & TP_STATUS_VLAN_VALID) == 0) {
        return;
    }
    frame->has_vlan = 1;
    frame->vlan_tci = (uint16_t)tci;
    frame->vlan_tpid = (status & TP_STATUS_VLAN_TPID_VALID) ? tpid : 0x8100;
}

int swiftpacket_afpacket_attach_snapshot(int fd, uint32_t snapshot_length) {
    struct sock_filter accept = {.code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = snapshot_length};
    return swiftpacket_afpacket_attach_filter(fd, &accept, 1);
}

/// Waits until `fd` or `wake_fd` (unless it is -1) is readable. Returns 1 when
/// `fd` may be, 0 after the timeout or a wake, and -errno when the socket has
/// an error, such as ENETDOWN. poll() returns at once while there is one, and
/// reading it clears it.
static int wait_for_packets(int fd, int wake_fd, int timeout_milliseconds) {
    struct pollfd descriptors[2] = {
        {.fd = fd, .events = POLLIN, .revents = 0},
        {.fd = wake_fd, .events = POLLIN, .revents = 0},
    };
    int ready = poll(descriptors, 2, timeout_milliseconds);
    if (ready < 0) {
        return (errno == EINTR) ? 0 : -errno;  // treat EINTR as a timeout tick
    }
    if (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
        int error = 0;
        socklen_t size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0) {
            return -errno;
        }
        if (error != 0) {
            return -error;
        }
    }
    return (descriptors[0].revents & POLLIN) ? 1 : 0;
}

int swiftpacket_afpacket_recv(int fd,
                              int wake_fd,
                              uint8_t *buffer,
                              size_t capacity,
                              int timeout_milliseconds,
                              int skip_outgoing,
                              swiftpacket_frame *frame) {
    struct iovec iov = {.iov_base = buffer, .iov_len = capacity};
    _Alignas(struct cmsghdr) uint8_t control[512];
    struct sockaddr_ll sender;
    struct msghdr message;
    ssize_t received;

    // Try the non-blocking read first and poll only when the socket is
    // empty, so a busy socket costs one syscall per packet instead of two.
    int polled = 0;
    for (;;) {
        memset(&message, 0, sizeof(message));
        memset(&sender, 0, sizeof(sender));
        message.msg_name = &sender;
        message.msg_namelen = sizeof(sender);
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);

        // MSG_TRUNC makes the return value the packet's length even when it
        // exceeded `capacity` — exactly pcap's caplen/len split.
        received = recvmsg(fd, &message, MSG_TRUNC | MSG_DONTWAIT);
        if (received >= 0) {
            if (skip_outgoing && sender.sll_pkttype == PACKET_OUTGOING) {
                continue;
            }
            break;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -errno;
        }
        if (polled) {
            return 0;  // woke without data (or EINTR): treat as a timeout tick
        }
        int ready = wait_for_packets(fd, wake_fd, timeout_milliseconds);
        if (ready <= 0) {
            return ready;
        }
        polled = 1;
    }

    memset(frame, 0, sizeof(*frame));
    frame->data = buffer;
    frame->capture_length = (uint32_t)((size_t)received < capacity ? (size_t)received : capacity);
    frame->original_length = (uint32_t)received;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message); cmsg != NULL;
         cmsg = CMSG_NXTHDR(&message, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_TIMESTAMPNS) {
            struct timespec spec;
            memcpy(&spec, CMSG_DATA(cmsg), sizeof(spec));
            frame->seconds = (int64_t)spec.tv_sec;
            frame->nanoseconds = (int64_t)spec.tv_nsec;
        } else if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA
                   && cmsg->cmsg_len >= CMSG_LEN(sizeof(struct tpacket_auxdata))) {
            struct tpacket_auxdata auxiliary;
            memcpy(&auxiliary, CMSG_DATA(cmsg), sizeof(auxiliary));
            // A filter cuts the packet to its return value before recvmsg()
            // sees it; this is the length before that.
            frame->original_length = auxiliary.tp_len;
            set_vlan_tag(frame, auxiliary.tp_status, auxiliary.tp_vlan_tci, auxiliary.tp_vlan_tpid);
        }
    }
    if (frame->seconds == 0 && frame->nanoseconds == 0) {
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        frame->seconds = (int64_t)now.tv_sec;
        frame->nanoseconds = (int64_t)now.tv_nsec;
    }
    return 1;
}

ssize_t swiftpacket_afpacket_send(int fd, const uint8_t *buffer, size_t length) {
    ssize_t sent = send(fd, buffer, length, 0);
    return (sent < 0) ? -errno : sent;
}

int swiftpacket_afpacket_stats(int fd, swiftpacket_stats *stats_out) {
    struct tpacket_stats_v3 kernel;
    socklen_t size = sizeof(kernel);
    memset(&kernel, 0, sizeof(kernel));
    // PACKET_STATISTICS is read-and-reset: each call reports the deltas since
    // the previous one.
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &kernel, &size) < 0) {
        return -errno;
    }
    if (stats_out != NULL) {
        stats_out->packets = kernel.tp_packets;
        stats_out->drops = kernel.tp_drops;
    }
    return 0;
}

void swiftpacket_afpacket_close(int fd) {
    close(fd);
}

// MARK: - TPACKET_V3 receive ring

#include <sys/mman.h>

struct swiftpacket_ring {
    uint8_t *map;
    size_t map_size;
    unsigned int block_size;
    unsigned int block_count;
    unsigned int current_block;
    struct tpacket3_hdr *current_frame;
    unsigned int frames_left;
    int release_pending;  // the current block owes a hand-back to the kernel
    uint64_t blocks_released;
};

static struct tpacket_block_desc *ring_block(const swiftpacket_ring *ring,
                                             unsigned int index) {
    return (struct tpacket_block_desc *)(ring->map + (size_t)index * ring->block_size);
}

swiftpacket_ring *swiftpacket_ring_setup(int fd,
                                         unsigned int block_size,
                                         unsigned int block_count,
                                         unsigned int frame_size,
                                         int timeout_milliseconds,
                                         int *error_out) {
    int version = TPACKET_V3;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) < 0) {
        if (error_out) *error_out = -errno;
        return NULL;
    }

    struct tpacket_req3 request;
    memset(&request, 0, sizeof(request));
    request.tp_block_size = block_size;
    request.tp_block_nr = block_count;
    request.tp_frame_size = frame_size;
    request.tp_frame_nr = (block_size / frame_size) * block_count;
    request.tp_retire_blk_tov = timeout_milliseconds > 0 ? timeout_milliseconds : 100;
    request.tp_feature_req_word = 0;
    if (setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &request, sizeof(request)) < 0) {
        if (error_out) *error_out = -errno;
        return NULL;
    }

    size_t map_size = (size_t)block_size * block_count;
    uint8_t *map = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_LOCKED, fd, 0);
    if (map == MAP_FAILED) {
        // MAP_LOCKED can fail on RLIMIT_MEMLOCK; retry without it.
        map = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    if (map == MAP_FAILED) {
        if (error_out) *error_out = -errno;
        return NULL;
    }

    swiftpacket_ring *ring = calloc(1, sizeof(swiftpacket_ring));
    if (ring == NULL) {
        munmap(map, map_size);
        if (error_out) *error_out = -ENOMEM;
        return NULL;
    }
    ring->map = map;
    ring->map_size = map_size;
    ring->block_size = block_size;
    ring->block_count = block_count;
    ring->current_block = 0;
    ring->current_frame = NULL;
    ring->frames_left = 0;
    ring->release_pending = 0;
    return ring;
}

uint64_t swiftpacket_ring_blocks_released(const swiftpacket_ring *ring) {
    return ring->blocks_released;
}

/// Hands the current block back to the kernel and moves on to the next.
static void ring_release_block(swiftpacket_ring *ring) {
    struct tpacket_block_desc *done = ring_block(ring, ring->current_block);
    __atomic_store_n(&done->hdr.bh1.block_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
    ring->current_block = (ring->current_block + 1) % ring->block_count;
    ring->blocks_released += 1;
}

/// Whether the kernel has handed the current block to us.
static int ring_block_is_ready(const swiftpacket_ring *ring) {
    const struct tpacket_block_desc *block = ring_block(ring, ring->current_block);
    return (__atomic_load_n(&block->hdr.bh1.block_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER) != 0;
}

/// Makes the next packet the current frame. Returns 1, 0 on timeout, or -errno.
static int ring_advance(swiftpacket_ring *ring, int fd, int wake_fd, int timeout_milliseconds) {
    // Advance within the block we already hold.
    if (ring->frames_left > 0 && ring->current_frame != NULL) {
        ring->current_frame = (struct tpacket3_hdr *)((uint8_t *)ring->current_frame
                                                      + ring->current_frame->tp_next_offset);
        ring->frames_left -= 1;
        return 1;
    }
    // The previous block is fully consumed; hand it back now that the caller
    // has copied its last frame out.
    if (ring->release_pending) {
        ring_release_block(ring);
        ring->release_pending = 0;
    }

    // Acquire the next ready block.
    for (;;) {
        if (!ring_block_is_ready(ring)) {
            int ready = wait_for_packets(fd, wake_fd, timeout_milliseconds);
            if (ready < 0) {
                return ready;
            }
            if (!ring_block_is_ready(ring)) {
                return 0;  // a timeout, or woken for another reason: poll again
            }
        }

        struct tpacket_block_desc *block = ring_block(ring, ring->current_block);
        unsigned int packets = block->hdr.bh1.num_pkts;
        if (packets == 0) {
            // An empty retired block: recycle it and try the next.
            ring_release_block(ring);
            continue;
        }
        ring->current_frame = (struct tpacket3_hdr *)((uint8_t *)block
                                + block->hdr.bh1.offset_to_first_pkt);
        ring->frames_left = packets - 1;
        ring->release_pending = 1;
        return 1;
    }
}

int swiftpacket_ring_next(swiftpacket_ring *ring,
                          int fd,
                          int wake_fd,
                          int timeout_milliseconds,
                          int skip_outgoing,
                          swiftpacket_frame *frame) {
    const struct tpacket3_hdr *header;
    const struct sockaddr_ll *sender;
    do {
        int status = ring_advance(ring, fd, wake_fd, timeout_milliseconds);
        if (status <= 0) {
            return status;
        }
        header = ring->current_frame;
        sender = (const struct sockaddr_ll *)((const uint8_t *)header
                                              + TPACKET_ALIGN(sizeof(struct tpacket3_hdr)));
    } while (skip_outgoing && sender->sll_pkttype == PACKET_OUTGOING);

    memset(frame, 0, sizeof(*frame));
    frame->data = (const uint8_t *)header + header->tp_mac;
    frame->capture_length = header->tp_snaplen;
    frame->original_length = header->tp_len;
    frame->seconds = (int64_t)header->tp_sec;
    frame->nanoseconds = (int64_t)header->tp_nsec;
    set_vlan_tag(frame, header->tp_status, header->hv1.tp_vlan_tci, header->hv1.tp_vlan_tpid);
    return 1;
}

void swiftpacket_ring_close(swiftpacket_ring *ring) {
    if (ring == NULL) {
        return;
    }
    if (ring->map != NULL && ring->map != MAP_FAILED) {
        munmap(ring->map, ring->map_size);
    }
    free(ring);
}

#endif /* __linux__ */
