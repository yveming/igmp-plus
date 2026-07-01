/*
 * MIT License
 *
 * Copyright (c) 2026 ming
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <linux/if_bridge.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_vlan.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SOL_PACKET
#define SOL_PACKET 263
#endif

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_PORTS 256
#define MAX_FRAME_SIZE 65536
#define REFRESH_INTERVAL_SEC 5
#define NL_BUFSIZE 32768

#define IGMP_MEMBERSHIP_QUERY 0x11
#ifndef VLAN_HLEN
#define VLAN_HLEN 4
#endif
#define IGMP_V1_MEMBERSHIP_REPORT 0x12
#define IGMP_V2_MEMBERSHIP_REPORT 0x16
#define IGMP_V2_LEAVE_GROUP 0x17
#define IGMP_V3_MEMBERSHIP_REPORT 0x22

struct port_set {
    int ifindexes[MAX_PORTS];
    size_t count;
};

struct app_state {
    char bridge_name[IFNAMSIZ];
    int bridge_ifindex;
    int packet_fd;
    int netlink_fd;
    struct port_set bridge_ports;
    struct port_set router_ports;
};

static volatile sig_atomic_t stop_requested;
static int verbose = 0;

static void handle_signal(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static bool port_set_contains(const struct port_set *set, int ifindex)
{
    size_t i;

    for (i = 0; i < set->count; i++) {
        if (set->ifindexes[i] == ifindex)
            return true;
    }

    return false;
}

static int port_set_add(struct port_set *set, int ifindex)
{
    if (ifindex <= 0 || port_set_contains(set, ifindex))
        return 0;

    if (set->count >= ARRAY_SIZE(set->ifindexes)) {
        fprintf(stderr, "too many bridge ports, ignoring ifindex %d\n", ifindex);
        return -1;
    }

    set->ifindexes[set->count++] = ifindex;
    return 0;
}

static void port_set_clear(struct port_set *set)
{
    set->count = 0;
}

static int open_netlink_socket(void)
{
    struct sockaddr_nl addr;
    int fd;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.nl_family = AF_NETLINK;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static int parse_rtattrs(struct rtattr **tb, int max, struct rtattr *rta, int len)
{
    memset(tb, 0, sizeof(struct rtattr *) * (max + 1));

    while (RTA_OK(rta, len)) {
        if (rta->rta_type <= max)
            tb[rta->rta_type] = rta;
        rta = RTA_NEXT(rta, len);
    }

    return len == 0 ? 0 : -1;
}

static int send_netlink_dump(int fd, int type, int family, uint32_t seq)
{
    struct {
        struct nlmsghdr nlh;
        union {
            struct ifinfomsg ifm;
            struct br_port_msg bpm;
        } msg;
    } req;

    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(type == RTM_GETMDB ? sizeof(req.msg.bpm) : sizeof(req.msg.ifm));
    req.nlh.nlmsg_type = type;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = seq;

    if (type == RTM_GETMDB)
        req.msg.bpm.family = family;
    else
        req.msg.ifm.ifi_family = family;

    return send(fd, &req, req.nlh.nlmsg_len, 0) < 0 ? -1 : 0;
}

static int refresh_bridge_ports(struct app_state *state)
{
    struct port_set ports;
    char buf[NL_BUFSIZE];
    uint32_t seq = (uint32_t)time(NULL) ^ 0x4c494e4b;

    port_set_clear(&ports);

    if (send_netlink_dump(state->netlink_fd, RTM_GETLINK, AF_PACKET, seq) < 0) {
        perror("RTM_GETLINK");
        return -1;
    }

    for (;;) {
        ssize_t len = recv(state->netlink_fd, buf, sizeof(buf), 0);
        struct nlmsghdr *nlh;

        if (len < 0) {
            if (errno == EINTR)
                continue;
            perror("netlink recv RTM_GETLINK");
            return -1;
        }

        for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)len);
             nlh = NLMSG_NEXT(nlh, len)) {
            struct ifinfomsg *ifm;
            struct rtattr *attrs[IFLA_MAX + 1];
            int attr_len;

            if (nlh->nlmsg_seq != seq)
                continue;

            if (nlh->nlmsg_type == NLMSG_DONE) {
                state->bridge_ports = ports;
                return 0;
            }

            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = NLMSG_DATA(nlh);
                errno = err->error ? -err->error : EINVAL;
                perror("RTM_GETLINK dump");
                return -1;
            }

            if (nlh->nlmsg_type != RTM_NEWLINK)
                continue;

            ifm = NLMSG_DATA(nlh);
            attr_len = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*ifm)));
            if (attr_len < 0)
                continue;

            if (parse_rtattrs(attrs, IFLA_MAX, IFLA_RTA(ifm), attr_len) < 0)
                continue;

            if (attrs[IFLA_MASTER] &&
                RTA_PAYLOAD(attrs[IFLA_MASTER]) >= (int)sizeof(uint32_t)) {
                int master = *(int *)RTA_DATA(attrs[IFLA_MASTER]);

                if (master == state->bridge_ifindex)
                    port_set_add(&ports, ifm->ifi_index);
            }
        }
    }
}

static void parse_router_ports_attr(struct app_state *state, struct port_set *ports,
                                    struct rtattr *router_attr)
{
    struct rtattr *rta;
    int len = RTA_PAYLOAD(router_attr);

    for (rta = RTA_DATA(router_attr); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        int ifindex = 0;

        if (rta->rta_type != MDBA_ROUTER_PORT)
            continue;

        if (RTA_PAYLOAD(rta) >= (int)sizeof(uint32_t)) {
            ifindex = *(int *)RTA_DATA(rta);
        } else if (RTA_PAYLOAD(rta) >= (int)RTA_LENGTH(sizeof(uint32_t))) {
            struct rtattr *nested = RTA_DATA(rta);
            if (nested->rta_type == MDBA_ROUTER_PATTR_UNSPEC &&
                RTA_PAYLOAD(nested) >= (int)sizeof(uint32_t))
                ifindex = *(int *)RTA_DATA(nested);
        }

        if (ifindex > 0 && port_set_contains(&state->bridge_ports, ifindex))
            port_set_add(ports, ifindex);
    }
}

static int refresh_router_ports(struct app_state *state)
{
    struct port_set ports;
    char buf[NL_BUFSIZE];
    uint32_t seq = (uint32_t)time(NULL) ^ 0x4d444231;
    int msg_count = 0;

    port_set_clear(&ports);

    if (send_netlink_dump(state->netlink_fd, RTM_GETMDB, AF_BRIDGE, seq) < 0) {
        perror("RTM_GETMDB");
        return -1;
    }

    for (;;) {
        ssize_t len = recv(state->netlink_fd, buf, sizeof(buf), 0);
        struct nlmsghdr *nlh;

        if (len < 0) {
            if (errno == EINTR)
                continue;
            perror("netlink recv RTM_GETMDB");
            return -1;
        }

        for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)len);
             nlh = NLMSG_NEXT(nlh, len)) {
            struct br_port_msg *bpm;
            struct rtattr *attrs[MDBA_MAX + 1];
            int attr_len;

            if (nlh->nlmsg_seq != seq)
                continue;

            if (verbose)
                fprintf(stderr, "  msg type=%u len=%u\n", nlh->nlmsg_type, nlh->nlmsg_len);

            if (nlh->nlmsg_type == NLMSG_DONE) {
                if (verbose)
                    fprintf(stderr, "MDB dump: %d RTM_NEWMDB msgs received\n", msg_count);
                state->router_ports = ports;
                return 0;
            }

            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = NLMSG_DATA(nlh);
                errno = err->error ? -err->error : EINVAL;
                perror("RTM_GETMDB dump");
                return -1;
            }

            if (nlh->nlmsg_type != RTM_NEWMDB && nlh->nlmsg_type != RTM_GETMDB)
                continue;

            msg_count++;
            bpm = NLMSG_DATA(nlh);
            if (verbose)
                fprintf(stderr, "MDB msg: ifindex=%u family=%u\n", bpm->ifindex, bpm->family);

            if ((int)bpm->ifindex != state->bridge_ifindex)
                continue;

            attr_len = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*bpm)));
            if (attr_len < 0)
                continue;

            if (parse_rtattrs(attrs, MDBA_MAX, (struct rtattr *)(bpm + 1), attr_len) < 0)
                continue;

            if (verbose)
                fprintf(stderr, "  attrs: MDB=%p ROUTER=%p\n",
                        (void*)attrs[MDBA_MDB], (void*)attrs[MDBA_ROUTER]);

            if (attrs[MDBA_ROUTER]) {
                if (verbose)
                    fprintf(stderr, "  MDBA_ROUTER payload len=%zu\n",
                            RTA_PAYLOAD(attrs[MDBA_ROUTER]));
                parse_router_ports_attr(state, &ports, attrs[MDBA_ROUTER]);
            }
        }
    }
}

static int refresh_router_ports_proc(struct app_state *state, struct port_set *ports)
{
    char path[256];
    char line[1024];
    char *tok, *saveptr;
    FILE *fp;
    int found = 0;

    snprintf(path, sizeof(path), "/proc/net/bridge/%s/mdb", state->bridge_name);
    fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }

    port_set_clear(ports);

    while (fgets(line, sizeof(line), fp)) {
        /* Look for line: "router ports on <bridge>: <port1> <port2> ..." */
        char marker[64];
        snprintf(marker, sizeof(marker), "router ports on %s:", state->bridge_name);

        char *p = strstr(line, marker);
        if (!p)
            continue;

        found = 1;
        p += strlen(marker);

        /* Parse space-separated port names */
        tok = strtok_r(p, " \t\n", &saveptr);
        while (tok) {
            unsigned int ifindex = if_nametoindex(tok);
            if (ifindex > 0 && port_set_contains(&state->bridge_ports, (int)ifindex))
                port_set_add(ports, (int)ifindex);
            tok = strtok_r(NULL, " \t\n", &saveptr);
        }
        break;
    }

    fclose(fp);
    return found ? 0 : -1;
}

static int refresh_state(struct app_state *state)
{
    if (refresh_bridge_ports(state) < 0)
        return -1;

    if (refresh_router_ports(state) < 0)
        return -1;

    /* Fallback: older kernels don't include router ports in RTM_GETMDB dump */
    if (state->router_ports.count == 0) {
        if (refresh_router_ports_proc(state, &state->router_ports) == 0 &&
            state->router_ports.count > 0) {
            if (verbose)
                fprintf(stderr, "netlink returned 0 router ports, fell back to procfs\n");
        }
    }

    if (verbose)
        fprintf(stderr, "%s: %zu bridge ports, %zu router ports\n",
                state->bridge_name, state->bridge_ports.count, state->router_ports.count);
    return 0;
}

static int open_packet_socket(void)
{
    int fd;
    int one = 1;

    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0)
        return -1;

    if (setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &one, sizeof(one)) < 0) {
        perror("setsockopt PACKET_AUXDATA");
        close(fd);
        return -1;
    }

    return fd;
}

static bool is_forwarded_igmp_type(uint8_t type)
{
    switch (type) {
    case IGMP_V1_MEMBERSHIP_REPORT:
    case IGMP_V2_MEMBERSHIP_REPORT:
    case IGMP_V2_LEAVE_GROUP:
    case IGMP_V3_MEMBERSHIP_REPORT:
        return true;
    case IGMP_MEMBERSHIP_QUERY:
    default:
        return false;
    }
}

static bool frame_is_forwardable_igmp(const uint8_t *frame, size_t len, uint8_t *igmp_type)
{
    size_t off;
    uint16_t proto;
    const struct iphdr *iph;
    size_t ip_len;

    if (len < ETH_HLEN)
        return false;

    proto = ntohs(*(const uint16_t *)(frame + 12));
    off = ETH_HLEN;

    while (proto == ETH_P_8021Q || proto == ETH_P_8021AD) {
        if (len < off + VLAN_HLEN)
            return false;
        proto = ntohs(*(const uint16_t *)(frame + off + 2));
        off += VLAN_HLEN;
    }

    if (proto != ETH_P_IP || len < off + sizeof(*iph))
        return false;

    iph = (const struct iphdr *)(frame + off);
    if (iph->version != 4 || iph->ihl < 5 || iph->protocol != IPPROTO_IGMP)
        return false;

    ip_len = (size_t)iph->ihl * 4;
    if (len < off + ip_len + 1)
        return false;

    *igmp_type = frame[off + ip_len];
    return is_forwarded_igmp_type(*igmp_type);
}

static int send_frame_to_port(int fd, int ifindex, const uint8_t *frame, size_t len)
{
    struct sockaddr_ll addr;

    memset(&addr, 0, sizeof(addr));
    addr.sll_family = AF_PACKET;
    addr.sll_ifindex = ifindex;
    addr.sll_halen = ETH_ALEN;
    memcpy(addr.sll_addr, frame, ETH_ALEN);

    if (sendto(fd, frame, len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        return -1;

    return 0;
}

static int receive_ifindex(struct msghdr *msg, const struct sockaddr_ll *addr)
{
    struct cmsghdr *cmsg;

    for (cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA) {
            struct tpacket_auxdata *aux = (struct tpacket_auxdata *)CMSG_DATA(cmsg);
            if (aux->tp_vlan_tci || aux->tp_vlan_tpid)
                return addr->sll_ifindex;
        }
    }

    return addr->sll_ifindex;
}

static void process_packet(struct app_state *state)
{
    uint8_t frame[MAX_FRAME_SIZE];
    uint8_t control[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
    struct sockaddr_ll addr;
    struct iovec iov;
    struct msghdr msg;
    ssize_t len;
    int in_ifindex;
    size_t i;
    uint8_t igmp_type = 0;

    memset(&addr, 0, sizeof(addr));
    memset(&msg, 0, sizeof(msg));
    memset(control, 0, sizeof(control));

    iov.iov_base = frame;
    iov.iov_len = sizeof(frame);
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);

    len = recvmsg(state->packet_fd, &msg, 0);
    if (len < 0) {
        if (errno != EINTR && errno != EAGAIN)
            perror("recvmsg");
        return;
    }

    if (addr.sll_pkttype == PACKET_OUTGOING)
        return;

    in_ifindex = receive_ifindex(&msg, &addr);
    if (!port_set_contains(&state->bridge_ports, in_ifindex))
        return;

    if (port_set_contains(&state->router_ports, in_ifindex))
        return;

    if (!frame_is_forwardable_igmp(frame, (size_t)len, &igmp_type))
        return;

    for (i = 0; i < state->router_ports.count; i++) {
        int out_ifindex = state->router_ports.ifindexes[i];

        if (out_ifindex == in_ifindex)
            continue;

        if (send_frame_to_port(state->packet_fd, out_ifindex, frame, (size_t)len) < 0) {
            if (verbose)
                fprintf(stderr, "send IGMP type 0x%02x to ifindex %d failed: %s\n",
                        igmp_type, out_ifindex, strerror(errno));
        }
    }
}

static int install_signal_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);

    if (sigaction(SIGINT, &sa, NULL) < 0)
        return -1;
    if (sigaction(SIGTERM, &sa, NULL) < 0)
        return -1;

    return 0;
}

static void daemonize(void)
{
    pid_t pid;
    int fd;

    pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(EXIT_FAILURE);
    }
    if (pid > 0)
        exit(EXIT_SUCCESS);

    if (setsid() < 0) {
        perror("setsid");
        exit(EXIT_FAILURE);
    }

    pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(EXIT_FAILURE);
    }
    if (pid > 0)
        exit(EXIT_SUCCESS);

    if (chdir("/") < 0) {
        perror("chdir");
    }

    umask(0);

    fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
        dup2(fd, STDIN_FILENO);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO)
            close(fd);
    }
}

static void usage(const char *prog)
{
    fprintf(stderr, "usage: %s [-v] -b <bridge-name>\n", prog);
    fprintf(stderr, "  -b  specify bridge name\n");
    fprintf(stderr, "  -v  verbose mode (run in foreground with debug output)\n");
    fprintf(stderr, "      without -v, runs as daemon in background\n");
}

int main(int argc, char **argv)
{
    struct app_state state;
    time_t next_refresh;
    int opt;
    char *bridge_name = NULL;

    while ((opt = getopt(argc, argv, "b:v")) != -1) {
        switch (opt) {
        case 'b':
            bridge_name = optarg;
            break;
        case 'v':
            verbose = 1;
            break;
        default:
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (!bridge_name) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    memset(&state, 0, sizeof(state));
    snprintf(state.bridge_name, sizeof(state.bridge_name), "%s", bridge_name);

    state.bridge_ifindex = (int)if_nametoindex(state.bridge_name);
    if (state.bridge_ifindex <= 0) {
        fprintf(stderr, "unknown bridge %s: %s\n", state.bridge_name, strerror(errno));
        return EXIT_FAILURE;
    }

    if (install_signal_handlers() < 0) {
        perror("sigaction");
        return EXIT_FAILURE;
    }

    state.netlink_fd = open_netlink_socket();
    if (state.netlink_fd < 0) {
        perror("netlink socket");
        return EXIT_FAILURE;
    }

    state.packet_fd = open_packet_socket();
    if (state.packet_fd < 0) {
        perror("packet socket");
        close(state.netlink_fd);
        return EXIT_FAILURE;
    }

    if (refresh_state(&state) < 0) {
        close(state.packet_fd);
        close(state.netlink_fd);
        return EXIT_FAILURE;
    }

    if (!verbose)
        daemonize();

    next_refresh = time(NULL) + REFRESH_INTERVAL_SEC;

    while (!stop_requested) {
        struct pollfd pfd;
        int timeout_ms;
        time_t now = time(NULL);
        int rc;

        if (now >= next_refresh) {
            refresh_state(&state);
            next_refresh = now + REFRESH_INTERVAL_SEC;
        }

        timeout_ms = (int)((next_refresh - now) * 1000);
        if (timeout_ms < 0)
            timeout_ms = 0;

        pfd.fd = state.packet_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        rc = poll(&pfd, 1, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            break;
        }

        if (rc > 0 && (pfd.revents & POLLIN))
            process_packet(&state);
    }

    close(state.packet_fd);
    close(state.netlink_fd);
    return EXIT_SUCCESS;
}
