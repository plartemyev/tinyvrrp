#include "config.h"
#include "machine.h"
#include "packet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_addr.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define GARP_FRAME_LEN 42u
#define GARP_COUNT 3u
#define RX_BATCH_MAX 32u
#define CHILD_TIMEOUT_MS 2000u
#define CHILD_POLL_MS 10u
#define CHILD_WAIT_MAX_POLLS (CHILD_TIMEOUT_MS / CHILD_POLL_MS + 20u)
#define CHILD_REAP_MAX_POLLS 100u
#define NETLINK_DUMP_BUF 8192u
#define NETLINK_DUMP_MAX_POLLS 512u
#define VIP_PREFIX_MAX 32u
#define FILE_PATH_MAX 128u
#define NL_ATTR_BUF 256u

struct iface_info {
    int ifindex;
    uint8_t mac[6];
    uint32_t ipv4;
};

struct sysctl_state {
    bool changed;
    char saved[8];
};

struct vmac_runtime {
    char name[IFNAMSIZ];
    int ifindex;
    struct sysctl_state parent_arp_ignore;
    struct sysctl_state parent_arp_announce;
    struct sysctl_state vif_arp_ignore;
};

struct daemon_state {
    const struct tinyvrrp_config *cfg;
    struct iface_info send_ifc;
    const char *vip_ifname;
    struct vmac_runtime vmac;
    int vrrp_rx_fd;
    int vrrp_tx_fd;
    int garp_fd;
};

static bool g_foreground = true;
static volatile sig_atomic_t g_terminate = 0;

static void log_msg(int priority, const char *format, ...)
{
    char buffer[512];
    va_list args;
    va_start(args, format);
    const int written = vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    if (written < 0 || (size_t)written >= sizeof(buffer)) {
        buffer[sizeof(buffer) - 1u] = '\0';
    }
    if (g_foreground) {
        (void)fprintf(stderr, "tinyvrrpd: %s\n", buffer);
        (void)fflush(stderr);
    } else {
        syslog(priority, "%s", buffer);
    }
}

static bool format_ipv4(uint32_t ip, char *buffer, size_t cap)
{
    if (buffer == nullptr || cap == 0u) {
        return false;
    }
    const int written = snprintf(buffer, cap, "%u.%u.%u.%u",
                                 (ip >> 24) & 0xffu, (ip >> 16) & 0xffu,
                                 (ip >> 8) & 0xffu, ip & 0xffu);
    if (written < 0 || (size_t)written >= cap) {
        buffer[0] = '\0';
        return false;
    }
    return true;
}

static bool format_cidr(uint32_t vip, uint8_t prefix, char *buffer, size_t cap)
{
    char ip[16];
    if (!format_ipv4(vip, ip, sizeof(ip))) {
        return false;
    }
    const int written = snprintf(buffer, cap, "%s/%u", ip, (unsigned)prefix);
    if (written < 0 || (size_t)written >= cap) {
        buffer[0] = '\0';
        return false;
    }
    return true;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        log_msg(LOG_ERR, "clock_gettime failed: %s", strerror(errno));
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void on_signal(int signo)
{
    (void)signo;
    g_terminate = 1;
}

static bool install_signal_handlers(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    if (sigaction(SIGTERM, &action, nullptr) != 0) {
        log_msg(LOG_ERR, "sigaction SIGTERM failed: %s", strerror(errno));
        return false;
    }
    if (sigaction(SIGINT, &action, nullptr) != 0) {
        log_msg(LOG_ERR, "sigaction SIGINT failed: %s", strerror(errno));
        return false;
    }
    return true;
}

static bool ifreq_name(struct ifreq *ifr, const char *name)
{
    memset(ifr, 0, sizeof(*ifr));
    const size_t len = strlen(name);
    if (len >= IFNAMSIZ) {
        return false;
    }
    memcpy(ifr->ifr_name, name, len + 1u);
    return true;
}

static bool resolve_interface(const char *name, struct iface_info *out)
{
    if (name == nullptr || out == nullptr) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        log_msg(LOG_ERR, "socket failed: %s", strerror(errno));
        return false;
    }
    struct ifreq ifr;
    if (!ifreq_name(&ifr, name) || ioctl(fd, SIOCGIFINDEX, &ifr) != 0) {
        log_msg(LOG_ERR, "interface %s: %s", name, strerror(errno));
        (void)close(fd);
        return false;
    }
    out->ifindex = ifr.ifr_ifindex;
    if (!ifreq_name(&ifr, name) || ioctl(fd, SIOCGIFHWADDR, &ifr) != 0) {
        log_msg(LOG_ERR, "interface %s MAC: %s", name, strerror(errno));
        (void)close(fd);
        return false;
    }
    if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER) {
        log_msg(LOG_ERR, "interface %s is not Ethernet", name);
        (void)close(fd);
        return false;
    }
    memcpy(out->mac, ifr.ifr_hwaddr.sa_data, sizeof(out->mac));
    if (!ifreq_name(&ifr, name) || ioctl(fd, SIOCGIFADDR, &ifr) != 0) {
        log_msg(LOG_ERR, "interface %s has no IPv4 address", name);
        (void)close(fd);
        return false;
    }
    struct sockaddr_in addr;
    memcpy(&addr, &ifr.ifr_addr, sizeof(addr));
    out->ipv4 = ntohl(addr.sin_addr.s_addr);
    if (close(fd) != 0) {
        log_msg(LOG_WARNING, "close failed: %s", strerror(errno));
    }
    return true;
}

static bool get_interface_mac(const char *name, uint8_t mac[6])
{
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        log_msg(LOG_ERR, "socket failed: %s", strerror(errno));
        return false;
    }
    struct ifreq ifr;
    bool ok = false;
    if (ifreq_name(&ifr, name) && ioctl(fd, SIOCGIFHWADDR, &ifr) == 0 &&
        ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER) {
        memcpy(mac, ifr.ifr_hwaddr.sa_data, 6u);
        ok = true;
    }
    (void)close(fd);
    return ok;
}

static bool read_uint_file(const char *path, unsigned *out)
{
    if (path == nullptr || out == nullptr) {
        return false;
    }
    FILE *file = fopen(path, "r");
    if (file == nullptr) {
        return false;
    }
    char buffer[32];
    const bool read_ok = fgets(buffer, (int)sizeof(buffer), file) != nullptr;
    (void)fclose(file);
    if (!read_ok) {
        return false;
    }
    unsigned value = 0;
    bool have_digit = false;
    for (size_t i = 0; i < sizeof(buffer) && buffer[i] != '\0'; i++) {
        const char c = buffer[i];
        if (c >= '0' && c <= '9' && value <= 100000000u) {
            value = value * 10u + (unsigned)(c - '0');
            have_digit = true;
            continue;
        }
        if (have_digit) {
            *out = value;
            return true;
        }
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            return false;
        }
    }
    if (!have_digit) {
        return false;
    }
    *out = value;
    return true;
}

static bool write_text_file(const char *path, const char *text)
{
    const int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    const size_t len = strlen(text);
    const ssize_t written = write(fd, text, len);
    const int close_result = close(fd);
    return written == (ssize_t)len && close_result == 0;
}

static void vrrp_vmac_address(uint8_t vrid, uint8_t mac[6])
{
    mac[0] = 0x00u;
    mac[1] = 0x00u;
    mac[2] = 0x5eu;
    mac[3] = 0x00u;
    mac[4] = 0x01u;
    mac[5] = vrid;
}

static bool format_vmac_ifname(int parent_ifindex, uint8_t vrid,
                               char *buffer, size_t cap)
{
    if (buffer == nullptr || cap == 0u || parent_ifindex <= 0) {
        return false;
    }
    const int written = snprintf(buffer, cap, "tv%08x%02x",
                                 (unsigned)parent_ifindex, (unsigned)vrid);
    if (written < 0 || (size_t)written >= cap || (size_t)written >= IFNAMSIZ) {
        buffer[0] = '\0';
        return false;
    }
    return true;
}

static bool sysctl_path(const char *ifname, const char *key,
                        char *path, size_t cap)
{
    const int written = snprintf(path, cap,
                                 "/proc/sys/net/ipv4/conf/%s/%s", ifname, key);
    return written > 0 && (size_t)written < cap;
}

static bool sysctl_raise(const char *ifname, const char *key, unsigned minimum,
                         const char *value, struct sysctl_state *state)
{
    if (state != nullptr) {
        state->changed = false;
        state->saved[0] = '\0';
    }
    char path[FILE_PATH_MAX];
    if (!sysctl_path(ifname, key, path, sizeof(path))) {
        log_msg(LOG_ERR, "failed to build sysctl path for %s/%s", ifname, key);
        return false;
    }
    unsigned current = 0;
    if (!read_uint_file(path, &current)) {
        log_msg(LOG_ERR, "failed to read %s", path);
        return false;
    }
    if (current >= minimum) {
        return true;
    }
    if (state == nullptr) {
        return false;
    }
    const int written = snprintf(state->saved, sizeof(state->saved), "%u\n",
                                 current);
    if (written <= 0 || (size_t)written >= sizeof(state->saved)) {
        return false;
    }
    if (!write_text_file(path, value)) {
        log_msg(LOG_ERR, "failed to set %s: %s", path, strerror(errno));
        return false;
    }
    state->changed = true;
    return true;
}

static void sysctl_restore(const char *ifname, const char *key,
                           const struct sysctl_state *state)
{
    if (state == nullptr || !state->changed || state->saved[0] == '\0') {
        return;
    }
    char path[FILE_PATH_MAX];
    if (!sysctl_path(ifname, key, path, sizeof(path))) {
        return;
    }
    if (!write_text_file(path, state->saved)) {
        log_msg(LOG_WARNING, "failed to restore %s: %s", path, strerror(errno));
    }
}

static bool set_sockopt_int(int fd, int level, int option, int value, const char *label)
{
    if (setsockopt(fd, level, option, &value, sizeof(value)) != 0) {
        log_msg(LOG_ERR, "setsockopt %s failed: %s", label, strerror(errno));
        return false;
    }
    return true;
}

static int open_vrrp_socket(const char *ifname, int ifindex, uint32_t local_ip)
{
    const int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, VRRP_IP_PROTOCOL);
    if (fd < 0) {
        log_msg(LOG_ERR, "VRRP raw socket failed: %s", strerror(errno));
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   (socklen_t)strlen(ifname) + 1u) != 0) {
        log_msg(LOG_ERR, "SO_BINDTODEVICE failed: %s", strerror(errno));
        (void)close(fd);
        return -1;
    }
    if (!set_sockopt_int(fd, IPPROTO_IP, IP_HDRINCL, 1, "IP_HDRINCL") ||
        !set_sockopt_int(fd, IPPROTO_IP, IP_TTL, 255, "IP_TTL") ||
        !set_sockopt_int(fd, IPPROTO_IP, IP_MULTICAST_TTL, 255, "IP_MULTICAST_TTL") ||
        !set_sockopt_int(fd, IPPROTO_IP, IP_MULTICAST_LOOP, 0, "IP_MULTICAST_LOOP")) {
        (void)close(fd);
        return -1;
    }
    struct ip_mreqn membership;
    memset(&membership, 0, sizeof(membership));
    membership.imr_multiaddr.s_addr = htonl(VRRP_MULTICAST);
    membership.imr_address.s_addr = htonl(local_ip);
    membership.imr_ifindex = ifindex;
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                   &membership, sizeof(membership)) != 0) {
        log_msg(LOG_ERR, "IP_ADD_MEMBERSHIP failed: %s", strerror(errno));
        (void)close(fd);
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF,
                   &membership, sizeof(membership)) != 0) {
        log_msg(LOG_ERR, "IP_MULTICAST_IF failed: %s", strerror(errno));
        (void)close(fd);
        return -1;
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        log_msg(LOG_ERR, "fcntl O_NONBLOCK failed: %s", strerror(errno));
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int open_vrrp_tx_socket(const char *ifname)
{
    const int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, VRRP_IP_PROTOCOL);
    if (fd < 0) {
        log_msg(LOG_ERR, "VRRP transmit socket failed: %s", strerror(errno));
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   (socklen_t)strlen(ifname) + 1u) != 0) {
        log_msg(LOG_ERR, "VRRP transmit SO_BINDTODEVICE failed: %s",
                strerror(errno));
        (void)close(fd);
        return -1;
    }
    if (!set_sockopt_int(fd, IPPROTO_IP, IP_HDRINCL, 1, "IP_HDRINCL") ||
        !set_sockopt_int(fd, IPPROTO_IP, IP_TTL, 255, "IP_TTL") ||
        !set_sockopt_int(fd, IPPROTO_IP, IP_MULTICAST_TTL, 255,
                         "IP_MULTICAST_TTL") ||
        !set_sockopt_int(fd, IPPROTO_IP, IP_MULTICAST_LOOP, 0,
                         "IP_MULTICAST_LOOP")) {
        (void)close(fd);
        return -1;
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        log_msg(LOG_ERR, "fcntl O_NONBLOCK failed: %s", strerror(errno));
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int open_garp_socket(void)
{
    /* Protocol 0 keeps this send-only socket from queuing received ARP frames. */
    const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        log_msg(LOG_ERR, "GARP packet socket failed: %s", strerror(errno));
        return -1;
    }
    return fd;
}

static bool send_advert(int fd, const struct iface_info *ifc,
                        const struct tinyvrrp_config *cfg, uint8_t priority)
{
    uint8_t packet[VRRP_ADVERT_PACKET_LEN];
    const size_t len = vrrp_build_advert(packet, sizeof(packet), ifc->ipv4,
                                         cfg->vrid, priority,
                                         config_advert_cs(cfg), cfg->vip);
    if (len == 0u) {
        log_msg(LOG_ERR, "failed to encode VRRP advertisement");
        return false;
    }
    struct sockaddr_in destination;
    memset(&destination, 0, sizeof(destination));
    destination.sin_family = AF_INET;
    destination.sin_addr.s_addr = htonl(VRRP_MULTICAST);
    const ssize_t sent = sendto(fd, packet, len, 0,
                                (const struct sockaddr *)&destination,
                                sizeof(destination));
    if (sent != (ssize_t)len) {
        log_msg(LOG_ERR, "send VRRP advertisement failed: %s",
                sent < 0 ? strerror(errno) : "short send");
        return false;
    }
    return true;
}

static void store_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)(value & 0xffu);
}

static void store_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)(value & 0xffu);
}

static bool send_garp(int fd, const struct iface_info *ifc,
                      const struct tinyvrrp_config *cfg)
{
    uint8_t frame[GARP_FRAME_LEN];
    memset(frame, 0, sizeof(frame));
    memset(frame, 0xff, 6u);
    memcpy(frame + 6, ifc->mac, 6u);
    store_be16(frame + 12, ETH_P_ARP);
    uint8_t *arp = frame + 14;
    store_be16(arp + 0, 1u);
    store_be16(arp + 2, ETH_P_IP);
    arp[4] = 6u;
    arp[5] = 4u;
    store_be16(arp + 6, 1u);
    memcpy(arp + 8, ifc->mac, 6u);
    store_be32(arp + 14, cfg->vip);
    store_be32(arp + 24, cfg->vip);

    struct sockaddr_ll destination;
    memset(&destination, 0, sizeof(destination));
    destination.sll_family = AF_PACKET;
    destination.sll_protocol = htons(ETH_P_ARP);
    destination.sll_ifindex = ifc->ifindex;
    destination.sll_halen = 6u;
    memset(destination.sll_addr, 0xff, 6u);

    bool ok = true;
    for (unsigned i = 0; i < GARP_COUNT; i++) {
        const ssize_t sent = sendto(fd, frame, sizeof(frame), 0,
                                    (const struct sockaddr *)&destination,
                                    sizeof(destination));
        if (sent != (ssize_t)sizeof(frame)) {
            log_msg(LOG_ERR, "gratuitous ARP send failed: %s",
                    sent < 0 ? strerror(errno) : "short send");
            ok = false;
        }
    }
    if (ok) {
        log_msg(LOG_INFO, "sent %u gratuitous ARP frames", (unsigned)GARP_COUNT);
    }
    return ok;
}

static void wait_poll_slice(void)
{
    (void)poll(nullptr, 0, (int)CHILD_POLL_MS);
}

static bool wait_child(pid_t pid, int *status, bool *timed_out)
{
    if (timed_out != nullptr) {
        *timed_out = false;
    }
    const uint64_t deadline = now_ms() + CHILD_TIMEOUT_MS;
    for (unsigned attempt = 0; attempt < CHILD_WAIT_MAX_POLLS; attempt++) {
        const pid_t result = waitpid(pid, status, WNOHANG);
        if (result == pid) {
            return true;
        }
        if (result < 0 && errno != EINTR) {
            return false;
        }
        if (now_ms() >= deadline) {
            break;
        }
        wait_poll_slice();
    }
    if (timed_out != nullptr) {
        *timed_out = true;
    }
    if (kill(pid, SIGKILL) != 0 && errno != ESRCH) {
        log_msg(LOG_ERR, "failed to kill timed-out child %d: %s",
                (int)pid, strerror(errno));
    }
    for (unsigned attempt = 0; attempt < CHILD_REAP_MAX_POLLS; attempt++) {
        const pid_t result = waitpid(pid, status, WNOHANG);
        if (result == pid) {
            return true;
        }
        if (result < 0 && errno != EINTR) {
            return false;
        }
        wait_poll_slice();
    }
    return false;
}

static int run_command(char *const argv[], bool quiet)
{
    const pid_t pid = fork();
    if (pid < 0) {
        log_msg(LOG_ERR, "fork failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        if (quiet) {
            const int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                if (dup2(devnull, STDOUT_FILENO) < 0 ||
                    dup2(devnull, STDERR_FILENO) < 0) {
                    if (devnull > STDERR_FILENO) {
                        (void)close(devnull);
                    }
                    _exit(126);
                }
                if (devnull > STDERR_FILENO) {
                    (void)close(devnull);
                }
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    bool timed_out = false;
    if (!wait_child(pid, &status, &timed_out)) {
        log_msg(LOG_ERR, "waitpid failed: %s", strerror(errno));
        return -1;
    }
    if (timed_out) {
        log_msg(LOG_ERR, "command '%s' timed out after %u ms",
                argv[0], (unsigned)CHILD_TIMEOUT_MS);
        return -1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return -1;
}

struct vip_prefix_set {
    uint8_t prefixes[VIP_PREFIX_MAX];
    unsigned count;
};

static void prefix_set_add(struct vip_prefix_set *set, uint8_t prefix)
{
    if (set == nullptr || prefix > 32u || set->count >= VIP_PREFIX_MAX) {
        return;
    }
    for (unsigned i = 0; i < set->count; i++) {
        if (set->prefixes[i] == prefix) {
            return;
        }
    }
    set->prefixes[set->count] = prefix;
    set->count++;
}

static bool ifa_local(const struct ifaddrmsg *ifa, int attr_len, uint32_t *out)
{
    if (ifa == nullptr || out == nullptr || attr_len <= 0) {
        return false;
    }
    int remaining = attr_len;
    uint32_t address = 0;
    uint32_t local = 0;
    bool have_address = false;
    bool have_local = false;
    const struct rtattr *rta = IFA_RTA(ifa);
    for (unsigned i = 0; i < 64u && RTA_OK(rta, remaining); i++,
         rta = RTA_NEXT(rta, remaining)) {
        if (RTA_PAYLOAD(rta) < sizeof(uint32_t)) {
            continue;
        }
        uint32_t value = 0;
        memcpy(&value, RTA_DATA(rta), sizeof(value));
        if (rta->rta_type == IFA_LOCAL) {
            local = ntohl(value);
            have_local = true;
        } else if (rta->rta_type == IFA_ADDRESS) {
            address = ntohl(value);
            have_address = true;
        }
    }
    if (have_local) {
        *out = local;
        return true;
    }
    if (have_address) {
        *out = address;
        return true;
    }
    return false;
}

enum netlink_step {
    NETLINK_STEP_MORE = 0,
    NETLINK_STEP_DONE,
    NETLINK_STEP_FAILED
};

static int netlink_open_route(void)
{
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        log_msg(LOG_WARNING, "netlink socket failed: %s", strerror(errno));
        return -1;
    }
    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(fd, (const struct sockaddr *)&local, sizeof(local)) != 0) {
        log_msg(LOG_WARNING, "netlink bind failed: %s", strerror(errno));
        (void)close(fd);
        return -1;
    }
    return fd;
}

static bool netlink_addattr(struct nlmsghdr *hdr, size_t maxlen, int type,
                            const void *data, size_t len)
{
    if (hdr == nullptr) {
        return false;
    }
    const size_t attr_len = RTA_LENGTH(len);
    const size_t offset = NLMSG_ALIGN(hdr->nlmsg_len);
    const size_t newlen = offset + RTA_ALIGN(attr_len);
    if (newlen > maxlen) {
        return false;
    }
    struct rtattr *rta = (struct rtattr *)((char *)hdr + offset);
    rta->rta_type = (unsigned short)type;
    rta->rta_len = (unsigned short)attr_len;
    if (len > 0u && data != nullptr) {
        memcpy(RTA_DATA(rta), data, len);
    }
    hdr->nlmsg_len = (unsigned int)newlen;
    return true;
}

static struct rtattr *netlink_nest_start(struct nlmsghdr *hdr, size_t maxlen,
                                         int type)
{
    const size_t offset = NLMSG_ALIGN(hdr->nlmsg_len);
    if (!netlink_addattr(hdr, maxlen, type, nullptr, 0u)) {
        return nullptr;
    }
    return (struct rtattr *)((char *)hdr + offset);
}

static void netlink_nest_end(struct nlmsghdr *hdr, struct rtattr *nest)
{
    if (hdr == nullptr || nest == nullptr) {
        return;
    }
    nest->rta_len = (unsigned short)((char *)hdr + hdr->nlmsg_len -
                                     (char *)nest);
}

static bool netlink_wait_ack(int fd)
{
    bool done = false;
    bool ok = false;
    uint8_t buffer[NETLINK_DUMP_BUF];
    for (unsigned poll_count = 0;
         !done && poll_count < NETLINK_DUMP_MAX_POLLS; poll_count++) {
        struct pollfd descriptor;
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        const int ready = poll(&descriptor, 1, (int)CHILD_TIMEOUT_MS);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_ERR, "netlink poll failed: %s", strerror(errno));
            return false;
        }
        if (ready == 0) {
            log_msg(LOG_ERR, "netlink acknowledgement timed out");
            return false;
        }
        const ssize_t received = recv(fd, buffer, sizeof(buffer), 0);
        if (received <= 0) {
            if (received < 0 && errno == EINTR) {
                continue;
            }
            if (received < 0) {
                log_msg(LOG_ERR, "netlink receive failed: %s", strerror(errno));
            }
            return false;
        }
        size_t remaining = (size_t)received;
        uint8_t *cursor = buffer;
        while (remaining >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr *nh = (struct nlmsghdr *)cursor;
            if (nh->nlmsg_len < sizeof(struct nlmsghdr) ||
                nh->nlmsg_len > remaining) {
                break;
            }
            if (nh->nlmsg_type == NLMSG_ERROR) {
                if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                    log_msg(LOG_ERR, "netlink acknowledgement too short");
                    return false;
                }
                const struct nlmsgerr *error = NLMSG_DATA(nh);
                if (error->error != 0) {
                    log_msg(LOG_ERR, "netlink request failed: %s",
                            strerror(-error->error));
                    return false;
                }
                ok = true;
                done = true;
                break;
            }
            const size_t step = NLMSG_ALIGN(nh->nlmsg_len);
            if (step > remaining) {
                break;
            }
            cursor += step;
            remaining -= step;
        }
    }
    return done && ok;
}

static bool netlink_request(struct nlmsghdr *request)
{
    const int fd = netlink_open_route();
    if (fd < 0) {
        return false;
    }
    request->nlmsg_flags |= NLM_F_ACK;
    request->nlmsg_seq = 1u;
    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;
    bool ok = false;
    const ssize_t sent = sendto(fd, request, request->nlmsg_len, 0,
                                (const struct sockaddr *)&kernel,
                                sizeof(kernel));
    if (sent != (ssize_t)request->nlmsg_len) {
        log_msg(LOG_ERR, "netlink request send failed: %s", strerror(errno));
    } else {
        ok = netlink_wait_ack(fd);
    }
    if (close(fd) != 0) {
        log_msg(LOG_WARNING, "netlink close failed: %s", strerror(errno));
    }
    return ok;
}

static bool interface_delete(int ifindex)
{
    struct {
        struct nlmsghdr hdr;
        struct ifinfomsg info;
    } request;
    memset(&request, 0, sizeof(request));
    request.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(request.info));
    request.hdr.nlmsg_type = RTM_DELLINK;
    request.hdr.nlmsg_flags = NLM_F_REQUEST;
    request.info.ifi_family = AF_UNSPEC;
    request.info.ifi_index = ifindex;
    return netlink_request(&request.hdr);
}

static void cleanup_vmac_runtime(struct vmac_runtime *runtime,
                                 const char *parent)
{
    if (runtime == nullptr) {
        return;
    }
    if (runtime->ifindex > 0 && runtime->name[0] != '\0') {
        sysctl_restore(runtime->name, "arp_ignore",
                       &runtime->vif_arp_ignore);
        if (!interface_delete(runtime->ifindex)) {
            log_msg(LOG_WARNING, "failed to remove virtual-MAC interface %s",
                    runtime->name);
        } else {
            log_msg(LOG_INFO, "removed virtual-MAC interface %s",
                    runtime->name);
        }
        runtime->ifindex = 0;
    }
    sysctl_restore(parent, "arp_ignore", &runtime->parent_arp_ignore);
    sysctl_restore(parent, "arp_announce", &runtime->parent_arp_announce);
}

static bool macvlan_set_up(int ifindex)
{
    struct {
        struct nlmsghdr hdr;
        struct ifinfomsg info;
    } request;
    memset(&request, 0, sizeof(request));
    request.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(request.info));
    request.hdr.nlmsg_type = RTM_NEWLINK;
    request.hdr.nlmsg_flags = NLM_F_REQUEST;
    request.info.ifi_family = AF_UNSPEC;
    request.info.ifi_index = ifindex;
    request.info.ifi_flags = IFF_UP;
    request.info.ifi_change = IFF_UP;
    return netlink_request(&request.hdr);
}

static bool macvlan_create(int parent_ifindex, const char *name,
                           const uint8_t mac[6], int *out_ifindex)
{
    struct {
        struct nlmsghdr hdr;
        struct ifinfomsg info;
        char attrs[NL_ATTR_BUF];
    } request;
    memset(&request, 0, sizeof(request));
    request.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(request.info));
    request.hdr.nlmsg_type = RTM_NEWLINK;
    request.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
    request.info.ifi_family = AF_UNSPEC;
    const uint32_t parent = (uint32_t)parent_ifindex;
    const uint32_t mode = MACVLAN_MODE_BRIDGE;
    const size_t name_len = strlen(name) + 1u;
    bool ok = netlink_addattr(&request.hdr, sizeof(request), IFLA_IFNAME,
                              name, name_len) &&
              netlink_addattr(&request.hdr, sizeof(request), IFLA_LINK,
                              &parent, sizeof(parent)) &&
              netlink_addattr(&request.hdr, sizeof(request), IFLA_ADDRESS,
                              mac, 6u);
    struct rtattr *linkinfo = nullptr;
    struct rtattr *infodata = nullptr;
    if (ok) {
        linkinfo = netlink_nest_start(&request.hdr, sizeof(request),
                                      IFLA_LINKINFO);
        ok = linkinfo != nullptr;
    }
    if (ok) {
        ok = netlink_addattr(&request.hdr, sizeof(request), IFLA_INFO_KIND,
                             "macvlan", sizeof("macvlan"));
    }
    if (ok) {
        infodata = netlink_nest_start(&request.hdr, sizeof(request),
                                      IFLA_INFO_DATA);
        ok = infodata != nullptr;
    }
    if (ok) {
        ok = netlink_addattr(&request.hdr, sizeof(request), IFLA_MACVLAN_MODE,
                             &mode, sizeof(mode));
    }
    if (infodata != nullptr) {
        netlink_nest_end(&request.hdr, infodata);
    }
    if (linkinfo != nullptr) {
        netlink_nest_end(&request.hdr, linkinfo);
    }
    if (!ok) {
        log_msg(LOG_ERR, "failed to build macvlan request for %s", name);
        return false;
    }
    if (!netlink_request(&request.hdr)) {
        log_msg(LOG_ERR, "failed to create macvlan %s on parent index %d",
                name, parent_ifindex);
        return false;
    }
    const int ifindex = (int)if_nametoindex(name);
    if (ifindex <= 0) {
        log_msg(LOG_ERR, "created interface %s is not visible", name);
        return false;
    }
    if (out_ifindex != nullptr) {
        *out_ifindex = ifindex;
    }
    return true;
}

static void disable_interface_ipv6(const char *ifname)
{
    char path[FILE_PATH_MAX];
    const int written = snprintf(path, sizeof(path),
                                 "/proc/sys/net/ipv6/conf/%s/disable_ipv6",
                                 ifname);
    if (written <= 0 || (size_t)written >= sizeof(path)) {
        return;
    }
    unsigned current = 0;
    if (!read_uint_file(path, &current)) {
        return;
    }
    if (current == 1u) {
        return;
    }
    if (!write_text_file(path, "1\n")) {
        log_msg(LOG_WARNING, "failed to disable IPv6 on %s: %s",
                ifname, strerror(errno));
    }
}

static bool prepare_vmac_interface(const char *parent, int parent_ifindex,
                                   uint8_t vrid, const uint8_t vmac[6],
                                   char *name, size_t cap, int *out_ifindex)
{
    if (!format_vmac_ifname(parent_ifindex, vrid, name, cap)) {
        log_msg(LOG_ERR, "failed to format virtual-MAC interface name");
        return false;
    }
    const unsigned existing = if_nametoindex(name);
    if (existing != 0u) {
        char path[FILE_PATH_MAX];
        const int written = snprintf(path, sizeof(path),
                                     "/sys/class/net/%s/iflink", name);
        unsigned iflink = 0;
        uint8_t existing_mac[6];
        const bool stale =
            written > 0 && (size_t)written < sizeof(path) &&
            read_uint_file(path, &iflink) &&
            (int)iflink == parent_ifindex &&
            get_interface_mac(name, existing_mac) &&
            memcmp(existing_mac, vmac, 6u) == 0;
        if (!stale) {
            log_msg(LOG_ERR, "interface %s exists and is not a stale "
                    "tinyvrrp macvlan on %s", name, parent);
            return false;
        }
        if (!interface_delete((int)existing)) {
            log_msg(LOG_ERR, "failed to remove stale interface %s", name);
            return false;
        }
        log_msg(LOG_INFO, "removed stale virtual-MAC interface %s", name);
    }
    if (!macvlan_create(parent_ifindex, name, vmac, out_ifindex)) {
        log_msg(LOG_ERR, "failed to create virtual-MAC interface %s on %s",
                name, parent);
        return false;
    }
    disable_interface_ipv6(name);
    const int ifindex = out_ifindex != nullptr ? *out_ifindex : 0;
    if (ifindex <= 0 || !macvlan_set_up(ifindex)) {
        log_msg(LOG_ERR, "failed to bring up virtual-MAC interface %s", name);
        if (ifindex > 0) {
            (void)interface_delete(ifindex);
            *out_ifindex = 0;
        }
        return false;
    }
    uint8_t actual[6];
    if (!get_interface_mac(name, actual) ||
        memcmp(actual, vmac, 6u) != 0) {
        log_msg(LOG_ERR, "virtual-MAC interface %s has unexpected MAC", name);
        if (out_ifindex != nullptr && *out_ifindex > 0) {
            (void)interface_delete(*out_ifindex);
            *out_ifindex = 0;
        }
        return false;
    }
    log_msg(LOG_INFO, "created virtual-MAC interface %s (%02x:%02x:%02x:"
            "%02x:%02x:%02x)", name, vmac[0], vmac[1], vmac[2], vmac[3],
            vmac[4], vmac[5]);
    return true;
}

static void daemon_state_close(struct daemon_state *state)
{
    if (state == nullptr) {
        return;
    }
    if (state->vrrp_tx_fd >= 0 && state->vrrp_tx_fd != state->vrrp_rx_fd) {
        (void)close(state->vrrp_tx_fd);
    }
    if (state->vrrp_rx_fd >= 0) {
        (void)close(state->vrrp_rx_fd);
    }
    if (state->garp_fd >= 0) {
        (void)close(state->garp_fd);
    }
    state->vrrp_rx_fd = -1;
    state->vrrp_tx_fd = -1;
    state->garp_fd = -1;
    if (state->cfg != nullptr) {
        cleanup_vmac_runtime(&state->vmac, state->cfg->interface);
    }
}

static bool setup_vmac_for_state(struct daemon_state *state,
                                 const struct iface_info *parent)
{
    const struct tinyvrrp_config *cfg = state->cfg;
    uint8_t vmac_mac[6];
    vrrp_vmac_address(cfg->vrid, vmac_mac);
    if (!sysctl_raise(cfg->interface, "arp_ignore", 1u, "1\n",
                      &state->vmac.parent_arp_ignore) ||
        !sysctl_raise(cfg->interface, "arp_announce", 2u, "2\n",
                      &state->vmac.parent_arp_announce) ||
        !prepare_vmac_interface(cfg->interface, parent->ifindex, cfg->vrid,
                                vmac_mac, state->vmac.name,
                                sizeof(state->vmac.name),
                                &state->vmac.ifindex) ||
        !sysctl_raise(state->vmac.name, "arp_ignore", 1u, "1\n",
                      &state->vmac.vif_arp_ignore)) {
        log_msg(LOG_ERR, "shared virtual-MAC setup failed");
        return false;
    }
    state->send_ifc.ifindex = state->vmac.ifindex;
    memcpy(state->send_ifc.mac, vmac_mac, sizeof(state->send_ifc.mac));
    state->vip_ifname = state->vmac.name;
    return true;
}

static bool daemon_state_init(struct daemon_state *state,
                              const struct tinyvrrp_config *cfg)
{
    memset(state, 0, sizeof(*state));
    state->cfg = cfg;
    state->vrrp_rx_fd = -1;
    state->vrrp_tx_fd = -1;
    state->garp_fd = -1;
    struct iface_info parent;
    if (!resolve_interface(cfg->interface, &parent)) {
        return false;
    }
    char vip_text[16];
    if (!format_ipv4(cfg->vip, vip_text, sizeof(vip_text))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        return false;
    }
    if (parent.ipv4 == cfg->vip) {
        log_msg(LOG_ERR, "VIP %s equals the interface primary IPv4 address",
                vip_text);
        return false;
    }
    state->send_ifc = parent;
    state->vip_ifname = cfg->interface;
    if (cfg->vmac && !setup_vmac_for_state(state, &parent)) {
        daemon_state_close(state);
        return false;
    }
    state->vrrp_rx_fd = open_vrrp_socket(cfg->interface, parent.ifindex,
                                         parent.ipv4);
    if (state->vrrp_rx_fd < 0) {
        daemon_state_close(state);
        return false;
    }
    state->vrrp_tx_fd = state->vrrp_rx_fd;
    if (cfg->vmac) {
        state->vrrp_tx_fd = open_vrrp_tx_socket(state->vip_ifname);
        if (state->vrrp_tx_fd < 0) {
            daemon_state_close(state);
            return false;
        }
    }
    state->garp_fd = open_garp_socket();
    if (state->garp_fd < 0 || !install_signal_handlers()) {
        daemon_state_close(state);
        return false;
    }
    return true;
}

static bool netlink_send_address_dump(int fd)
{
    struct {
        struct nlmsghdr hdr;
        struct ifaddrmsg ifa;
    } request;
    memset(&request, 0, sizeof(request));
    request.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(request.ifa));
    request.hdr.nlmsg_type = RTM_GETADDR;
    request.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.hdr.nlmsg_seq = 1u;
    request.ifa.ifa_family = AF_INET;
    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;
    if (sendto(fd, &request, request.hdr.nlmsg_len, 0,
               (const struct sockaddr *)&kernel, sizeof(kernel)) !=
        (ssize_t)request.hdr.nlmsg_len) {
        log_msg(LOG_WARNING, "netlink dump request failed: %s", strerror(errno));
        return false;
    }
    return true;
}

static enum netlink_step netlink_parse_message(struct nlmsghdr *nh,
                                                int ifindex, uint32_t vip,
                                                struct vip_prefix_set *set)
{
    if (nh->nlmsg_type == NLMSG_DONE) {
        return NETLINK_STEP_DONE;
    }
    if (nh->nlmsg_type == NLMSG_ERROR) {
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
            log_msg(LOG_WARNING, "netlink error message too short");
            return NETLINK_STEP_FAILED;
        }
        const struct nlmsgerr *error = NLMSG_DATA(nh);
        if (error->error != 0) {
            log_msg(LOG_WARNING, "netlink dump failed: %s",
                    strerror(-error->error));
            return NETLINK_STEP_FAILED;
        }
        return NETLINK_STEP_DONE;
    }
    if (nh->nlmsg_type != RTM_NEWADDR ||
        nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) {
        return NETLINK_STEP_MORE;
    }
    const struct ifaddrmsg *ifa = NLMSG_DATA(nh);
    if (ifa->ifa_family != AF_INET || (int)ifa->ifa_index != ifindex) {
        return NETLINK_STEP_MORE;
    }
    const int attr_len =
        (int)nh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*ifa));
    uint32_t address = 0;
    if (ifa_local(ifa, attr_len, &address) && address == vip) {
        prefix_set_add(set, ifa->ifa_prefixlen);
    }
    return NETLINK_STEP_MORE;
}

static enum netlink_step netlink_parse_datagram(uint8_t *data, size_t len,
                                                int ifindex, uint32_t vip,
                                                struct vip_prefix_set *set)
{
    size_t remaining = len;
    while (remaining >= sizeof(struct nlmsghdr)) {
        struct nlmsghdr *nh = (struct nlmsghdr *)data;
        if (nh->nlmsg_len < sizeof(struct nlmsghdr) ||
            nh->nlmsg_len > remaining) {
            break;
        }
        const enum netlink_step step =
            netlink_parse_message(nh, ifindex, vip, set);
        if (step != NETLINK_STEP_MORE) {
            return step;
        }
        const size_t step_len = NLMSG_ALIGN(nh->nlmsg_len);
        if (step_len > remaining) {
            break;
        }
        data += step_len;
        remaining -= step_len;
    }
    return NETLINK_STEP_MORE;
}

static bool netlink_read_dump(int fd, int ifindex, uint32_t vip,
                              struct vip_prefix_set *out)
{
    bool done = false;
    bool ok = false;
    union {
        struct nlmsghdr align;
        uint8_t bytes[NETLINK_DUMP_BUF];
    } buffer;
    for (unsigned poll_count = 0;
         !done && poll_count < NETLINK_DUMP_MAX_POLLS; poll_count++) {
        struct pollfd descriptor;
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        const int ready = poll(&descriptor, 1, (int)CHILD_TIMEOUT_MS);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_WARNING, "netlink poll failed: %s", strerror(errno));
            break;
        }
        if (ready == 0) {
            log_msg(LOG_WARNING, "netlink dump timed out");
            break;
        }
        const ssize_t received = recv(fd, buffer.bytes, sizeof(buffer.bytes), 0);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_WARNING, "netlink receive failed: %s", strerror(errno));
            break;
        }
        if (received == 0) {
            break;
        }
        const enum netlink_step step = netlink_parse_datagram(
            buffer.bytes, (size_t)received, ifindex, vip, out);
        if (step == NETLINK_STEP_DONE) {
            done = true;
            ok = true;
        } else if (step == NETLINK_STEP_FAILED) {
            done = true;
            ok = false;
        }
    }
    if (!done) {
        log_msg(LOG_WARNING, "netlink address dump incomplete");
    }
    return ok;
}

static bool collect_vip_prefixes(int ifindex, uint32_t vip,
                                 struct vip_prefix_set *out)
{
    if (out == nullptr) {
        return false;
    }
    out->count = 0;
    const int fd = netlink_open_route();
    if (fd < 0) {
        return false;
    }
    bool ok = false;
    if (netlink_send_address_dump(fd)) {
        ok = netlink_read_dump(fd, ifindex, vip, out);
    }
    if (close(fd) != 0) {
        log_msg(LOG_WARNING, "netlink close failed: %s", strerror(errno));
    }
    return ok;
}

static bool vip_remove_cidr(const char *ifname, char *cidr,
                            bool report_failure)
{
    char *const argv[] = {
        (char *)"ip", (char *)"addr", (char *)"del", cidr,
        (char *)"dev", (char *)ifname, nullptr
    };
    const int result = run_command(argv, !report_failure);
    if (result == 0) {
        log_msg(LOG_INFO, "removed VIP %s from %s", cidr, ifname);
        return true;
    }
    if (report_failure) {
        log_msg(LOG_ERR, "failed to remove VIP %s from %s (status %d)",
                cidr, ifname, result);
    } else {
        log_msg(LOG_INFO, "no stale VIP %s on %s", cidr, ifname);
    }
    return false;
}

static bool vip_add(const struct tinyvrrp_config *cfg, const char *ifname)
{
    char cidr[24];
    if (!format_cidr(cfg->vip, cfg->vip_prefix, cidr, sizeof(cidr))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        return false;
    }
    /* noprefixroute keeps the kernel from changing the main routing table. */
    char *const argv[] = {
        (char *)"ip", (char *)"addr", (char *)"add", cidr,
        (char *)"dev", (char *)ifname, (char *)"noprefixroute", nullptr
    };
    const int result = run_command(argv, false);
    if (result != 0) {
        log_msg(LOG_ERR, "failed to add VIP %s on %s (status %d)",
                cidr, ifname, result);
        return false;
    }
    log_msg(LOG_INFO, "added VIP %s on %s", cidr, ifname);
    return true;
}

static bool vip_remove(const struct tinyvrrp_config *cfg, const char *ifname,
                       bool report_failure)
{
    char configured_cidr[24];
    if (!format_cidr(cfg->vip, cfg->vip_prefix, configured_cidr,
                     sizeof(configured_cidr))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        return false;
    }
    struct vip_prefix_set prefixes;
    memset(&prefixes, 0, sizeof(prefixes));
    const unsigned ifindex = if_nametoindex(ifname);
    bool collected = false;
    if (ifindex != 0u) {
        collected = collect_vip_prefixes((int)ifindex, cfg->vip, &prefixes);
    } else {
        log_msg(LOG_WARNING, "interface %s index lookup failed: %s",
                ifname, strerror(errno));
    }
    if (prefixes.count == 0u) {
        if (!collected) {
            return vip_remove_cidr(ifname, configured_cidr, report_failure);
        }
        if (report_failure) {
            log_msg(LOG_ERR, "failed to remove VIP %s from %s (not present)",
                    configured_cidr, ifname);
        } else {
            log_msg(LOG_INFO, "no stale VIP %s on %s",
                    configured_cidr, ifname);
        }
        return false;
    }
    bool any_removed = false;
    for (unsigned i = 0; i < prefixes.count; i++) {
        char cidr[24];
        if (!format_cidr(cfg->vip, prefixes.prefixes[i], cidr, sizeof(cidr))) {
            log_msg(LOG_ERR, "failed to format stale VIP address");
            continue;
        }
        if (vip_remove_cidr(ifname, cidr, true)) {
            any_removed = true;
        }
    }
    return any_removed;
}

static void run_notify(const struct tinyvrrp_config *cfg, const char *state)
{
    if (!cfg->has_notify) {
        return;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        log_msg(LOG_ERR, "notify fork failed: %s", strerror(errno));
        return;
    }
    if (pid == 0) {
        char *const argv[] = { (char *)cfg->notify, (char *)state, nullptr };
        execv(cfg->notify, argv);
        _exit(127);
    }
    int status = 0;
    bool timed_out = false;
    if (!wait_child(pid, &status, &timed_out)) {
        log_msg(LOG_ERR, "notify waitpid failed: %s", strerror(errno));
        return;
    }
    if (timed_out) {
        log_msg(LOG_WARNING, "notify %s timed out after %u ms",
                state, (unsigned)CHILD_TIMEOUT_MS);
        return;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        log_msg(LOG_INFO, "notify %s succeeded", state);
    } else if (WIFEXITED(status)) {
        log_msg(LOG_WARNING, "notify %s exited with status %d",
                state, WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        log_msg(LOG_WARNING, "notify %s killed by signal %d",
                state, WTERMSIG(status));
    } else {
        log_msg(LOG_WARNING, "notify %s failed", state);
    }
}

static void release_vip_and_notify(const struct tinyvrrp_config *cfg,
                                   const char *ifname)
{
    run_notify(cfg, "BACKUP");
    (void)vip_remove(cfg, ifname, true);
}

static bool enter_master(int vrrp_tx_fd, int garp_fd,
                         const struct tinyvrrp_config *cfg,
                         const struct iface_info *ifc,
                         const char *vip_ifname,
                         struct vrrp_machine *machine)
{
    if (!vip_add(cfg, vip_ifname)) {
        log_msg(LOG_ERR, "VIP add failed; not claiming MASTER");
        vrrp_machine_takeover_failed(machine, now_ms());
        return false;
    }
    (void)send_advert(vrrp_tx_fd, ifc, cfg, cfg->priority);
    (void)send_garp(garp_fd, ifc, cfg);
    run_notify(cfg, "MASTER");
    return true;
}

static void handle_packet(const uint8_t *data, size_t len, int vrrp_tx_fd,
                          const struct tinyvrrp_config *cfg,
                          const struct iface_info *ifc,
                          const char *vip_ifname,
                          struct vrrp_machine *machine)
{
    struct vrrp_advert advert;
    enum vrrp_parse_error error = VRRP_PARSE_OK;
    if (!vrrp_parse_advert(data, len, cfg->vrid, config_advert_cs(cfg),
                           cfg->vip, &advert, &error)) {
        log_msg(LOG_WARNING, "discarding VRRP packet: %s",
                vrrp_parse_error_str(error));
        return;
    }
    const unsigned action = vrrp_machine_on_advert(
        machine, advert.priority, advert.src_ip, now_ms());
    if ((action & VRRP_ACT_SEND_ADVERT) != 0u) {
        (void)send_advert(vrrp_tx_fd, ifc, cfg, cfg->priority);
    }
    if ((action & VRRP_ACT_TO_BACKUP) != 0u) {
        char source[16];
        if (!format_ipv4(advert.src_ip, source, sizeof(source))) {
            memcpy(source, "?", 2u);
        }
        log_msg(LOG_NOTICE, "state MASTER -> BACKUP (advertisement prio %u from %s)",
                (unsigned)advert.priority, source);
        release_vip_and_notify(cfg, vip_ifname);
    }
}

static void receive_packets(int vrrp_rx_fd, int vrrp_tx_fd,
                            const struct tinyvrrp_config *cfg,
                            const struct iface_info *ifc,
                            const char *vip_ifname,
                            struct vrrp_machine *machine)
{
    for (unsigned i = 0; i < RX_BATCH_MAX; i++) {
        uint8_t buffer[VRRP_MAX_PACKET_LEN];
        const ssize_t received = recvfrom(vrrp_rx_fd, buffer, sizeof(buffer),
                                          MSG_DONTWAIT, nullptr, nullptr);
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_WARNING, "VRRP receive failed: %s", strerror(errno));
            return;
        }
        if (received == 0) {
            continue;
        }
        handle_packet(buffer, (size_t)received, vrrp_tx_fd, cfg, ifc,
                      vip_ifname, machine);
    }
}

static int compute_timeout(const struct vrrp_machine *machine, uint64_t now)
{
    const uint64_t deadline = vrrp_machine_next_deadline_ms(machine);
    if (deadline == 0u) {
        return 1000;
    }
    if (deadline <= now) {
        return 0;
    }
    uint64_t difference = deadline - now;
    if (difference > 1000u) {
        difference = 1000u;
    }
    return (int)difference;
}

static void process_timer(int vrrp_tx_fd, int garp_fd,
                          const struct tinyvrrp_config *cfg,
                          const struct iface_info *ifc,
                          const char *vip_ifname,
                          struct vrrp_machine *machine)
{
    const unsigned action = vrrp_machine_on_timer(machine, now_ms());
    if ((action & VRRP_ACT_TO_MASTER) != 0u) {
        if (enter_master(vrrp_tx_fd, garp_fd, cfg, ifc, vip_ifname, machine)) {
            log_msg(LOG_NOTICE, "state BACKUP -> MASTER");
        } else {
            log_msg(LOG_WARNING, "failed to become MASTER; retrying in BACKUP");
        }
        return;
    }
    if ((action & VRRP_ACT_SEND_ADVERT) != 0u) {
        (void)send_advert(vrrp_tx_fd, ifc, cfg, cfg->priority);
    }
}

static bool event_loop(int vrrp_rx_fd, int vrrp_tx_fd, int garp_fd,
                       const struct tinyvrrp_config *cfg,
                       const struct iface_info *ifc,
                       const char *vip_ifname,
                       struct vrrp_machine *machine)
{
    for (;;) {
        if (g_terminate) {
            return true;
        }
        process_timer(vrrp_tx_fd, garp_fd, cfg, ifc, vip_ifname, machine);
        if (g_terminate) {
            return true;
        }
        const int timeout = compute_timeout(machine, now_ms());
        struct pollfd descriptor;
        descriptor.fd = vrrp_rx_fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        const int ready = poll(&descriptor, 1, timeout);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_ERR, "poll failed: %s", strerror(errno));
            return false;
        }
        if (ready == 0) {
            continue;
        }
        if ((descriptor.revents & POLLIN) != 0) {
            receive_packets(vrrp_rx_fd, vrrp_tx_fd, cfg, ifc, vip_ifname,
                            machine);
        }
        if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            log_msg(LOG_ERR, "VRRP socket error (revents 0x%x)",
                    (unsigned)descriptor.revents);
            return false;
        }
    }
}

static void shutdown_daemon(int vrrp_tx_fd, const struct tinyvrrp_config *cfg,
                            const struct iface_info *ifc,
                            const char *vip_ifname,
                            struct vrrp_machine *machine)
{
    const enum vrrp_state previous = machine->state;
    const unsigned action = vrrp_machine_on_shutdown(machine, now_ms());
    if ((action & VRRP_ACT_SEND_PRIO0) != 0u) {
        log_msg(LOG_NOTICE, "graceful shutdown: sending priority-0 advertisement");
        (void)send_advert(vrrp_tx_fd, ifc, cfg, 0);
    }
    if ((action & VRRP_ACT_TO_BACKUP) != 0u) {
        log_msg(LOG_NOTICE, "state MASTER -> INIT (shutdown)");
        release_vip_and_notify(cfg, vip_ifname);
    } else {
        log_msg(LOG_NOTICE, "state %s -> INIT (shutdown)",
                previous == VRRP_STATE_BACKUP ? "BACKUP" : "INIT");
    }
}

static bool daemonize(void)
{
    const int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) {
        log_msg(LOG_ERR, "open /dev/null failed: %s", strerror(errno));
        return false;
    }
    pid_t pid = fork();
    if (pid < 0) {
        log_msg(LOG_ERR, "fork failed: %s", strerror(errno));
        (void)close(devnull);
        return false;
    }
    if (pid > 0) {
        (void)close(devnull);
        _exit(0);
    }
    if (setsid() < 0) {
        (void)close(devnull);
        _exit(1);
    }
    pid = fork();
    if (pid < 0) {
        (void)close(devnull);
        _exit(1);
    }
    if (pid > 0) {
        (void)close(devnull);
        _exit(0);
    }
    umask(022);
    if (dup2(devnull, STDIN_FILENO) < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
        dup2(devnull, STDERR_FILENO) < 0) {
        (void)close(devnull);
        _exit(1);
    }
    if (devnull > STDERR_FILENO) {
        (void)close(devnull);
    }
    g_foreground = false;
    openlog("tinyvrrpd", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    if (chdir("/") != 0) {
        log_msg(LOG_WARNING, "chdir / failed: %s", strerror(errno));
    }
    return true;
}

static void usage(const char *program)
{
    (void)fprintf(stderr, "usage: %s [-f] [-c PATH]\n", program);
}

static bool parse_args(int argc, char **argv, bool *foreground, const char **config_path)
{
    *foreground = false;
    *config_path = TINYVRRP_DEFAULT_CONFIG;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-f") == 0) {
            *foreground = true;
        } else if (strcmp(argv[i], "-c") == 0) {
            if (i + 1 >= argc) {
                usage(argv[0]);
                return false;
            }
            *config_path = argv[i + 1];
            i++;
        } else {
            usage(argv[0]);
            return false;
        }
    }
    return true;
}

static int run_daemon(const struct tinyvrrp_config *cfg, bool foreground)
{
    struct daemon_state state;
    if (!daemon_state_init(&state, cfg)) {
        return 1;
    }
    if (!foreground && !daemonize()) {
        daemon_state_close(&state);
        return 1;
    }
    char vip_text[16];
    if (!format_ipv4(cfg->vip, vip_text, sizeof(vip_text))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        daemon_state_close(&state);
        return 1;
    }
    log_msg(LOG_INFO, "starting: interface=%s vrid=%u priority=%u advert_int=%u "
            "vip=%s/%u preempt=%u vmac=%u", cfg->interface,
            (unsigned)cfg->vrid, (unsigned)cfg->priority,
            (unsigned)cfg->advert_int, vip_text, (unsigned)cfg->vip_prefix,
            cfg->preempt ? 1u : 0u, cfg->vmac ? 1u : 0u);

    (void)vip_remove(cfg, cfg->interface, false);
    run_notify(cfg, "BACKUP");

    struct vrrp_machine machine;
    vrrp_machine_init(&machine, cfg->priority, cfg->advert_int, cfg->preempt,
                      state.send_ifc.ipv4);
    vrrp_machine_enter_backup(&machine, now_ms());
    log_msg(LOG_NOTICE, "state INIT -> BACKUP");

    const bool loop_ok = event_loop(state.vrrp_rx_fd, state.vrrp_tx_fd,
                                    state.garp_fd, cfg, &state.send_ifc,
                                    state.vip_ifname, &machine);
    shutdown_daemon(state.vrrp_tx_fd, cfg, &state.send_ifc,
                    state.vip_ifname, &machine);
    daemon_state_close(&state);
    if (!g_foreground) {
        closelog();
    }
    return loop_ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    bool foreground = false;
    const char *config_path = nullptr;
    if (!parse_args(argc, argv, &foreground, &config_path)) {
        return 2;
    }
    g_foreground = true;
    struct tinyvrrp_config cfg;
    if (!config_load(&cfg, config_path)) {
        return 1;
    }
    return run_daemon(&cfg, foreground);
}
