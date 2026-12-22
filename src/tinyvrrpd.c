#include "config.h"
#include "machine.h"
#include "packet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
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

struct iface_info {
    int ifindex;
    uint8_t mac[6];
    uint32_t ipv4;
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

static bool format_cidr(const struct tinyvrrp_config *cfg, char *buffer, size_t cap)
{
    char ip[16];
    if (cfg == nullptr || !format_ipv4(cfg->vip, ip, sizeof(ip))) {
        return false;
    }
    const int written = snprintf(buffer, cap, "%s/%u", ip, (unsigned)cfg->vip_prefix);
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

static int open_garp_socket(void)
{
    const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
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

static bool wait_child(pid_t pid, int *status)
{
    for (unsigned i = 0; i < 1000u; i++) {
        const pid_t result = waitpid(pid, status, 0);
        if (result == pid) {
            return true;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        return false;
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
    if (!wait_child(pid, &status)) {
        log_msg(LOG_ERR, "waitpid failed: %s", strerror(errno));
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

static bool vip_add(const struct tinyvrrp_config *cfg)
{
    char cidr[24];
    if (!format_cidr(cfg, cidr, sizeof(cidr))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        return false;
    }
    char *const argv[] = {
        (char *)"ip", (char *)"addr", (char *)"add", cidr,
        (char *)"dev", (char *)cfg->interface, nullptr
    };
    const int result = run_command(argv, false);
    if (result != 0) {
        log_msg(LOG_ERR, "failed to add VIP %s on %s (status %d)",
                cidr, cfg->interface, result);
        return false;
    }
    log_msg(LOG_INFO, "added VIP %s on %s", cidr, cfg->interface);
    return true;
}

static bool vip_remove(const struct tinyvrrp_config *cfg, bool report_failure)
{
    char cidr[24];
    if (!format_cidr(cfg, cidr, sizeof(cidr))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        return false;
    }
    char *const argv[] = {
        (char *)"ip", (char *)"addr", (char *)"del", cidr,
        (char *)"dev", (char *)cfg->interface, nullptr
    };
    const int result = run_command(argv, !report_failure);
    if (result == 0) {
        log_msg(LOG_INFO, "removed VIP %s from %s", cidr, cfg->interface);
        return true;
    }
    if (report_failure) {
        log_msg(LOG_ERR, "failed to remove VIP %s from %s (status %d)",
                cidr, cfg->interface, result);
    } else {
        log_msg(LOG_INFO, "no stale VIP %s on %s", cidr, cfg->interface);
    }
    return false;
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
    if (!wait_child(pid, &status)) {
        log_msg(LOG_ERR, "notify waitpid failed: %s", strerror(errno));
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

static void release_vip_and_notify(const struct tinyvrrp_config *cfg)
{
    run_notify(cfg, "BACKUP");
    (void)vip_remove(cfg, true);
}

static bool enter_master(int vrrp_fd, int garp_fd,
                         const struct tinyvrrp_config *cfg,
                         const struct iface_info *ifc,
                         struct vrrp_machine *machine)
{
    if (!vip_add(cfg)) {
        log_msg(LOG_ERR, "VIP add failed; not claiming MASTER");
        vrrp_machine_takeover_failed(machine, now_ms());
        return false;
    }
    (void)send_garp(garp_fd, ifc, cfg);
    run_notify(cfg, "MASTER");
    (void)send_advert(vrrp_fd, ifc, cfg, cfg->priority);
    return true;
}

static void handle_packet(const uint8_t *data, size_t len, int vrrp_fd,
                          const struct tinyvrrp_config *cfg,
                          const struct iface_info *ifc,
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
        (void)send_advert(vrrp_fd, ifc, cfg, cfg->priority);
    }
    if ((action & VRRP_ACT_TO_BACKUP) != 0u) {
        char source[16];
        if (!format_ipv4(advert.src_ip, source, sizeof(source))) {
            memcpy(source, "?", 2u);
        }
        log_msg(LOG_NOTICE, "state MASTER -> BACKUP (advertisement prio %u from %s)",
                (unsigned)advert.priority, source);
        release_vip_and_notify(cfg);
    }
}

static void receive_packets(int vrrp_fd, const struct tinyvrrp_config *cfg,
                            const struct iface_info *ifc,
                            struct vrrp_machine *machine)
{
    for (unsigned i = 0; i < RX_BATCH_MAX; i++) {
        uint8_t buffer[VRRP_MAX_PACKET_LEN];
        const ssize_t received = recvfrom(vrrp_fd, buffer, sizeof(buffer),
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
        handle_packet(buffer, (size_t)received, vrrp_fd, cfg, ifc, machine);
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

static void process_timer(int vrrp_fd, int garp_fd,
                          const struct tinyvrrp_config *cfg,
                          const struct iface_info *ifc,
                          struct vrrp_machine *machine)
{
    const unsigned action = vrrp_machine_on_timer(machine, now_ms());
    if ((action & VRRP_ACT_TO_MASTER) != 0u) {
        if (enter_master(vrrp_fd, garp_fd, cfg, ifc, machine)) {
            log_msg(LOG_NOTICE, "state BACKUP -> MASTER");
        } else {
            log_msg(LOG_WARNING, "failed to become MASTER; retrying in BACKUP");
        }
        return;
    }
    if ((action & VRRP_ACT_SEND_ADVERT) != 0u) {
        (void)send_advert(vrrp_fd, ifc, cfg, cfg->priority);
    }
}

static void event_loop(int vrrp_fd, int garp_fd,
                       const struct tinyvrrp_config *cfg,
                       const struct iface_info *ifc,
                       struct vrrp_machine *machine)
{
    for (;;) {
        if (g_terminate) {
            break;
        }
        process_timer(vrrp_fd, garp_fd, cfg, ifc, machine);
        if (g_terminate) {
            break;
        }
        const int timeout = compute_timeout(machine, now_ms());
        struct pollfd descriptor;
        descriptor.fd = vrrp_fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        const int ready = poll(&descriptor, 1, timeout);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_ERR, "poll failed: %s", strerror(errno));
            break;
        }
        if (ready == 0) {
            continue;
        }
        if ((descriptor.revents & POLLIN) != 0) {
            receive_packets(vrrp_fd, cfg, ifc, machine);
        }
        if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            log_msg(LOG_ERR, "VRRP socket error (revents 0x%x)",
                    (unsigned)descriptor.revents);
            break;
        }
    }
}

static void shutdown_daemon(int vrrp_fd, const struct tinyvrrp_config *cfg,
                            const struct iface_info *ifc,
                            struct vrrp_machine *machine)
{
    const enum vrrp_state previous = machine->state;
    const unsigned action = vrrp_machine_on_shutdown(machine, now_ms());
    if ((action & VRRP_ACT_SEND_PRIO0) != 0u) {
        log_msg(LOG_NOTICE, "graceful shutdown: sending priority-0 advertisement");
        (void)send_advert(vrrp_fd, ifc, cfg, 0);
    }
    if ((action & VRRP_ACT_TO_BACKUP) != 0u) {
        log_msg(LOG_NOTICE, "state MASTER -> INIT (shutdown)");
        release_vip_and_notify(cfg);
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
    struct iface_info ifc;
    if (!resolve_interface(cfg.interface, &ifc)) {
        return 1;
    }
    char vip_text[16];
    if (!format_ipv4(cfg.vip, vip_text, sizeof(vip_text))) {
        log_msg(LOG_ERR, "failed to format VIP address");
        return 1;
    }
    if (ifc.ipv4 == cfg.vip) {
        log_msg(LOG_ERR, "VIP %s equals the interface primary IPv4 address", vip_text);
        return 1;
    }
    const int vrrp_fd = open_vrrp_socket(cfg.interface, ifc.ifindex, ifc.ipv4);
    if (vrrp_fd < 0) {
        return 1;
    }
    const int garp_fd = open_garp_socket();
    if (garp_fd < 0) {
        (void)close(vrrp_fd);
        return 1;
    }
    if (!install_signal_handlers()) {
        (void)close(vrrp_fd);
        (void)close(garp_fd);
        return 1;
    }
    if (!foreground && !daemonize()) {
        (void)close(vrrp_fd);
        (void)close(garp_fd);
        return 1;
    }
    log_msg(LOG_INFO, "starting: interface=%s vrid=%u priority=%u advert_int=%u "
            "vip=%s/%u preempt=%u", cfg.interface, (unsigned)cfg.vrid,
            (unsigned)cfg.priority, (unsigned)cfg.advert_int, vip_text,
            (unsigned)cfg.vip_prefix, cfg.preempt ? 1u : 0u);

    (void)vip_remove(&cfg, false);
    run_notify(&cfg, "BACKUP");

    struct vrrp_machine machine;
    vrrp_machine_init(&machine, cfg.priority, cfg.advert_int, cfg.preempt, ifc.ipv4);
    vrrp_machine_enter_backup(&machine, now_ms());
    log_msg(LOG_NOTICE, "state INIT -> BACKUP");

    event_loop(vrrp_fd, garp_fd, &cfg, &ifc, &machine);
    shutdown_daemon(vrrp_fd, &cfg, &ifc, &machine);
    (void)close(vrrp_fd);
    (void)close(garp_fd);
    if (!g_foreground) {
        closelog();
    }
    return 0;
}
