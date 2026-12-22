#include "config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

enum config_key {
    KEY_INTERFACE = 0,
    KEY_VRID,
    KEY_PRIORITY,
    KEY_ADVERT_INT,
    KEY_PREEMPT,
    KEY_VIP,
    KEY_NOTIFY,
    KEY_COUNT
};

void config_set_defaults(struct tinyvrrp_config *cfg)
{
    if (cfg == nullptr) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->priority = 100;
    cfg->advert_int = 1;
    cfg->preempt = true;
}

static char *trim(char *text)
{
    if (text == nullptr) {
        return nullptr;
    }
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') {
        text++;
    }
    char *end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' ||
                          end[-1] == '\r' || end[-1] == '\n')) {
        end--;
    }
    *end = '\0';
    return text;
}

static bool parse_uint(const char *text, unsigned min, unsigned max, unsigned *out)
{
    if (text == nullptr || *text == '\0' || out == nullptr || min > max) {
        return false;
    }
    unsigned value = 0;
    for (size_t i = 0; i < 16u; i++) {
        const char c = text[i];
        if (c == '\0') {
            if (value < min || value > max) {
                return false;
            }
            *out = value;
            return true;
        }
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10u + (unsigned)(c - '0');
        if (value > max) {
            return false;
        }
    }
    return false;
}

static int key_lookup(const char *key)
{
    if (key == nullptr) {
        return -1;
    }
    if (strcmp(key, "interface") == 0) {
        return KEY_INTERFACE;
    }
    if (strcmp(key, "vrid") == 0) {
        return KEY_VRID;
    }
    if (strcmp(key, "priority") == 0) {
        return KEY_PRIORITY;
    }
    if (strcmp(key, "advert_int") == 0) {
        return KEY_ADVERT_INT;
    }
    if (strcmp(key, "preempt") == 0) {
        return KEY_PREEMPT;
    }
    if (strcmp(key, "vip") == 0) {
        return KEY_VIP;
    }
    if (strcmp(key, "notify") == 0) {
        return KEY_NOTIFY;
    }
    return -1;
}

static bool valid_interface_name(const char *name)
{
    const size_t len = strlen(name);
    if (len == 0 || len >= IFNAMSIZ) {
        return false;
    }
    for (size_t i = 0; i < IFNAMSIZ; i++) {
        if (name[i] == '\0') {
            return true;
        }
        const unsigned char c = (unsigned char)name[i];
        if (c <= 0x20u || c == 0x7fu) {
            return false;
        }
    }
    return false;
}

static bool parse_vip(const char *text, uint32_t *vip, uint8_t *prefix)
{
    if (text == nullptr || vip == nullptr || prefix == nullptr) {
        return false;
    }
    const char *slash = strchr(text, '/');
    if (slash == nullptr || slash == text || slash[1] == '\0' ||
        strchr(slash + 1, '/') != nullptr) {
        return false;
    }
    const size_t addr_len = (size_t)(slash - text);
    if (addr_len >= INET_ADDRSTRLEN) {
        return false;
    }
    char addr[INET_ADDRSTRLEN];
    memcpy(addr, text, addr_len);
    addr[addr_len] = '\0';
    struct in_addr parsed;
    if (inet_pton(AF_INET, addr, &parsed) != 1) {
        return false;
    }
    unsigned prefix_value = 0;
    if (!parse_uint(slash + 1, 1u, 32u, &prefix_value)) {
        return false;
    }
    const uint32_t host = ntohl(parsed.s_addr);
    if (host == 0u || host == 0xffffffffu ||
        (host & 0xf0000000u) == 0xe0000000u || (host >> 24) == 127u) {
        return false;
    }
    *vip = host;
    *prefix = (uint8_t)prefix_value;
    return true;
}

static void strip_comment(char *line)
{
    for (size_t i = 0; i < 512u && line[i] != '\0'; i++) {
        if (line[i] == '#' && (i == 0u || line[i - 1u] == ' ' || line[i - 1u] == '\t')) {
            line[i] = '\0';
            return;
        }
    }
}

static bool parse_line(struct tinyvrrp_config *cfg, unsigned *seen, char *line,
                       const char *path, unsigned line_no)
{
    strip_comment(line);
    char *text = trim(line);
    if (*text == '\0' || *text == '#') {
        return true;
    }
    char *sep = text;
    while (*sep != '\0' && *sep != ' ' && *sep != '\t') {
        sep++;
    }
    if (*sep == '\0') {
        fprintf(stderr, "tinyvrrpd: %s:%u: missing value\n", path, line_no);
        return false;
    }
    *sep++ = '\0';
    char *value = trim(sep);
    if (*value == '\0') {
        fprintf(stderr, "tinyvrrpd: %s:%u: empty value\n", path, line_no);
        return false;
    }
    const int key = key_lookup(text);
    if (key < 0 || key >= KEY_COUNT) {
        fprintf(stderr, "tinyvrrpd: %s:%u: unknown key '%s'\n", path, line_no, text);
        return false;
    }
    const unsigned bit = 1u << (unsigned)key;
    if ((*seen & bit) != 0u) {
        fprintf(stderr, "tinyvrrpd: %s:%u: duplicate key '%s'\n", path, line_no, text);
        return false;
    }
    *seen |= bit;
    unsigned number = 0;
    switch (key) {
    case KEY_INTERFACE:
        if (!valid_interface_name(value)) {
            fprintf(stderr, "tinyvrrpd: %s:%u: invalid interface\n", path, line_no);
            return false;
        }
        memcpy(cfg->interface, value, strlen(value) + 1u);
        return true;
    case KEY_VRID:
        if (!parse_uint(value, 1u, 255u, &number)) {
            fprintf(stderr, "tinyvrrpd: %s:%u: vrid must be 1..255\n", path, line_no);
            return false;
        }
        cfg->vrid = (uint8_t)number;
        return true;
    case KEY_PRIORITY:
        if (!parse_uint(value, 1u, 254u, &number)) {
            fprintf(stderr, "tinyvrrpd: %s:%u: priority must be 1..254\n", path, line_no);
            return false;
        }
        cfg->priority = (uint8_t)number;
        return true;
    case KEY_ADVERT_INT:
        if (!parse_uint(value, 1u, TINYVRRP_ADVERT_INT_MAX, &number)) {
            fprintf(stderr, "tinyvrrpd: %s:%u: advert_int must be 1..%u\n",
                    path, line_no, (unsigned)TINYVRRP_ADVERT_INT_MAX);
            return false;
        }
        cfg->advert_int = (uint8_t)number;
        return true;
    case KEY_PREEMPT:
        if (strcmp(value, "0") != 0 && strcmp(value, "1") != 0) {
            fprintf(stderr, "tinyvrrpd: %s:%u: preempt must be 0 or 1\n", path, line_no);
            return false;
        }
        cfg->preempt = value[0] == '1';
        return true;
    case KEY_VIP:
        if (!parse_vip(value, &cfg->vip, &cfg->vip_prefix)) {
            fprintf(stderr, "tinyvrrpd: %s:%u: invalid vip\n", path, line_no);
            return false;
        }
        return true;
    case KEY_NOTIFY:
        if (value[0] != '/' || strlen(value) >= TINYVRRP_NOTIFY_MAX) {
            fprintf(stderr, "tinyvrrpd: %s:%u: notify must be an absolute path\n",
                    path, line_no);
            return false;
        }
        memcpy(cfg->notify, value, strlen(value) + 1u);
        cfg->has_notify = true;
        return true;
    default:
        fprintf(stderr, "tinyvrrpd: %s:%u: unsupported key\n", path, line_no);
        return false;
    }
}

bool config_load(struct tinyvrrp_config *cfg, const char *path)
{
    if (cfg == nullptr || path == nullptr) {
        return false;
    }
    config_set_defaults(cfg);
    FILE *file = fopen(path, "r");
    if (file == nullptr) {
        fprintf(stderr, "tinyvrrpd: cannot open %s: %s\n", path, strerror(errno));
        return false;
    }
    unsigned seen = 0;
    unsigned line_no = 0;
    bool ok = true;
    char line[512];
    while (fgets(line, (int)sizeof(line), file) != nullptr) {
        line_no++;
        if (line_no > 256u) {
            fprintf(stderr, "tinyvrrpd: %s: too many lines\n", path);
            ok = false;
            break;
        }
        if (strchr(line, '\n') == nullptr && !feof(file)) {
            fprintf(stderr, "tinyvrrpd: %s:%u: line too long\n", path, line_no);
            ok = false;
            break;
        }
        if (!parse_line(cfg, &seen, line, path, line_no)) {
            ok = false;
            break;
        }
    }
    if (ferror(file)) {
        fprintf(stderr, "tinyvrrpd: error reading %s\n", path);
        ok = false;
    }
    if (fclose(file) != 0 && ok) {
        fprintf(stderr, "tinyvrrpd: error closing %s\n", path);
        ok = false;
    }
    const unsigned required = (1u << KEY_INTERFACE) | (1u << KEY_VRID) | (1u << KEY_VIP);
    if (ok && (seen & required) != required) {
        fprintf(stderr, "tinyvrrpd: %s: missing required key (interface, vrid, vip)\n", path);
        ok = false;
    }
    if (ok && !config_is_complete(cfg)) {
        fprintf(stderr, "tinyvrrpd: %s: invalid configuration\n", path);
        ok = false;
    }
    return ok;
}

bool config_is_complete(const struct tinyvrrp_config *cfg)
{
    if (cfg == nullptr) {
        return false;
    }
    if (!valid_interface_name(cfg->interface)) {
        return false;
    }
    if (cfg->vrid == 0u) {
        return false;
    }
    if (cfg->priority < 1u || cfg->priority > 254u) {
        return false;
    }
    if (cfg->advert_int < 1u || cfg->advert_int > TINYVRRP_ADVERT_INT_MAX) {
        return false;
    }
    if (cfg->vip == 0u || cfg->vip_prefix < 1u || cfg->vip_prefix > 32u) {
        return false;
    }
    if (cfg->has_notify && (cfg->notify[0] != '/' || cfg->notify[TINYVRRP_NOTIFY_MAX - 1] != '\0')) {
        return false;
    }
    return true;
}

uint16_t config_advert_cs(const struct tinyvrrp_config *cfg)
{
    if (cfg == nullptr || cfg->advert_int == 0u ||
        cfg->advert_int > TINYVRRP_ADVERT_INT_MAX) {
        return 0;
    }
    return (uint16_t)((unsigned)cfg->advert_int * 100u);
}
