#ifndef TINYVRRP_CONFIG_H
#define TINYVRRP_CONFIG_H

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

#define TINYVRRP_DEFAULT_CONFIG "/etc/tinyvrrp.conf"
#define TINYVRRP_NOTIFY_MAX 256
#define TINYVRRP_ADVERT_INT_MAX 40

struct tinyvrrp_config {
    char interface[IFNAMSIZ];
    uint8_t vrid;
    uint8_t priority;
    uint8_t advert_int;
    bool preempt;
    bool vmac;
    uint32_t vip;
    uint8_t vip_prefix;
    bool has_notify;
    char notify[TINYVRRP_NOTIFY_MAX];
};

void config_set_defaults(struct tinyvrrp_config *cfg);
bool config_load(struct tinyvrrp_config *cfg, const char *path);
bool config_is_complete(const struct tinyvrrp_config *cfg);
uint16_t config_advert_cs(const struct tinyvrrp_config *cfg);

#endif
