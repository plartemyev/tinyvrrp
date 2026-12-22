#ifndef TINYVRRP_MACHINE_H
#define TINYVRRP_MACHINE_H

#include <stdbool.h>
#include <stdint.h>

enum vrrp_state {
    VRRP_STATE_INIT = 0,
    VRRP_STATE_BACKUP,
    VRRP_STATE_MASTER
};

enum vrrp_action_bits {
    VRRP_ACT_NONE = 0,
    VRRP_ACT_SEND_PRIO0 = 1u << 0,
    VRRP_ACT_TO_BACKUP = 1u << 1,
    VRRP_ACT_TO_MASTER = 1u << 2,
    VRRP_ACT_SEND_ADVERT = 1u << 3
};

struct vrrp_machine {
    enum vrrp_state state;
    uint8_t priority;
    uint8_t advert_int;
    bool preempt;
    uint32_t local_ip;
    uint64_t master_down_at_ms;
    uint64_t advert_at_ms;
};

uint64_t vrrp_skew_time_ms(uint8_t priority, uint8_t advert_int);
uint64_t vrrp_master_down_interval_ms(uint8_t priority, uint8_t advert_int);
void vrrp_machine_init(struct vrrp_machine *machine, uint8_t priority,
                       uint8_t advert_int, bool preempt, uint32_t local_ip);
void vrrp_machine_enter_backup(struct vrrp_machine *machine, uint64_t now_ms);
unsigned vrrp_machine_on_advert(struct vrrp_machine *machine, uint8_t adv_priority,
                                uint32_t src_ip, uint64_t now_ms);
unsigned vrrp_machine_on_timer(struct vrrp_machine *machine, uint64_t now_ms);
unsigned vrrp_machine_on_shutdown(struct vrrp_machine *machine, uint64_t now_ms);
void vrrp_machine_takeover_failed(struct vrrp_machine *machine, uint64_t now_ms);
uint64_t vrrp_machine_next_deadline_ms(const struct vrrp_machine *machine);

#endif
