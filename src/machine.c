#include "machine.h"

#include <stddef.h>

uint64_t vrrp_skew_time_ms(uint8_t priority, uint8_t advert_int)
{
    if (advert_int == 0u) {
        return 0;
    }
    const uint64_t factor = (uint64_t)(256u - (unsigned)priority);
    return factor * (uint64_t)advert_int * 1000u / 256u;
}

uint64_t vrrp_master_down_interval_ms(uint8_t priority, uint8_t advert_int)
{
    if (advert_int == 0u) {
        return 0;
    }
    const uint64_t base = (uint64_t)advert_int * 3000u;
    return base + vrrp_skew_time_ms(priority, advert_int);
}

void vrrp_machine_init(struct vrrp_machine *machine, uint8_t priority,
                       uint8_t advert_int, bool preempt, uint32_t local_ip)
{
    if (machine == nullptr) {
        return;
    }
    machine->state = VRRP_STATE_INIT;
    machine->priority = priority;
    machine->advert_int = advert_int;
    machine->preempt = preempt;
    machine->local_ip = local_ip;
    machine->master_down_at_ms = 0;
    machine->advert_at_ms = 0;
}

void vrrp_machine_enter_backup(struct vrrp_machine *machine, uint64_t now_ms)
{
    if (machine == nullptr) {
        return;
    }
    machine->state = VRRP_STATE_BACKUP;
    machine->master_down_at_ms =
        now_ms + vrrp_master_down_interval_ms(machine->priority, machine->advert_int);
    machine->advert_at_ms = 0;
}

unsigned vrrp_machine_on_advert(struct vrrp_machine *machine, uint8_t adv_priority,
                                uint32_t src_ip, uint64_t now_ms)
{
    if (machine == nullptr) {
        return VRRP_ACT_NONE;
    }
    if (machine->state == VRRP_STATE_BACKUP) {
        if (adv_priority == 0u) {
            machine->master_down_at_ms =
                now_ms + vrrp_skew_time_ms(machine->priority, machine->advert_int);
            return VRRP_ACT_NONE;
        }
        if (!machine->preempt || adv_priority >= machine->priority) {
            machine->master_down_at_ms =
                now_ms + vrrp_master_down_interval_ms(machine->priority, machine->advert_int);
        }
        return VRRP_ACT_NONE;
    }
    if (machine->state != VRRP_STATE_MASTER) {
        return VRRP_ACT_NONE;
    }
    if (adv_priority == 0u) {
        machine->advert_at_ms = now_ms + (uint64_t)machine->advert_int * 1000u;
        return VRRP_ACT_SEND_ADVERT;
    }
    if (adv_priority > machine->priority ||
        (adv_priority == machine->priority && src_ip > machine->local_ip)) {
        machine->state = VRRP_STATE_BACKUP;
        machine->master_down_at_ms =
            now_ms + vrrp_master_down_interval_ms(machine->priority, machine->advert_int);
        machine->advert_at_ms = 0;
        return VRRP_ACT_TO_BACKUP;
    }
    return VRRP_ACT_NONE;
}

unsigned vrrp_machine_on_timer(struct vrrp_machine *machine, uint64_t now_ms)
{
    if (machine == nullptr) {
        return VRRP_ACT_NONE;
    }
    if (machine->state == VRRP_STATE_BACKUP) {
        if (machine->master_down_at_ms != 0u && now_ms >= machine->master_down_at_ms) {
            machine->state = VRRP_STATE_MASTER;
            machine->master_down_at_ms = 0;
            machine->advert_at_ms = now_ms + (uint64_t)machine->advert_int * 1000u;
            return VRRP_ACT_TO_MASTER | VRRP_ACT_SEND_ADVERT;
        }
        return VRRP_ACT_NONE;
    }
    if (machine->state == VRRP_STATE_MASTER) {
        if (machine->advert_at_ms != 0u && now_ms >= machine->advert_at_ms) {
            machine->advert_at_ms = now_ms + (uint64_t)machine->advert_int * 1000u;
            return VRRP_ACT_SEND_ADVERT;
        }
    }
    return VRRP_ACT_NONE;
}

unsigned vrrp_machine_on_shutdown(struct vrrp_machine *machine, uint64_t now_ms)
{
    (void)now_ms;
    if (machine == nullptr) {
        return VRRP_ACT_NONE;
    }
    const enum vrrp_state previous = machine->state;
    machine->state = VRRP_STATE_INIT;
    machine->master_down_at_ms = 0;
    machine->advert_at_ms = 0;
    if (previous == VRRP_STATE_MASTER) {
        return VRRP_ACT_SEND_PRIO0 | VRRP_ACT_TO_BACKUP;
    }
    return VRRP_ACT_NONE;
}

void vrrp_machine_takeover_failed(struct vrrp_machine *machine, uint64_t now_ms)
{
    if (machine == nullptr) {
        return;
    }
    if (machine->state != VRRP_STATE_MASTER) {
        return;
    }
    machine->state = VRRP_STATE_BACKUP;
    machine->master_down_at_ms =
        now_ms + vrrp_master_down_interval_ms(machine->priority, machine->advert_int);
    machine->advert_at_ms = 0;
}

uint64_t vrrp_machine_next_deadline_ms(const struct vrrp_machine *machine)
{
    if (machine == nullptr) {
        return 0;
    }
    if (machine->state == VRRP_STATE_BACKUP) {
        return machine->master_down_at_ms;
    }
    if (machine->state == VRRP_STATE_MASTER) {
        return machine->advert_at_ms;
    }
    return 0;
}
