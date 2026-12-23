#include "config.h"
#include "machine.h"
#include "packet.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char *const kConfigPath = "tmp/unit-test.conf";

static bool write_text(const char *path, const char *text)
{
    FILE *file = fopen(path, "w");
    if (file == nullptr) {
        return false;
    }
    const size_t len = strlen(text);
    const size_t written = fwrite(text, 1, len, file);
    const bool ok = written == len;
    return fclose(file) == 0 && ok;
}

static void test_config_valid(void)
{
    const char *full =
        "# comment\n"
        "\n"
        "  interface br-lan  \n"
        "vrid 254\n"
        "priority 200 # inline comment\n"
        "advert_int 2\n"
        "preempt 0\n"
        "vmac 0\n"
        "vip 192.0.2.254/24\n"
        "notify /usr/share/tinyvrrp/notify.sh\n";
    assert(write_text(kConfigPath, full));
    struct tinyvrrp_config cfg;
    assert(config_load(&cfg, kConfigPath));
    assert(strcmp(cfg.interface, "br-lan") == 0);
    assert(cfg.vrid == 254);
    assert(cfg.priority == 200);
    assert(cfg.advert_int == 2);
    assert(!cfg.preempt);
    assert(!cfg.vmac);
    assert(cfg.vip == 0xc00002feu);
    assert(cfg.vip_prefix == 24);
    assert(cfg.has_notify);
    assert(strcmp(cfg.notify, "/usr/share/tinyvrrp/notify.sh") == 0);
    assert(config_advert_cs(&cfg) == 200);
    assert(config_is_complete(&cfg));

    const char *minimal = "interface br-lan\nvrid 1\nvip 10.0.0.5/32\n";
    assert(write_text(kConfigPath, minimal));
    assert(config_load(&cfg, kConfigPath));
    assert(cfg.vrid == 1);
    assert(cfg.priority == 100);
    assert(cfg.advert_int == 1);
    assert(cfg.preempt);
    assert(cfg.vmac);
    assert(!cfg.has_notify);
    assert(cfg.vip_prefix == 32);
    assert(config_advert_cs(&cfg) == 100);
}

static void expect_bad_config(const char *text)
{
    assert(write_text(kConfigPath, text));
    struct tinyvrrp_config cfg;
    assert(!config_load(&cfg, kConfigPath));
}

static void test_config_invalid(void)
{
    expect_bad_config("interface br-lan\nvrid 1\n");
    expect_bad_config("vrid 1\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 0\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 256\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\npriority 0\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\npriority 255\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nadvert_int 0\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nadvert_int 41\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\npreempt 2\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nvmac 2\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nvmac yes\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.5\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.999/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.5/0\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.5/33\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 224.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.5/24\nnotify notify.sh\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.5/24\nunknown 1\n");
    expect_bad_config("interface br-lan\nvrid 1\nvrid 2\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid\nvip 10.0.0.5/24\n");
    expect_bad_config("interface br-lan\nvrid 1\nvip 10.0.0.5/24\nvip 10.0.0.5/24\n");

    char long_line[620];
    memcpy(long_line, "interface ", 10);
    memset(long_line + 10, 'a', 600);
    long_line[610] = '\n';
    long_line[611] = '\0';
    expect_bad_config(long_line);

    struct tinyvrrp_config cfg;
    assert(!config_load(&cfg, "tmp/does-not-exist.conf"));
    assert(!config_load(nullptr, kConfigPath));
    config_set_defaults(nullptr);
    assert(config_advert_cs(nullptr) == 0);
    assert(!config_is_complete(nullptr));
    memset(&cfg, 0, sizeof(cfg));
    cfg.advert_int = 40;
    assert(config_advert_cs(&cfg) == 4000);
}

static void store16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)(value & 0xffu);
}

static uint32_t load32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static void recompute_vrrp_checksum(uint8_t *packet)
{
    uint8_t *msg = packet + VRRP_IP_HEADER_LEN;
    msg[6] = 0;
    msg[7] = 0;
    const uint16_t checksum = vrrp_checksum(load32(packet + 12),
                                            load32(packet + 16),
                                            msg, VRRP_ADVERT_MSG_LEN);
    store16(msg + 6, checksum);
}

static void build_base_packet(uint8_t *packet)
{
    const size_t len = vrrp_build_advert(packet, VRRP_ADVERT_PACKET_LEN,
                                         0xc00002fbu, 254, 200, 100, 0xc00002feu);
    assert(len == VRRP_ADVERT_PACKET_LEN);
}

static void test_packet_checksums(void)
{
    const uint8_t header[20] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7
    };
    assert(vrrp_ipv4_checksum(header, sizeof(header)) == 0xb861u);
    uint8_t checked[20];
    memcpy(checked, header, sizeof(checked));
    store16(checked + 10, 0xb861u);
    assert(vrrp_ipv4_checksum(checked, sizeof(checked)) == 0u);
    assert(vrrp_ipv4_checksum(nullptr, 20) == 0u);
    assert(vrrp_ipv4_checksum(header, 19) == 0u);
    assert(vrrp_ipv4_checksum(header, 100) == 0u);

    uint8_t msg[VRRP_ADVERT_MSG_LEN] = { 0 };
    msg[0] = 0x31;
    msg[1] = 254;
    msg[2] = 200;
    msg[3] = 1;
    store16(msg + 4, 100);
    store16(msg + 8, 0xc000u);
    store16(msg + 10, 0x02feu);
    const uint16_t csum = vrrp_checksum(0xc00002fbu, VRRP_MULTICAST,
                                       msg, sizeof(msg));
    assert(csum == 0x9f12u);
    store16(msg + 6, csum);
    assert(vrrp_checksum(0xc00002fbu, VRRP_MULTICAST, msg, sizeof(msg)) == 0u);
    assert(vrrp_checksum(0xc00002fbu, VRRP_MULTICAST, nullptr, 12) == 0u);
    assert(vrrp_checksum(0xc00002fbu, VRRP_MULTICAST, msg, 13) == 0u);

    const uint8_t expected[VRRP_ADVERT_PACKET_LEN] = {
        0x45, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
        0xff, 0x70, 0x18, 0x60, 0xc0, 0x00, 0x02, 0xfb,
        0xe0, 0x00, 0x00, 0x12, 0x31, 0xfe, 0xc8, 0x01,
        0x00, 0x64, 0x9f, 0x12, 0xc0, 0x00, 0x02, 0xfe
    };
    uint8_t packet[VRRP_ADVERT_PACKET_LEN];
    build_base_packet(packet);
    assert(memcmp(packet, expected, sizeof(expected)) == 0);

    uint8_t guard[VRRP_ADVERT_PACKET_LEN] = { 0 };
    assert(vrrp_build_advert(nullptr, 32, 0xc00002fbu, 254, 200, 100, 0xc00002feu) == 0);
    assert(vrrp_build_advert(guard, 31, 0xc00002fbu, 254, 200, 100, 0xc00002feu) == 0);
    assert(vrrp_build_advert(guard, 32, 0xc00002fbu, 0, 200, 100, 0xc00002feu) == 0);
    assert(vrrp_build_advert(guard, 32, 0xc00002fbu, 254, 200, 0x1000, 0xc00002feu) == 0);
}

static void test_packet_decode_valid(void)
{
    uint8_t packet[VRRP_ADVERT_PACKET_LEN];
    build_base_packet(packet);
    struct vrrp_advert advert;
    enum vrrp_parse_error error = VRRP_PARSE_TOO_SHORT;
    assert(vrrp_parse_advert(packet, sizeof(packet), 254, 100, 0xc00002feu,
                             &advert, &error));
    assert(error == VRRP_PARSE_OK);
    assert(advert.version == 3);
    assert(advert.type == 1);
    assert(advert.vrid == 254);
    assert(advert.priority == 200);
    assert(advert.max_adver_int == 100);
    assert(advert.src_ip == 0xc00002fbu);
    assert(advert.vip == 0xc00002feu);

    uint8_t with_options[VRRP_ADVERT_PACKET_LEN + 4];
    memset(with_options, 0, sizeof(with_options));
    memcpy(with_options, packet, VRRP_IP_HEADER_LEN);
    with_options[0] = 0x46;
    store16(with_options + 2, 36);
    store16(with_options + 10, 0);
    store16(with_options + 10, vrrp_ipv4_checksum(with_options, 24));
    memcpy(with_options + 24, packet + 20, VRRP_ADVERT_MSG_LEN);
    assert(vrrp_parse_advert(with_options, sizeof(with_options), 254, 100,
                             0xc00002feu, &advert, &error));
    assert(advert.priority == 200);
}

static void expect_reject(const uint8_t *packet, size_t len,
                          uint8_t vrid, uint16_t adver_cs, uint32_t vip,
                          enum vrrp_parse_error expected)
{
    struct vrrp_advert advert;
    enum vrrp_parse_error error = VRRP_PARSE_OK;
    assert(!vrrp_parse_advert(packet, len, vrid, adver_cs, vip, &advert, &error));
    assert(error == expected);
}

static void test_packet_decode_invalid(void)
{
    uint8_t base[VRRP_ADVERT_PACKET_LEN];
    build_base_packet(base);
    uint8_t packet[VRRP_ADVERT_PACKET_LEN];
    enum vrrp_parse_error error = VRRP_PARSE_OK;

    expect_reject(nullptr, 0, 254, 100, 0xc00002feu, VRRP_PARSE_TOO_SHORT);
    expect_reject(base, 19, 254, 100, 0xc00002feu, VRRP_PARSE_TOO_SHORT);
    assert(!vrrp_parse_advert(base, sizeof(base), 254, 100, 0xc00002feu, nullptr, &error));

    memcpy(packet, base, sizeof(packet));
    packet[0] = 0x55;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_IP_HEADER);
    memcpy(packet, base, sizeof(packet));
    packet[0] = 0x44;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_IP_HEADER);
    memcpy(packet, base, sizeof(packet));
    packet[9] = 17;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_IP_PROTOCOL);
    memcpy(packet, base, sizeof(packet));
    packet[8] = 64;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_TTL);
    memcpy(packet, base, sizeof(packet));
    packet[19] = 0x19;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_DESTINATION);
    memcpy(packet, base, sizeof(packet));
    memset(packet + 12, 0, 4);
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_SOURCE);
    memcpy(packet, base, sizeof(packet));
    packet[12] = 0xe0;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_SOURCE);
    memcpy(packet, base, sizeof(packet));
    store16(packet + 2, 31);
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_IP_LENGTH);
    memcpy(packet, base, sizeof(packet));
    store16(packet + 2, 33);
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_IP_LENGTH);
    expect_reject(base, 31, 254, 100, 0xc00002feu, VRRP_PARSE_IP_LENGTH);
    expect_reject(base, 20, 254, 100, 0xc00002feu, VRRP_PARSE_IP_LENGTH);

    uint8_t long_packet[36];
    memset(long_packet, 0, sizeof(long_packet));
    memcpy(long_packet, base, 32);
    store16(long_packet + 2, 36);
    expect_reject(long_packet, sizeof(long_packet), 254, 100, 0xc00002feu,
                  VRRP_PARSE_LENGTH);

    memcpy(packet, base, sizeof(packet));
    packet[20] = 0x21;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_VERSION);
    memcpy(packet, base, sizeof(packet));
    packet[20] = 0x32;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_TYPE);
    memcpy(packet, base, sizeof(packet));
    packet[21] = 253;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_VRID);
    memcpy(packet, base, sizeof(packet));
    packet[23] = 2;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_COUNT);
    memcpy(packet, base, sizeof(packet));
    store16(packet + 24, 200);
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_ADVER_INT);
    memcpy(packet, base, sizeof(packet));
    packet[27] ^= 0x01;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_CHECKSUM);
    memcpy(packet, base, sizeof(packet));
    packet[31] ^= 0x01;
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_CHECKSUM);
    recompute_vrrp_checksum(packet);
    expect_reject(packet, sizeof(packet), 254, 100, 0xc00002feu, VRRP_PARSE_VIP);

    expect_reject(base, sizeof(base), 1, 100, 0xc00002feu, VRRP_PARSE_VRID);
    expect_reject(base, sizeof(base), 254, 200, 0xc00002feu, VRRP_PARSE_ADVER_INT);
    expect_reject(base, sizeof(base), 254, 100, 0xc00002ffu, VRRP_PARSE_VIP);
    assert(vrrp_parse_error_str(VRRP_PARSE_CHECKSUM) != nullptr);
    assert(vrrp_parse_error_str((enum vrrp_parse_error)999) != nullptr);
}

static void test_machine_timers(void)
{
    assert(vrrp_skew_time_ms(100, 1) == 609);
    assert(vrrp_skew_time_ms(200, 1) == 218);
    assert(vrrp_skew_time_ms(254, 1) == 7);
    assert(vrrp_skew_time_ms(1, 1) == 996);
    assert(vrrp_skew_time_ms(100, 2) == 1218);
    assert(vrrp_skew_time_ms(100, 0) == 0);
    assert(vrrp_master_down_interval_ms(100, 1) == 3609);
    assert(vrrp_master_down_interval_ms(200, 1) == 3218);
    assert(vrrp_master_down_interval_ms(100, 2) == 7218);
    assert(vrrp_master_down_interval_ms(100, 0) == 0);

    struct vrrp_machine machine;
    vrrp_machine_init(&machine, 100, 1, true, 0xc00002fcu);
    assert(machine.state == VRRP_STATE_INIT);
    assert(vrrp_machine_next_deadline_ms(&machine) == 0);
    assert(vrrp_machine_on_timer(&machine, 5000) == VRRP_ACT_NONE);
    assert(vrrp_machine_on_advert(&machine, 200, 0xc00002fbu, 5000) == VRRP_ACT_NONE);

    vrrp_machine_enter_backup(&machine, 1000);
    assert(machine.state == VRRP_STATE_BACKUP);
    assert(machine.master_down_at_ms == 4609);
    assert(machine.advert_at_ms == 0);
    assert(vrrp_machine_next_deadline_ms(&machine) == 4609);

    assert(vrrp_machine_on_advert(&machine, 100, 0xc00002fbu, 2000) == VRRP_ACT_NONE);
    assert(machine.master_down_at_ms == 5609);
    assert(vrrp_machine_on_advert(&machine, 150, 0xc00002fbu, 3000) == VRRP_ACT_NONE);
    assert(machine.master_down_at_ms == 6609);
    assert(vrrp_machine_on_advert(&machine, 90, 0xc00002fbu, 4000) == VRRP_ACT_NONE);
    assert(machine.master_down_at_ms == 6609);
    assert(vrrp_machine_on_advert(&machine, 0, 0xc00002fbu, 4000) == VRRP_ACT_NONE);
    assert(machine.master_down_at_ms == 4609);
    assert(vrrp_machine_on_timer(&machine, 4608) == VRRP_ACT_NONE);
    assert(vrrp_machine_on_advert(&machine, 0, 0xc00002fbu, 4000) == VRRP_ACT_NONE);
    assert(vrrp_machine_on_timer(&machine, 4608) == VRRP_ACT_NONE);
    const unsigned takeover = vrrp_machine_on_timer(&machine, 4609);
    assert(takeover == (VRRP_ACT_TO_MASTER | VRRP_ACT_SEND_ADVERT));
    assert(machine.state == VRRP_STATE_MASTER);
    assert(machine.master_down_at_ms == 0);
    assert(machine.advert_at_ms == 5609);
    assert(vrrp_machine_next_deadline_ms(&machine) == 5609);
}

static void test_machine_master(void)
{
    struct vrrp_machine machine;
    vrrp_machine_init(&machine, 100, 1, true, 0xc00002fcu);
    vrrp_machine_enter_backup(&machine, 0);
    assert((vrrp_machine_on_timer(&machine, 3609) & VRRP_ACT_TO_MASTER) != 0u);
    assert(machine.state == VRRP_STATE_MASTER);
    assert(vrrp_machine_on_timer(&machine, 4608) == VRRP_ACT_NONE);
    uint64_t advert_at = machine.advert_at_ms;
    assert(advert_at == 4609);
    assert(vrrp_machine_on_timer(&machine, 4609) == VRRP_ACT_SEND_ADVERT);
    assert(machine.advert_at_ms == 5609);

    assert(vrrp_machine_on_advert(&machine, 0, 0xc00002fbu, 5000) ==
           VRRP_ACT_SEND_ADVERT);
    assert(machine.state == VRRP_STATE_MASTER);
    assert(machine.advert_at_ms == 6000);
    assert(vrrp_machine_on_advert(&machine, 90, 0xc00002fbu, 5000) == VRRP_ACT_NONE);
    assert(vrrp_machine_on_advert(&machine, 100, 0xc00002fcu, 5000) == VRRP_ACT_NONE);
    assert(machine.state == VRRP_STATE_MASTER);
    assert(vrrp_machine_on_advert(&machine, 100, 0xc00002fdu, 5000) ==
           VRRP_ACT_TO_BACKUP);
    assert(machine.state == VRRP_STATE_BACKUP);
    assert(machine.advert_at_ms == 0);
    assert(machine.master_down_at_ms == 5000 + 3609);

    vrrp_machine_enter_backup(&machine, 0);
    assert((vrrp_machine_on_timer(&machine, 3609) & VRRP_ACT_TO_MASTER) != 0u);
    assert(vrrp_machine_on_advert(&machine, 200, 0xc00002fbu, 4000) ==
           VRRP_ACT_TO_BACKUP);
    assert(machine.state == VRRP_STATE_BACKUP);
    assert(machine.master_down_at_ms == 4000 + 3609);

    vrrp_machine_enter_backup(&machine, 0);
    assert((vrrp_machine_on_timer(&machine, 3609) & VRRP_ACT_TO_MASTER) != 0u);
    vrrp_machine_takeover_failed(&machine, 4000);
    assert(machine.state == VRRP_STATE_BACKUP);
    assert(machine.master_down_at_ms == 7609);
    assert(machine.advert_at_ms == 0);

    struct vrrp_machine no_preempt;
    vrrp_machine_init(&no_preempt, 100, 1, false, 0xc00002fcu);
    vrrp_machine_enter_backup(&no_preempt, 1000);
    assert(vrrp_machine_on_advert(&no_preempt, 90, 0xc00002fbu, 2000) == VRRP_ACT_NONE);
    assert(no_preempt.master_down_at_ms == 2000 + 3609);
}

static void test_machine_shutdown(void)
{
    struct vrrp_machine machine;
    vrrp_machine_init(&machine, 100, 1, true, 0xc00002fcu);
    vrrp_machine_enter_backup(&machine, 1000);
    assert(vrrp_machine_on_shutdown(&machine, 2000) == VRRP_ACT_NONE);
    assert(machine.state == VRRP_STATE_INIT);
    assert(machine.master_down_at_ms == 0);

    vrrp_machine_enter_backup(&machine, 1000);
    assert((vrrp_machine_on_timer(&machine, 4609) & VRRP_ACT_TO_MASTER) != 0u);
    const unsigned action = vrrp_machine_on_shutdown(&machine, 5000);
    assert(action == (VRRP_ACT_SEND_PRIO0 | VRRP_ACT_TO_BACKUP));
    assert(machine.state == VRRP_STATE_INIT);
    assert(machine.master_down_at_ms == 0);
    assert(machine.advert_at_ms == 0);
    assert(vrrp_machine_on_shutdown(nullptr, 0) == VRRP_ACT_NONE);
    vrrp_machine_init(nullptr, 100, 1, true, 0);
    vrrp_machine_enter_backup(nullptr, 0);
    assert(vrrp_machine_on_advert(nullptr, 100, 0, 0) == VRRP_ACT_NONE);
    assert(vrrp_machine_on_timer(nullptr, 0) == VRRP_ACT_NONE);
    vrrp_machine_takeover_failed(nullptr, 0);
    assert(vrrp_machine_next_deadline_ms(nullptr) == 0);
}

int main(void)
{
    test_config_valid();
    test_config_invalid();
    test_packet_checksums();
    test_packet_decode_valid();
    test_packet_decode_invalid();
    test_machine_timers();
    test_machine_master();
    test_machine_shutdown();
    (void)remove(kConfigPath);
    (void)puts("unit tests passed");
    return 0;
}
