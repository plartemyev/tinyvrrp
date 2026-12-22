#ifndef TINYVRRP_PACKET_H
#define TINYVRRP_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VRRP_VERSION 3u
#define VRRP_TYPE_ADVERT 1u
#define VRRP_IP_PROTOCOL 112u
#define VRRP_MULTICAST 0xe0000012u /* 224.0.0.18, host byte order */
#define VRRP_IP_HEADER_LEN 20u
#define VRRP_ADVERT_MSG_LEN 12u
#define VRRP_ADVERT_PACKET_LEN (VRRP_IP_HEADER_LEN + VRRP_ADVERT_MSG_LEN)
#define VRRP_MAX_PACKET_LEN 256u
#define VRRP_MAX_ADVER_CS 0x0fffu
#define VRRP_CSUM_MAX_BYTES 64u

enum vrrp_parse_error {
    VRRP_PARSE_OK = 0,
    VRRP_PARSE_TOO_SHORT,
    VRRP_PARSE_IP_HEADER,
    VRRP_PARSE_IP_PROTOCOL,
    VRRP_PARSE_TTL,
    VRRP_PARSE_DESTINATION,
    VRRP_PARSE_SOURCE,
    VRRP_PARSE_IP_LENGTH,
    VRRP_PARSE_VERSION,
    VRRP_PARSE_TYPE,
    VRRP_PARSE_VRID,
    VRRP_PARSE_COUNT,
    VRRP_PARSE_LENGTH,
    VRRP_PARSE_ADVER_INT,
    VRRP_PARSE_CHECKSUM,
    VRRP_PARSE_VIP
};

struct vrrp_advert {
    uint8_t version;
    uint8_t type;
    uint8_t vrid;
    uint8_t priority;
    uint16_t max_adver_int;
    uint32_t src_ip; /* host byte order */
    uint32_t vip;    /* host byte order */
};

uint16_t vrrp_ipv4_checksum(const uint8_t *data, size_t len);
uint16_t vrrp_checksum(uint32_t src_ip, uint32_t dst_ip,
                       const uint8_t *msg, size_t msg_len);
size_t vrrp_build_advert(uint8_t *packet, size_t packet_cap, uint32_t src_ip,
                         uint8_t vrid, uint8_t priority,
                         uint16_t adver_int_cs, uint32_t vip);
bool vrrp_parse_advert(const uint8_t *packet, size_t len, uint8_t expected_vrid,
                       uint16_t expected_adver_cs, uint32_t expected_vip,
                       struct vrrp_advert *out, enum vrrp_parse_error *err);
const char *vrrp_parse_error_str(enum vrrp_parse_error err);

#endif
