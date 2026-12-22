#include "packet.h"

#include <stddef.h>
#include <string.h>

static void store_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)(value & 0xffu);
}

static uint16_t load_be16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void store_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)(value & 0xffu);
}

static uint32_t load_be32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static uint32_t add_words(uint32_t sum, const uint8_t *data, size_t len)
{
    if (data == nullptr || len > VRRP_CSUM_MAX_BYTES) {
        return sum;
    }
    for (size_t i = 0; i < VRRP_CSUM_MAX_BYTES; i += 2u) {
        if (i >= len) {
            break;
        }
        const uint16_t hi = (uint16_t)((uint16_t)data[i] << 8);
        const uint16_t lo = (i + 1u < len) ? (uint16_t)data[i + 1u] : 0u;
        sum += (uint32_t)(uint16_t)(hi | lo);
    }
    return sum;
}

static uint16_t finish_sum(uint32_t sum)
{
    for (unsigned i = 0; i < 2u; i++) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

uint16_t vrrp_ipv4_checksum(const uint8_t *data, size_t len)
{
    if (data == nullptr || len < VRRP_IP_HEADER_LEN || len > VRRP_CSUM_MAX_BYTES) {
        return 0;
    }
    return finish_sum(add_words(0, data, len));
}

uint16_t vrrp_checksum(uint32_t src_ip, uint32_t dst_ip,
                       const uint8_t *msg, size_t msg_len)
{
    if (msg == nullptr || msg_len > VRRP_CSUM_MAX_BYTES ||
        (msg_len & 1u) != 0u) {
        return 0;
    }
    uint8_t pseudo[12];
    store_be32(pseudo, src_ip);
    store_be32(pseudo + 4, dst_ip);
    pseudo[8] = 0;
    pseudo[9] = (uint8_t)VRRP_IP_PROTOCOL;
    store_be16(pseudo + 10, (uint16_t)msg_len);
    uint32_t sum = add_words(0, pseudo, sizeof(pseudo));
    sum = add_words(sum, msg, msg_len);
    return finish_sum(sum);
}

size_t vrrp_build_advert(uint8_t *packet, size_t packet_cap, uint32_t src_ip,
                         uint8_t vrid, uint8_t priority,
                         uint16_t adver_int_cs, uint32_t vip)
{
    if (packet == nullptr || packet_cap < VRRP_ADVERT_PACKET_LEN ||
        vrid == 0u || adver_int_cs > VRRP_MAX_ADVER_CS) {
        return 0;
    }
    memset(packet, 0, VRRP_ADVERT_PACKET_LEN);
    packet[0] = 0x45;
    store_be16(packet + 2, (uint16_t)VRRP_ADVERT_PACKET_LEN);
    packet[8] = 255;
    packet[9] = (uint8_t)VRRP_IP_PROTOCOL;
    store_be32(packet + 12, src_ip);
    store_be32(packet + 16, VRRP_MULTICAST);
    store_be16(packet + 10, vrrp_ipv4_checksum(packet, VRRP_IP_HEADER_LEN));

    uint8_t *msg = packet + VRRP_IP_HEADER_LEN;
    msg[0] = (uint8_t)((VRRP_VERSION << 4) | VRRP_TYPE_ADVERT);
    msg[1] = vrid;
    msg[2] = priority;
    msg[3] = 1;
    store_be16(msg + 4, adver_int_cs);
    store_be32(msg + 8, vip);
    store_be16(msg + 6, vrrp_checksum(src_ip, VRRP_MULTICAST, msg, VRRP_ADVERT_MSG_LEN));
    return VRRP_ADVERT_PACKET_LEN;
}

static bool fail(enum vrrp_parse_error *err, enum vrrp_parse_error reason)
{
    if (err != nullptr) {
        *err = reason;
    }
    return false;
}

static bool source_is_valid(uint32_t src)
{
    if (src == 0u || src == 0xffffffffu) {
        return false;
    }
    return (src & 0xf0000000u) != 0xe0000000u;
}

bool vrrp_parse_advert(const uint8_t *packet, size_t len, uint8_t expected_vrid,
                       uint16_t expected_adver_cs, uint32_t expected_vip,
                       struct vrrp_advert *out, enum vrrp_parse_error *err)
{
    if (err != nullptr) {
        *err = VRRP_PARSE_OK;
    }
    if (packet == nullptr || out == nullptr || len < VRRP_IP_HEADER_LEN) {
        return fail(err, VRRP_PARSE_TOO_SHORT);
    }
    if ((packet[0] >> 4) != 4u) {
        return fail(err, VRRP_PARSE_IP_HEADER);
    }
    const size_t ihl = (size_t)(packet[0] & 0x0fu);
    if (ihl < 5u) {
        return fail(err, VRRP_PARSE_IP_HEADER);
    }
    const size_t hlen = ihl * 4u;
    if (len < hlen) {
        return fail(err, VRRP_PARSE_TOO_SHORT);
    }
    if (packet[9] != VRRP_IP_PROTOCOL) {
        return fail(err, VRRP_PARSE_IP_PROTOCOL);
    }
    if (packet[8] != 255u) {
        return fail(err, VRRP_PARSE_TTL);
    }
    const uint32_t dst = load_be32(packet + 16);
    if (dst != VRRP_MULTICAST) {
        return fail(err, VRRP_PARSE_DESTINATION);
    }
    const uint32_t src = load_be32(packet + 12);
    if (!source_is_valid(src)) {
        return fail(err, VRRP_PARSE_SOURCE);
    }
    const uint16_t total_len = load_be16(packet + 2);
    if (total_len < hlen + VRRP_ADVERT_MSG_LEN || total_len > len ||
        total_len > VRRP_MAX_PACKET_LEN) {
        return fail(err, VRRP_PARSE_IP_LENGTH);
    }
    const uint8_t *msg = packet + hlen;
    const size_t vrrp_len = (size_t)total_len - hlen;
    if ((msg[0] >> 4) != VRRP_VERSION) {
        return fail(err, VRRP_PARSE_VERSION);
    }
    if ((msg[0] & 0x0fu) != VRRP_TYPE_ADVERT) {
        return fail(err, VRRP_PARSE_TYPE);
    }
    if (msg[1] != expected_vrid) {
        return fail(err, VRRP_PARSE_VRID);
    }
    if (msg[3] != 1u) {
        return fail(err, VRRP_PARSE_COUNT);
    }
    if (vrrp_len != VRRP_ADVERT_MSG_LEN) {
        return fail(err, VRRP_PARSE_LENGTH);
    }
    const uint16_t adver_cs = load_be16(msg + 4) & (uint16_t)VRRP_MAX_ADVER_CS;
    if (adver_cs != expected_adver_cs) {
        return fail(err, VRRP_PARSE_ADVER_INT);
    }
    if (vrrp_checksum(src, dst, msg, vrrp_len) != 0u) {
        return fail(err, VRRP_PARSE_CHECKSUM);
    }
    const uint32_t vip = load_be32(msg + 8);
    if (vip != expected_vip) {
        return fail(err, VRRP_PARSE_VIP);
    }
    out->version = (uint8_t)(msg[0] >> 4);
    out->type = (uint8_t)(msg[0] & 0x0fu);
    out->vrid = msg[1];
    out->priority = msg[2];
    out->max_adver_int = adver_cs;
    out->src_ip = src;
    out->vip = vip;
    return true;
}

const char *vrrp_parse_error_str(enum vrrp_parse_error err)
{
    switch (err) {
    case VRRP_PARSE_OK:
        return "ok";
    case VRRP_PARSE_TOO_SHORT:
        return "short packet";
    case VRRP_PARSE_IP_HEADER:
        return "invalid IPv4 header";
    case VRRP_PARSE_IP_PROTOCOL:
        return "not protocol 112";
    case VRRP_PARSE_TTL:
        return "TTL is not 255";
    case VRRP_PARSE_DESTINATION:
        return "destination is not 224.0.0.18";
    case VRRP_PARSE_SOURCE:
        return "invalid IPv4 source";
    case VRRP_PARSE_IP_LENGTH:
        return "invalid IPv4 total length";
    case VRRP_PARSE_VERSION:
        return "VRRP version is not 3";
    case VRRP_PARSE_TYPE:
        return "VRRP type is not advertisement";
    case VRRP_PARSE_VRID:
        return "VRID mismatch";
    case VRRP_PARSE_COUNT:
        return "wrong IPv4 address count";
    case VRRP_PARSE_LENGTH:
        return "invalid VRRP message length";
    case VRRP_PARSE_ADVER_INT:
        return "advertisement interval mismatch";
    case VRRP_PARSE_CHECKSUM:
        return "bad VRRP checksum";
    case VRRP_PARSE_VIP:
        return "virtual address mismatch";
    default:
        return "unknown error";
    }
}
