#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>

#include "../libcapwap/include/capwap/buf.h"
#include "pcap.h"

/* Minimal Ethernet (14B) + IPv4 (20B) + UDP (8B) = 42 bytes */
struct __attribute__((packed)) eth_ip_udp_hdr {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t eth_type;      /* 0x0800 (IPv4) */

    uint8_t  ver_ihl;       /* 0x45 */
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;           /* 64 */
    uint8_t  protocol;      /* 17 (UDP) */
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;

    uint16_t src_port;
    uint16_t dst_port;      /* 5246 (CAPWAP Control) */
    uint16_t udp_len;
    uint16_t udp_check;
};

static uint16_t ipv4_checksum(const void *data, size_t len)
{
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1)
        sum += *(const uint8_t *)p;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

void pcap_save_port(const cw_buf_t *buf, const char *filename, uint16_t dst_port)
{
}

void pcap_save(const cw_buf_t *buf, const char *filename)
{
    pcap_save_port(buf, filename, CW_CTRL_UDP_PORT);
}
