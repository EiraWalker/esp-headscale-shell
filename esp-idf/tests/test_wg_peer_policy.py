#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the actual MicroLink peer registration's IPv4 entries at the WG table seam."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


STUBS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef int err_t;
typedef unsigned UBaseType_t;
typedef uint8_t u8_t;
typedef struct { struct { uint32_t ip4; } u_addr; } ip_addr_t;
enum { ERR_OK = 0, WIREGUARDIF_INVALID_INDEX = 255, WIREGUARD_MAX_PEERS = 2, IPADDR_TYPE_V4 = 0 };
#define IP4_ADDR(p, a, b, c, d) (*(p) = ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d)))
#define IP_SET_TYPE_VAL(p, kind) ((void)(p), (void)(kind))
#define ip_2_ip4(p) (&(p)->u_addr.ip4)
#define ip4_addr_set_u32(p, v) (*(p) = (v))
#define lwip_htonl(v) (v)
#define ESP_LOGI(tag, ...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define ESP_LOGW(tag, ...) ESP_LOGI(tag, __VA_ARGS__)
struct wireguard_peer { uint8_t public_key[32]; };
struct wireguard_device { struct wireguard_peer peers[WIREGUARD_MAX_PEERS]; };
struct netif { void *state; };
struct wireguardif_peer {
    const char *public_key, *preshared_key;
    ip_addr_t allowed_ip, allowed_mask, endpoint_ip;
    unsigned endport_port, keep_alive;
};
typedef struct {
    uint8_t public_key[32];
    uint32_t vpn_ip;
    int wg_peer_index;
    bool is_exit_node, derp_fallback_active;
    char hostname[16];
    uint8_t subnet_route_count;
    struct { uint32_t network; uint8_t prefix_len; } subnet_routes[1];
} ml_peer_t;
typedef struct {
    void *wg_netif;
    struct { uint32_t exit_node_ip; } config;
} microlink_t;
static unsigned added, extra, exit_init;
void ip_addr_set_zero_ip4(ip_addr_t *p) { p->u_addr.ip4 = 0; }
static void ip_addr_set_any(bool ipv6, ip_addr_t *p) { assert(!ipv6); ip_addr_set_zero_ip4(p); }
static void key_to_base64(const uint8_t *key, char *dst, size_t len)
{
    assert(key && len >= 4);
    memcpy(dst, "key", 4);
}
static void wireguardif_peer_init(struct wireguardif_peer *p) { memset(p, 0, sizeof(*p)); }
static UBaseType_t ml_cpu_heavy_begin(void) { return 0; }
static void ml_cpu_heavy_end(UBaseType_t p) { assert(!p); }
static err_t wireguardif_add_peer(struct netif *n, const struct wireguardif_peer *p, u8_t *index)
{
    assert(n->state && p->public_key && !p->preshared_key && p->keep_alive == 25);
    assert(p->allowed_mask.u_addr.ip4 == UINT32_MAX);
    assert(p->allowed_ip.u_addr.ip4 == 0x64400003 + added);
    *index = (u8_t)added++;
    return ERR_OK;
}
err_t wireguardif_add_allowed_ip(struct netif *n, u8_t idx, const ip_addr_t *ip, const ip_addr_t *mask)
{
    assert(n->state && idx < added && ip && mask);
    ++extra;
    return ERR_OK;
}
void wireguardif_connect_derp(struct netif *n, u8_t idx) { assert(n->state && idx < added); ++exit_init; }
'''

PROBE = r'''
int main(void)
{
    struct wireguard_device dev = {0};
    struct netif wg = {.state = &dev};
    microlink_t ml = {.wg_netif = &wg};
    ml_peer_t client = {.vpn_ip = 0x64400003, .wg_peer_index = -1};
    wg_register_peer(&ml, &client);
    assert(client.wg_peer_index == 0 && added == 1 && !extra);

    /* A route-bearing peer is still a node, but its routed networks are
     * outside this firmware's own-node contract. */
    ml_peer_t router = {.vpn_ip = 0x64400004, .wg_peer_index = -1, .is_exit_node = true,
                        .subnet_route_count = 1, .subnet_routes = {{0xc0a80100, 24}}};
    ml.config.exit_node_ip = router.vpn_ip;
    wg_register_peer(&ml, &router);
    assert(router.wg_peer_index == 1 && added == 2);
    assert(!extra && "Only peer-owned host addresses belong in the firmware's WireGuard table");
    assert(!exit_init && !router.derp_fallback_active);
    puts("MicroLink peer IPv4 policy PASS: peer /32s only, no subnet or exit routes");
}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('source', type=Path)
    args = ap.parse_args()
    source = args.source.read_text(encoding='utf-8')
    register = re.search(r'^static void wg_register_peer\(.*?^\}', source, re.M | re.S)
    if register is None:
        raise ValueError('missing MicroLink peer registration')
    with tempfile.TemporaryDirectory(prefix='wg-peer-policy-') as tmp:
        temp = Path(tmp)
        probe, runner = temp / 'probe.c', temp / ('probe.exe' if os.name == 'nt' else 'probe')
        probe.write_text(STUBS + register[0] + PROBE, encoding='utf-8')
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(probe), '-o', str(runner)], check=True)
        subprocess.run([str(runner)], check=True)


if __name__ == '__main__':
    main()
