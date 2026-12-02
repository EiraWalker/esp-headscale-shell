#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the pinned/generated MicroLink registration callbacks against an lwIP boundary."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


PRELUDE = r'''
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
typedef int err_t;
typedef struct { uint32_t addr; } ip4_addr_t;
enum { ERR_OK = 0, ERR_IF = -12 };
struct netif {
    struct netif *next;
    uint8_t num;
    void *state;
    unsigned up, link_up;
    uint16_t mtu;
    ip4_addr_t ip_addr, netmask, gw;
    err_t (*input)(void *, struct netif *);
};
static struct netif *netif_list;
#define ML_WG_MTU 1280
#define netif_ip4_addr(n) (&(n)->ip_addr)
#define netif_ip4_netmask(n) (&(n)->netmask)
#define netif_ip4_gw(n) (&(n)->gw)
#define ip_addr_copy_from_ip4(dst, src) ((dst) = (src))
static void netif_set_up(struct netif *n) { n->up = 1; }
static void netif_set_link_up(struct netif *n) { n->link_up = 1; }
static err_t tcpip_input(void *p, struct netif *n) { (void)p; (void)n; return ERR_OK; }
static int wg_state;
static unsigned registrations, reject_init;
static err_t wireguardif_init(struct netif *n)
{
    assert(n->state);
    if (reject_init) return ERR_IF;
    n->state = &wg_state;
    n->mtu = 1420;
    return ERR_OK;
}
struct netif *netif_add(struct netif *n, const ip4_addr_t *ip, const ip4_addr_t *mask,
                        const ip4_addr_t *gateway, void *state, err_t (*init)(struct netif *),
                        err_t (*input)(void *, struct netif *))
{
    ++registrations;
    assert(!ip && !mask && !gateway && "foreign netif must not trigger ESP-IDF DHCP address callbacks");
    n->ip_addr.addr = n->netmask.addr = n->gw.addr = 0;
    n->state = state;
    n->input = input;

    if (init(n) != ERR_OK) return NULL;
    for (unsigned i = 0; i < 255; ++i) {
        struct netif *used = netif_list;
        while (used && used->num != i) used = used->next;
        if (!used) { n->num = i; break; }
    }
    n->next = netif_list;
    netif_list = n;
    return n;
}
'''

PROBE = r'''
int main(void)
{
    struct netif loop = {.num = 0}, sta = {.num = 1, .next = &loop};
    int init = 1;
    struct netif vpn = {.state = &init, .ip_addr = {0x64400003}, .netmask = {0xffc00000}, .input = tcpip_input};
    netif_list = &sta;
    struct wg_init_ctx c = {.netif = &vpn, .err = ERR_IF};
    CALL_REGISTER
    assert(c.err == ERR_OK && vpn.up && vpn.link_up && vpn.state == &wg_state);
    assert(vpn.num != sta.num && vpn.num != loop.num && "WireGuard shares the loopback/STA index");
    assert(registrations == 1 && vpn.next == &sta && netif_list == &vpn);
    assert(vpn.ip_addr.addr == 0x64400003 && vpn.netmask.addr == 0xffc00000 && !vpn.gw.addr);
    assert(vpn.mtu == ML_WG_MTU && vpn.input == tcpip_input);
    struct netif rejected = {.state = &init};
    struct wg_init_ctx bad = {.netif = &rejected, .err = ERR_IF};
    reject_init = 1;
    CALL_REJECT
    assert(bad.err == ERR_IF && netif_list == &vpn && !rejected.up && !rejected.link_up);
    puts("MicroLink netif registration seam PASS: distinct index, address preservation and no link on failure");
}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('source', type=Path)
    args = ap.parse_args()
    src = args.source.read_text(encoding='utf-8')
    # Preserve a RED execution on the pinned unmodified vendor input.
    patched = 'wg_netif_add_cb' in src
    names = ('wg_netif_add_cb',) if patched else ('wg_netif_bring_up_cb', 'wg_netif_init_cb')
    ctx = re.search(r'^struct wg_init_ctx \{[^\n]+;', src, flags=re.M)
    if ctx is None:
        raise ValueError('missing wg_init_ctx declaration')
    snippets = [ctx[0]]
    for name in names:
        cb = re.search(rf'^static void {name}\(void \*ctx\)\n\{{.*?^\}}', src, flags=re.M | re.S)
        if cb is None:
            raise ValueError(f'missing {name}')
        snippets.append(cb[0])
    call = 'wg_netif_add_cb(&c);' if patched else 'wg_netif_init_cb(&c); wg_netif_bring_up_cb(&vpn);'
    reject = 'wg_netif_add_cb(&bad);' if patched else 'wg_netif_init_cb(&bad);'
    with tempfile.TemporaryDirectory(prefix='wg-index-') as tmp:
        temp = Path(tmp)
        src_file, runner = temp / 'probe.c', temp / ('probe.exe' if os.name == 'nt' else 'probe')
        probe = PROBE.replace('CALL_REGISTER', call).replace('CALL_REJECT', reject)
        src_file.write_text(PRELUDE + '\n'.join(snippets) + probe, encoding='utf-8')
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(src_file), '-o', str(runner)], check=True)
        subprocess.run([str(runner)], check=True)


if __name__ == '__main__':
    main()
