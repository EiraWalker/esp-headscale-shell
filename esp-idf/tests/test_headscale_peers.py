#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the generated WG-owner snapshot through the board's peer renderer."""
import os
from pathlib import Path
import re
import subprocess
import tempfile


APP = Path(__file__).resolve().parents[1]
STUBS = r'''
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "microlink_board_peers.h"
#define ML_MAX_PEERS 12
#define ESP_LOGI(tag, ...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define ESP_LOGW(tag, ...) ESP_LOGI(tag, __VA_ARGS__)
#define pdTRUE 1
typedef struct {
    uint32_t vpn_ip;
    uint8_t public_key[32];
    uint64_t node_id, trust_until_ms;
    bool active, online, has_direct_path, derp_fallback_active;
    int wg_peer_index;
    uint16_t derp_region;
    char hostname[64];
    int endpoint_count;
    struct { uint32_t ip; uint16_t port; bool is_ipv6; } endpoints[1];
} ml_peer_t;
enum { ML_PEER_ADD, ML_PEER_REMOVE, ML_PEER_UPDATE_ENDPOINT };
#define ML_MAX_ENDPOINTS 1
typedef struct {
    int action, endpoint_count;
    struct { uint32_t ip; uint16_t port; bool is_ipv6; } endpoints[1];
    uint8_t public_key[32];
    bool has_node_id, has_online, online;
    uint64_t node_id;
    uint16_t derp_region;
} ml_peer_update_t;
struct microlink_s { ml_peer_t peers[ML_MAX_PEERS]; int peer_count; void *peer_update_queue, *wg_netif; };
typedef uint8_t u8_t;
void microlink_ip_to_str(uint32_t ip, char *out) {
    snprintf(out, 16, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}
static void wireguardif_remove_peer(void *netif, u8_t idx) { assert(netif && idx < ML_MAX_PEERS); }
static void ml_peer_nvs_remove(const uint8_t *key) { assert(key); }
static int find_peer_by_node_id(microlink_t *ml, uint64_t id) {
    for (int i = 0; i < ml->peer_count; ++i)
        if (ml->peers[i].active && ml->peers[i].node_id == id) return i;
    return -1;
}
static int find_peer_by_key(microlink_t *ml, const uint8_t *key) {
    for (int i = 0; i < ml->peer_count; ++i)
        if (ml->peers[i].active && !memcmp(ml->peers[i].public_key, key, 32)) return i;
    return -1;
}
/* Fake the data-plane registration; the generated dispatcher owns provenance. */
static int add_peer(microlink_t *ml, const ml_peer_update_t *u) {
    const int i = (int)u->node_id - 1;
    assert(i >= 0 && i < ML_MAX_PEERS);
    ml->peers[i] = (ml_peer_t){.active = true, .node_id = u->node_id, .vpn_ip = 0x64400001 + i,
                              .online = u->has_online ? u->online : true, .derp_region = u->derp_region,
                              .hostname = "named\x1b", .wg_peer_index = -1};
    if (ml->peer_count <= i) ml->peer_count = i + 1;
    return i;
}
static ml_peer_update_t *queued;
static int xQueueReceive(void *queue, ml_peer_update_t **out, int wait) {
    assert(queue && !wait);
    if (!queued) return 0;
    *out = queued;
    queued = NULL;
    return pdTRUE;
}
static unsigned mailbox_lock;
#define portENTER_CRITICAL(lock) do { assert(!*(lock)); ++*(lock); } while (0)
#define portEXIT_CRITICAL(lock) do { assert(*(lock) == 1); --*(lock); } while (0)
typedef void (*board_net_line_fn)(void *, const char *);
'''

PROBE = r'''
static void feed(microlink_t *ml, bool *online_known, ml_peer_update_t update) {
    queued = malloc(sizeof(*queued));
    assert(queued);
    *queued = update;
    process_peer_updates(ml, online_known);
    assert(!queued);
}
struct output { char lines[ML_BOARD_PEER_REPORT_LIMIT + 1][364]; size_t n; };
static void capture(void *ctx, const char *line) {
    struct output *out = ctx;
    const size_t len = strlen(line) + 1;
    assert(!mailbox_lock && out->n <= ML_BOARD_PEER_REPORT_LIMIT && len <= sizeof(out->lines[0]));
    memcpy(out->lines[out->n++], line, len);
}
static struct output render(void) {
    struct output out = {0};
    head_peers(capture, &out);
    return out;
}
int main(void) {
    microlink_t old = {0}, ml = {.peer_update_queue = &queued};
    bool online_known[ML_MAX_PEERS] = {0};
    peer_observer_source(&ml);
    struct output o = render();
    assert(o.n == 1 && strstr(o.lines[0], "No Tailnet peers observed"));
    uint64_t next_ms = 0;
    ml.peer_count = 1;  /* preloaded from NVS before the controller sends an update */
    ml.peers[0] = (ml_peer_t){.active = true, .online = true, .vpn_ip = 0x64400001, .hostname = "cached"};
    board_publish_peer_snapshot_if_due(&ml, online_known, 10, &next_ms);
    o = render();
    assert(o.n == 2 && strstr(o.lines[0], "control state last reported"));
    assert(strstr(o.lines[1], "\"cached\" control=unknown"));
    ml.peers[0].hostname[0] = 'C';
    board_publish_peer_snapshot_if_due(&ml, online_known, 259, &next_ms);
    o = render();
    assert(strstr(o.lines[1], "\"cached\""));
    board_publish_peer_snapshot_if_due(&ml, online_known, 260, &next_ms);
    o = render();
    assert(strstr(o.lines[1], "\"Cached\""));

    feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_ADD, .node_id = 1,
         .has_online = true, .online = false, .derp_region = 877});
    feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_ADD, .node_id = 3});
    ml.peers[2].derp_fallback_active = true;
    board_publish_peer_snapshot(&ml, online_known, 10);
    o = render();
    assert(o.n == 3);
    assert(!strcmp(o.lines[1], "100.64.0.1 \"named\\x1b\" control=offline DISCO-direct=unconfirmed DERP-home=877"));
    assert(!strcmp(o.lines[2], "100.64.0.3 \"named\\x1b\" control=unknown DISCO-direct=unconfirmed DERP-home=unknown; DERP fallback requested"));

    feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_UPDATE_ENDPOINT, .has_node_id = true,
         .node_id = 3, .has_online = true, .online = true, .derp_region = 42});
    feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_UPDATE_ENDPOINT, .has_node_id = true,
         .node_id = 3});  /* an omitted Online on a delta must not clear known liveness */
    feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_REMOVE, .has_node_id = true, .node_id = 1});
    ml.peers[2].has_direct_path = true;
    ml.peers[2].trust_until_ms = 20;
    ml.peers[2].derp_fallback_active = false;
    board_publish_peer_snapshot(&ml, online_known, 20);
    ml.peers[2].hostname[0] = 'X';  /* no mutable vendor memory in the console's view */
    o = render();
    assert(o.n == 2 && !strcmp(o.lines[1], "100.64.0.3 \"named\\x1b\" control=online DISCO-direct=trusted DERP-home=42"));
    board_publish_peer_snapshot(&ml, online_known, 21);
    o = render();
    assert(strstr(o.lines[1], "DISCO-direct=unconfirmed"));

    feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_REMOVE, .has_node_id = true, .node_id = 3});
    board_publish_peer_snapshot(&ml, online_known, 22);
    o = render();
    assert(o.n == 1 && !strcmp(o.lines[0], "No known Tailnet peers"));
    for (unsigned i = 1; i <= ML_MAX_PEERS; ++i)
        feed(&ml, online_known, (ml_peer_update_t){.action = ML_PEER_ADD, .node_id = i});
    board_publish_peer_snapshot(&ml, online_known, 23);
    o = render();
    assert(o.n == ML_BOARD_PEER_REPORT_LIMIT + 1 && strstr(o.lines[0], "8/12 shown"));
    assert(strstr(o.lines[3], "control=unknown"));  /* reused slot, no prior online label */
    peer_observer_source(NULL);
    board_publish_peer_snapshot(&ml, online_known, 24);
    peer_observer_source(&old);
    board_publish_peer_snapshot(&ml, online_known, 25);
    o = render();
    assert(o.n == 1 && strstr(o.lines[0], "No Tailnet peers observed"));
    puts("Headscale peer snapshot PASS: membership, removal, online provenance, direct expiry, DERP and lifecycle");
}
'''


def extract(source, signature):
    match = re.search(r'^' + signature + r'.*?^\}', source, re.M | re.S)
    assert match, f'missing {signature}'
    return match[0] + '\n'


def main():
    with tempfile.TemporaryDirectory(prefix='headscale-peers-') as directory:
        work = Path(directory)
        (work / 'CMakeLists.txt').write_text(
            'cmake_minimum_required(VERSION 3.16)\nproject(headscale_peers NONE)\n'
            f'include("{APP.as_posix()}/PrepareMicroLink.cmake")\n'
            f'prepare_microlink_components("{APP.as_posix()}/vendor/esphome-tailscale/microlink" '
            '"${CMAKE_BINARY_DIR}/vendor-compat" components)\n', encoding='utf-8')
        subprocess.run(['cmake', '-G', 'Ninja', '-B', str(work / 'build'), '-S', str(work)], check=True)
        component = work / 'build/vendor-compat/microlink'
        wg = (component / 'src/ml_wg_mgr.c').read_text(encoding='utf-8')
        code = STUBS + ''.join(extract(wg, rf'static void {name}\(') for name in (
            'remove_peer', 'process_peer_updates', 'board_publish_peer_snapshot', 'board_publish_peer_snapshot_if_due'))
        task = wg.split('void ml_wg_mgr_task(void *arg)', 1)[1]
        publish = 'board_publish_peer_snapshot_if_due(ml, peer_online_known, ml_get_time_ms(), &next_peer_report_ms);'
        assert task.count(publish) == 2
        initial, periodic = task.index(publish), task.rindex(publish)
        assert task.index('ml_peer_nvs_load_all(') < initial < task.index('xEventGroupWaitBits(')
        assert task.index('process_peer_updates(ml, peer_online_known);') < periodic < task.index('vTaskDelay(')
        board = (APP / 'main/board_network.c').read_text(encoding='utf-8')
        state = re.search(r'^static struct microlink_board_peer observed_peers.*?^static bool peer_snapshot_current;',
                          board, re.M | re.S)
        assert state, 'missing board peer report state'
        code += state[0] + '\n' + ''.join(extract(board, name + r'\(') for name in (
            'static void quote_name', 'static void head_peers',
            'void board_network_copy_peers', 'static void peer_observer_source'))
        probe = work / 'probe.c'
        probe.write_text(code + PROBE, encoding='utf-8')
        (work / 'esp_err.h').write_text('typedef int esp_err_t;\n', encoding='utf-8')
        binary = work / ('probe.exe' if os.name == 'nt' else 'probe')
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-I', str(work), '-I', str(component / 'include'), str(probe), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    main()
