# SPDX-License-Identifier: Apache-2.0
# Produce a project-local compatibility build without touching the pinned checkout.
function(write_microlink_source output source)
  if(EXISTS "${output}")
    file(SHA256 "${output}" current)
  endif()
  string(SHA256 expected "${source}")
  if(NOT current STREQUAL expected)
    file(WRITE "${output}" "${source}")
  endif()
endfunction()

include("${CMAKE_CURRENT_LIST_DIR}/PrepareMicroLinkEnrollment.cmake")

function(prepare_microlink_components vendor_dir build_dir result)
  set(component "${vendor_dir}/components/microlink")
  set(input "${component}/src/ml_wg_mgr.c")
  file(SHA256 "${input}" digest)
  if(NOT digest STREQUAL "1a9e8da44c9a40eed159fb5259fcd29d1423cdba7283ed1c2529d220f86a409c")
    message(FATAL_ERROR "MicroLink WireGuard manager changed: revalidate its lwIP integration before building")
  endif()
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${input}")
  file(READ "${input}" source)
  # Replace the old split init/manual list insertion with one core-thread
  # netif_add(), which allocates an unused index and initializes lwIP state.
  set(register [=[
struct wg_init_ctx { struct netif *netif; err_t err; };
static void wg_netif_add_cb(void *ctx)
{
    struct wg_init_ctx *c = (struct wg_init_ctx *)ctx;
    struct netif *netif = c->netif;
    /* Register unnumbered in IPv4. ESP-IDF's DHCP callback for an
     * address change would mistake this raw netif's state for esp_netif. */
    const ip4_addr_t ip = *netif_ip4_addr(netif);
    const ip4_addr_t mask = *netif_ip4_netmask(netif);
    const ip4_addr_t gateway = *netif_ip4_gw(netif);
    if (!netif_add(netif, NULL, NULL, NULL, netif->state, wireguardif_init, tcpip_input)) {
        c->err = ERR_IF;
        return;
    }
    ip_addr_copy_from_ip4(netif->ip_addr, ip);
    ip_addr_copy_from_ip4(netif->netmask, mask);
    ip_addr_copy_from_ip4(netif->gw, gateway);
    netif->mtu = ML_WG_MTU;
    netif_set_up(netif);
    netif_set_link_up(netif);
    c->err = ERR_OK;
}

]=])
  string(FIND "${source}" "static void wg_netif_bring_up_cb(" begin)
  string(FIND "${source}" "/* Teardown mirror" end)
  string(SUBSTRING "${source}" 0 ${begin} prefix)
  string(SUBSTRING "${source}" ${end} -1 suffix)
  set(source "${prefix}${register}${suffix}")

  # Keep upstream's address computation, magicsock and shutdown code.
  string(FIND "${source}" "    /* Initialize WireGuard netif */" begin)
  string(FIND "${source}" "    /* Set IP addresses: our VPN IP" end)
  string(SUBSTRING "${source}" 0 ${begin} prefix)
  string(SUBSTRING "${source}" ${end} -1 suffix)
  set(source "${prefix}${suffix}")
  set(replace [=[
    netif->state = &wg_init;
    struct wg_init_ctx init_ctx = {.netif = netif, .err = ERR_IF};
    wg_tcpip_sync(wg_netif_add_cb, &init_ctx);
    if (init_ctx.err != ERR_OK) {
        ESP_LOGE(TAG, "WireGuard netif registration failed: %d", init_ctx.err);
        free(netif);
        return ESP_FAIL;
    }

]=])
  string(FIND "${source}" "    /* Use tcpip_input so decrypted packets" begin)
  string(FIND "${source}" "    /* Create raw UDP PCB for WG output" end)
  string(SUBSTRING "${source}" 0 ${begin} prefix)
  string(SUBSTRING "${source}" ${end} -1 suffix)
  set(source "${prefix}${replace}${suffix}")

  # The board authorizes a peer by its overlay IPv4. Keep the cryptokey table
  # limited to each peer's own /32; never grant other source addresses via
  # subnet or exit routes. The normal direct and DERP paths remain enabled.
  string(FIND "${source}" "            /* Phase 1.5e — if this peer is the configured exit node" begin)
  string(FIND "${source}" "        } else {\n            ESP_LOGW(TAG, \"wireguardif_add_peer failed: %d\"" end)
  string(SUBSTRING "${source}" 0 ${begin} prefix)
  string(SUBSTRING "${source}" ${end} -1 suffix)
  set(source "${prefix}${suffix}")

  # Only the WG task mutates membership and DISCO state. Publish a bounded
  # copy from that task; never run the unlocked public getters on the Shell.
  # Keep control-plane liveness provenance separately: the upstream `online`
  # bit defaults to true on a missing Online field and on NVS preload.
  set(peer_header [=[
/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "microlink.h"

#define ML_BOARD_PEER_REPORT_LIMIT 8
struct microlink_board_peer {
    uint32_t ip;
    uint16_t derp_home;
    bool online_known, online, disco_direct, derp_fallback;
    char name[64];
};

/* Called by the WG owner. The array is borrowed only during this call. */
void board_network_copy_peers(microlink_t *client, const struct microlink_board_peer *peers,
                              size_t count, size_t total);
]=])
  string(PREPEND source "#include \"microlink_board_peers.h\"\n")
  string(REPLACE "static void process_peer_updates(microlink_t *ml) {"
                 "static void process_peer_updates(microlink_t *ml, bool *online_known) {"
                 source "${source}")
  string(REPLACE [=[        case ML_PEER_ADD:
            add_peer(ml, update);
            break;]=] [=[        case ML_PEER_ADD: {
            int idx = add_peer(ml, update);
            if (idx >= 0) online_known[idx] = update->has_online;
            break;
        }]=] source "${source}")
  string(REPLACE "                        p->online = update->online;"
                 "                        p->online = update->online;\n                        online_known[idx] = true;"
                 source "${source}")
  set(peer_snapshot [=[
static void board_publish_peer_snapshot(microlink_t *ml, const bool *online_known, uint64_t now)
{
    struct microlink_board_peer peers[ML_BOARD_PEER_REPORT_LIMIT];
    size_t count = 0, total = 0;
    for (int i = 0; i < ml->peer_count; ++i) {
        const ml_peer_t *p = &ml->peers[i];
        if (!p->active) continue;
        ++total;
        if (count == ML_BOARD_PEER_REPORT_LIMIT) continue;
        struct microlink_board_peer *out = &peers[count++];
        *out = (struct microlink_board_peer){
            .ip = p->vpn_ip, .derp_home = p->derp_region,
            .online_known = online_known[i], .online = p->online,
            .disco_direct = p->has_direct_path && now <= p->trust_until_ms,
            .derp_fallback = p->derp_fallback_active,
        };
        memcpy(out->name, p->hostname, sizeof(out->name));
    }
    board_network_copy_peers(ml, peers, count, total);
}

static void board_publish_peer_snapshot_if_due(microlink_t *ml, const bool *online_known,
                                               uint64_t now, uint64_t *next_ms)
{
    if (now < *next_ms) return;
    board_publish_peer_snapshot(ml, online_known, now);
    *next_ms = now + 250;
}

]=])
  string(REPLACE "void ml_wg_mgr_task(void *arg) {"
                 "${peer_snapshot}void ml_wg_mgr_task(void *arg) {\n    bool peer_online_known[ML_MAX_PEERS] = {0};\n    uint64_t next_peer_report_ms = 0;"
                 source "${source}")
  string(REPLACE "    /* Wait for registration OR shutdown before proceeding */"
    [=[    /* Cached entries are already known, but have no reported Online yet. */
    board_publish_peer_snapshot_if_due(ml, peer_online_known, ml_get_time_ms(), &next_peer_report_ms);

    /* Wait for registration OR shutdown before proceeding */]=] source "${source}")
  string(REPLACE "        process_peer_updates(ml);"
                 "        process_peer_updates(ml, peer_online_known);"
                 source "${source}")
  string(REPLACE "        /* Yield - 10ms loop rate"
    [=[        /* Sample after peer updates and DISCO, at most four times a second. */
        board_publish_peer_snapshot_if_due(ml, peer_online_known, ml_get_time_ms(), &next_peer_report_ms);

        /* Yield - 10ms loop rate]=] source "${source}")

  # A successful HTTPS/DERP connection is not enough: peers still use the
  # home region advertised in Hostinfo. Publish a changed HomeDERP even if
  # WAN UDP/STUN was unavailable. The pinned builder already includes the
  # STA candidate and the current PreferredDERP in this update.
  set(coord "${component}/src/ml_coord.c")
  file(SHA256 "${coord}" digest)
  if(NOT digest STREQUAL "2d2d0a616bb614e1368a016bff42d87b3d3ce106faf76d01a32ee0ec0a7277f0")
    message(FATAL_ERROR "MicroLink coordinator changed: revalidate DERP advertisement before building")
  endif()
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${coord}")
  file(READ "${coord}" coord_source)
  string(REPLACE [=[    if (ml->stun_public_ip == 0 && !ml->stun_has_ipv6) {
        ESP_LOGD(TAG, "No STUN endpoints yet, skipping endpoint update");
        return 0;  /* Nothing to send */
    }]=] [=[    if (!ml->netinfo_dirty && ml->stun_public_ip == 0 && !ml->stun_has_ipv6) {
        ESP_LOGD(TAG, "No STUN endpoints or NetInfo change, skipping endpoint update");
        return 0;
    }]=] coord_source "${coord_source}")
  string(REPLACE [=[            /* Send initial endpoint update if STUN already completed.
             * (STUN runs concurrently and may have results by now.) */
            if (ml->stun_public_ip != 0 || ml->stun_has_ipv6) {]=] [=[            /* NetInfo must reach peers even with blocked UDP/STUN. */
            if (ml->netinfo_dirty || ml->stun_public_ip != 0 || ml->stun_has_ipv6) {]=]
    coord_source "${coord_source}")

  file(MAKE_DIRECTORY "${build_dir}")
  file(GLOB_RECURSE upstream_files LIST_DIRECTORIES false RELATIVE "${component}" CONFIGURE_DEPENDS "${component}/*")
  foreach(path IN LISTS upstream_files)
    if(NOT path STREQUAL "src/ml_wg_mgr.c" AND NOT path STREQUAL "src/ml_coord.c" AND
       NOT path STREQUAL "src/microlink.c" AND NOT path STREQUAL "include/microlink_internal.h")
      configure_file("${component}/${path}" "${build_dir}/microlink/${path}" COPYONLY)
    endif()
  endforeach()
  prepare_microlink_enrollment("${component}" "${build_dir}" coord_source)
  write_microlink_source("${build_dir}/microlink/src/ml_wg_mgr.c" "${source}")
  write_microlink_source("${build_dir}/microlink/src/ml_coord.c" "${coord_source}")
  write_microlink_source("${build_dir}/microlink/include/microlink_board_peers.h" "${peer_header}")
  set(${result} "${build_dir}/microlink;${build_dir}/microlink/components/wireguard_lwip" PARENT_SCOPE)
endfunction()
