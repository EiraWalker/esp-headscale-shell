# esp-headscale-shell — Firmware guide

The native ESP-IDF firmware is maintained on the `main` branch. It runs the pinned **MicroLink** protocol client from `Csontikka/esphome-tailscale` `v0.5.36` (Git `b2521f0eb2082c89e139c2b017247a9820165974`) directly on the MCU, without a Python reverse gateway, ESPHome runtime or Home Assistant. See the [project overview](../README.md) for the feature list, roadmap and licensing.

## Build inputs

With ESP-IDF `v5.5.4` and its ESP32-S3 toolchain active:

```sh
cd esp-idf
bash fetch-client.sh
idf.py -B build -D IDF_TARGET=esp32s3 -D SDKCONFIG="$PWD/build/sdkconfig" build
```

`vendor/`, built images and SDK state are ignored. The client installer refuses an existing wrong or modified checkout. This is a build only; do not flash until the emulation and flash-layout gates are reviewed. The ESP32-S3 module's actual flash and PSRAM configuration must be identified before hardware installation; the current defaults assume 16 MB flash and try Octal PSRAM without making successful PSRAM initialization a prerequisite for boot.

The ESP-IDF build uses `PrepareMicroLink.cmake` to adapt the pinned upstream source only in its build directory. WireGuard registers with lwIP via `netif_add()` so `SO_BINDTODEVICE` has an unambiguous interface index. The firmware also installs only each peer's own IPv4 `/32`, never subnet-router or exit-node routes; the local listener does not treat routed addresses as authenticated peer identities. MicroLink publishes a changed home DERP region even when it has no STUN-discovered endpoint, so peers can find the selected relay when direct UDP is unavailable. The upstream checkout stays untouched. To check the WireGuard changes at the host boundaries, run `tests/test_wg_netif_registration.py` and `tests/test_wg_peer_policy.py` with `build/vendor-compat/microlink/src/ml_wg_mgr.c` as the argument.

## Intended behavior and acceptance

| Surface | Contract |
| --- | --- |
| Native USB Serial/JTAG | `esp-idf> ` prompt, board-native editing, and the existing board commands. No network enrollment is needed for USB. The same native prompt is used over Wi-Fi, BLE and Tailnet Telnet. The transparent Blue Pill MSH prompt is unchanged. |
| Wi-Fi / existing shell | Configure a 2.4 GHz SSID over USB with `wifi connect`. Wi-Fi configuration stays in RAM. The existing TCP 2323 LAN shell still requires a separate PSK and binds to the STA interface. |
| Direct Tailnet node | MicroLink connects from the board to the configured HTTPS Headscale controller; the board owns its VPN IPv4 and stores node identity in NVS. No proxy, subnet advertisement, Funnel, ESPHome telemetry, or config-web-server. |
| Overlay services | Telnet TCP 23 and read-only HTTP TCP 80 (`/`, `/healthz`), bound to WireGuard only. The explicitly configured Shell peer has the same command permissions as physical USB. The firmware does not implement Headscale ACLs or grants. |
| Android BLE terminal | Requires explicit arming from an admin console. Preserves volatile Secure Connections passkey pairing, the existing GATT wire contract, and transport-local editor. |
| Remote RT-Thread MSH | ESP32-S3 BLE central → 大熊智能 DX32-PM1AT → Blue Pill USART1 → original MSH. The TCP connection is bound to one BLE session; disconnect and USB rearm cannot move an old socket to a new link. Host- and emulator-tested; physical module not yet verified. |

### Configure the network from USB or Tailnet Shell

Use the native USB console for initial enrollment and recovery. An already admitted Tailnet Shell can run the same commands. Use a terminal with local echo off. No Python provisioner is required to connect Wi-Fi or enroll in Headscale:

```text
wifi scan
wifi connect "My 2.4 GHz AP"
wifi status
headscale login-server https://headscale.example.net
headscale authkey
headscale up
headscale status
headscale peers
```

Enter the Wi-Fi password and the PreAuthKey only at their hidden prompts. Use `Ctrl+C` to cancel. `wifi status` shows the result after `wifi connect` queues a connection attempt. `headscale status` shows progress after `headscale up`. Use `wifi disconnect` to stop automatic reconnection, then `wifi reconnect` to use the current Wi-Fi configuration. Use `headscale down` to stop the client or `headscale reconnect` to restart it. `wifi help` and `headscale help` list all commands. Commands that change or stop either connection can end the current Tailnet Shell session. Use USB if the network does not come back. LAN TLS and Android BLE Shell do not gain admin commands. BLE/DX32 pairing passkeys still appear only on physical USB.

The new configuration is volatile. MicroLink retains its existing node identity in NVS. The native commands do not enable LAN TLS or Tailnet listeners without the existing independent PSK or allowed-peer configuration. **Headscale ACLs and grants are not enforced by this MicroLink build.** The existing one-peer listener admission check is separate: it allows one explicitly provisioned Tailnet IPv4 on the WireGuard interface. It does not implement controller ACL rules, block peer connections at the WireGuard layer, or change the server policy.

Set `headscale login-server` before entering a PreAuthKey. `headscale up` passes a staged key to MicroLink; without one, it attempts to reconnect using the enrolled identity saved for that HTTPS controller. If no matching enrollment is saved, `headscale status` asks you to enter a key with `headscale authkey`. A change of controller clears the staged key. After a confirmed enrollment, subsequent connections do not require re-entering that key.

An upgrade from firmware that did not record the enrollment's controller needs a valid PreAuthKey once to confirm the existing identity. This does not erase the saved keys. To change controllers after using MicroLink in the current boot, stop the client and restart the board before configuring the other controller.

`headscale peers` shows MicroLink's local peer table, not a live reachability probe. Control-plane online state can be unknown; a trusted DISCO path and a peer's home DERP region describe different things and do not guarantee that application traffic is flowing.

`provision-board.py` remains a local USB compatibility tool. Its `wifi` subcommand accepts an existing DPAPI profile for Wi-Fi and the LAN PSK. Its `tailnet` subcommand accepts an HTTPS controller and one allowed Tailnet IPv4. The following commands are operational reference. They are not required for the native USB workflow:

```text
python esp-idf/provision-board.py --port COM_PORT wifi --existing-profile PATH_TO_DPAPI_FILE
python esp-idf/provision-board.py --port COM_PORT tailnet --login-server https://headscale.example.net --allow-peer ALLOWED_TAILNET_IPV4
```

A successful download or ESP-IDF build is not a network acceptance. The lab must prove enrollment from the actual embedded client and execution of real Telnet/HTTP through separate allowed/denied peers, while LAN cannot use the cleartext ports. Emulator / host fixtures do not prove the physical radio or flash layout. Do not put Wi-Fi secrets, enrollment keys, Tailnet identity, or actual site profiles in this repo.

The LAN client still upgrades with `:terminal-v1`; `Ctrl+]` remains local to the client. The native editor's `resize` command sends a VT100 cursor-position query without blocking the transport; it keeps the 80-column default if no valid response arrives within one second. `resize default` resets the width, and line-only legacy clients are unchanged. No separate `:winsize` command is required or supported.

## Raw BLE GATT tunnel

The ESP32-S3 is a BLE central and a raw TCP server. Set up the Tailnet address and local Allowed Peer first. The listener binds to the current WireGuard interface and Tailnet IPv4 address only. It never binds to the STA/LAN interface. The board does not rely on Headscale ACLs or grants for this check.

Use the **physical USB console** for tunnel control. The `ble` command group has `help` and Tab completion. This is separate from `board ble`, which arms the Android-facing BLE Shell.

| USB command | Result |
| --- | --- |
| `ble scan` | Start a four-second passive scan while the shared radio is idle. |
| `ble scan-results` | Show up to 12 address/type/RSSI entries. An advertisement does not establish identity or GATT compatibility. |
| `ble config C1:20:00:00:00:01 random` | Save an example target with service `FFE0`, write `FFE1`, notify `FFE2`, and TCP port `2324`. Replace the example address and type. |
| `ble config MAC public SERVICE TX RX PORT` | Save a custom profile. Use `public` or `random` for the address type. `TX` writes to the peripheral. `RX` receives notifications. |
| `ble start` | Arm the profile after the Tailnet listener policy is available. Enter the fresh USB passkey on the peripheral. |
| `ble status` | Show the saved profile, retry policy, and whether GATT or the TCP listener is ready. |
| `ble retry on` / `ble retry off` | Save the retry policy while stopped. The default is off. |
| `ble reconnect` | End the current managed BLE session, then arm a new one. |
| `ble stop` | Revoke the managed BLE session and disarm retries. The saved profile does not change. |

UUIDs accept four or eight hexadecimal digits or a full `8-4-4-4-12` UUID. The TX characteristic must support GATT Write With Response. The RX characteristic must support notifications and have a CCCD. A single characteristic can serve both directions if it has both properties. Ports `23` and `80` belong to the native Tailnet services. Port `2324` is the default for the companion client.

The board opens the raw port only after fresh authenticated LE Secure Connections, GATT discovery, and the notification subscription. The generic tunnel has no unsecured option. The board saves the target profile and retry preference to NVS, not the local arm, a BLE bond, a passkey, or application data. Reboot loads the profile but leaves the tunnel stopped. With retry on, failures back off from one to at most 30 seconds. After Tailnet loss or admission changes, retry waits for the current WireGuard policy. Each new BLE session still needs a fresh USB passkey. The current NimBLE setup does not support unattended authenticated reconnection.

If USB reports `BLE save uncertain`, the settings in RAM did not change, but NVS may load the new settings after reboot. Run `ble status` before arming again.

Use a raw TCP client, not a Telnet client. The tunnel sends only bytes from the peripheral, with no prompt, greeting, negotiation, or line ending conversion. It does not parse shell commands, telemetry, or BPM1. If the endpoints use BPM1, they own the authentication and hold the PSK. TCP chunks and GATT notification or write boundaries are not application frames.

The generic tunnel requires an ATT write response before it advances. This response does not prove that the peripheral application consumed the data. Write Without Response remains a legacy-only compatibility mode. Each ATT upload has a deadline; the upload queue times out if confirmed writes stop making progress. On orderly TCP EOF, the gateway drains the buffered upload and gives any buffered download its remaining send budget before closing the BLE session. It does not wait for a new peripheral reply after EOF. Reset, policy revocation, and other I/O errors abort the session without replay. A new socket cannot inherit the old session or its queued bytes. Any ATT write already admitted for submission cannot be recalled.

The generic tunnel, scanner, legacy one-shot bridge, and Android BLE Shell share one BLE radio slot. Stop the tunnel before starting a scan or another BLE role. The existing `board msh` frame and default port still work. Its legacy unsecured option requires physical USB and does not apply to the generic tunnel.

## Legacy Blue Pill DX32-PM1AT bridge

The manufacturer's **DX32-PM1AT Bluetooth Module Technical Manual V1.1**, dated 2026-06-06, is available on the [support page](https://www.bluetoothdx.com/support.html). Sections 23–25 specify **service `FFE0`, write `FFE1` (ESP32-S3 to UART), notify `FFE2` (UART to ESP32-S3)**. These directions are module-specific; do not use a profile for a similarly named module. `AT+PAIR` in §28 selects automatic matching modes and does not establish LE authentication. No AT settings were changed on real hardware.

The manual does not establish that the physical module supports both Write With Response and authenticated LE Secure Connections. Verify those capabilities on the target before using this profile with the generic tunnel. The legacy HCI simulation has a modeled peripheral and does not verify the physical module.

Use the DX32's verified BLE peripheral address and GAP address type; a broadcast name is not trusted identity. Connect 3.3 V logic using Blue Pill `PA9 / USART1_TX` to module `RX`, module `TX` to `PA10 / USART1_RX`, and common ground. Verify the module is in peripheral transparent mode with UART 115200 8N1 before attaching it; confirm that module diagnostic output is disabled in the actual configuration. Do not use the SC8 sensor's USART2 or parallel-drive the same UART. The intended workflow requires a deliberate one-session arm from an admin console, then one allowed Tailnet peer consumes the raw MSH stream on TCP `2324` (not LAN, not the board's native Telnet port). Only the embedded Blue Pill interprets backspace, line endings, Ctrl+C and command history. The optional `--allow-unsecured-ble` is not equivalent to trusted BLE; it permits an unauthenticated last hop and should only be used for a controlled local bring-up if the module cannot authenticate. It does not change Android BLE Shell security.

```text
python esp-idf/provision-board.py --port COM_PORT msh --address DX32_BLE_MAC --address-type public
```

This command's arm acknowledgment is not a BLE connection or a working MSH prompt. After connection to TCP 2324, use a raw TCP client, not Telnet; send Enter if an already-running MSH has not emitted a prompt. The host scan did not find the expected default DX32-PM1AT advertisement, so its configured (possibly renamed) address/type and real radio link remain unverified. This legacy raw MSH path is not a BPM1 acceptance test.

### Simulator / host checks

See the [simulation runbook](SIMULATION.md) for tool setup, isolated Headscale tests, and the interactive site simulator.

With the pinned client fetched and CMake, Ninja, and the host C compiler on `PATH`, run `python3 -B tests/test_headscale_peers.py` from `esp-idf/` to verify the generated peer snapshot and USB output against peer updates and removal.

Run `bash tests/run_host_acceptance.sh` from `esp-idf/` with a host C compiler and Python 3. For the actual image's USB boot, virtual WPA/DHCP and LAN TLS-PSK wire checks, use Espressif `esp-emu` v1.3.0 and Python 3.13+ with TLS-PSK support:

```sh
(cd build && python -m esptool --chip esp32s3 merge_bin -o virtual-flash.bin --fill-flash-size 16MB @flash_args)
python tests/run_esp_emu_lan.py --emu "$(command -v esp-emu)" --image build/virtual-flash.bin \
  --elf build/esp32s3_tail_console.elf --out acceptance/esp-emu-lan
```

Pass the matching application ELF: it lets the emulator intercept the BLE controller calls without modifying the ESP-IDF build. The script uses a restricted virtual network, a loopback-only host forward and public disposable credentials. This is not a Headscale or physical Wi-Fi test.

`tests/run_esp_emu_headscale.py` uses a disposable Headscale TLS server, local DNS/NTP, and a separate firmware build with **only the lab root certificate added** via `CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE_PATH`. The leaf certificate must match `zephyr-headscale.test`. Capture the outer `readlink /proc/self/ns/net` before `unshare` and pass it as `--parent-netns`. Use fresh private `--state` and ignored `--out` directories. Do not flash the lab image or install the lab CA on the host.

- The enrollment-only run compares the firmware's `BOARD TAILNET address` notice with the controller's node record. That notice is not TCP listener readiness.
- For full Telnet/HTTP application checks, use `--tap --tailscale /path/to/tailscale` (with `tailscaled` adjacent). In the private user/network/mount namespace, bring up `lo` and standalone `tap0` at `10.77.29.1/24`, with no default route or bridge to external interfaces. Add `8.8.8.8/32` **only to that namespace's loopback**, where the fixture handles DHCP-advertised DNS locally, and privately map `zephyr-headscale.test` to `10.77.29.1` via a bind-mounted hosts file. The test awaits the firmware's separate `Tailnet Telnet/HTTP listeners ready` log, verifies Telnet and both HTTP paths through an allowed client, verifies that a second Tailnet client receives no application bytes, and checks TCP refusal on the virtual STA except for the existing TCP/2323 listener. This does not test the TCP/2324 bridge, reconnection after a network outage, or the physical radios.
- Add `--derp-only` to the TAP peer test (requires `nft`). The runner inserts a temporary filter only in the checked private namespace and only when its ruleset is empty. On `tap0`, it leaves lab DHCP, DNS, NTP and STUN ports available but drops direct peer UDP in both directions; the HTTPS controller and private DERP remain reachable. The runner requires both peers to learn the board's home relay, a DISCO pong via `DERP(zephyrlab)`, WireGuard ICMP and working application traffic. `summary.json` records both UDP drop counters, peer path fields and application results. This is an independent relay-only boot, not a same-boot direct/relay transition or a recovery-after-outage test.
- Add `--control-restart` to the direct TAP peer test to stop the owned Headscale process (including its embedded DERP) and restart it with the same database, keys and certificate. The ESP32-S3 and both clients stay running. An established Telnet connection must close while HTTPS is down, new overlay TCP/23 and TCP/80 must not connect, and STA TCP/2323 must still accept a connection. The gate requires fresh listener and address notices, unchanged node IDs and Tailnet IPs, and working Telnet/HTTP with the same peer authorization after recovery. Combine with live Blue Pill mode to exercise a fresh MSH session after recovery. This does not model a Wi-Fi disassociation, address change, an in-flight BLE stream during the outage, or switching between direct and DERP on the same boot.

Capture the release Blue Pill's original USART1 exchange in Renode, then replay those captures through the production ESP-IDF bridge with scripted GATT:

```sh
python tests/run_msh_source.py --blue-pill /path/to/rtthread-f103-blue-pill --out acceptance/dx32-msh-uart
python tests/dx32_contract.py --msh-captures acceptance/dx32-msh-uart
```

The replay covers the original prompt, Backspace, command submission, ANSI dashboard and Ctrl+C, plus idle behavior and the next command. The TCP host fixture separately tests rejection of an unauthorized peer and ensures a stale TCP connection cannot write into or stop a freshly rearmed BLE link. Neither test emulates the DX32 radio or proves the physical board's BLE security or Wi-Fi coexistence.

`tests/run_esp_emu_dx32.py --passkey-cases` adds a synthetic BLE keyboard peer to the standalone HCI test. In separate boots, it supplies the correct or an incorrect value from the board's fresh USB passkey prompt. The correct value must complete authenticated LE Secure Connections with a 16-byte key before any ATT request, then subscribe to FFE2; with `--gdb` and `--msh-captures`, the runner also compares the real firmware RX mailbox with the original Blue Pill boot capture. A wrong value must produce SMP failure and disconnect without any ATT request or subscription. This verifies the firmware's secure policy and the two emulated hosts' pairing, not the physical DX32-PM1AT's pairing capabilities or over-the-air encryption.

For combined network and BLE emulation, add `--msh-captures acceptance/dx32-msh-uart` to the Headscale TAP peer run and use a Linux Python environment with `bumble==0.0.236`. The original capture receipt and byte sequences are verified before replay. It tests one raw TCP session through WireGuard and the real ESP32-S3 NimBLE host, using a virtual DX32 peripheral: the fixture emits FFE2 notifications only after it receives the matching TCP input as FFE1 writes (except the boot prompt). It checks the closed port before USB arm, rejection of a second Tailnet node, no listener on the STA IP while armed, and TCP closure after BLE disconnect. The Blue Pill data in this mode are recorded UART captures, not a live Renode session.

Add `--secure-msh` to omit the unsecured USB opt-in and use the firmware's default authenticated BLE path. For each arm, the runner checks that TCP/2324 is still closed while the fresh passkey is pending, enters that code on the synthetic BLE keyboard, and requires authenticated LE Secure Connections plus modeled encryption on both FFE1 writes and FFE2 notifications. The passkey and HCI key payloads are not stored in the exported logs. Without `--secure-msh` the fixture still explicitly opts into unsecured BLE; neither mode changes the production policy or demonstrates physical DX32-PM1AT capability.

To replace replay with a live Blue Pill, also pass `--blue-pill /path/to/rtthread-f103-blue-pill --renode /path/to/renode` (Renode v1.17.1). From WSL, a Windows `Renode.exe` on a mounted drive is also supported; place the Blue Pill checkout and `--out` on mounted drives for that case. Renode's network monitor is explicitly disabled. FFE1 bytes become the actual emulated USART1 input and only the real guest USART1 output goes back over FFE2. The runner checks the seven reference steps plus one fresh command absent from the capture, then verifies teardown. This covers the two emulated firmware stacks and their byte stream, not over-the-air DX32 authentication, UART wiring, or physical Wi-Fi/BLE coexistence.

The live mode also verifies the one-session rule: a second socket from the allowed node is rejected while the first is active. After BLE disconnect and a new USB arm of the same virtual peripheral, the old socket cannot write, the new socket receives a fresh response from the same running Blue Pill, and closing that new TCP socket disconnects BLE and closes TCP/2324 again. It can run with or without `--derp-only` to verify both paths independently.

In either MSH mode, every phase that expects a closed TCP/2324 listener also requires a successful `/healthz` request from the same allowed peer to the same Tailnet IP. After the final bytes of each session, the runner requires a short quiet window on the still-open socket, so a trailing extra byte cannot be silently discarded at teardown. For direct evidence of listener isolation, also pass `--gdb /path/to/xtensa-esp32s3-elf-gdb` in the isolated TAP lab. The runner reads the guest's lwIP listener list without changing the firmware: TCP/23 and TCP/80 must bind the exact WireGuard IPv4 and interface index, TCP/2323 the separate STA IPv4 and index, and TCP/2324 must be absent before arm, while waiting for the passkey, and after each teardown. While armed it must bind the same WireGuard interface as TCP/23 and TCP/80. The named snapshots attest to listener bindings, not to physical Wi-Fi ingress or RF behavior.
