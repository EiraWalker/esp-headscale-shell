# esp-headscale-shell

Native ESP32-S3 firmware for interactive device management over USB, Wi-Fi, Bluetooth LE and a Headscale-managed Tailnet. The firmware runs ESP-IDF and FreeRTOS directly, with an embedded MicroLink client rather than a PC-side VPN gateway or an ESPHome runtime.

## Implemented features

| Feature | Capabilities |
| --- | --- |
| Interactive shell | ANSI line editing, command history, terminal resize, return status and Tab completion for board, Wi-Fi and Headscale commands |
| Wi-Fi management | Scan 2.4 GHz access points, connect with hidden password entry, disconnect, reconnect and inspect connection status |
| Headscale client | Configure a controller and PreAuthKey, start/stop/reconnect, inspect status and known peers |
| Tailnet identity | NVS-backed enrollment identity, keyless reconnection after confirmed enrollment, WireGuard direct connections and DERP relay support |
| USB terminal | Native USB Serial/JTAG console for initial configuration, recovery and management |
| LAN terminal | TLS-PSK shell on TCP 2323, using a separately provisioned PSK |
| Tailnet services | Telnet on TCP 23 and read-only HTTP on TCP 80, bound to the WireGuard interface and restricted to the explicitly configured peer |
| BLE terminal | Secure Connections passkey pairing and interactive GATT shell |
| Optional remote MSH bridge | DX32-PM1AT BLE central bridge to Blue Pill / RT-Thread MSH, via an explicitly armed Tailnet TCP 2324 session |
| Testing | Host-side unit and protocol tests, isolated ESP32-S3 / Headscale integration simulation |

Implementation status is not the same as hardware acceptance. A previous firmware revision has been verified on a physical ESP32-S3 joining Headscale and answering `board ping` over Tailnet Telnet. The latest command and completion changes require their own build and regression tests. Physical DX32-PM1AT pairing, UART wiring and Wi-Fi/BLE coexistence remain to be validated.

## Quick start

### Build

Install ESP-IDF v5.5.4 and activate its ESP32-S3 toolchain. From the repository root:

```sh
cd esp-idf
bash fetch-client.sh
idf.py -B build -D IDF_TARGET=esp32s3 -D SDKCONFIG="$PWD/build/sdkconfig" build
```

Before flashing, verify the target board, flash capacity, PSRAM configuration and serial port. The defaults assume 16 MB flash. Do not flash the isolated simulation image or its lab CA onto physical hardware.

### Connect from the USB shell

Open the native USB Serial/JTAG console at 115200 baud, with local echo disabled. Enter the following commands at the `esp-idf>` prompt:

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

Enter passwords and PreAuthKeys only at the hidden prompts. The URL above is an example. A successfully enrolled identity may reconnect without entering another PreAuthKey. An upgrade from an older firmware without controller-bound enrollment evidence may require a valid PreAuthKey once.

### Command reference

| Command | Description |
| --- | --- |
| `wifi scan` | Scan nearby access points |
| `wifi connect "SSID"` | Enter a password interactively and request a connection |
| `wifi disconnect` / `wifi reconnect` | Stop automatic reconnection / reconnect with current settings |
| `wifi status` / `wifi help` | Inspect Wi-Fi status / list commands |
| `headscale login-server <url>` | Set the HTTPS controller |
| `headscale authkey` | Enter an enrollment key interactively |
| `headscale up` / `headscale down` | Start / stop the Tailnet client |
| `headscale reconnect` | Reconnect using staged settings |
| `headscale status` / `headscale peers` | Inspect client state / locally known peers |
| `headscale help` | List Headscale commands |
| `board ping <token>` | Test the shell round trip |

### Remote access and security

Native enrollment alone does not open remote listeners. Use the existing independent provisioning mechanisms described in the [firmware guide](esp-idf/README.md) to configure the LAN TLS PSK or the allowed Tailnet peer. After authorized listener setup, connect to the board's assigned Tailnet address with `telnet BOARD_TAILNET_IP 23` from the permitted peer.

MicroLink is pinned to the version from [Csontikka/esphome-tailscale](https://github.com/Csontikka/esphome-tailscale) v0.5.36. This firmware does not implement the full Headscale ACL/grants engine. Its separate listener admission checks must remain enabled. An admitted Tailnet shell currently has USB-equivalent command permissions, and network-management operations can disconnect the session. Wi-Fi/controller configuration is volatile; node identity is retained in NVS. Do not commit secrets, flash dumps, runtime profiles or simulation credentials.

## Repository layout

| Path | Purpose |
| --- | --- |
| [esp-idf/main/](esp-idf/main/) | Native firmware, network managers and transport services |
| [esp-idf/tests/](esp-idf/tests/) | Host tests and integration simulation |
| [esp-idf/README.md](esp-idf/README.md) | Detailed firmware, build and provisioning guide |
| [esp-idf/SIMULATION.md](esp-idf/SIMULATION.md) | Simulator setup and acceptance procedures |

## Tests

From the repository root, in a suitable Linux/WSL environment:

```sh
bash esp-idf/tests/run_host_acceptance.sh
bash esp-idf/tests/run_sim.sh lab-build
bash esp-idf/tests/run_sim.sh lab native
bash esp-idf/tests/run_sim.sh lab identity
bash esp-idf/tests/run_sim.sh lab peers
```

See the simulation runbook for tool versions, isolation requirements and test limitations. Host or emulator success does not replace physical-board acceptance.

## Roadmap

The following are proposed next steps, not implemented features or guaranteed release commitments:

- [ ] Complete real-board regression tests for native Wi-Fi/Headscale commands and Tab completion.
- [ ] Complete a self-contained native configuration workflow for authorized remote listeners while retaining peer admission checks.
- [ ] Define remote administration versus read-only diagnostic permissions explicitly.
- [ ] Design secure persistent network profiles and optional automatic connection after reboot.
- [ ] Extend system diagnostics with FreeRTOS task and memory reports and richer network status.
- [ ] Validate real DX32-PM1AT authentication, Blue Pill bridging, and Wi-Fi/BLE coexistence.

## License

[MIT License](LICENSE) for repository material that is not separately licensed. Existing source files bearing Apache-2.0 or other license notices remain under their stated licenses; third-party SDKs, dependencies, and bundled artifacts retain their respective license terms. The root MIT license does not supersede those notices.
