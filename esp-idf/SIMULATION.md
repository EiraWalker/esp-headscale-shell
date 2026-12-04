# esp-headscale-shell — Simulation runbook

Run the commands below from the repository root in Ubuntu WSL. On Windows, open Ubuntu with `wsl -d Ubuntu` and change to the checkout under `/mnt/<drive>/`. The simulator does not require a physical board.

## Prepare the tools

The launcher uses Linux x86-64 tools. Install Python 3.12 or later, OpenSSL, a host C compiler, `iproute2`, and `util-linux`. Install the ESP-IDF SDK and its ESP32-S3 toolchain. From the repo root, run `bash esp-idf/fetch-client.sh` to fetch the pinned MicroLink source.

Put the tools in this layout. All paths in the table are relative to `$HOME/.cache/`. Keep the cache in the Linux filesystem, not on a drive mounted under `/mnt/`.

| Tool | Tested version | Path |
| --- | --- | --- |
| ESP-IDF | `v5.5.4` | `zephyr-esp-idf/esp-idf/` |
| ESP-IDF tools root (`IDF_TOOLS_PATH`) | SDK installer output | `zephyr-esp-idf/verified-tools/` |
| SDK Python environment | Python 3.12 | `zephyr-esp-idf/verified-tools/python_env/idf5.5_py3.12_env/` |
| Xtensa toolchain | `esp-14.2.0_20260121` | `zephyr-esp-idf/verified-tools/tools/xtensa-esp-elf/esp-14.2.0_20260121/xtensa-esp-elf/` |
| Espressif emulator | `v1.3.0` | `zephyr-esp-idf/esp-emu-v1.3.0/esp-emu-1.3.0-x86_64-unknown-linux-gnu/esp-emu` |
| Headscale (isolated mode only) | `v0.29.8` | `zephyr-headscale-sim/overlay/headscale` |
| Tailscale and tailscaled (optional peer tests) | `1.104.4` | `zephyr-headscale-sim/overlay/tailscale_1.104.4_amd64/` |

The SDK's `install.sh esp32s3` uses `IDF_TOOLS_PATH` to select the tools root. The isolated lab needs unprivileged user, network, and mount namespaces, plus `/dev/net/tun`. The separate LAN TLS-PSK wire test needs Python 3.13 or later with `ssl.HAS_PSK`.

## Run the isolated lab

```bash
bash esp-idf/tests/run_sim.sh lab-build
bash esp-idf/tests/run_sim.sh lab
```

The lab starts a temporary Headscale controller with its own certificate, DNS, and NTP. The isolated network has no default route. The lab creates its own pre-auth key and compares the guest's Tailnet address with the controller record. Read the `summary.json` path printed at the end. Re-run `lab-build` after source changes or when the lab certificate expires. Do not install the lab CA or flash the lab image on hardware.

Use `bash esp-idf/tests/run_sim.sh lab native` to drive `wifi` and `headscale` through the guest USB shell. This mode uses disposable credentials and does not enable remote listeners.

Use `bash esp-idf/tests/run_sim.sh lab identity` to check that a fresh guest without a PreAuthKey asks for one, then enrolls and reconnects without the key, including after a virtual reboot. The test discards its writable flash copy and database and saves only the acceptance receipt in the worktree.

Use `bash esp-idf/tests/run_sim.sh lab peers` to verify `headscale peers` with two enrolled nodes, then test Telnet, HTTP, and the admitted peer's admin commands over WireGuard. Enrollment or peer discovery alone does not pass the application checks. The `lab` command alone does not test the WireGuard application path.

## Open a simulator on an existing Headscale site

```bash
bash esp-idf/tests/run_sim.sh site-build
bash esp-idf/tests/run_sim.sh site --login-server https://headscale.example.net --allow-peer ALLOWED_TAILNET_IPV4
```

1. Replace the URL and allowed IP with values for your site. Use an IPv4 address from the Tailnet, not a LAN address.
2. At the hidden prompt, enter a dedicated simulation pre-auth key. Do not reuse the physical board's key or flash image.
3. At `esp-idf>`, enter `board ping sim`. Expect `PONG sim` from the guest.
4. Enter `:quit` to save the virtual flash and stop the emulator.
5. On subsequent launches, add `--reuse` to the same `site` command. Use `--check` for a noninteractive boot and USB smoke test.

The guest enrolls as `esp32s3-shell-sim` with its own identity. By default, the launcher stores the virtual flash in `$HOME/.cache/zephyr-esp-idf/site-node/`. Keep this state private. The launcher rejects state from another controller or firmware image. To test a different controller or image, select a new private Linux directory with `--state` and use a new key. Keep the original state if you still need the original node.

The virtual USB console is not a Telnet test. The launcher does not modify Headscale ACLs. MicroLink does not enforce controller ACLs or grants. The simulator's application listener instead admits the single explicitly configured `--allow-peer` Tailnet IPv4 on the WireGuard interface. An admitted Tailnet Shell has USB-equivalent command permissions; the client's own site policy can still prevent it from making the connection.

## Related references

- [Firmware, LAN TLS-PSK, WireGuard, and BLE/DX32 checks](README.md#simulator--host-checks)
- [Headscale lab runner](tests/run_esp_emu_headscale.py)
- [Interactive site runner](tests/run_esp_emu_site.py)

Commit source, instructions, and fixtures only. Do not commit auth keys, virtual flash or NVS, site-specific configuration, SDK caches, lab CAs, or raw logs.
