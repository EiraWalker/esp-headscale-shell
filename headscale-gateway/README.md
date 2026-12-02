# Zephyr ESP32-S3 over Headscale

This implementation uses a **gateway as the Headscale node**. The ESP32-S3 does not run Tailscale or obtain its own Tailnet identity. No production node or ACL is modified by the lab, and nothing in this directory flashes a board.

```text
Allowed Tailnet device
  Telnet TCP 23 / HTTP TCP 80
        │ Tailscale encrypted transport; Headscale policy selects the clients
        ▼
Headscale-enrolled gateway (Tailscale Serve raw TCP, no Funnel)
  127.0.0.1:10023 / 127.0.0.1:10080
        │ TLS 1.2 PSK, both services; the board does NOT expose plaintext listeners
        ▼
Zephyr ESP32-S3 Wi-Fi
  TCP 2323: native Zephyr Shell (existing protocol)
  TCP 8443: HTTP carried within TLS-PSK, GET / and GET /healthz
```

The shell endpoint is Zephyr's command console, not a Linux login. Telnet and HTTP do not authenticate clients themselves; Headscale policy is the remote access boundary. Processes on the gateway host that can access loopback are also trusted. Use a dedicated trusted gateway, a unique board PSK, and a scoped grant for only the chosen source identities and TCP `23`/`80`. Permissions are additive: audit any broader permits, and test denial with a real unauthorized peer. Never use Funnel, router port forwarding, or a wildcard LAN listen. The new read-only board page does not expose credentials or accept state-changing requests.

## Disposable integration lab

Requirements: Linux or WSL, Headscale `0.29.8`, Tailscale `1.104.4` (with the adjacent `tailscaled` binary), `openssl`, and Python 3.13+ with `ssl.HAS_PSK` (tested configuration uses 3.14). No root, existing Tailnet daemon, production tokens, or system trust changes are required. Run `board-shell/tests/launch_network_fixture.py` for the QEMU guest; QEMU must support `-netdev user` and use loopback-only forwards for guest TCP `2323` and `8443`. Use the test-only PSK in the fixture, never on real hardware. Then, with the guest running:

```sh
python3.14 headscale-gateway/run_lab.py \
  --headscale /path/to/headscale --tailscale /path/to/tailscale \
  --python /path/to/python3.14 --evidence /path/to/new/evidence-directory
```

The default QEMU forwards are 127.0.0.1:12323 and 127.0.0.1:18443. Override with `--board-shell-port` and `--board-http-port` if needed. The harness creates isolated state and a temporary self-signed certificate trusted only by the lab's processes. It uses a local Headscale control service, local DERP, and separate gateway/allowed/denied tailscaled processes. The final `HEADSCALE ZEPHYR END-TO-END PASS` marker means actual Telnet and HTTP responses from the Zephyr guest, not just a successful join or TCP connect. `--control-only` checks registration, policy and Serve readback only; it does not meet end-to-end acceptance.

The verified simulation exercised real Zephyr Telnet command editing and HTTP `/` and `/healthz` through Headscale, as well as denial of an unapproved peer and access to unintended ports. The Linux gateway suite passed 11 tests, including an actual GNU Telnet client, with `python3.14 -B -m unittest discover -s headscale-gateway -v`. This milestone does not include real radio tests, Blue Pill BLE transport or deployment.

## Later deployment (not performed by the lab)

Choose an always-on host reachable from the board's LAN and from Headscale. Pin the board's LAN address using a DHCP reservation or explicitly update the gateway when it changes. Verify the box's real Headscale membership and effective ACLs before publishing any listeners. After review and separately authorized firmware deployment, provision the board over native USB as before. Keep the unique PSK in a private local file outside the repo; in production use a Linux mode-0600 file available only to the service user, and do not place credentials in command-line args or service logs. RAM-only provisioning means the board must be reprovisioned after power loss.

Use the deployment's exact **2.4 GHz** SSID in the local USB provisioning profile, not its 5 GHz counterpart. Keep local credentials and the PSK out of source, firmware and test artifacts. QEMU's Ethernet fixture is not Wi-Fi association evidence; verify the exact SSID and DHCP address on hardware after authorized flashing.

```sh
python3.14 headscale-gateway/gateway.py \
  --board-host <board-LAN-IP> --psk-file <private-file>
# On the dedicated gateway's already-enrolled tailscaled, after policy is verified:
tailscale serve --bg --tcp=23 tcp://127.0.0.1:10023
tailscale serve --bg --tcp=80 tcp://127.0.0.1:10080
```

Connect from a permitted device with `telnet <gateway-tailnet-IP> 23` or enter `http://<gateway-tailnet-IP>/` in a browser. Verify the effective Serve configuration and test both permitted and denied peers. Confirm the hardware separately: Wi-Fi provisioning and DHCP, board identity, both commands/page on real Wi-Fi, and USB/BLE regressions if in use. The emulator does not exercise ESP32-S3 Wi-Fi, radio coexistence, physical recovery, or production ACLs.

## Blue Pill raw MSH requirement (not yet implemented)

Keep the ESP32-S3's Zephyr Shell separate from the RT-Thread MSH stream. The Blue Pill's existing USART1 fallback carries MSH at 115200 8N1 on PA9/PA10; the release ELF's Renode USART checks passed 30/30, without involving Bluetooth. For the additional route, the ESP32-S3 must be a BLE central connecting to a positively identified UART-to-BLE GATT peripheral on the Blue Pill. The chip cannot serve as a Bluetooth Classic SPP client. The Blue Pill module's exact model/protocol and its UART configuration are not known; do not connect to an unrelated peripheral on the basis of a generic service UUID.

Reproduce the raw UART peer contract from this workspace with `python -B headscale-gateway/run_msh_source.py --blue-pill <rtthread-f103-blue-pill checkout> --out <new evidence directory>`. This boots the verified, unchanged Blue Pill ELF. It keeps the raw host-to-guest bytes and guest-to-host UART captures (Backspace before Enter, native MSH output/ANSI, Ctrl+C, idle and a working next command) for a later BLE fixture. It creates no network listener and does not establish that a Bluetooth bridge works.

Once the peer profile is determined, retain MSH echo, prompt, ANSI, and received bytes unchanged (except for mandatory Telnet wire framing at the gateway, if Telnet is used). Test the actual MSH ELF over simulated USART1 with a test-only BLE peer adapter, including editing, Ctrl+C, and disconnect/reconnect. Keep real GATT pairing, radio coexistence, and the board's UART voltage/baud separate physical gates. Do not deploy a candidate lacking this route as satisfying the combined task.
