# ESP32-S3 common-shell candidate

This is the common-shell Zephyr `v4.5.0` build for `esp32s3_devkitc/esp32s3/procpu` with native USB Serial/JTAG. The validated candidate was subsequently flashed and exercised; see [the live acceptance matrix](../BOARD-SHELL.md#verification). The existing `D:\Zephyr\shell-private\build` is a previous build, not the flashed common-shell artifact.

| Command | USB | Existing authenticated LAN | Result |
|---|:---:|:---:|---|
| `help`, `board --help` | ✓ | ✓ | USB `help` lists USB built-ins; LAN `help` shows board command help. `board COMMAND -h` shows help for that command. |
| `board version` | ✓ | ✓ | Reports firmware board target and Zephyr release. The build target does not identify the physical PCB. |
| `board uptime` | ✓ | ✓ | Milliseconds since boot. |
| `board echo "hello world"` | ✓ | ✓ | Prints `ECHO hello world`. One text argument; use quotes for spaces. |
| `board net` | ✓ | ✓ | Reports provisioning/IP state, preferred IPv4 (or `0.0.0.0`) and last startup error. `has_ipv4` is not a TLS reachability test. No SSID, password or PSK. |
| `board status`, `board ping TOKEN`, `board get`, `board set "text"` | ✓ | ✓ | Existing commands and response formats; `set`/`get` still share one volatile value. |
| `history`, `clear`, `retval`, arrows, Tab completion, Ctrl+A/E/U | ✓ | — | Zephyr's interactive editor and built-ins. The history buffer is 512 bytes per backend and volatile; do not type secrets into ordinary shell commands. |
| `board provision` | ✓ | — | Existing USB-only, no-echo enrollment via the host provisioning client. |

The local pin already defaults to Tab completion, history, metakeys, help and VT100 commands with `SHELL_MINIMAL=n`; the candidate makes those choices explicit. Wildcard/alias expansion is not available. The LAN path passes complete LF-terminated lines to `shell_execute_cmd()` on Zephyr's in-memory dummy backend and returns captured output; it does not feed keystrokes to the editor or expose shell history. `board provision` appears in `board --help` with its USB-only label, but LAN rejects the command. The line protocol is unchanged: up to 191 input bytes, bounded dummy output, and one active client. Use literal `board` and subcommand names; quote only the arguments.

No new security code, credentials, listener, or host-client change is required. The existing LAN console still requires the independent TLS 1.2 PSK; it binds to the board's provisioned IPv4 on port 2323, not all interfaces. It is not Telnet. Wi-Fi uses RAM-only storage with no credential writes to flash. Keep TCP 2323 on the trusted LAN; do not forward it to the Internet. Kernel/device/memory, reboot, network/Wi-Fi administration and TLS credential-management commands are not part of the image's command tree.

## Build and checks (no hardware needed)

From `D:\Zephyr`, reuse the SDK, `.venv` and USB overlay in `build-board-shell.cmd`, but **do not run that script for a candidate**: it targets the live build. For a new build, pass an unused `-d` directory and set CMake's `USER_CACHE_DIR` under that directory's parent. This candidate is under `D:\Zephyr\shell-candidate-common-v450\build\zephyr`.

```powershell
.\.venv\Scripts\python.exe -B board-shell\tests\verify_candidate.py shell-candidate-common-v450\build\zephyr --check-credentials
.\.venv\Scripts\python.exe -B -m unittest -v test_board_client
```

The verifier checks generated Kconfig, both USB devicetree selections, and the exact linked root and `board` command sets from ELF. The optional credential scan uses the existing Windows DPAPI record in-process and never reports secret values. `tests/lan_commands_test.c` is a standalone C11 fixture for the production LAN command filter. These host checks do not execute the image on a board.

## After separately authorized deployment

Identify the board and its native USB Serial/JTAG COM port, verify the candidate digest, and follow the existing board-specific backup/flash/readback procedure. First test USB `board version`, two `board uptime` calls, `board net`, quoted echo, help, Up-arrow history and Tab completion. USB does not require LAN provisioning. To test LAN after boot or any reset/power loss, close other serial clients, provision over the controlled USB connection with `zephyr-shell.ps1 provision` under the enrolled Windows user, and use the board's current DHCP address. Test the same line commands with the existing authenticated LAN client, check that `history` and `board provision` are denied, and verify an incorrect PSK is rejected. No device, flash, ADB or live LAN acceptance is part of this candidate build.
