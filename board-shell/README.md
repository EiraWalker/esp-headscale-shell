# ESP32-S3 board shell

Zephyr `v4.5.0`, target `esp32s3_devkitc/esp32s3/procpu`, with native USB Serial/JTAG. This target does not identify the physical PCB. [Prior firmware acceptance](../BOARD-SHELL.md#verification) does not cover the TLS terminal candidate below.

| Command | USB and TLS terminal v1 | TLS legacy line mode | Result |
|---|:---:|:---:|---|
| `help`, `board --help` | ✓ | ✓ | `help` lists native built-ins in a terminal. Legacy `help` or bare `board` shows board help. |
| `board version` | ✓ | ✓ | Reports firmware board target and Zephyr release. The build target does not identify the physical PCB. |
| `board uptime` | ✓ | ✓ | Milliseconds since boot. |
| `board echo "hello world"` | ✓ | ✓ | Prints `ECHO hello world`. One text argument; use quotes for spaces. |
| `board net` | ✓ | ✓ | Reports provisioning/IP state, preferred IPv4 (or `0.0.0.0`) and last startup error. `has_ipv4` is not a TLS reachability test. No SSID, password or PSK. |
| `board status`, `board ping TOKEN`, `board get`, `board set "text"` | ✓ | ✓ | Existing commands and response formats; `set`/`get` still share one volatile value. |
| `history`, `clear`, `retval`, arrows, Tab completion, Ctrl+A/E/U | ✓ | — | Zephyr's interactive editor and built-ins. The history buffer is 512 bytes per backend and volatile; do not type secrets into ordinary shell commands. |
| `board provision` | USB only | — | Native TLS returns a denial from the same USB-only handler; legacy mode does not dispatch it. |
| `board ble` | USB only | — | Arms the short BLE pairing window; native remote sessions return a denial. The BLE session uses its own native Shell instance, prompt and history. |

## Authenticated LAN protocol

The existing TLS 1.2 PSK listener (AES-128-GCM/SHA-256) binds the provisioned IPv4 on TCP port 2323 and serves one authenticated client at a time. It does not speak Telnet. Wi-Fi credentials remain in RAM; a reset still requires USB provisioning. Do not forward this port to the Internet. Kernel/device/memory (`devmem`), reboot, network/Wi-Fi administration and credential-management commands are not linked.

1. Each connection starts with exactly `zephyr> ` in legacy line mode. Scripts send LF-terminated literal commands (CRLF is also accepted) up to 191 bytes and read each reply and next prompt. Quote only arguments. The dummy shell captures bounded output for the existing `board` subset; `history` and other native built-ins are not dispatched in legacy mode.
2. The exact bytes `:terminal-v1\n` switch modes. CRLF, spaces and other variations do not. The server sends exactly `ZEPHYR TERMINAL 1\r\n` before handling any following bytes, including keystrokes in the same TLS record. All following output is emitted by the native Zephyr shell and transported unmodified; prompts and ANSI are display bytes, not delimiters. USB and TLS use the same native editor defaults, prompt configuration, and CRLF output mode. LF Enter works as in `pyserial-miniterm COM6 115200 --filter direct --eol LF`.
3. There is no return to legacy mode on that connection. A reconnect resets the editor and discards TLS history, independently of USB. History, last command status and editor settings are instance-specific. Native `shell backends` now lists the TLS instance. The TLS shell is not a log sink; boot and non-shell `printk` messages stay on the USB console.
4. Legacy line mode keeps its 35-second socket timeout. After upgrading, there is no application-level receive idle timeout: a connected client keeps its draft, cursor position, and history while idle. The listener still serves one client at a time, so an idle client can occupy the slot until it disconnects or an I/O error is detected. Terminal sends time out after 2 seconds per socket send. Staging is bounded to 128 RX bytes and 512 TX bytes. The firmware drains pending shell output before reading EOF; pinned TLS does not allow writes after `close_notify`. Half-close ends the session without executing unterminated input. The shell thread purges history and exits before the server closes or reuses the socket.

## Build and checks (no hardware needed)

From `D:\Zephyr`, reuse the SDK, `.venv` and USB overlay in `build-board-shell.cmd`, but **do not run that script for a candidate**: it targets a previous build. Use a new output directory and set CMake's `USER_CACHE_DIR` under that directory's parent. The stable candidate is under `D:\Zephyr\shell-candidate-terminal-v1-stable\build\zephyr`; the earlier terminal and rollback images are separate.

Both CMake builds compile a patched copy of Zephyr's shared shell editor (`board-shell-patched/shell.c` in the build directory), not the unpatched source file. `zephyr_shell_completion.cmake` pins the original `shell.c` from Zephyr `41d10b59730406bbab4ca9f1fbbe9e96aafb4966` by content, normalizing CRLF to LF, and applies the local completion change without writing to `zephyr/`. The normal multi-column layout is unchanged; when a full completion cell does not fit, the editor lists one option per row. No transport or resize parsing changes are needed.

```powershell
$env:Path = "$PWD\.venv\Scripts;$env:Path"
$env:PYTHONUTF8 = '1'
$env:ZEPHYR_TOOLCHAIN_VARIANT = 'zephyr'
$env:ZEPHYR_SDK_INSTALL_DIR = "$PWD\zephyr-sdk-1.0.1"
$out = 'shell-candidate-local' # Pick an unused directory name.
west build -b esp32s3_devkitc/esp32s3/procpu -d "$out/build" board-shell -- -DDTC_OVERLAY_FILE="$PWD/esp32s3-usb-smoke.overlay" -DPython3_EXECUTABLE="$PWD/.venv/Scripts/python.exe" -DUSER_CACHE_DIR="$PWD/$out/cache-esp" -DUSE_CCACHE=0
python -B board-shell/tests/verify_candidate.py "$out/build/zephyr" --ble --check-credentials
```

The verifier checks Kconfig, both USB devicetree selections, and exact shell instance and command sets in the ELF. It regenerates the BIN from that ELF with esptool and compares every byte. The optional scan uses the existing Windows DPAPI record in-process without reporting secrets. `tests/lan_commands_test.c` is a standalone C11 test of legacy parsing and dispatch policy.

`--ble` also checks the linked service UUIDs, GATT permissions, shared PSA/Mbed TLS mutexes and BLE/Wi-Fi coexistence configuration. Build a separate QEMU directory with `-DBOARD_SHELL_BLE_FIXTURE=ON` and pass `--ble` to `run_terminal_fixture.py` for the native BLE editor/transport regression. The radio-facing parts are test adapters, not an over-the-air configuration. For user setup and physical checks, see [Bluetooth LE candidate](../BOARD-SHELL.md#bluetooth-le-candidate).

Build the emulator app using Zephyr SDK 1.0.1 with its GNU `x86_64-zephyr-elf` toolchain: `west build -b qemu_x86_64 -d <new-output>/qemu-gnu board-shell/tests -- -DUSER_CACHE_DIR=<new-cache> -DUSE_CCACHE=0`. Run `python -B board-shell/tests/run_terminal_fixture.py <new-output>/qemu-gnu --qemu <qemu-system-x86_64> --objcopy <x86_64-zephyr-elf-objcopy>` and check for `TERMINAL FIXTURE PASS`. The runner splits the QEMU kernel ELF as the pinned runner does, disables networking and directs the second (SLIP) serial port to `null`. The actual editor and production session code run with scripted socket I/O, including 40 seconds of injected idle time, ordinary completion, and EOF/error recovery. This does not test a real TLS handshake, Wi-Fi, or physical USB. For a standalone check of the exact completion layout calculation, compile `tests/shell_completion_layout_test.c` as C11 with `board-shell/` on the include path, then run it.

## After separately authorized deployment

Identify the board and verify the candidate digest. Start with native USB and LF Enter; confirm quoted echo, help, BS/DEL, Tab completion and Up-arrow history. For LAN, use the board's current DHCP address after USB provisioning. Verify legacy output, a split upgrade, unchanged VT100 output in a real terminal, session isolation, the USB-only provisioning denial and rejection of a wrong PSK. No board interaction was part of building this candidate.
