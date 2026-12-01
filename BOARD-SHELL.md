# ESP32-S3 Zephyr Shell — Windows and LAN

## PowerShell

```powershell
& 'D:\Zephyr\zephyr-shell.ps1' usb
& 'D:\Zephyr\zephyr-shell.ps1' lan
& 'D:\Zephyr\zephyr-shell.ps1' lan -Command 'board ping pc','board status'
```

USB opens the selected serial port in direct/LF mode; `list` shows available ports and `usb -Port COM6 -Baud 115200` selects an explicit port. The known ESP32-S3 used `COM3`. `Ctrl+]` exits the interactive terminal. Termux USB can select a device from `zephyr-shell list` with `zephyr-shell usb --device '<device>' --port 0 --baud 115200` when the matching bridge clients are installed.

With matching TLS terminal firmware, the default interactive `lan` / `zephyr-shell wifi` entry points use board-side editing and `Ctrl+]` also exits Wi-Fi. They do not automatically fall back on old firmware. Use `-LanMode legacy` on Windows, or `--mode legacy` in Termux, to explicitly select the old line editor. `--command` (Termux), `-Command` (Windows), and script use of the existing line protocol remain separate from the byte-stream mode. The board accepts one active Wi-Fi shell client at a time; USB retains its own independent Shell.

For a different destination, Windows accepts `-BoardIP <ip> -TcpPort <port> -PromptPsk`, and Termux accepts `--host <ip> --port <port> --psk-file <encrypted-file>`. The saved keys are not automatically used for a different destination. `-LanMode raw` / `--mode raw` connects to another explicitly selected TLS-PSK terminal that starts streaming immediately instead of negotiating Zephyr mode. Neither mode turns a plain TCP, HTTP, or SSH endpoint into a serial terminal.

Run the interactive USB command in a Windows console, such as Windows Terminal, not through an output pipe. Reopen the USB session after launcher changes. The Windows launcher passes VT control sequences through unchanged so cursor movements and Backspace redraw the line instead of printing `␛[`. For a board-free check, run `verify-usb-console.py` with the optional `pywinpty` and `pyte` test dependencies.

Board commands: `help`, `board status`, `board ping TOKEN`, `board set "some text"`, and `board get`. The text is volatile, shared by USB and Wi-Fi. Wi-Fi connections use TLS 1.2 with a separately generated random 32-byte pre-shared key; they do not use the router password as the shell key. Port 2323 is not Telnet. Never forward it to the Internet.

## Startup and credentials

The board joins the existing router's 2.4 GHz SSID, on the same LAN as the Windows PC's 5 GHz Wi-Fi; no hotspot or routing changes are made. DHCP gave `192.168.5.39` during testing. If the address changes, use `board status` over USB; PowerShell can override with `-BoardIP`.

Windows stores the Wi-Fi SSID/password and LAN shell PSK in `D:\Zephyr\shell-private\lan-credentials.dpapi`, protected with Windows DPAPI CurrentUser. Firmware image verification found no SSID/password/PSK bytes. USB provisioning sends the credentials to RAM without echoing them in the shell. The firmware selects Espressif RAM-only Wi-Fi credential storage, with no flash encryption or eFuse changes. After any reset/power-off (including a host USB swap that removes power), using the Wi-Fi shell again requires USB provisioning from Windows:

```powershell
& 'D:\Zephyr\zephyr-shell.ps1' provision
```

The USB shell works immediately after boot, without provisioning. While provisioning, keep the USB cable under your physical control. Close other serial clients first. `Initialize-ZephyrLan.ps1 -PromptForWifiPassword` supports fresh provisioning using a local hidden prompt if no existing DPAPI record is present; don't type credentials in command arguments.

## Bluetooth LE candidate

On ESP32-S3, Bluetooth is LE GATT, not Classic SPP. It carries the same native Zephyr Shell bytes as USB and interactive TLS. It does not use the router, the TLS PSK, or a local network listener. The broker's Bluetooth device selection is separate from Android USB permission and from approving Termux under its Android app UID.

The firmware candidate and the companion must match. Use the Android 0.3.0 source pinned as `android_usb_serial_bridge.ble_commit` in `upstream-lock.json`. Older USB-only pins remain available for rollback. Do not use an old broker APK with a new BLE command and expect it to open. The already installed `zephyr-lan` and its encrypted profile are unchanged.

### Connect from Termux

1. Use native USB to open the board shell and run `board ble`. The board advertises for 60 seconds and prints the exact Bluetooth address to select. Leave the USB terminal open for the passkey.
2. In Android **USB Serial Bridge**, open **Zephyr BLE shell**, allow Nearby devices access, scan and select that address; approve Termux on the bridge home screen. Keep the bridge foreground service enabled. Selecting or copying a device does not pair or open it.
3. In Termux run `zephyr-shell ble --device <ADDRESS>` using the copied address. When Android presents a passkey entry, enter the code that appears on the board's USB shell, not a code in Termux. `Ctrl+]` closes the local terminal. If the pairing window expired, re-arm from USB. The board stores no bond in flash and the current candidate uses a new USB arm after a disconnect; remove any stale bond in Android Settings before pairing again.
4. For OTG use `zephyr-shell usb`; for the existing saved TLS profile use `zephyr-shell wifi`. There is no automatic fallback between transports.

### Compatibility checks

- The unchanged Wi-Fi and Keystore clients passed 24 host tests under Linux/WSL, including real loopback TLS-PSK and a controlling PTY. On Windows, all seven board-client tests and the PowerShell USB ConPTY rendering fixture passed. These tests do not exercise the ESP32-S3 radio or physical OTG.
- The candidate Termux wrapper, CLI and DEX were copied into isolated Termux-UID fixtures on both the phone and tablet. Both installed v0.2.0 brokers returned an actual USB `LIST` response for the old client, new DEX only, new DEX plus CLI, and all three new files. The old brokers rejected `BLE_OPEN` without stream data and the new client printed an upgrade diagnostic. No live APK, launcher, key or approval was replaced. This is an upgrade-compatibility check, not a USB or BLE board exchange.

### Board verification and remaining physical checks

- The candidate image was read back after flashing the identified ESP32-S3. Native Windows USB Shell command exchange, LF Enter, Backspace, Tab completion, and history passed. An authenticated Windows TLS command and an isolated Android Termux TLS probe also reached the new firmware. The Android probe used a transient key without altering its enrolled Wi-Fi profile.
- A real BLE scan matched the address printed by the board over USB and the expected service UUID. A fresh advertisement arrived after a successful TLS round trip. This does not verify simultaneous BLE session traffic or Android passkey pairing.
- On the phone, Bridge 0.3.0 and its companion Termux files were verified after the in-place upgrade. `zephyr-shell ble --help` worked and the installed client got a real Binder `LIST` reply, with no USB candidate attached at the time.

Remaining physical tests:

- USB OTG: the Android device must enumerate the native ESP32-S3 USB connection; grant USB access and enable that port in the broker. Then run `zephyr-shell usb`, correct a typo with Backspace, check Tab and Up, and require an exact `PONG` for a fresh `board ping TOKEN`. Confirm local `Ctrl+]`, lease release and a fresh reopen.
- Wi-Fi: use the existing saved credentials with `zephyr-shell wifi` and require an authenticated, fresh board reply and native editor behavior after deploying the candidate. Reprovision after a power cycle if necessary.
- BLE: use only the owner-authorized, explicitly selected board. Verify that an unarmed device or failed pairing cannot get a prompt or send a command; complete the normal Android pairing dialog, then check native editing, exact reply, Ctrl+] and idle/disconnect recovery. Repeat with provisioned Wi-Fi active to check actual radio coexistence. Exercise both links separately; do not treat a successful pair or a compiled coexistence option as a board exchange.

## Verification

### Interactive transport acceptance

The reference is `pyserial-miniterm <port> <baud> --filter direct --eol LF`. Wi-Fi TLS is an alternative transport to USB, not a formatter or an editor. The board owns the Shell prompt, command output, echo, and cursor updates. After session negotiation, forward the Shell's output unchanged (including ANSI, CR/LF, UTF-8 sequences split across reads, and text that happens to look like a prompt). Do not paint another prompt, enable local echo, or parse command responses in interactive mode. Client status and errors are not part of Shell stdout. The Enter-to-LF mapping and the local `Ctrl+]` escape are input conventions; neither changes output from the board.

Test the actual client with a terminal fixture that emits fragmented and coalesced output, then run the same stable read-only command with Backspace, Tab and Up on both live transports. Check the actual ANSI redraw and reply, not just that the client connected or that the command succeeded. Record differences generated by separate Shell instances (for example, connection-local history) separately from bytes modified by a transport. The historical command-mode evidence below does not establish interactive parity.

### Native terminal deployment

- The common-shell rollback image independently matched the installed bytes on the identified COM3 ESP32-S3 before replacement. The reviewed `artifacts/zephyr-esp32s3-native-terminal.bin` was written to `0x0`, with erase limited to `0x00000000`–`0x0008cfff`. A separate verify-flash matched the image before boot. The bootloader reported unchanged Secure Boot/Flash Encryption settings. COM6 was not opened.
- Windows USB passed Backspace/redraw, LF, fresh `PONG`, Tab, Up and `Ctrl+]` on COM3. Following a DHCP timeout on the first provisioning attempt, a clean reboot and USB reprovisioning restored `192.168.5.39:2323`. The Windows Wi-Fi launcher then passed the same interactive checks, including native `history` and preserving an in-progress command across 38 seconds idle.
- Both Termux installations were upgraded over their verified private-adbd endpoints; launcher/module/JAR readback passed. After unlock, the tablet's installed `zephyr-shell wifi` used its saved Keystore key to connect to the real board. A controlling Termux PTY received native ANSI redraw bytes, executed a corrected command with an exact `PONG`, completed `board version` with Tab, repeated it with Up, and exited cleanly with `Ctrl+]`. This was not a foreground keyboard/UI test.
- The phone's private-adbd supervisor was found stopped via its existing USB management path. Starting the installed service restored the fixed Tailnet endpoint without changing its ADB keys or enabling system Wireless debugging. Through that fixed endpoint, the installed `zephyr-shell wifi` passed the same real-board, saved-key PTY checks (ANSI redraw, BS/DEL, LF, exact `PONG`, Tab, Up and `Ctrl+]`). The USB management cable did not carry the Zephyr traffic.
- Android physical USB/lease tests remain pending; the board was still on Windows COM3 and the phone had no USB host attachment.

### Historical common-shell firmware deployment

The previous firmware matched its rollback image before flashing. The common-shell image `artifacts/zephyr-esp32s3-common-shell-candidate.bin` (`67d08b80769d9f5ab55064d4bd43491f6a4cd660898dc244fcd4960efeda3b47`) was then written to the confirmed ESP32-S3 on COM3, with erase limited to `0x00000000`–`0x0008cfff`. Independent flash digest verification passed before the reboot. Secure Boot and Flash Encryption remained disabled, and the SPI boot crypt count remained zero.

| Path | Live result on common-shell firmware |
| --- | --- |
| Windows USB | Fresh ping, board version, increasing uptime, quoted echo, Up-arrow history, Tab completion, and `board net` reporting unprovisioned state after reset. |
| Windows PowerShell Wi-Fi | Version, uptime, quoted echo, and DHCP address from `board net`. The correct key worked before and after a rejected incorrect key. `history` and `board provision` were rejected over TLS. |
| Phone Termux Wi-Fi | Installed `zephyr-shell wifi` opened with the saved Keystore key and no key on stdin. Version, uptime, quoted echo, and network status passed. Managed through the verified private-adbd endpoint. |
| Tablet Termux Wi-Fi | Installed `zephyr-shell wifi` opened with the saved Keystore key and no key on stdin. The same four commands passed. |
| Phone and tablet USB | Bridge 0.2.0 installed, no custom code; physical USB exchange and independent-app lease contention still pending. |
