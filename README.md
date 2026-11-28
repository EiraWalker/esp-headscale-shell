# Zephyr ESP32-S3 Shell workspace

This private Git repository tracks the firmware, Windows PowerShell client, Termux LAN client, Android USB-bridge deployment tools, and versioned acceptance artifacts. The reusable middleware remains in the separate public MIT `EiraWalker/android-usb-serial-bridge` repository; its verified version and the Zephyr build dependencies are pinned in `upstream-lock.json`.

## Use the shell

| Client | Native USB | Wi-Fi |
| --- | --- | --- |
| Windows PowerShell | `& .\zephyr-shell.ps1 usb -Port COM3` | `& .\zephyr-shell.ps1 lan -LanInterface Wi-Fi` |
| Phone / tablet Termux | `zephyr-shell` | `zephyr-shell wifi` |

- Android USB needs a data/OTG connection, system USB permission, an enabled port, and Termux approval in the bridge. It does not require a custom verification or pairing code. `zephyr-shell doctor` checks setup without opening the port; `Ctrl+]` exits an interactive USB session.
- For `zephyr-shell wifi` in Termux, Backspace and cursor editing happen locally through Python Readline; the board receives only the completed command. Terminal output keeps ANSI sequences and UTF-8 bytes. Piped input and `--command` stay noninteractive.
- The board uses TLS on TCP 2323 inside the trusted LAN. The Windows profile stays under current-user DPAPI. The Android Wi-Fi PSK is encrypted separately on each device with its hardware-backed Android Keystore key. No Wi-Fi router password is installed on Android for shell use. The board keeps runtime credentials in RAM; after power loss or reset, provision it again over the Windows USB link. See [Windows and LAN operations](BOARD-SHELL.md).
- The common-shell firmware is now running. `board version`, `board uptime`, `board echo` and `board net` passed over Windows USB and over Wi-Fi from Windows, phone and tablet. USB Tab completion and Up-arrow history also passed. Android USB paths and independent-app contention still require physical acceptance. See [live acceptance](BOARD-SHELL.md#verification) and the [pre-deployment build receipt](shell-candidate-common-v450/VERIFICATION.md).

## Build and maintain

- Keep the West workspace at `D:\Zephyr` for the existing Windows scripts; the pinned `zephyr/`, `modules/`, SDK and virtual environment are local dependencies, not Git content. Resolve modules from the pinned Zephyr `west.yml` and cross-check their revisions in `upstream-lock.json`. `build-board-shell.cmd` targets the existing build directory; use a separate output directory for a new candidate. Do not flash from an unreviewed build.
- Android USB builds and client setup are documented in the pinned public bridge. Use that repository for the broker and Termux Binder client builds; local scripts here handle deployment and acceptance. For a fresh LAN client setup, install `termux-client/zephyr_wifi.py` and `zephyr_aesgcm.py` at `$PREFIX/share/zephyr-termux/` as the Termux user (mode `0600`), then run `termux-keystore/install-zephyr-lan.py` from Windows for the intended, unlocked device. The installer verifies the existing client hash before enrollment. Provision the board and verify its current DHCP address first.
- `artifacts/SHA256SUMS` identifies the previous firmware baseline (rollback), the deployed common-shell image (filename retains `candidate`), and the unsigned broker, probe and Binder JAR. The Android artifacts must be signed appropriately for the intended install or update. No signer keys, encrypted credential files, raw flash dumps, runtime profiles, log dumps, deprecated pairing/USB helper packages or upstream checkout trees are part of Git. Keep the default-deny `.gitignore` and stage only reviewed paths.

## Initial USB smoke test (historical)

- Zephyr v4.5.0 (`41d10b59730406bbab4ca9f1fbbe9e96aafb4966`), SDK 1.0.1, project-local CMake 4.3.4.
- Target: connected ESP32-S3 rev 0.2, native USB Serial/JTAG (`COM3` during testing), 16 MiB quad Flash. Build baseline: `esp32s3_devkitc/esp32s3/procpu` with a native USB console overlay; this does not identify the physical PCB as an Espressif DevKitC.
- `build-usb-smoke.cmd` rebuilds `build\esp32s3-usb\zephyr\zephyr.bin`. App source: `usb-smoke\src\main.c`.
- Flashed at `0x0`; erased only `0x00000000`–`0x00020FFF`. Esptool write and independent flash digest verification succeeded (`flash-write.log`, `flash-verify.log`). Binary SHA-256: `8b5cc389397e093fd05319d2c729ccdb18681bcd3b515e8140286b889d0c2873`.
- The original full Flash is backed up at `private\COM3-esp32s3-original-16MiB.bin`. Treat it as private, as it may include old app data.
- `.venv\Scripts\python.exe verify_runtime.py --port COM3` verifies consecutive heartbeats about one second apart. The initial and independent second-boot logs are `runtime-serial.log` and `reboot-serial.log`. Security state before and after matched (`preflash-security.log`, `postflash-security.log`).
- This firmware verifies kernel startup, timing and native USB serial output. It does not exercise Wi-Fi, Bluetooth, PSRAM, or board-specific peripherals.
