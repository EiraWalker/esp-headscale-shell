# Zephyr ESP32-S3 Shell workspace

**`esp-idf` branch:** the native ESP-IDF migration lives in [esp-idf/](esp-idf/README.md). The Zephyr information below is the preserved baseline; the Python Tailnet gateway is not part of this branch.

This private Git repository tracks the firmware, Windows PowerShell client, Termux LAN client, Android USB-bridge deployment tools, and versioned acceptance artifacts. The reusable middleware remains in the separate public MIT `EiraWalker/android-usb-serial-bridge` repository; its verified version and the Zephyr build dependencies are pinned in `upstream-lock.json`.

## Use the shell

| Client | Native USB / OTG | Bluetooth LE | Wi-Fi |
| --- | --- | --- | --- |
| Windows PowerShell | `& .\zephyr-shell.ps1 usb -Port COM3 -Baud 115200` | — | `& .\zephyr-shell.ps1 lan -LanInterface Wi-Fi` |
| Phone / tablet Termux | `zephyr-shell usb` (or just `zephyr-shell`) | `zephyr-shell ble --device <ADDRESS>` (candidate) | `zephyr-shell wifi` |

See [Bluetooth LE setup and acceptance](BOARD-SHELL.md#bluetooth-le-candidate). BLE requires both the matching firmware and the updated Android broker and Termux client. It is not a change to the deployed Wi-Fi credentials or to the existing USB path.

- Android USB needs a data/OTG connection, system USB permission, an enabled port, and Termux approval in the bridge. It does not require a custom verification or pairing code. `zephyr-shell doctor` checks setup without opening the port; `Ctrl+]` exits an interactive USB session.
- The deployed TLS terminal firmware gives interactive Wi-Fi sessions the board's own cursor editing, Backspace, history, and Tab completion. It passes the Shell's output through unchanged. Use explicit legacy mode with old firmware or use `--command` for scripts. See [Windows and LAN operations](BOARD-SHELL.md) for target selection and protocol modes.
- The board uses TLS on TCP 2323 inside the trusted LAN. The Windows profile stays under current-user DPAPI. The Android Wi-Fi PSK is encrypted separately on each device with its hardware-backed Android Keystore key. No Wi-Fi router password is installed on Android for shell use. The board keeps runtime credentials in RAM; after power loss or reset, provision it again over the Windows USB link. See [Windows and LAN operations](BOARD-SHELL.md).
- The native terminal passed real board testing on Windows over USB and Wi-Fi and on phone and tablet Termux over Wi-Fi with their saved keys. Both Termux clients were upgraded and verified over private-adbd. Android physical USB and independent-app contention still need an OTG handoff. See [live acceptance](BOARD-SHELL.md#verification).

## Build and maintain

- Keep the West workspace at `D:\Zephyr` for the existing Windows scripts; the pinned `zephyr/`, `modules/`, SDK and virtual environment are local dependencies, not Git content. Resolve modules from the pinned Zephyr `west.yml` and cross-check their revisions in `upstream-lock.json`. `build-board-shell.cmd` targets the existing build directory; use a separate output directory for a new candidate. Do not flash from an unreviewed build.
- Android USB builds and client setup are documented in the pinned public bridge. Use that repository for the broker and Termux Binder client builds; local scripts here handle deployment and acceptance. For a fresh LAN client setup, install `termux-client/zephyr_wifi.py` and `zephyr_aesgcm.py` at `$PREFIX/share/zephyr-termux/` as the Termux user (mode `0600`), then run `termux-keystore/install-zephyr-lan.py` from Windows for the intended, unlocked device. The installer verifies the existing client hash before enrollment. Provision the board and verify its current DHCP address first.
- For an existing Termux Wi-Fi installation from `e445af2`, use `python3 -B termux-keystore/install-zephyr-lan.py tablet --upgrade` (or select `phone`). This verifies the known installed files, creates a private backup, and leaves the encrypted profile and key unchanged. If interrupted, rerun with the same candidate files. The installer does not enroll the device or update board firmware.
- For the previous verified Termux USB installation, `python3 -B upgrade-termux-usb-miniterm.py tablet` (or `phone`) updates the CLI and matching JAR without replacing the broker APK. It checks the target identity and installed bytes and does not change approvals.
- `artifacts/SHA256SUMS` identifies the deployed native terminal, its common-shell rollback, the earlier firmware baseline, and the reviewed Android artifacts. APK updates must be signed appropriately for the intended install. No signer keys, encrypted credential files, raw flash dumps, runtime profiles, log dumps, deprecated pairing/USB helper packages or upstream checkout trees are part of Git. Keep the default-deny `.gitignore` and stage only reviewed paths.

## Initial USB smoke test (historical)

- Zephyr v4.5.0 (`41d10b59730406bbab4ca9f1fbbe9e96aafb4966`), SDK 1.0.1, project-local CMake 4.3.4.
- Target: connected ESP32-S3 rev 0.2, native USB Serial/JTAG (`COM3` during testing), 16 MiB quad Flash. Build baseline: `esp32s3_devkitc/esp32s3/procpu` with a native USB console overlay; this does not identify the physical PCB as an Espressif DevKitC.
- `build-usb-smoke.cmd` rebuilds `build\esp32s3-usb\zephyr\zephyr.bin`. App source: `usb-smoke\src\main.c`.
- Flashed at `0x0`; erased only `0x00000000`–`0x00020FFF`. Esptool write and independent flash digest verification succeeded (`flash-write.log`, `flash-verify.log`). Binary SHA-256: `8b5cc389397e093fd05319d2c729ccdb18681bcd3b515e8140286b889d0c2873`.
- The original full Flash is backed up at `private\COM3-esp32s3-original-16MiB.bin`. Treat it as private, as it may include old app data.
- `.venv\Scripts\python.exe verify_runtime.py --port COM3` verifies consecutive heartbeats about one second apart. The initial and independent second-boot logs are `runtime-serial.log` and `reboot-serial.log`. Security state before and after matched (`preflash-security.log`, `postflash-security.log`).
- This firmware verifies kernel startup, timing and native USB serial output. It does not exercise Wi-Fi, Bluetooth, PSRAM, or board-specific peripherals.
