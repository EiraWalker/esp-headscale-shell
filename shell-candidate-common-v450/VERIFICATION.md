# Verification receipt: ESP32-S3 common-shell candidate

- Candidate: `D:\Zephyr\shell-candidate-common-v450\build\zephyr\zephyr.bin`
- Size: **576484 bytes**
- SHA-256: `67d08b80769d9f5ab55064d4bd43491f6a4cd660898dc244fcd4960efeda3b47` (`SHA256SUMS` verified)
- Clean pinned Zephyr checkout: `v4.5.0`, `41d10b59730406bbab4ca9f1fbbe9e96aafb4966`; SDK 1.0.1, CMake 4.3.4, esptool 5.7.0. Board target `esp32s3_devkitc/esp32s3/procpu`.

## Verified without a device

1. The linked `zephyr.elf` produced the exact BIN above: an independent run of `esptool --chip esp32s3 elf2image --ram-only-header --flash-mode dio --flash-freq 40m --flash-size 16MB` on that ELF was byte-identical. `esptool image-info` passed the ESP32-S3 header/checksum. `runners.yaml` was byte-identical to the existing build (ESP32 Simple Boot standalone app address `0x0`); this is not flash authorization.
2. Generated `zephyr.dts` was byte-identical to the existing build; both console and shell UART select native `usb_serial`. The generated `.config` changed only the dummy log level (info to none; global `LOG` was already off) and disabled shell wildcard expansion. The pinned defaults for the USB editor, help, completion, and 512-byte volatile history are explicitly kept. Wi-Fi/TLS, boot configuration and disabled sensitive shell modules were verified. ELF registration is exactly the known USB roots and the nine `board` subcommands listed in `board-shell/README.md` (grouped there by use).
3. The stock image failed the candidate acceptance gate for missing subcommands, wildcard enablement and dummy log level, as expected. The candidate passed. The existing DPAPI credential bytes were compared in memory only; the SSID, password, PSK and combined provisioning frame encodings tested are absent from the candidate. No credential values were written or included in output.
4. Host C11 LAN policy fixture: **35 cases passed**. Existing Python stream fixtures: **2 passed** (coalesced provisioning markers and prompt-like response suffix). These do not verify hardware runtime or a real TLS handshake.
5. The live `shell-private\build\zephyr\zephyr.bin` was unchanged (641572 bytes; SHA-256 `df7604d84b2faca1ef459070a23aff32c3c605a7bfc5217649f4660b97df056c` before and after). The size difference comes mainly from 64 KiB flash mapping alignment: the candidate linked `.text` below the boundary and moved DROM's load address from `0x90000` to `0x80000`.

The clean build reached 347/556 steps before the first host command's timeout; compilation resumed successfully in the same isolated build directory (`build.log`, `build-resume.log`). The prior and candidate both carried the Mbed TLS certificate-time warning; the board's pinned console uses a PSK-only ciphersuite and does not use certificate dates. CMake also reported its unused `WEST_PYTHON_PROPERTIES` variable. No board, flash, ADB, network or Git changes were made. Actual USB keystroke and TLS acceptance remains pending separately authorized deployment, with volatile USB reprovisioning after each reset before LAN testing.
