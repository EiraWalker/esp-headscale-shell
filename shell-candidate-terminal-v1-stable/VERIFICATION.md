# ESP32-S3 native TLS terminal — stability candidate

- Target `esp32s3_devkitc/esp32s3/procpu`, pinned Zephyr `41d10b59730406bbab4ca9f1fbbe9e96aafb4966`; Zephyr SDK 1.0.1. The upstream checkout is unchanged. The build generates a pinned-source copy of the native Shell editor shared by USB and TLS.
- Image: `build/zephyr/zephyr.bin`, 576628 bytes, SHA-256 `4be5791bfdb1bd7b737dae382dfc63d647e421abc7138280e68ada2303923b16`. A parent verification of the image checked the config, both native USB device-tree selections, ELF command and shell sets, and regenerated the identical BIN. Incremental West verification found no work and returned the same digest.
- Host policy: 36 cases; upgrade token, unread suffix, CRLF compatibility and oversized line reset passed. Defensive completion layout unit test passed.
- Native Zephyr editor on QEMU: `TERMINAL FIXTURE PASS` independently rerun with production firmware session code. Checks include keeping edits while idle, transparent terminal output, completion, history, and EOF/error recovery. This is a scripted socket fixture, not physical Wi-Fi, TLS handshake, or USB.
- No hardware was flashed or reset to produce this candidate. ESP live Wi-Fi and Android physical USB remain unverified. The common-shell rollback image remains separate.
