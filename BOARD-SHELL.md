# ESP32-S3 Zephyr Shell — Windows and LAN

## PowerShell

```powershell
& 'D:\Zephyr\zephyr-shell.ps1' usb
& 'D:\Zephyr\zephyr-shell.ps1' lan
& 'D:\Zephyr\zephyr-shell.ps1' lan -Command 'board ping pc','board status'
```

USB uses the native USB Serial/JTAG COM port (`COM3` at verification). Use `Ctrl+]` to exit the serial terminal. The Wi-Fi client is line oriented; use `:quit` to exit. The board accepts one active Wi-Fi shell client at a time. USB can still be used at the same time.

Run the interactive USB command in a Windows console, such as Windows Terminal, not through an output pipe. Reopen the USB session after launcher changes. The Windows launcher passes VT control sequences through unchanged so cursor movements and Backspace redraw the line instead of printing `␛[`. For a board-free check, run `verify-usb-console.py` with the optional `pywinpty` and `pyte` test dependencies.

Board commands: `help`, `board status`, `board ping TOKEN`, `board set "some text"`, and `board get`. The text is volatile, shared by USB and Wi-Fi. Wi-Fi connections use TLS 1.2 with a separately generated random 32-byte pre-shared key; they do not use the router password as the shell key. Port 2323 is not Telnet. Never forward it to the Internet.

## Startup and credentials

The board joins the existing router's 2.4 GHz SSID, on the same LAN as the Windows PC's 5 GHz Wi-Fi; no hotspot or routing changes are made. DHCP gave `192.168.5.39` during testing. If the address changes, use `board status` over USB; PowerShell can override with `-BoardIP`.

Windows stores the Wi-Fi SSID/password and LAN shell PSK in `D:\Zephyr\shell-private\lan-credentials.dpapi`, protected with Windows DPAPI CurrentUser. Firmware image verification found no SSID/password/PSK bytes. USB provisioning sends the credentials to RAM without echoing them in the shell. The firmware selects Espressif RAM-only Wi-Fi credential storage, with no flash encryption or eFuse changes. After any reset/power-off (including a host USB swap that removes power), using the Wi-Fi shell again requires USB provisioning from Windows:

```powershell
& 'D:\Zephyr\zephyr-shell.ps1' provision
```

The USB shell works immediately after boot, without provisioning. While provisioning, keep the USB cable under your physical control. Close other serial clients first. `Initialize-ZephyrLan.ps1 -PromptForWifiPassword` supports fresh provisioning using a local hidden prompt if no existing DPAPI record is present; don't type credentials in command arguments.

## Verification

The previous firmware matched its rollback image before flashing. The common-shell image `artifacts/zephyr-esp32s3-common-shell-candidate.bin` (`67d08b80769d9f5ab55064d4bd43491f6a4cd660898dc244fcd4960efeda3b47`) was then written to the confirmed ESP32-S3 on COM3, with erase limited to `0x00000000`–`0x0008cfff`. Independent flash digest verification passed before the reboot. Secure Boot and Flash Encryption remained disabled, and the SPI boot crypt count remained zero.

| Path | Live result on common-shell firmware |
| --- | --- |
| Windows USB | Fresh ping, board version, increasing uptime, quoted echo, Up-arrow history, Tab completion, and `board net` reporting unprovisioned state after reset. |
| Windows PowerShell Wi-Fi | Version, uptime, quoted echo, and DHCP address from `board net`. The correct key worked before and after a rejected incorrect key. `history` and `board provision` were rejected over TLS. |
| Phone Termux Wi-Fi | Installed `zephyr-shell wifi` opened with the saved Keystore key and no key on stdin. Version, uptime, quoted echo, and network status passed. Managed through the verified private-adbd endpoint. |
| Tablet Termux Wi-Fi | Installed `zephyr-shell wifi` opened with the saved Keystore key and no key on stdin. The same four commands passed. |
| Phone and tablet USB | Bridge 0.2.0 installed, no custom code; physical USB exchange and independent-app lease contention still pending. |
