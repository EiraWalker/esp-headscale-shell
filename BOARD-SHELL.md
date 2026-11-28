# ESP32-S3 Zephyr Shell — Windows and LAN

## PowerShell

```powershell
& 'D:\Zephyr\zephyr-shell.ps1' usb
& 'D:\Zephyr\zephyr-shell.ps1' lan
& 'D:\Zephyr\zephyr-shell.ps1' lan -Command 'board ping pc','board status'
```

USB uses the native USB Serial/JTAG COM port (`COM3` at verification). Use `Ctrl+]` to exit the serial terminal. The Wi-Fi client is line oriented; use `:quit` to exit. The board accepts one active Wi-Fi shell client at a time. USB can still be used at the same time.

Board commands: `help`, `board status`, `board ping TOKEN`, `board set "some text"`, and `board get`. The text is volatile, shared by USB and Wi-Fi. Wi-Fi connections use TLS 1.2 with a separately generated random 32-byte pre-shared key; they do not use the router password as the shell key. Port 2323 is not Telnet. Never forward it to the Internet.

## Startup and credentials

The board joins the existing router's 2.4 GHz SSID, on the same LAN as the Windows PC's 5 GHz Wi-Fi; no hotspot or routing changes are made. DHCP gave `192.168.5.39` during testing. If the address changes, use `board status` over USB; PowerShell can override with `-BoardIP`.

Windows stores the Wi-Fi SSID/password and LAN shell PSK in `D:\Zephyr\shell-private\lan-credentials.dpapi`, protected with Windows DPAPI CurrentUser. Firmware image verification found no SSID/password/PSK bytes. USB provisioning sends the credentials to RAM without echoing them in the shell. The firmware selects Espressif RAM-only Wi-Fi credential storage, with no flash encryption or eFuse changes. After any reset/power-off (including a host USB swap that removes power), using the Wi-Fi shell again requires USB provisioning from Windows:

```powershell
& 'D:\Zephyr\zephyr-shell.ps1' provision
```

The USB shell works immediately after boot, without provisioning. While provisioning, keep the USB cable under your physical control. Close other serial clients first. `Initialize-ZephyrLan.ps1 -PromptForWifiPassword` supports fresh provisioning using a local hidden prompt if no existing DPAPI record is present; don't type credentials in command arguments.

## Verification

The running firmware baseline was read back successfully on ESP32-S3. Windows USB and Windows TLS exchanges passed; an incorrect TLS key was rejected, and `board provision` is blocked over TLS. Phone and tablet Termux each authenticated with a device-local encrypted key, without supplying the key on stdin, and received fresh `board ping` and `board status` responses through `zephyr-shell wifi`. Live USB and multi-app contention on Android are a separate pending acceptance step. The common-shell candidate is a separate, unflashed build.
