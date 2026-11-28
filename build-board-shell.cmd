@echo off
setlocal
pushd "%~dp0"
set "PATH=%~dp0.venv\Scripts;%PATH%"
set "ZEPHYR_TOOLCHAIN_VARIANT=zephyr"
set "ZEPHYR_SDK_INSTALL_DIR=%~dp0zephyr-sdk-1.0.1"
set "PYTHONUTF8=1"
west build -b esp32s3_devkitc/esp32s3/procpu -d shell-private/build -p auto board-shell -- -DDTC_OVERLAY_FILE=D:/Zephyr/esp32s3-usb-smoke.overlay -DPython3_EXECUTABLE=D:/Zephyr/.venv/Scripts/python.exe -DUSE_CCACHE=0
set "RESULT=%ERRORLEVEL%"
popd
exit /b %RESULT%
