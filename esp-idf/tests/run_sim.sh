#!/usr/bin/env bash
# Launch the prepared Windows/WSL simulation; no physical board is used.
set -euo pipefail
umask 077
app=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
base="$HOME/.cache/zephyr-esp-idf"
site="$base/build-headscale-site-sim"
lab="$base/headscale-wifi-lab1"
emu="$base/esp-emu-v1.3.0/esp-emu-1.3.0-x86_64-unknown-linux-gnu/esp-emu"
mode=${1:-help}
shift || true

build_image() {
    local build=$1 defaults=$2
    mkdir -p "$build"
    export IDF_PATH="$base/esp-idf" IDF_TOOLS_PATH="$base/verified-tools"
    export IDF_PYTHON_ENV_PATH="$IDF_TOOLS_PATH/python_env/idf5.5_py3.12_env"
    export PATH="$IDF_PYTHON_ENV_PATH/bin:$IDF_TOOLS_PATH/tools/xtensa-esp-elf/esp-14.2.0_20260121/xtensa-esp-elf/bin:$PATH"
    export CMAKE_BUILD_PARALLEL_LEVEL=6 ESP_IDF_VERSION=5.5
    if ! python "$IDF_PATH/tools/idf.py" -C "$app" -B "$build" -D "SDKCONFIG=$build/sdkconfig" \
        -D IDF_TARGET=esp32s3 -D "SDKCONFIG_DEFAULTS=$app/sdkconfig.defaults;$defaults" \
        reconfigure build > "$build/build.log" 2>&1; then
      tail -35 "$build/build.log" >&2
      exit 1
    fi
    cd "$build"
    python -m esptool --chip esp32s3 merge_bin -o virtual-flash.bin --fill-flash-size 16MB @flash_args
    sha256sum esp32s3_tail_console.elf virtual-flash.bin > image.sha256
}

verify_lab_cert() {
    openssl verify -CAfile "$lab/ca.pem" -verify_hostname zephyr-headscale.test "$lab/tls.pem"
}

case "$mode" in
  site-build)
    [[ $# == 0 ]]
    mkdir -p "$site"
    exec 9>"$site/build.lock"
    flock -n 9
    printf '%s\n' 'CONFIG_BOARD_TAILNET_NAME="esp32s3-shell-sim"' > "$site/site.defaults"
    build_image "$site" "$site/site.defaults"
    grep -Fxq 'CONFIG_BOARD_TAILNET_NAME="esp32s3-shell-sim"' sdkconfig
    grep -Fxq '# CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE is not set' sdkconfig
    printf 'Site simulation image: %s/virtual-flash.bin\n' "$site"
    ;;
  site)
    cd "$site"
    exec 9>"$site/build.lock"
    flock -sn 9
    sha256sum -c image.sha256
    python3 -B "$app/tests/run_esp_emu_site.py" --emu "$emu" --image "$site/virtual-flash.bin" \
      --elf "$site/esp32s3_tail_console.elf" --state "$base/site-node" "$@"
    ;;
  lab-build)
    [[ $# == 0 ]]
    mkdir -p "$lab"
    exec 9>"$lab/build.lock"
    flock -n 9
    if ! verify_lab_cert >/dev/null 2>&1; then
      tmp=$(mktemp -d "$lab/cert.XXXXXX")
      trap 'rm -rf -- "$tmp"' EXIT
      openssl req -x509 -newkey rsa:2048 -nodes -days 30 -sha256 -subj '/CN=ESP32-S3 isolated test root' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>"$tmp/issuer.log"
      openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=zephyr-headscale.test' \
        -keyout "$tmp/tls.key" -out "$tmp/tls.csr" 2>"$tmp/leaf.log"
      printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
        'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:zephyr-headscale.test' > "$tmp/extensions"
      openssl x509 -req -days 30 -sha256 -in "$tmp/tls.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" -extfile "$tmp/extensions" -out "$tmp/tls.pem"
      mv -- "$tmp/ca.pem" "$tmp/tls.pem" "$tmp/tls.key" "$lab/"
    fi
    verify_lab_cert
    printf '%s\n' 'CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE=y' \
      "CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE_PATH=\"$lab/ca.pem\"" > "$lab/lab.defaults"
    build_image "$lab/build" "$lab/lab.defaults"
    grep -Fxq 'CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE=y' sdkconfig
    sha256sum "$lab/ca.pem" >> image.sha256
    ;;
  lab)
    [[ $# -le 1 ]]
    cd "$lab/build"
    exec 9>"$lab/build.lock"
    flock -sn 9
    verify_lab_cert || { printf 'Run lab-build to renew the lab certificate.\n' >&2; exit 1; }
    if [[ -f image.sha256 ]]; then
      sha256sum -c image.sha256
    elif [[ -f "$lab/image.sha256" ]]; then
      sha256sum -c "$lab/image.sha256"
    else
      printf 'Run lab-build to prepare a verified lab image.\n' >&2
      exit 1
    fi
    overlay="$HOME/.cache/zephyr-headscale-sim/overlay"
    runner="$app/tests/run_esp_emu_headscale.py"
    lab_args=()
    if [[ ${1:-} == peers ]]; then
      lab_args=(--tailscale "$overlay/tailscale_1.104.4_amd64/tailscale")
    elif [[ ${1:-} == native ]]; then
      lab_args=(--native-commands)
    elif [[ ${1:-} == identity ]]; then
      runner="$app/tests/test_headscale_identity.py"
    elif [[ $# != 0 ]]; then
      printf 'Usage: run_sim.sh lab [peers|native|identity]\n' >&2
      exit 2
    fi
    state=$(mktemp -d /tmp/espsim.XXXXXX)
    trap 'rm -rf -- "$state"' EXIT
    printf '127.0.0.1 localhost\n10.77.29.1 zephyr-headscale.test\n::1 localhost\n' > "$state/hosts"
    out="$app/acceptance/esp-emu-headscale-${state##*.}"
    if [[ ${1:-} == identity ]]; then
      # The test reboots with a writable copy of flash containing test node
      # keys. Keep it in the disposable Linux directory, not the worktree.
      lab_args=(--out "$state/identity")
    else
      lab_args+=(--tap --state "$state/node" --out "$out")
    fi
    unshare -Urnm --propagation private bash -e -c '
      parent=$1; hosts=$2; shift 2
      test "$(readlink /proc/self/ns/mnt)" != "$parent"
      mount --bind "$hosts" /etc/hosts
      ip link set lo up
      ip tuntap add dev tap0 mode tap
      ip addr add 10.77.29.1/24 dev tap0
      ip link set tap0 up
      ip addr add 8.8.8.8/32 dev lo
      exec "$@"
    ' bash "$(readlink /proc/self/ns/mnt)" "$state/hosts" python3 -B "$runner" \
      --parent-netns "$(readlink /proc/self/ns/net)" --emu "$emu" --headscale "$overlay/headscale" \
      --image "$PWD/virtual-flash.bin" --elf "$PWD/esp32s3_tail_console.elf" \
      --ca "$lab/ca.pem" --server-cert "$lab/tls.pem" --server-key "$lab/tls.key" \
      "${lab_args[@]}"
    if [[ ${1:-} == identity ]]; then
      mkdir -- "$out"
      cp -- "$state/identity/summary.json" "$out/summary.json"
    fi
    printf 'Simulation evidence: %s/summary.json\n' "$out"
    ;;
  help|-h|--help)
    printf '%s\n' 'run_sim.sh lab-build | lab [peers|native|identity]' 'run_sim.sh site-build' \
      'run_sim.sh site --login-server HTTPS_URL --allow-peer TAILNET_IPV4 [--reuse] [--check]' \
      'site prompts for the one-time enrollment key unless --reuse is specified.'
    ;;
  *) printf 'Unknown simulation mode: %s\n' "$mode" >&2; exit 2 ;;
esac
