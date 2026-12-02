#!/usr/bin/env python3
"""Create a disposable local Headscale lab; test the gateway via independent peers."""
import argparse
import contextlib
from functools import partial
import json
import os
from pathlib import Path
import secrets
import selectors
import socket
import subprocess as sp
import tempfile
import time


LAB_KEY = bytes(range(32))  # QEMU fixture key only; never a real enrollment secret.
ROLES = ('gateway', 'allowed', 'denied')


def free_port(socktype=socket.SOCK_STREAM):
    with socket.socket(type=socktype) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def run(*args, timeout=18, env=None):
    p = sp.run(args, text=True, stdout=sp.PIPE, stderr=sp.PIPE, timeout=timeout, env=env)
    if p.returncode:
        # Do not include argv (enrollment keys and sockets can appear there).
        raise RuntimeError(f'{Path(args[0]).name} exited {p.returncode}: {p.stderr.strip()}')
    return p


def await_ready(predicate, label, timeout=25):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            if predicate():
                return
        except (OSError, ValueError, RuntimeError, sp.TimeoutExpired):
            pass
        time.sleep(0.15)
    raise RuntimeError(f'timeout waiting for {label}')


def is_listening(port):
    with socket.create_connection(('127.0.0.1', port), timeout=0.4):
        return True


def assert_result(condition, label):
    if not condition:
        raise AssertionError(label)
    print('PASS', label, flush=True)


def exchange(cli, address, port, data, expected=None, timeout=8):
    # tailscale nc exits as soon as stdin reaches EOF. Keep it open until the
    # interactive reply arrives, or until the HTTP peer closes its connection.
    with sp.Popen(cli + ['nc', address, str(port)], stdin=sp.PIPE,
                  stdout=sp.PIPE, stderr=sp.DEVNULL) as proc, selectors.DefaultSelector() as sel:
        assert proc.stdin is not None and proc.stdout is not None
        sel.register(proc.stdout, selectors.EVENT_READ)
        out = bytearray()
        try:
            proc.stdin.write(data)
            proc.stdin.flush()
            until = time.monotonic() + timeout
            while (remaining := until - time.monotonic()) > 0 and sel.select(remaining):
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > 16384:
                    raise AssertionError('unexpected oversized lab response')
                if port == 23 and expected and expected in out:
                    break
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
    if expected is not None:
        assert_result(expected in out, f'expected application bytes on TCP {port}: {expected!r}')
    return bytes(out)


def probe_lab(args, directory):
    config = directory / 'config.yaml'
    policy = directory / 'policy.json'
    db = directory / 'db.sqlite'
    ctrl = free_port()
    stun = free_port(socket.SOCK_DGRAM)
    login = f'https://127.0.0.1:{ctrl}'
    cert, tls_key = directory / 'lab.pem', directory / 'lab.key'
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
        '-keyout', str(tls_key), '-out', str(cert))
    policy.write_text(json.dumps({
        'tagOwners': {f'tag:{r}': [] for r in ROLES},
        'acls': [{'action': 'accept', 'proto': 'tcp',
                  'src': ['tag:allowed'], 'dst': ['tag:gateway:23,80']}],
        'tests': [
            {'src': 'tag:allowed', 'accept': ['tag:gateway:23', 'tag:gateway:80'],
             'deny': ['tag:gateway:22', 'tag:gateway:81', 'tag:gateway:2323', 'tag:gateway:8443']},
            {'src': 'tag:denied', 'deny': ['tag:gateway:23', 'tag:gateway:80']},
        ],
    }), encoding='utf-8')
    config.write_text(f'''server_url: {login}
listen_addr: 127.0.0.1:{ctrl}
tls_cert_path: {cert}
tls_key_path: {tls_key}
metrics_listen_addr: 127.0.0.1:0
unix_socket: {directory / 'h.sock'}
noise:
  private_key_path: {directory / 'noise.key'}
prefixes:
  v4: 100.70.0.0/24
  v6: fd7a:115c:a1e0:7e00::/64
  allocation: sequential
policy:
  mode: file
  path: {policy}
database:
  type: sqlite
  sqlite:
    path: {db}
dns:
  magic_dns: false
  override_local_dns: false
derp:
  server:
    enabled: true
    region_id: 999
    region_code: zephyrlab
    region_name: Zephyr isolated lab
    verify_clients: true
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
    stun_listen_addr: 127.0.0.1:{stun}
    private_key_path: {directory / 'derp.key'}
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
log:
  level: warn
''', encoding='utf-8')
    psk = directory / 'fixture.psk'
    psk.write_text(LAB_KEY.hex() + '\n', encoding='ascii')
    hs = [str(args.headscale), '-c', str(config)]
    tailscale = [str(args.tailscale)]
    tailscaled = args.tailscale.with_name('tailscaled')
    env = os.environ.copy()
    for key in tuple(env):
        if key.lower().endswith('_proxy') or key.startswith(('TS_', 'HEADSCALE_')):
            env.pop(key)
    env.update(TS_NO_LOGS_NO_SUPPORT='true', TS_DISABLE_CAPTIVE_PORTAL_DETECTION='true',
               SSL_CERT_FILE=str(cert), XDG_STATE_HOME=str(directory / 'xdg-state'),
               XDG_DATA_HOME=str(directory / 'xdg-data'), XDG_CACHE_HOME=str(directory / 'xdg-cache'))
    invoke = partial(run, env=env)

    with contextlib.ExitStack() as stack:
        def start(label, *argv):
            with (args.evidence / f'{label}.log').open('wb') as log:
                proc = sp.Popen(argv, cwd=directory, env=env, stdout=log, stderr=log)
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            stack.callback(stop)
            return proc

        invoke(*hs, 'configtest')
        start('headscale', *hs, 'serve')
        await_ready(lambda: is_listening(ctrl), 'Headscale loopback')
        invoke(*hs, 'users', 'create', 'zephyr-lab')
        users = json.loads(invoke(*hs, 'users', 'list', '-o', 'json').stdout)
        user = str(users[0]['id'])
        clients = {}
        for role in ROLES:
            sock = directory / f'{role[0]}.sock'
            cli = [*tailscale, '--socket', str(sock)]
            start(role, str(tailscaled), '--tun=userspace-networking', '--port=0',
                  f'--socket={sock}', f'--state={directory / (role + ".state")}')
            await_ready(sock.exists, f'{role} tailscaled socket')
            key = json.loads(invoke(*hs, 'preauthkeys', 'create', '--user', user,
                                 '--tags', f'tag:{role}', '-o', 'json').stdout)['key']
            keyfile = directory / f'{role}.authkey'
            keyfile.write_text(key, encoding='ascii')
            try:
                invoke(*cli, 'up', f'--login-server={login}', f'--auth-key=file:{keyfile}',
                    f'--hostname=zephyr-{role}', '--accept-dns=false', '--accept-routes=false',
                    '--shields-up=false', '--timeout=15s')
            finally:
                keyfile.unlink(missing_ok=True)
            clients[role] = cli
        status = json.loads(invoke(*clients['gateway'], 'status', '--json').stdout)
        assert_result(len(status.get('TailscaleIPs') or []) >= 1, 'gateway has a Headscale-managed IP')
        gateway = status['TailscaleIPs'][0]
        invoke(*hs, 'policy', 'check', '--file', str(policy))
        assert_result(True, 'Headscale ACL regression tests')

        shell_local, http_local = free_port(), free_port()
        if not args.control_only:
            real_gateway = Path(__file__).with_name('gateway.py').resolve()
            start('forwarder', str(args.python), str(real_gateway), '--board-host', '127.0.0.1',
                  '--board-shell-port', str(args.board_shell_port), '--board-http-port', str(args.board_http_port),
                  '--shell-port', str(shell_local), '--http-port', str(http_local), '--psk-file', str(psk))
            await_ready(lambda: is_listening(shell_local) and is_listening(http_local), 'gateway frontends')
        forwards = {'23': f'127.0.0.1:{shell_local}', '80': f'127.0.0.1:{http_local}'}
        for remote, target in forwards.items():
            invoke(*clients['gateway'], 'serve', '--bg', f'--tcp={remote}', f'tcp://{target}')
        serve = json.loads(invoke(*clients['gateway'], 'serve', 'status', '--json').stdout)
        handlers = serve.get('TCP') or {}
        assert_result({port: handler.get('TCPForward') for port, handler in handlers.items()} == forwards,
                      'Serve readback matches only the specified TCP forwards to loopback')
        assert_result(not any((serve.get('AllowFunnel') or {}).values()) and not serve.get('Web')
                      and not serve.get('Services'), 'no Funnel or additional Serve endpoints')
        if args.control_only:
            print('CONTROL ONLY: no gateway/QEMU application acceptance', flush=True)
            return
        telnet_iac = bytes((255, 253, 1, 255, 253, 3))
        token = 'lab-' + secrets.token_hex(5)
        # Genuine Telnet negotiation, CRLF, and native Zephyr editing with BS.
        cmd = telnet_iac + f'board ping {token}x\b\r\n'.encode('ascii')
        allowed, denied = clients['allowed'], clients['denied']
        exchange(allowed, gateway, 23, cmd, ('PONG ' + token + '\r\n').encode('ascii'))
        root = b'GET / HTTP/1.1\r\nHost: zephyr.lab\r\nConnection: close\r\n\r\n'
        health = root.replace(b'GET / ', b'GET /healthz ')
        not_found = root.replace(b'GET / ', b'GET /not-found ')
        headers, _, body = exchange(allowed, gateway, 80, root, b'200 OK').partition(b'\r\n\r\n')
        assert_result(b'content-type: text/html' in headers.lower() and
                      body.lower().startswith(b'<!doctype html>') and b'<h1>Zephyr</h1>' in body,
                      'QEMU board HTML through Headscale')
        body = exchange(allowed, gateway, 80, health, b'200 OK').partition(b'\r\n\r\n')[2]
        assert_result(json.loads(body)['status'] == 'ok', 'QEMU board /healthz JSON')
        exchange(allowed, gateway, 80, not_found, b'404 Not Found')
        exchange(allowed, gateway, 80, root.replace(b'GET', b'POST', 1), b'405')
        for port, payload in ((23, cmd), (80, root)):
            reply = exchange(denied, gateway, port, payload, timeout=3)
            assert_result(not reply, f'unauthorized tailnet peer received no data on TCP {port}')
        for port, payload in ((81, root), (2323, cmd), (8443, root)):
            reply = exchange(allowed, gateway, port, payload, timeout=2)
            assert_result(not reply, f'adjacent or upstream port TCP {port} unreachable via tailnet')
        exchange(allowed, gateway, 80, health, b'200 OK')
        print('HEADSCALE ZEPHYR END-TO-END PASS', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('headscale', 'tailscale', 'python', 'evidence'):
        parser.add_argument(f'--{name}', required=True, type=lambda p: Path(p).resolve())
    parser.add_argument('--board-shell-port', type=int, default=12323)
    parser.add_argument('--board-http-port', type=int, default=18443)
    parser.add_argument('--control-only', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    args.evidence.mkdir(mode=0o700, exist_ok=False)
    # A compact Unix socket name avoids Linux sockaddr_un path length limits.
    with tempfile.TemporaryDirectory(prefix='zhs-', dir=Path.home() / '.cache') as d:
        probe_lab(args, Path(d))


if __name__ == '__main__':
    main()
