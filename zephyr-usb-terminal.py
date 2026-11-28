"""Start pySerial in a real Windows VT console for the Zephyr USB shell."""
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import msvcrt
import sys

from serial.tools import miniterm

ENABLE_PROCESSED_OUTPUT = 0x0001
ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004


@contextmanager
def vt_console():
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    get_mode = kernel.GetConsoleMode
    get_mode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    get_mode.restype = wintypes.BOOL
    set_mode = kernel.SetConsoleMode
    set_mode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    set_mode.restype = wintypes.BOOL
    input_mode = wintypes.DWORD()
    original = wintypes.DWORD()
    output = msvcrt.get_osfhandle(sys.stdout.fileno())
    if not (get_mode(msvcrt.get_osfhandle(sys.stdin.fileno()), ctypes.byref(input_mode))
            and get_mode(output, ctypes.byref(original))):
        raise RuntimeError('USB shell needs an interactive Windows console, such as Windows Terminal.')
    mode = original.value | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
    changed = mode != original.value
    if changed and not set_mode(output, mode):
        raise RuntimeError('Cannot enable ANSI rendering in this Windows console.')
    try:
        yield
    finally:
        if changed and not set_mode(output, original.value):
            raise RuntimeError('Could not restore the Windows console output mode.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port')
    args = parser.parse_args()
    # Zephyr accepts LF. pySerial's CR mode would also rewrite incoming CR to LF.
    # Direct mode preserves ESC and CR on receive, including across UTF-8 reads.
    sys.argv[1:] = ['--dtr', '0', '--rts', '0', '--filter', 'direct', '--eol', 'LF', args.port, '115200']
    try:
        with vt_console():
            miniterm.main()
    except RuntimeError as exc:
        print(f'zephyr-shell: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
