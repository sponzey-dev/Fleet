"""Exec an owned child, retaining Linux parent-death SIGKILL across exec.

Runs in a fresh interpreter rather than preexec_fn in a multithreaded generator.
Only the child is configured; no parent environment or host setting is changed.
"""
import ctypes
import os
import signal
import sys


def main():
    parent = os.getppid()
    if sys.platform == 'linux':
        library = ctypes.CDLL(None, use_errno=True)
        if parent <= 1 or library.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(126)
    if len(sys.argv) < 2:
        os._exit(126)
    os.execv(sys.argv[1], sys.argv[1:])


if __name__ == '__main__':
    main()
