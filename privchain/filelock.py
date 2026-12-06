"""Cross-process lock on a file (node.json is written by the app and by CLI commands at the same time).

Locks `<path>.lock`, never `path` itself (os.replace swaps that file). The lock file is never deleted:
deleting it would let two processes hold locks on different inodes.
"""
import errno
import logging
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path

LOCK_TIMEOUT = 10.0
LOCK_POLL = 0.05
_BUSY = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, getattr(errno, "EDEADLOCK", errno.EDEADLK)}
_warned = False

if sys.platform == "win32":
    import msvcrt

    def _try(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

    def _release(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _release(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def locked(path: Path, timeout: float = LOCK_TIMEOUT):
    """Exclusive lock across processes. Not re-entrant (callers guard nesting).
    Raises OSError after `timeout` seconds. Where the file system cannot lock at all (some network drives),
    it warns once and runs without the cross-process lock instead of failing every write."""
    global _warned
    try:
        fd = os.open(f"{path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    except FileNotFoundError:  # folder does not exist yet: nothing on disk to protect
        yield
        return
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try(fd)
                held = True
                break
            except OSError as e:
                if e.errno not in _BUSY:
                    if not _warned:
                        _warned = True
                        logging.getLogger(__name__).warning("Dateisperre nicht möglich (%s) – ohne Sperre weiter.", e)
                    held = False
                    break
                if time.monotonic() > deadline:
                    raise OSError(f"{Path(path).name} ist gesperrt – läuft gerade ein anderer PrivChain-Befehl?") from None
                time.sleep(LOCK_POLL)
        try:
            yield
        finally:
            if held:
                _release(fd)
    finally:
        os.close(fd)
