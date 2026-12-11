"""Private runtime storage; no credentials or mail belong in the source tree."""

import os
import sqlite3
import stat
import sys
from pathlib import Path


def data_directory() -> Path:
    configured = os.environ.get("INBOX_DATA_DIR")
    if configured:
        directory = Path(configured).expanduser().resolve()
    elif sys.platform == "darwin":
        directory = Path.home() / "Library" / "Application Support" / "InboxAgent"
    else:
        directory = (
            Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "inbox-agent"
        )
    return directory


def private_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("private_regular_file_required")
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)


def private_database(path: Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
    private_file(path)
    connection = sqlite3.connect(path, check_same_thread=check_same_thread)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA busy_timeout=5000")
    return connection
