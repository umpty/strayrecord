"""Writes files that only their owner can read, whole or not at all."""

import os
import secrets
from pathlib import Path


def write_private(file: Path, text: str) -> None:
    """Replaces a file at once. When it is stopped halfway, the old file is still there."""
    beside = file.with_name(f".{file.name}.{secrets.token_hex(4)}")
    descriptor = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        beside.replace(file)
    except BaseException:
        beside.unlink(missing_ok=True)
        raise
