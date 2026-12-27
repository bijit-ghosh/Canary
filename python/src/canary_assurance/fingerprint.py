"""Fingerprint a directory of open model weights.

One SHA-256 over the sorted per-file digests, in the format ``sha256sum`` prints ("<sha256>  <path>\\n",
paths relative with forward slashes, sorted by their UTF-8 bytes). The JavaScript SDK computes the same
digest, so an operator can register it from either.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class WeightsFingerprint:
    digest: str
    file_count: int
    files: list[dict] = field(default_factory=list)
    manifest: str = ""


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fingerprint_weights(directory: str, include: Callable[[str], bool] = lambda path: True) -> WeightsFingerprint:
    """Fingerprint every regular file under ``directory``.

    Symbolic links to files are followed (model caches store weights that way); links to directories are not.
    """
    if not isinstance(directory, (str, os.PathLike)) or not str(directory):
        raise TypeError("directory must be a path.")
    if not os.path.isdir(directory):
        raise TypeError("directory must be a directory.")
    found: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(directory, followlinks=False):
        dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(root, name))]
        for name in files:
            full = os.path.join(root, name)
            if not os.path.isfile(full):  # follows file links; skips broken links and special files
                continue
            path = os.path.relpath(full, directory).replace(os.sep, "/")
            if include(path):
                found.append((path, full))
    if not found:
        raise ValueError(f"No weight files found under {directory}.")
    found.sort(key=lambda item: item[0].encode("utf-8"))
    entries = [{"path": path, "sha256": _file_digest(full), "size": os.path.getsize(full)} for path, full in found]
    manifest = "".join(f"{entry['sha256']}  {entry['path']}\n" for entry in entries)
    return WeightsFingerprint(hashlib.sha256(manifest.encode("utf-8")).hexdigest(), len(entries), entries, manifest)
