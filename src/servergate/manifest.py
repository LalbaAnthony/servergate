"""The files of a deployed directory against the checkout of the repository: hotfixes made on the server, files
injected there, files never deployed.

The host prints a manifest (tools/deployed.MANIFEST): the size and SHA-256 of each regular file of a directory it
declares, outside the excluded directories and the secrets files by name. This module parses it, builds the same
manifest of a directory of the local repository, and compares the two. Nothing here reaches a host or decides a
refusal (policy.check_drift_root, policy.check_repository_path); the local files are read here, on the developer
machine, and only their digests are compared.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from servergate import confparse, policy
from servergate.output import redact

# Directories left out wherever they are: dependencies, user uploads, caches and build outputs, which the repository
# does not hold or which the server rebuilds.
EXCLUDED_NAMES = (".git", "vendor", "node_modules", "uploads", "cache", ".cache", "dist", "build")
# Directories left out at these paths from the compared directory: the runtime data of Laravel and Symfony.
EXCLUDED_PATHS = ("storage/logs", "storage/framework", "var/log", "var/sessions")
# The bounds of the walk on the host, spliced into tools/deployed.MANIFEST: it must end within the 30 s of a call.
DEPTH = 20
MAX_FILES = 20_000
BUDGET_SECONDS = 20
SHOWN = 100   # paths listed per kind of difference, the others counted by directory


@dataclass
class Side:
    """The manifest of one side: relative path -> (size, SHA-256)."""

    files: dict[str, tuple[int, str]] = field(default_factory=dict)
    links: list[str] = field(default_factory=list)     # symbolic links, not followed
    deep: list[str] = field(default_factory=list)      # directories below DEPTH, not walked
    unreadable: list[str] = field(default_factory=list)   # files whose content could not be read: not compared
    stopped: str = ""                                  # "files" or "time": the bound that ended the walk
    masked: int = 0                                    # host lines that redaction masked: their file is not compared


def parse_host(text: str, marker: str, root: str) -> Side:
    """The output of tools/deployed.MANIFEST for the resolved directory `root`: `size <bytes> <path>` lines from
    `stat`, `<sha256>  <path>` lines from `sha256sum`, and the walk's own lines after the marker."""
    side = Side()
    prefix = root.rstrip("/") + "/"
    sizes: dict[str, int] = {}
    digests: dict[str, str] = {}
    for raw in text.splitlines():
        line, sealed = confparse.unseal(raw)
        if not sealed:   # masked by redaction (a name such as `password reset.txt`): left out
            side.masked += bool(raw)
            continue
        if line.startswith(marker + " "):
            word, _, value = line[len(marker) + 1:].partition(" ")
            relative = value[len(prefix):] if value.startswith(prefix) else value
            if word == "link":
                side.links.append(relative)
            elif word == "deep":
                side.deep.append(relative)
            elif word == "stopped":
                side.stopped = value
            continue
        if line.startswith("size "):
            size, _, path = line[len("size "):].partition(" ")
            if size.isdigit() and path.startswith(prefix):
                sizes[path[len(prefix):]] = int(size)
        elif len(line) > 66 and line[64:66] == "  " and all(c in "0123456789abcdef" for c in line[:64]):
            path = line[66:]
            if path.startswith(prefix):
                digests[path[len(prefix):]] = line[:64]
    kept = {path: size for path, size in sizes.items() if not policy.is_secret_file(path)}
    side.files = {path: (size, digests[path]) for path, size in kept.items() if path in digests}
    side.unreadable = sorted(path for path in kept if path not in digests)   # sha256sum could not open it
    return side


def excluded(relative: str) -> bool:
    """A directory, relative to the compared one, that neither side walks."""
    return posixpath.basename(relative) in EXCLUDED_NAMES or relative in EXCLUDED_PATHS


def local_side(directory: Path, limit: int = MAX_FILES) -> Side:
    """The manifest of a local directory, with the host's exclusions and bounds; links are not followed."""
    side = Side()
    for current, directories, files in os.walk(directory, followlinks=False):
        relative_dir = Path(current).relative_to(directory).as_posix()
        relative_dir = "" if relative_dir == "." else relative_dir
        kept = []
        for name in sorted(directories):
            relative = posixpath.join(relative_dir, name)
            if os.path.islink(os.path.join(current, name)):
                side.links.append(relative)
            elif excluded(relative):
                continue
            elif relative.count("/") + 1 >= DEPTH:   # as deep as the host walk goes: not walked there either
                side.deep.append(relative)
            else:
                kept.append(name)
        directories[:] = kept
        for name in sorted(files):
            relative = posixpath.join(relative_dir, name)
            path = os.path.join(current, name)
            if os.path.islink(path):
                side.links.append(relative)
                continue
            if policy.is_secret_file(relative):
                continue
            if not redact(f"size 0 /{relative}{confparse.SEAL}").endswith(confparse.SEAL):
                side.masked += 1   # its host line would be masked too: not compared, never "only in the repository"
                continue
            if len(side.files) >= limit:
                side.stopped = "files"
                return side
            try:
                side.files[relative] = digest(Path(path))
            except OSError:   # locked or unreadable: reported, not compared
                side.unreadable.append(relative)
    return side


def digest(path: Path) -> tuple[int, str]:
    """(size, SHA-256) of a local file, read in blocks."""
    hashed = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            hashed.update(block)
            size += len(block)
    return size, hashed.hexdigest()


def normalized_digest(path: Path) -> str | None:
    """The SHA-256 of a local file with CRLF line ends turned into LF: what a Windows checkout with core.autocrlf
    holds for a file the server has with LF. None when it cannot be read again."""
    try:
        return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    except OSError:
        return None


def by_directory(paths: list[str]) -> str:
    counts = Counter(posixpath.dirname(path) or "." for path in paths)
    return ", ".join(f"{directory}/ {count}" for directory, count in counts.most_common())


def compare(host: Side, local: Side, local_root: Path) -> list[str]:
    """The lines of the comparison: counts, then the files that differ, those only on the host, those only in the
    repository."""
    changed, line_ends = [], []
    for path in sorted(host.files.keys() & local.files.keys()):
        (host_size, host_digest), (local_size, local_digest) = host.files[path], local.files[path]
        if host_digest == local_digest:
            continue
        if normalized_digest(local_root / path) == host_digest:
            line_ends.append(path)
        else:
            changed.append(f"{path}  host {host_size} B, repository {local_size} B")
    only_host = sorted(host.files.keys() - local.files.keys())
    only_local = sorted(local.files.keys() - host.files.keys())
    same = len(host.files.keys() & local.files.keys()) - len(changed)
    out = [f"host: {len(host.files)} files; repository: {len(local.files)} files; the same content: {same}"]
    for title, paths in (("different on the host (a hotfix, or a deployment from another commit)", changed),
                         ("only on the host (injected, generated, or deleted from the repository)", only_host),
                         ("only in the repository (not deployed, or built elsewhere)", only_local)):
        out.append(f"{title}: {len(paths)}" + ("" if paths else ", none"))
        out += [f"  {path}" for path in paths[:SHOWN]]
        if len(paths) > SHOWN:
            rest = [path.split("  ")[0] for path in paths[SHOWN:]]
            out.append(f"  and {len(rest)} more, by directory: {by_directory(rest)}")
    if line_ends:
        out.append(f"the same but for CRLF line ends in the checkout (core.autocrlf): {len(line_ends)}")
    for label, side in (("host", host), ("repository", local)):
        if side.links:
            out.append(f"symbolic links on the {label}, not followed: " + ", ".join(sorted(side.links)[:30])
                       + (f", and {len(side.links) - 30} more" if len(side.links) > 30 else ""))
        if side.deep:
            out.append(f"directories deeper than {DEPTH} levels on the {label}, not walked: "
                       + ", ".join(side.deep[:20]))
        if side.unreadable:
            out.append(f"files on the {label} whose content could not be read, not compared: "
                       + ", ".join(side.unreadable[:30])
                       + (f", and {len(side.unreadable) - 30} more" if len(side.unreadable) > 30 else ""))
        if side.masked:
            out.append(f"lines of the {label} manifest masked by redaction, their files not compared: {side.masked}")
        if side.stopped:
            why = f"more than {MAX_FILES} files" if side.stopped == "files" else f"after {BUDGET_SECONDS} s"
            out.append(f"the {label} walk stopped early ({why}): the counts above are incomplete")
    return out
