"""Whether the user that runs a site's PHP or a Node.js application may reach, read or write the directories and logs it
needs: the owner, group and mode of each component of their path, compared with that user and its groups.

Pure functions over text that already went through `SSH.read()`: nothing here reaches a host or decides a refusal.
The text is the output of tools/deployed.STAT_PATHS. Only Unix permissions are compared: ACLs, SELinux and AppArmor
are not, and the reply says so.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Literal

from servergate import confparse

Need = Literal["read", "write"]

# A user or group name that may be sent to `id`: no option, no path, no space.
USER_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?")
LIMITS = ("Unix owner, group and mode only: ACLs, SELinux contexts and AppArmor profiles are not compared, and a "
          "denial they cause does not show here.")


@dataclass(frozen=True)
class Entry:
    """One path component as `stat -c '%a|%U|%G|%F|%n'` prints it; mode None when it could not be read."""

    path: str
    mode: int | None
    owner: str
    group: str
    kind: str


@dataclass
class Chain:
    """A path asked for: the nearest existing part of it, and where that resolves, each with its components."""

    asked: str
    existing: str = ""
    real: str = ""
    entries: dict[str, list[Entry]] = field(default_factory=dict)   # "existing", "real" -> components, target first
    hidden: bool = False    # `existing` is a directory the login user cannot search: the path may be inside it
    masked: bool = False    # redaction masked a component (a name holding a secret word before a space): not checked

    @property
    def present(self) -> bool:
        return bool(self.existing) and self.existing == self.asked


@dataclass
class Target:
    """A path the code needs, how, and why."""

    path: str
    need: Need
    label: str
    optional: bool = True        # left out of the reply when absent: a layout this site does not use


@dataclass
class Subject:
    """Who runs some code, and the paths it needs. An empty user: it is not known, and `note` says why."""

    title: str
    user: str
    group: str | None
    targets: list[Target] = field(default_factory=list)
    note: str = ""


def parse_stat(text: str, marker: str) -> tuple[dict[str, Chain], dict[str, list[str] | None]]:
    """The chains of each path, and the groups of each user (None: unknown user)."""
    chains: dict[str, Chain] = {}
    groups: dict[str, list[str] | None] = {}
    chain: Chain | None = None
    part = ""
    for raw in text.splitlines():
        line, sealed = confparse.unseal(raw)
        if not sealed:   # masked by redaction: after a masked marker line, what follows is left out; a masked
            if raw.startswith(marker + " "):   # component leaves its chain unchecked, never checked without it
                if chain is not None and raw.startswith((marker + " chain ", marker + " hidden ")):
                    chain.masked = True
                chain, part = None, ""
            elif chain is not None and raw:
                chain.masked = True
            continue
        if line.startswith(marker + " "):
            word, _, value = line[len(marker) + 1:].partition(" ")
            if word == "path":
                chain = chains.setdefault(value, Chain(value))
            elif word == "hidden" and chain is not None:
                chain.hidden = True
            elif word == "chain" and chain is not None:
                part = "existing" if not chain.existing else "real"
                setattr(chain, part, value)
                chain.entries[part] = []
            elif word == "user":
                name, _, names = value.partition("|")
                groups[name] = names.split() or None
            continue
        fields = line.split("|", 4)
        if chain is None or not part or len(fields) != 5:
            continue
        mode = int(fields[0], 8) if re.fullmatch(r"[0-7]{1,4}", fields[0]) else None
        chain.entries[part].append(Entry(fields[4], mode, fields[1], fields[2], fields[3]))
    return chains, groups


def bits(entry: Entry, user: str, groups: list[str]) -> tuple[int, str]:
    """The rwx bits that apply to `user` on `entry`, and through which class."""
    assert entry.mode is not None
    if entry.owner == user:
        return (entry.mode >> 6) & 7, "owner"
    if entry.group in groups:
        return (entry.mode >> 3) & 7, f"in group {entry.group}"
    return entry.mode & 7, "neither owner nor in group " + entry.group


def rwx(value: int) -> str:
    return "".join(letter if value & bit else "-" for letter, bit in (("r", 4), ("w", 2), ("x", 1)))


def denial(entry: Entry, user: str, groups: list[str], wanted: int, action: str) -> str | None:
    """Why `user` cannot `action` at `entry` (wanted: the bits it needs), or None when it can."""
    if entry.mode is None:
        return f"{entry.path} cannot be checked: the login user cannot stat it"
    granted, how = bits(entry, user, groups)
    if granted & wanted == wanted:
        return None
    return (f"{action} DENIED at {entry.path} ({entry.mode & 0o7777:o} {entry.owner}:{entry.group}): {user} is {how}, "
            f"which has {rwx(granted)}")


def verdict(subject: Subject, target: Target, chain: Chain, groups: list[str]) -> str | None:
    """One line for a target, or None when an optional target is absent, or perhaps absent."""
    if not chain.present and target.optional:
        return None
    shown = target.path + (f" -> {chain.real}" if chain.real and chain.real != chain.existing else "")
    head = f"  {target.need:<5} {shown} ({target.label}): "
    if chain.hidden:
        return head + f"not checked: the login user cannot look inside {chain.existing}"
    if chain.masked:
        return head + "not checked: redaction masked a component of its path (a name holding password, secret, token... " \
                      "before a space)"
    user = subject.user
    if user == "root":
        return head + "allowed: root"
    real = chain.entries.get("real", [])
    existing = chain.entries.get("existing", [])
    if not real:
        return head + "not checked: the path does not resolve on the host"
    target_entry = real[0]
    traversed = {entry.path: entry for entry in existing[1:] + real[1:]
                 if entry.kind == "directory" or entry.mode is None}
    if chain.present:
        for entry in sorted(traversed.values(), key=lambda entry: entry.path.count("/")):
            reason = denial(entry, user, groups, 1, "search")
            if reason:
                return head + reason
        directory = target_entry.kind == "directory"
        wanted = (4 if target.need == "read" else 2) | (1 if directory else 0)
        reason = denial(target_entry, user, groups, wanted, target.need)
        return head + (reason or "allowed")
    parent = posixpath.dirname(target.path)
    if chain.existing != parent:
        return head + f"absent, and so is {parent}: writing it fails until that directory exists"
    for entry in sorted(traversed.values(), key=lambda entry: entry.path.count("/")):
        reason = denial(entry, user, groups, 1, "search")
        if reason:
            return head + "absent; " + reason
    reason = denial(target_entry, user, groups, 3, "create")
    return head + f"absent; {'can' if reason is None else 'cannot'} be created in {target_entry.path}" + (
        f": {reason}" if reason else "")


def describe(subjects: list[Subject], chains: dict[str, Chain], groups: dict[str, list[str] | None]) -> list[str]:
    out: list[str] = []
    for subject in subjects:
        if not subject.user:
            out += [f"{subject.title}: {subject.note}", ""]
            continue
        known = groups.get(subject.user)
        names = list(dict.fromkeys((known or []) + ([subject.group] if subject.group else [])))
        out.append(f"{subject.title}: runs as {subject.user}"
                   + (f" (groups {' '.join(names)})" if names else "") + (f"; {subject.note}" if subject.note else ""))
        if subject.user != "root" and known is None:
            out.append(f"  {subject.user} is not a user of this host (`id` does not know it): not compared")
            out.append("")
            continue
        lines = [line for target in subject.targets for line in [verdict(subject, target, chains.get(
            target.path, Chain(target.path)), names)] if line]
        out += lines or ["  none of the paths it needs exists"]
        out.append("")
    return out


# -- what each kind of code needs -----------------------------------------------------------------------------------

# Paths relative to a docroot (`docroot`) or to its project directory (`project`, policy.project_directory) that the
# PHP of a site writes: WordPress uploads and caches, Laravel's storage and bootstrap/cache, Symfony's var.
WRITTEN_BY_PHP = (
    ("docroot", "wp-content/uploads", "WordPress uploads"),
    ("docroot", "app/uploads", "WordPress uploads (Bedrock layout)"),
    ("docroot", "wp/wp-content/uploads", "WordPress uploads (WordPress in wp/)"),
    ("docroot", "wp-content/cache", "WordPress cache"),
    ("docroot", "app/cache", "WordPress cache (Bedrock layout)"),
    ("docroot", "wp-content/debug.log", "WordPress debug.log"),
    ("docroot", "app/debug.log", "WordPress debug.log (Bedrock layout)"),
    ("project", "storage", "Laravel storage"),
    ("project", "storage/logs", "Laravel logs"),
    ("project", "storage/framework/cache", "Laravel cache"),
    ("project", "storage/framework/sessions", "Laravel sessions"),
    ("project", "storage/framework/views", "Laravel compiled views"),
    ("project", "bootstrap/cache", "Laravel bootstrap cache"),
    ("project", "var/cache", "Symfony cache"),
    ("project", "var/log", "Symfony logs"),
)


def php_targets(docroot: str, project: str) -> list[Target]:
    base = {"docroot": posixpath.normpath(docroot), "project": project}
    return [Target(base["docroot"], "read", "docroot", optional=False)] + [
        Target(posixpath.join(base[where], relative), "write", label) for where, relative, label in WRITTEN_BY_PHP]


def usable_user(name: str | None) -> bool:
    return bool(name) and USER_NAME.fullmatch(name or "") is not None
