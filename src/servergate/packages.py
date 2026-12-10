"""The dependencies a deployed application really runs: Composer's composer.lock and vendor/composer/installed.json,
and the lockfiles of npm, yarn and pnpm with node_modules/.package-lock.json, what npm installed.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. A lockfile reaches tens of MB, so the host prints only the lines these functions need
(tools/deployed.DEPENDENCY_LINES): the `name` and `version` lines of Composer's files, the top-level entries of an npm
lockfile with the two lines after each, the entries of yarn.lock with their version line, and the part of
pnpm-lock.yaml before its `packages:` section.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from servergate import confparse
from servergate.output import REDACTED

# A line of `grep -n` (`12:text`) or of its context (`13-text`).
NUMBERED = re.compile(r"^(\d+)([:-])(.*)$")


def numbered(body: str) -> list[tuple[int, bool, str]]:
    """(line number, is a match, text) of each line `grep -n` printed, without its seal; `--` separators left out.
    A line that redaction masked keeps its mask: the regular expressions below accept it where a name ends."""
    lines = []
    for sealed in body.splitlines():
        raw, _ = confparse.unseal(sealed)
        match = NUMBERED.match(raw)
        if match:
            lines.append((int(match.group(1)), match.group(2) == ":", match.group(3)))
    return lines


def written(mtime: int | None) -> str:
    if mtime is None:
        return ""
    return f", written {datetime.fromtimestamp(mtime, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"


# -- Composer -------------------------------------------------------------------------------------------------------

COMPOSER_SECTION = re.compile(r'^ {4}"(packages|packages-dev|dev|dev-package-names)": (.*)$')
# Not anchored at the end: redaction masks what follows a name such as laravel/passport, up to the seal.
COMPOSER_FIELD = re.compile(r'^(?: {8}| {12})"(name|version)": "([^"]*)"')
COMPOSER_NAME = re.compile(r'^ {8}"([^"]*)"')


@dataclass
class ComposerFile:
    """composer.lock or installed.json: name -> version by section, and what installed.json says of development."""

    sections: dict[str, dict[str, str]] = field(default_factory=dict)   # "packages", "packages-dev"
    dev: bool | None = None          # installed.json: installed with the development packages
    dev_names: list[str] = field(default_factory=list)

    def all(self) -> dict[str, str]:
        return {name: version for packages in self.sections.values() for name, version in packages.items()}


def parse_composer(body: str) -> ComposerFile:
    """The `grep -n` lines of a composer.lock or installed.json as Composer writes them (four spaces a level)."""
    found = ComposerFile()
    section = "packages"   # Composer 1's installed.json is a bare list of packages
    name: str | None = None
    for _, _, text in numbered(body):
        head = COMPOSER_SECTION.match(text)
        if head:
            section, name = head.group(1), None
            if section == "dev":
                found.dev = head.group(2).strip().rstrip(",") == "true"
            continue
        if section == "dev-package-names":
            entry = COMPOSER_NAME.match(text)
            if entry:
                found.dev_names.append(entry.group(1))
            continue
        line = COMPOSER_FIELD.match(text)
        if not line:
            continue
        if line.group(1) == "name":
            name = line.group(2)
        elif name is not None:
            found.sections.setdefault(section, {})[name] = line.group(2)
            name = None
    return found


def describe_composer(lock: tuple[ComposerFile, int | None] | None,
                      installed: tuple[ComposerFile, int | None] | None) -> list[str]:
    """The lines of one directory: what composer.lock pins, what vendor/composer/installed.json says is installed, and
    where they differ."""
    out: list[str] = []
    locked: dict[str, str] = {}
    if lock:
        data, mtime = lock
        locked = data.all()
        out.append(f"  composer.lock{written(mtime)}: {len(data.sections.get('packages', {}))} packages, "
                   f"{len(data.sections.get('packages-dev', {}))} for development")
    else:
        out.append("  composer.lock: absent")
    if not installed:
        out.append("  vendor/composer/installed.json: absent: the dependencies are not installed here, or vendor is "
                   "elsewhere")
        return out
    data, mtime = installed
    present = data.all()
    line = f"  vendor/composer/installed.json{written(mtime)}: {len(present)} installed"
    deployed = [name for name in data.dev_names if name in present]
    if data.dev is False:
        line += ", without the development packages (composer install --no-dev)"
    elif data.dev and deployed:
        line += (f"; development packages deployed ({len(deployed)}, composer install without --no-dev): "
                 + ", ".join(f"{name} {present[name]}" for name in sorted(deployed)))
    elif data.dev:
        line += ", in development mode, with no development package"
    elif lock:
        dev_locked = sorted(name for name in lock[0].sections.get("packages-dev", {}) if name in present)
        line += "; Composer 1 does not record which are for development"
        if dev_locked:
            line += f"; packages-dev of composer.lock installed: {', '.join(dev_locked)}"
    out.append(line)
    if lock:
        changed = [f"{name} installed {present[name]}, locked {version}" for name, version in sorted(locked.items())
                   if name in present and present[name] != version]
        missing = sorted(name for name in locked if name not in present
                         and name not in lock[0].sections.get("packages-dev", {}))
        extra = sorted(name for name in present if name not in locked)
        if changed:
            out.append("  installed differs from composer.lock: " + "; ".join(changed))
        if missing:
            out.append("  in composer.lock, not installed: " + ", ".join(missing))
        if extra:
            out.append("  installed, not in composer.lock: " + ", ".join(extra))
        if not (changed or missing or extra):
            out.append("  installed as composer.lock pins it")
    out.append("  installed: " + (", ".join(f"{name} {version}" for name, version in sorted(present.items()))
                                  or "nothing"))
    return out


# -- Node.js lockfiles ----------------------------------------------------------------------------------------------

# `"node_modules/jsonwebtoken": {`, or `[REDACTED]` for its brace when redaction masked it.
NPM_KEY = re.compile(r'^ {4}"([^"]*)": (?:\{|' + re.escape(REDACTED) + r')$')
NPM_VERSION = re.compile(r'^ {6}"version": "([^"]*)"')
NPM_LOCKFILE_VERSION = re.compile(r'^  "lockfileVersion": (\d+)')
YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')
PNPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
PNPM_SUFFIX = re.compile(r"[(_].*$")


@dataclass
class Lockfile:
    """The versions a lockfile records: by name for npm and pnpm, by name and range for yarn."""

    format: str                                  # "npm", "yarn", "pnpm"
    version: str = ""                            # lockfileVersion
    versions: dict[str, str] = field(default_factory=dict)
    ranges: dict[tuple[str, str], str] = field(default_factory=dict)   # yarn: (name, range) -> version
    others: int = 0                              # pnpm: workspace packages besides the root, not read

    def find(self, name: str, range_: str) -> str | None:
        if (name, range_) in self.ranges:
            return self.ranges[(name, range_)]
        return self.versions.get(name)


def parse_npm(body: str) -> Lockfile:
    """`grep -n -A 2` of the entries four spaces deep of package-lock.json, npm-shrinkwrap.json or
    node_modules/.package-lock.json: `"node_modules/<name>": {` (lockfile 2 and 3) or `"<name>": {` (1)."""
    found = Lockfile("npm")
    key: str | None = None
    key_line = 0
    for number, match, text in numbered(body):
        version = NPM_LOCKFILE_VERSION.match(text)
        entry = NPM_KEY.match(text) if match else None
        if version:
            found.version = version.group(1)
        elif entry:
            name = entry.group(1)
            key = name[len("node_modules/"):] if name.startswith("node_modules/") else name
            key_line = number
            if not key or "/node_modules/" in name:
                key = None
        elif key is not None and number - key_line <= 2:
            pinned = NPM_VERSION.match(text)
            if pinned:
                found.versions.setdefault(key, pinned.group(1))
                key = None
    return found


def yarn_descriptor(descriptor: str) -> tuple[str, str] | None:
    """(name, range) of `express@^4.17.1`, `@babel/core@^7.0.0` or `express@npm:^4.18.2` (yarn 2 and later)."""
    at = descriptor.find("@", 1)
    if at <= 0:
        return None
    range_ = descriptor[at + 1:]
    return descriptor[:at], range_[len("npm:"):] if range_.startswith("npm:") else range_


def parse_yarn(body: str) -> Lockfile:
    """`grep -n -A 1` of the entries of a yarn.lock: the descriptors of an entry, then its version line."""
    found = Lockfile("yarn")
    pending: list[tuple[str, str]] = []
    key_line = 0
    for number, match, text in numbered(body):
        if match and text.endswith(":") and not text[:1].isspace():
            pending = [parsed for part in text[:-1].split(",") for parsed in [yarn_descriptor(part.strip().strip('"'))]
                       if parsed]
            key_line = number
            continue
        version = YARN_VERSION.match(text)
        if version and pending and number == key_line + 1:
            for name, range_ in pending:
                found.ranges[(name, range_)] = version.group(1)
                found.versions.setdefault(name, version.group(1))
            pending = []
    return found


def parse_pnpm(body: str) -> Lockfile:
    """The part of a pnpm-lock.yaml before `packages:`: the root project's dependencies, at the top (lockfile 5 and
    6) or under `importers: .:` (6 with workspaces, 9)."""
    found = Lockfile("pnpm")
    top = importer = section = dependency = ""
    for sealed in body.splitlines():
        line, _ = confparse.unseal(sealed)   # a masked value reads [REDACTED]; a `version:` line after it wins
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        key, _, value = line.strip().partition(":")
        key, value = key.strip().strip("'\""), value.strip().strip("'\"")
        if indent == 0:
            top, importer, section, dependency = key, "", "", ""
            if key == "lockfileVersion":
                found.version = value
            continue
        depth = indent
        if top == "importers":
            if indent == 2:
                importer, section = key, ""
                found.others += importer != "."
                continue
            if importer != ".":
                continue
            depth = indent - 2
        elif top not in PNPM_SECTIONS:
            continue
        else:
            section = top
            depth = indent + 2
        if depth == 2:
            section = key if key in PNPM_SECTIONS else ""
        elif depth == 4 and section:
            dependency = key
            if value:
                found.versions[dependency] = PNPM_SUFFIX.sub("", value)
        elif depth == 6 and section and dependency and key == "version":
            found.versions[dependency] = PNPM_SUFFIX.sub("", value)
    return found


PARSERS = {"package-lock.json": parse_npm, "npm-shrinkwrap.json": parse_npm, "yarn.lock": parse_yarn,
           "pnpm-lock.yaml": parse_pnpm, "node_modules/.package-lock.json": parse_npm}


def direct_dependencies(package_json: str | None) -> dict[str, dict[str, str]] | None:
    """The dependencies a package.json declares, by section, with their ranges; None when it cannot be read."""
    try:
        data: Any = json.loads(package_json or "")
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    return {section: {str(name): str(range_) for name, range_ in data[section].items()}
            for section in ("dependencies", "devDependencies", "optionalDependencies")
            if isinstance(data.get(section), dict)}


def describe_lockfiles(package_json: str | None, lockfiles: dict[str, tuple[Lockfile, int | None]]) -> list[str]:
    """The lines of one application root: each direct dependency with its range, the version each lockfile pins and
    the version npm installed; the development dependencies that were installed."""
    out: list[str] = []
    direct = direct_dependencies(package_json)
    installed = lockfiles.get("node_modules/.package-lock.json")
    pinning = {name: data for name, data in lockfiles.items() if name != "node_modules/.package-lock.json"}
    for name, (data, mtime) in lockfiles.items():
        label = "what npm installed" if name == "node_modules/.package-lock.json" else "lockfile"
        version = f", lockfileVersion {data.version}" if data.version else ""
        out.append(f"  {name} ({label}{version}{written(mtime)})")
    if not pinning:
        out.append("  no lockfile: each install resolves the ranges of package.json again")
    if len(pinning) > 1:
        out.append(f"  {len(pinning)} lockfiles: the package manager that deploys uses one, the others are stale")
    for name, (data, _) in pinning.items():
        if data.others:
            out.append(f"  {name}: {data.others} workspace packages besides the root, not shown")
    if direct is None:
        out.append("  package.json not read: the direct dependencies are not known")
        return out
    counts = ", ".join(f"{len(entries)} {section}" for section, entries in direct.items()) or "no dependency"
    out.append(f"  package.json: {counts}")
    deployed_dev = []
    for section, entries in direct.items():
        for dependency, range_ in sorted(entries.items()):
            pins = [f"{name} {data.find(dependency, range_) or 'absent'}" for name, (data, _) in pinning.items()]
            now = installed[0].versions.get(dependency) if installed else None
            if section == "devDependencies":
                if now:
                    deployed_dev.append(f"{dependency} {now}")
                continue
            parts = pins + ([f"installed {now or 'absent'}"] if installed else [])
            differs = installed and now and any(data.find(dependency, range_) not in (None, now)
                                                for data, _ in pinning.values())
            out.append(f"  {dependency} {range_}: " + (", ".join(parts) or "no lockfile")
                       + (" (installed differs from the lockfile)" if differs else "")
                       + (" (optional)" if section == "optionalDependencies" else ""))
    if deployed_dev:
        out.append(f"  development dependencies installed ({len(deployed_dev)}, deployed without --omit=dev): "
                   + ", ".join(deployed_dev))
    elif installed and direct.get("devDependencies"):
        out.append("  no development dependency installed")
    return out
