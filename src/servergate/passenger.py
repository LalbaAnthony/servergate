"""Passenger, the application server that Plesk, cPanel and CloudLinux use for Node.js: the keys of its settings,
whether settings run an application, and from which root.

webconfig.py reads the settings, from nginx passenger_<key> and Apache Passenger<Key> lines and from the Passenger
lines of a docroot's .htaccess; nodeconfig.py joins them to the applications. Pure functions; never connects.
"""
from __future__ import annotations

import posixpath

# nginx passenger_<key>, Apache Passenger<Key>.
PASSENGER_KEYS = ("enabled", "app_root", "app_type", "startup_file", "nodejs", "app_env", "user", "base_uri")
APACHE_PASSENGER = {"passenger" + key.replace("_", ""): key for key in PASSENGER_KEYS}


def enabled(settings: dict[str, str]) -> bool:
    """Passenger runs an application with these settings: a Passenger line, and Passenger not turned off."""
    return bool(settings) and settings.get("enabled", "on").lower() != "off"


def root(settings: dict[str, str], docroot: str | None) -> str | None:
    """The application root Passenger runs: its app root, else the parent of the docroot. None when the one that
    applies is relative or holds a variable."""
    app_root = settings.get("app_root")
    if app_root:
        return posixpath.normpath(app_root) if app_root.startswith("/") and "$" not in app_root else None
    if docroot and docroot.startswith("/") and "$" not in docroot:
        return posixpath.dirname(posixpath.normpath(docroot))
    return None
