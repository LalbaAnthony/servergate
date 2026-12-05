"""WP-CLI read queries. Off by default: WP-CLI runs the site's PHP code, so the tool exists only for the docroots
listed in SERVERGATE_WP_DOCROOTS."""
from __future__ import annotations

import typing
from typing import Literal

from servergate import policy
from servergate.config import Config
from servergate.output import NotFound
from servergate.script import Script
from servergate.tools.registry import Context, tool

WpQuery = Literal["core version", "plugin list", "theme list", "cron event list"]

WP_CLI = {what: Script(f"wp {what} --path={{docroot}} --skip-plugins --skip-themes 2>&1")
          for what in typing.get_args(WpQuery)}


def configured(config: Config) -> bool:
    return bool(config.wp_docroots)


@tool(enabled=configured)
def wordpress(ctx: Context, host: str, docroot: str, what: WpQuery) -> str:
    """Read-only WP-CLI queries on a docroot configured for this repository. Runs without plugins or
    themes, but WP-CLI still loads wp-config.php."""
    try:
        real: str | None = ctx.ssh.resolve(host, docroot)
    except NotFound:
        real = None
    policy.check_docroot(ctx.config, docroot, real)
    return ctx.ssh.text(host, WP_CLI[what].render(docroot=real))
