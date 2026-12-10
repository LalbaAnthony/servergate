"""The web server configuration, read from its files: the server itself is never asked to dump it.

`nginx -T` opens its pid file, and Debian's `apache2ctl` creates its run and lock directories before any
sub-command; neither is a pure read.
"""
from __future__ import annotations

from typing import Literal

from servergate.output import keep
from servergate.script import Script
from servergate.tools.active_lines import active_lines
from servergate.tools.declared import APACHE_FILES, APACHE_MODULES, NGINX_FILES, NO_APACHE, NO_NGINX
from servergate.tools.registry import Context, tool

WebServer = Literal["nginx", "apache"]

# The files of declared.CONFIGURATION, which `sites` reads in one call with the PHP files.
WEB_SERVER = {
    "nginx": Script(active_lines(NGINX_FILES, NO_NGINX)),
    "apache": Script(APACHE_MODULES + active_lines(APACHE_FILES, NO_APACHE)),
}


@tool
def web_server_config(ctx: Context, host: str, server: WebServer, grep: str = "") -> str:
    """Active lines of the web server configuration files (main file, enabled sites and conf), as
    file:line:directive, plus the enabled Apache modules. `grep` keeps the lines that contain it,
    for example grep="DocumentRoot" or grep="server_name". Include lines are not followed here: `sites` follows
    them, and read_config_or_log reads a file they name."""
    return keep(ctx.ssh.text(host, WEB_SERVER[server].render()), grep)
