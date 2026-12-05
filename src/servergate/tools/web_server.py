"""The web server configuration, read from its files: the server itself is never asked to dump it.

`nginx -T` opens its pid file, and Debian's `apache2ctl` creates its run and lock directories before any
sub-command; neither is a pure read.
"""
from __future__ import annotations

from typing import Literal

from servergate.output import keep
from servergate.script import Script
from servergate.tools.active_lines import active_lines
from servergate.tools.registry import Context, tool

WebServer = Literal["nginx", "apache"]

# Shell fragments shared with tools/sites.py, which reads the same files in one call.
NGINX_FILES = "/etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*"
NO_NGINX = "no readable nginx configuration under /etc/nginx on this host"
APACHE_FILES = ("/etc/apache2/apache2.conf /etc/apache2/ports.conf /etc/apache2/conf-enabled/*.conf "
                "/etc/apache2/sites-enabled/*.conf /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf")
NO_APACHE = "no readable Apache configuration under /etc/apache2 or /etc/httpd on this host"
APACHE_MODULES = ("for d in /etc/apache2/mods-enabled /etc/httpd/conf.modules.d; do "
                  "[ -d \"$d\" ] && echo \"# modules in $d: $(ls \"$d\" | tr '\\n' ' ')\"; done; ")

WEB_SERVER = {
    "nginx": Script(active_lines(NGINX_FILES, NO_NGINX)),
    "apache": Script(APACHE_MODULES + active_lines(APACHE_FILES, NO_APACHE)),
}


@tool
def web_server_config(ctx: Context, host: str, server: WebServer, grep: str = "") -> str:
    """Active lines of the web server configuration files (main file, enabled sites and conf), as
    file:line:directive, plus the enabled Apache modules. `grep` keeps the lines that contain it,
    for example grep="DocumentRoot" or grep="server_name"."""
    return keep(ctx.ssh.text(host, WEB_SERVER[server].render()), grep)
