"""Websites as the nginx and Apache configuration declares them, joined to the PHP that serves each one, and the
PHP settings a website really runs with.

One call reads the active lines of the web server, PHP ini and PHP-FPM files: the same files as web_server_config and
php_ini. webconfig.py joins them on this machine. php_effective also reads the .user.ini, or the php_value lines of
the .htaccess, directly inside the docroot that the configuration declares for the site
(policy.check_per_directory_file).
"""
from __future__ import annotations

import posixpath

from servergate import policy, webconfig
from servergate.output import NotFound, clip
from servergate.script import Script
from servergate.tools.active_lines import active_lines
from servergate.tools.php import PHP_SITE_FILES
from servergate.tools.registry import Context, tool
from servergate.tools.web_server import APACHE_FILES, APACHE_MODULES, NGINX_FILES, NO_APACHE, NO_NGINX

CONFIGURATION = Script(
    f"echo '{webconfig.SECTION}nginx'; " + active_lines(NGINX_FILES, NO_NGINX) + "; "
    f"echo '{webconfig.SECTION}apache'; " + APACHE_MODULES + active_lines(APACHE_FILES, NO_APACHE) + "; "
    f"echo '{webconfig.SECTION}php'; "
    + active_lines(PHP_SITE_FILES, "no readable PHP ini or PHP-FPM file on this host"))

# What PHP may take settings from in a docroot: the active lines of .user.ini, the php_value and php_flag lines of
# .htaccess. `[ $? -le 1 ]` keeps "no line" (1) a success and a read error (2) a failure.
PER_DIRECTORY = {
    ".user.ini": Script("if [ -e {path} ]; then grep -n -v -E '^[[:space:]]*(;|$)' -- {path}; [ $? -le 1 ]; "
                        "else echo '" + webconfig.ABSENT + "'; fi"),
    ".htaccess": Script("if [ -e {path} ]; then grep -n -i -E '^[[:space:]]*php_(admin_)?(value|flag)[[:space:]]' "
                        "-- {path}; [ $? -le 1 ]; else echo '" + webconfig.ABSENT + "'; fi"),
}

# The configuration is parsed here, not shown: it may exceed the reply limit. The reply is clipped as usual.
PARSE_LIMIT = 2_000_000


@tool
def sites(ctx: Context, host: str) -> str:
    """Every website the nginx and Apache configuration declares: names, listen, docroot, the PHP that serves it
    (FastCGI address -> PHP-FPM pool with its PHP version, user, pm, max_children, slowlog and PHP error_log; or the
    Apache PHP module), PHP settings the site passes itself, the Passenger application it runs (Node.js on Plesk or
    cPanel), proxies, redirects, access and error logs, certificate; then the PHP-FPM pools no site points to, and
    the PHP-FPM logs. Call it after host_overview, before reading a site's logs or settings; node_apps tells which
    Node.js application answers a proxy. Include files are listed, not followed."""
    text = ctx.ssh.text(host, CONFIGURATION.render(), limit=PARSE_LIMIT)
    if text.startswith("exit "):
        return clip(text)
    configuration = webconfig.parse(text)
    if not configuration.web_server_read:
        raise NotFound("no readable nginx or Apache configuration on this host")
    return clip(webconfig.describe_sites(configuration))


@tool
def php_effective(ctx: Context, host: str, site: str, directive: str = "") -> str:
    """The PHP settings a website really runs with. `site` is one of its names, as `sites` lists them. Follows
    the order PHP applies them: php.ini and conf.d of the PHP version and SAPI that serve the site, then the PHP-FPM
    pool (php_value, php_admin_value) or the Apache virtual host (mod_php), then nginx fastcgi_param PHP_VALUE,
    then the .user.ini (PHP-FPM) or .htaccess (mod_php) at the root of the docroot. With `directive`, an exact
    name such as "memory_limit": every line that sets it and the one that wins. Without: every directive these
    files set, with the value that wins. Prefer it to php_ini, which lists the lines of every PHP version."""
    text = ctx.ssh.text(host, CONFIGURATION.render(), limit=PARSE_LIMIT)
    if text.startswith("exit "):
        return clip(text)
    configuration = webconfig.parse(text)
    matched = configuration.find(site)
    if not matched:
        raise NotFound(f"no site named {site!r} in the nginx or Apache configuration; call sites for the names")
    blocks: list[str] = []
    seen: set[tuple[str, str, str | None, str]] = set()
    for entry in matched:
        for handler in entry.handlers:
            key = (handler.kind, handler.target, entry.docroot, entry.server)
            if key in seen:
                continue
            seen.add(key)
            blocks.append(explain_handler(ctx, host, configuration, entry, handler, directive))
    if not blocks:
        raise NotFound(f"{site!r} declares no PHP handler in the lines read ("
                       + ", ".join(entry.source for entry in matched) + "); call sites for its includes")
    return clip("\n\n".join(blocks))


def explain_handler(ctx: Context, host: str, configuration: webconfig.Configuration, site: webconfig.Site,
                    handler: webconfig.Handler, directive: str) -> str:
    layers = webconfig.php_layers(configuration, site, handler)
    if layers is None:
        return webconfig.explain(site, handler, None, directive, [])
    name, reason = webconfig.per_directory_file(layers, handler)
    notes = [reason] if reason else []
    if name:
        layer, layer_notes = read_per_directory(ctx, host, configuration, site, name)
        notes += layer_notes
        if layer:
            layers = [*layers, layer]
    return webconfig.explain(site, handler, layers, directive, notes)


def read_per_directory(ctx: Context, host: str, configuration: webconfig.Configuration, site: webconfig.Site,
                       name: str) -> tuple[webconfig.Layer | None, list[str]]:
    """The settings of `name` (.user.ini or .htaccess) directly inside the site's docroot, or why it was not read.
    Raises Refused when the file resolves anywhere else, a symbolic link out of the docroot for instance."""
    docroot = site.docroot
    if not docroot or "$" in docroot or not docroot.startswith("/"):
        written = "no docroot" if not docroot else f"its docroot as {docroot!r}"
        return None, [f"{name} not read: the site declares {written}"]
    try:
        real_docroot = ctx.ssh.resolve(host, docroot)
    except NotFound:
        return None, [f"{name} not read: the docroot {docroot} does not exist on the host"]
    try:
        real = ctx.ssh.resolve(host, posixpath.join(real_docroot, name))
    except NotFound:
        return webconfig.Layer(f"{posixpath.join(real_docroot, name)}: absent", ()), []
    policy.check_per_directory_file(configuration.docroots(), docroot, real_docroot, name, real)
    text = ctx.ssh.text(host, PER_DIRECTORY[name].render(path=real))
    if text.startswith("exit "):
        return None, [f"{real} could not be read: " + " ".join(text.splitlines()[1:2]).strip()]
    return webconfig.per_directory_layer(name, real, text)
