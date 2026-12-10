"""Websites as the nginx and Apache configuration declares them, joined to the PHP that serves each one, the PHP
settings a website really runs with, and the TLS certificate each one serves.

One call reads the active lines of the web server, PHP ini and PHP-FPM files (declared.CONFIGURATION): the same
files as web_server_config and php_ini; then the files their include lines lead to under the readable roots
(declared.follow_includes). webconfig.py joins them on this machine. php_effective also reads the .user.ini, or the
php_value lines of the .htaccess, directly inside the docroot that the configuration declares for the site
(policy.check_declared_file). tls_certificates makes a TLS handshake with the local web server for each site that
listens with TLS, with the name and port of the configuration (certificates.py): no PHP runs, no certificate file is
opened.
"""
from __future__ import annotations

import posixpath

from servergate import certificates, policy, webconfig
from servergate.output import MAX_OUTPUT, Failed, NotFound, clip
from servergate.script import Script
from servergate.ssh import new_marker
from servergate.tools.declared import web_configuration
from servergate.tools.registry import Context, tool

# What PHP may take settings from in a docroot: the active lines of .user.ini, the php_value and php_flag lines of
# .htaccess. `[ $? -le 1 ]` keeps "no line" (1) a success and a read error (2) a failure.
PER_DIRECTORY = {
    ".user.ini": Script("if [ -e {path} ]; then grep -n -v -E '^[[:space:]]*(;|$)' -- {path}; [ $? -le 1 ]; "
                        "else echo '" + webconfig.ABSENT + "'; fi"),
    ".htaccess": Script("if [ -e {path} ]; then grep -n -i -E '^[[:space:]]*php_(admin_)?(value|flag)[[:space:]]' "
                        "-- {path}; [ $? -le 1 ]; else echo '" + webconfig.ABSENT + "'; fi"),
}

# The server's clock and the OpenSSL version, then for each target `name|address|port` (one per line, from
# certificates.targets) a handshake with the local web server: the certificate chain it sends and the verification
# result, then the subject, issuer, dates and subjectAltName of its certificate, read from standard input. Nothing
# runs before OpenSSL 1.1.1, which writes ~/.rnd when it exits and whose x509 has no -ext. Each handshake gets
# `timeout` seconds where the host has it, standard input is /dev/null, and none starts after the time budget.
TLS_HANDSHAKES = Script(
    "date '+%s %z'; v=$(openssl version 2>/dev/null); echo \"@@ openssl $v\"; "
    "case \"$v\" in 'OpenSSL 1.1.1'*|'OpenSSL '[3-9].*) ;; *) exit 0;; esac; "
    f"t=''; timeout {certificates.HANDSHAKE_SECONDS} true >/dev/null 2>&1 && "
    f"t='timeout {certificates.HANDSHAKE_SECONDS}'; s=$(date +%s); "
    "printf '%s\\n' {targets} | while IFS='|' read -r n a p; do "
    f"if [ $(($(date +%s) - s)) -ge {certificates.BUDGET_SECONDS} ]; then "
    "printf '%s skipped %s|%s|%s\\n' {marker} \"$n\" \"$a\" \"$p\"; continue; fi; "
    "printf '%s target %s|%s|%s\\n' {marker} \"$n\" \"$a\" \"$p\"; "
    "o=$($t openssl s_client -connect \"$a:$p\" -servername \"$n\" </dev/null 2>&1); "
    "printf '%s rc %s\\n' {marker} \"$?\"; "
    "printf '%s\\n' \"$o\" | grep -E '^ *[0-9]+ s:|^ +i:|^Verify return code:|errno=|:error:' | head -n 40; "
    "printf '%s\\n' \"$o\" | openssl x509 -noout -subject -issuer -startdate -enddate -ext subjectAltName 2>&1 "
    "| head -n 20; done; true")


@tool
def sites(ctx: Context, host: str) -> str:
    """Every website the nginx and Apache configuration declares: names, listen, docroot, the PHP that serves it
    (FastCGI address -> PHP-FPM pool with its PHP version, user, pm, max_children, slowlog and PHP error_log; or the
    Apache PHP module), PHP settings the site passes itself, the Passenger application it runs (Node.js on Plesk or
    cPanel), proxies, redirects, access and error logs, certificate; then the PHP-FPM pools no site points to, and
    the PHP-FPM logs. Call it after host_overview, before reading a site's logs or settings; node_apps tells which
    Node.js application answers a proxy. Include files under the readable roots are followed, their lines counted in
    the block that includes them (Plesk's and cPanel's vhosts included); the others are listed with why."""
    configuration = web_configuration(ctx, host)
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
    configuration = web_configuration(ctx, host)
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
    policy.check_declared_file("docroot", configuration.docroots(), docroot, real_docroot, name, real)
    try:
        text = ctx.ssh.read(host, PER_DIRECTORY[name].render(path=real), limit=MAX_OUTPUT)
    except Failed as failure:
        return None, [f"{real} could not be read: " + " ".join(str(failure).splitlines()[1:2]).strip()]
    return webconfig.per_directory_layer(name, real, text)


@tool
def tls_certificates(ctx: Context, host: str, site: str = "") -> str:
    """The TLS certificate each website serves, as a handshake with the local web server shows it: subject, issuer,
    expiry date with the days left, the names it covers and the site names it does not, the chain the server sends
    and whether it verifies (an incomplete chain fails in curl, PHP and Node.js while browsers cope). One handshake
    per site and TLS port, on 127.0.0.1 or the address the site listens on, with the site's name; `site`, one of the
    names `sites` lists, checks that site only. Needs OpenSSL 1.1.1 or later on the host; runs no PHP and opens no
    certificate file. Prefer `sites` for the certificate file a site declares."""
    configuration = web_configuration(ctx, host)
    if not configuration.web_server_read:
        raise NotFound("no readable nginx or Apache configuration on this host")
    chosen = configuration.find(site) if site else configuration.sites
    if site and not chosen:
        raise NotFound(f"no site named {site!r} in the nginx or Apache configuration; call sites for the names")
    checks, notes = certificates.targets(chosen, site)
    if not checks:
        subject = f"{site!r} does not listen" if site else "no site listens"
        raise NotFound(f"{subject} with TLS in the nginx or Apache lines read"
                       + ("; " + "; ".join(notes) if notes else ""))
    marker = new_marker()
    text = ctx.ssh.read(host, TLS_HANDSHAKES.render(targets="\n".join(check.target.line for check in checks),
                                                    marker=marker))
    report = certificates.parse(text, marker)
    if not certificates.supported(report.openssl):
        raise NotFound(f"{certificates.MIN_OPENSSL} or later is needed for the handshake; this host has "
                       f"{report.openssl or 'no openssl command'}")
    return clip(certificates.describe(report, checks, notes))
