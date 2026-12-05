"""Configuration and log files under the readable roots: list a directory, tail or search a file."""
from __future__ import annotations

from servergate import policy
from servergate.script import Script
from servergate.tools.registry import Context, tool

LIST_DIR = Script("ls -la -- {path}")
SEARCH_FILE = Script("grep -n -i -F -m 500 -e {needle} -- {path} || echo 'no match'")
TAIL_FILE = Script("tail -n {lines} -- {path}")
MAX_TAIL_LINES = 2000


@tool
def list_dir(ctx: Context, host: str, path: str) -> str:
    """List a directory under the readable roots (see read_config_or_log), to find log or config files."""
    return ctx.ssh.text(host, LIST_DIR.render(path=readable(ctx, host, path)))


@tool
def read_config_or_log(ctx: Context, host: str, path: str, grep: str = "", tail_lines: int = 200) -> str:
    """Read a file under /etc/nginx, /etc/apache2, /etc/httpd, /etc/php, /var/log (and the extra roots
    configured for this repository). Without `grep`: the last `tail_lines` lines (1 to 2000). With
    `grep`: every line containing that fixed string, case-insensitive, with line numbers (500 at most).
    Secrets files (wp-config.php, .env, private keys) are refused wherever they are."""
    real = readable(ctx, host, path)
    if grep:
        return ctx.ssh.text(host, SEARCH_FILE.render(needle=grep, path=real))
    lines = max(1, min(int(tail_lines), MAX_TAIL_LINES))
    return ctx.ssh.text(host, TAIL_FILE.render(lines=lines, path=real))


def readable(ctx: Context, host: str, path: str) -> str:
    """Resolve `path` on the target ('..' and symlinks), apply the path policy, return the resolved path."""
    real = ctx.ssh.resolve(host, path)
    policy.check_readable(ctx.config, path, real)
    return real
