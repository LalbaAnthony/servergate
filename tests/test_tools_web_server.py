"""tools/web_server.py: web_server_config."""
from servergate.tools.web_server import WEB_SERVER


def test_missing_web_server_is_said_not_shown_as_empty(tools, host):
    host.scripts[WEB_SERVER["nginx"].template] =(0, "NOT FOUND: no readable nginx configuration under /etc/nginx on this host\n")
    assert tools.web_server_config("acme-prod", "nginx").startswith("NOT FOUND")
    assert tools.web_server_config("acme-prod", "nginx", grep="server_name").startswith("NOT FOUND")
