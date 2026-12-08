"""tools/wordpress.py: WP-CLI on a docroot configured for the repository, and nowhere else."""


def test_wordpress_runs_only_on_a_configured_docroot(make_tools, host):
    tools = make_tools(wp_docroots=("/var/www/acme/",))
    host.links["/var/www/current"] = "/var/www/acme"
    host.scripts["wp core version --path=/var/www/acme --skip-plugins --skip-themes 2>&1"] = (0, "6.7.1\n")
    assert tools.wordpress("acme-prod", "/var/www/current", "core version") == "6.7.1\n"
    for docroot in ("/tmp", "/var/www/acme/../evil", "/var/www/acme; touch /tmp/pwn", "/var/www"):
        assert tools.wordpress("acme-prod", docroot, "plugin list").startswith("REFUSED"), docroot
    assert [c for c in host.commands() if c == "wp"] == ["wp"]
