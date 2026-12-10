"""webconfig.py without a host: nginx, Apache, PHP ini and PHP-FPM lines, and the order of PHP settings."""
import pytest

from conftest import NODE_CONFIGURATION

from servergate import confparse, passenger, webconfig


def acme(site_configuration):
    configuration = webconfig.parse(site_configuration)
    site, = configuration.find("www.acme.example")
    return configuration, site, site.handlers[0]


def test_an_nginx_site_is_joined_to_its_pool(site_configuration):
    _, site, handler = acme(site_configuration)
    assert site.source == "/etc/nginx/sites-enabled/acme:1"
    assert site.names == ["acme.example", "www.acme.example"] and site.listen == ["443 ssl http2"]
    assert site.docroot == "/var/www/acme/current/public"
    assert site.access_logs == ["/var/log/nginx/acme.access.log"]
    assert site.error_logs == ["/var/log/nginx/acme.error.log"]
    assert site.certificates == ["/etc/letsencrypt/live/acme.example/fullchain.pem"]
    assert [include.written for include in site.includes] == ["snippets/fastcgi-php.conf"]
    assert (handler.target, handler.where) == ("unix:/var/run/php/php8.3-fpm-acme.sock", r"location ~ \.php$")
    assert (handler.pool.name, handler.pool.version) == ("acme", "8.3")
    assert [(s.name, s.value, s.admin) for s in site.php] == [("upload_max_filesize", "64M", False),
                                                              ("post_max_size", "64M", False)]


def test_upstreams_tcp_ports_and_other_machines(site_configuration):
    configuration = webconfig.parse(site_configuration)
    legacy, = configuration.find("legacy.acme.example")
    assert legacy.docroot == "/var/www/legacy"
    assert legacy.handlers[0].target == "legacy_php (upstream: 127.0.0.1:9000)"
    assert legacy.handlers[0].pool.name == "legacy"
    remote, = configuration.find("remote.acme.example")
    assert remote.handlers[0].pool is None
    assert remote.handlers[0].describe().endswith("no PHP-FPM pool of this host listens there")


def test_names_are_matched_exactly_first_then_by_wildcard(site_configuration):
    configuration = webconfig.parse(site_configuration)
    assert [site.source for site in configuration.find("ACME.example.")] == [
        "/etc/nginx/sites-enabled/acme:1", "/etc/nginx/sites-enabled/acme:16"]
    assert [site.source for site in configuration.find("shop.acme.example")] == ["/etc/nginx/sites-enabled/acme:16"]
    assert configuration.find("other.example") == []
    assert configuration.docroots() == {"/var/www/acme/current/public", "/var/www/legacy", "/var/www/remote"}


def test_describe_sites(site_configuration):
    out = webconfig.describe_sites(webconfig.parse(site_configuration))
    assert out.startswith("nginx  /etc/nginx/sites-enabled/acme:1\n  names: acme.example www.acme.example\n")
    assert ("  php: PHP-FPM at unix:/var/run/php/php8.3-fpm-acme.sock in `location ~ \\.php$` -> pool acme, "
            "PHP 8.3, listen /run/php/php8.3-fpm-acme.sock, user acme, pm dynamic, max_children 10, "
            "PHP error_log /var/log/php/acme.error.log (/etc/php/8.3/fpm/pool.d/acme.conf:1)\n") in out
    assert out.count("  php setting: /etc/nginx/sites-enabled/acme:12: fastcgi_param PHP_VALUE") == 1
    assert "  redirect: return 301 https://$host$request_uri\n" in out
    assert "  include, not read: snippets/fastcgi-php.conf\n" in out
    assert "PHP-FPM pools that no site above points to:\n  pool www, PHP 8.3, listen /run/php/php8.3-fpm.sock" in out
    assert "PHP-FPM log: /var/log/php8.3-fpm.log (/etc/php/8.3/fpm/php-fpm.conf:2)" in out
    assert "apache: no readable Apache configuration under /etc/apache2 or /etc/httpd on this host" in out


def test_php_applies_ini_then_pool_then_site_then_user_ini(site_configuration):
    configuration, site, handler = acme(site_configuration)
    layers = webconfig.php_layers(configuration, site, handler)
    user_ini, notes = webconfig.per_directory_layer(".user.ini", "/var/www/acme/.user.ini",
                                                    "1:memory_limit = 1G\n2:upload_max_filesize = 128M\n")
    layers.append(user_ini)
    assert notes == []
    assert [(setting.source, outcome) for setting, outcome in webconfig.effective(layers, "memory_limit")] == [
        ("/etc/php/8.3/fpm/php.ini:409", "overridden"),
        ("/etc/php/8.3/fpm/pool.d/acme.conf:7", "overridden"),   # php_value goes before php_admin_value
        ("/etc/php/8.3/fpm/pool.d/acme.conf:6", "effective"),
        ("/var/www/acme/.user.ini:1", "ignored: an admin value set before cannot be changed")]
    assert webconfig.winner(webconfig.effective(layers, "upload_max_filesize")).value == "128M"
    assert all("/8.2/" not in setting.source for layer in layers for setting in layer.settings)


def test_explain_one_directive_or_all_of_them(site_configuration):
    configuration, site, handler = acme(site_configuration)
    layers = webconfig.php_layers(configuration, site, handler)
    layers.append(webconfig.per_directory_layer(".user.ini", "/var/www/acme/.user.ini", "1:memory_limit = 1G\n")[0])
    one = webconfig.explain(site, handler, layers, "memory_limit", [])
    assert "\nmemory_limit = 512M   (admin value" in one
    assert "\n  /var/www/acme/.user.ini:1: memory_limit = 1G   [ignored: an admin value" in one
    assert "\n  1. ini files: /etc/php/8.3/fpm/php.ini, then 2 file(s) of /etc/php/8.3/fpm/conf.d/ in name order" in one
    assert one.endswith(webconfig.NOT_MODELLED["fastcgi"])
    every = webconfig.explain(site, handler, layers, "", [])
    assert "\n  date.timezone = Europe/Paris   (/etc/php/8.3/fpm/php.ini:700)" in every
    assert "\n  memory_limit = 512M   (/etc/php/8.3/fpm/pool.d/acme.conf:6, admin)" in every
    assert "\n  error_log = /var/log/php/acme.error.log   (" in every   # $pool replaced, as PHP-FPM does
    assert "\nmodules loaded by these files: opcache.so, mysqli.so" in every
    assert "names are case-sensitive: memory_limit is set" in webconfig.explain(site, handler, layers, "Memory_Limit", [])
    assert "PHP's built-in default applies" in webconfig.explain(site, handler, layers, "max_input_vars", [])


def test_a_remote_fastcgi_server_has_no_settings_here(site_configuration):
    configuration = webconfig.parse(site_configuration)
    remote, = configuration.find("remote.acme.example")
    assert webconfig.php_layers(configuration, remote, remote.handlers[0]) is None
    assert webconfig.explain(remote, remote.handlers[0], None, "", []).endswith(
        "its PHP settings cannot be read from this host")


def test_user_ini_filename_decides_the_per_directory_file():
    fpm, module = webconfig.Handler("fastcgi", "x", "f:1"), webconfig.Handler("module", "m", "m")

    def layers(value: str) -> list[webconfig.Layer]:
        return [webconfig.Layer("ini", (webconfig.Setting("user_ini.filename", value, "/etc/php.ini:1", "x"),))]

    assert webconfig.per_directory_file([], fpm) == (".user.ini", "")
    assert webconfig.per_directory_file(layers(".user.ini"), fpm) == (".user.ini", "")
    assert webconfig.per_directory_file(layers(""), fpm) == (None, "user_ini.filename is empty: PHP reads no .user.ini")
    assert webconfig.per_directory_file(layers(".php.ini"), fpm)[0] is None
    assert webconfig.per_directory_file(layers(""), module) == (".htaccess", "")


def test_apache_module_wins_over_the_fpm_conf_it_disables(apache_configuration):
    configuration = webconfig.parse(apache_configuration)
    site, = configuration.find("www.shop.acme.example")
    assert site.names == ["shop.acme.example", "www.shop.acme.example"] and site.listen == ["*:443"]
    assert site.docroot == "/var/www/shop" and site.certificates == ["/etc/ssl/certs/shop.crt"]
    assert site.error_logs == ["${APACHE_LOG_DIR}/shop-error.log"]
    assert site.access_logs == ["${APACHE_LOG_DIR}/shop-access.log"]
    handler, = site.handlers
    assert (handler.kind, handler.version, handler.target) == ("module", "8.2", "/etc/apache2/mods-enabled/php8.2.load")
    layers = webconfig.php_layers(configuration, site, handler)
    htaccess, notes = webconfig.per_directory_layer(".htaccess", "/var/www/shop/.htaccess",
                                                    "3:php_value upload_max_filesize 32M\n"
                                                    "4:php_admin_value memory_limit 1G\n")
    layers.append(htaccess)
    assert webconfig.winner(webconfig.effective(layers, "memory_limit")).value == "256M"
    assert webconfig.winner(webconfig.effective(layers, "upload_max_filesize")).value == "32M"
    assert notes == ["/var/www/shop/.htaccess:4: php_admin_value is not allowed in .htaccess (Apache answers 500); "
                     "not applied"]


def test_apache_without_the_module_uses_the_global_fpm_handler(apache_configuration):
    configuration = webconfig.parse(apache_configuration.replace("php8.2.conf php8.2.load ", ""))
    handler, = configuration.find("shop.acme.example")[0].handlers
    assert (handler.kind, handler.pool.name) == ("fastcgi", "www")
    assert handler.where == r'<FilesMatch ".+\.ph(?:ar|p|tml)$">'
    layers = webconfig.php_layers(configuration, configuration.sites[0], handler)
    assert [layer.title.split(":")[0] for layer in layers] == ["ini files", "pool www (/etc/php/8.3/fpm/pool.d/www.conf"]


def test_stream_servers_are_not_sites():
    text = ("@@ nginx\n/etc/nginx/nginx.conf:1:stream {\n"
            "/etc/nginx/nginx.conf:2:  server { listen 3306; proxy_pass db; }\n/etc/nginx/nginx.conf:3:}\n")
    assert webconfig.parse(text).sites == []


@pytest.mark.parametrize("text, tokens", [
    ('root "/var/www/my site";  # comment', [("root", False), ("/var/www/my site", False), (";", True)]),
    ("set $a ${b}c;", [("set", False), ("$a", False), ("${b}c", False), (";", True)]),
    ("location ~ \\.php$ {", [("location", False), ("~", False), ("\\.php$", False), ("{", True)]),
    ('fastcgi_param PHP_VALUE "a=1\\nb=2";', [("fastcgi_param", False), ("PHP_VALUE", False), ("a=1\nb=2", False),
                                             (";", True)]),
    ('add_header X "unbalanced', [("add_header", False), ("X", False), ("unbalanced", False)]),
])
def test_nginx_tokens(text, tokens):
    assert webconfig.nginx_tokens(text) == tokens


@pytest.mark.parametrize("raw, key", [
    ("unix:/run/php/php8.3-fpm.sock", "unix:/run/php/php8.3-fpm.sock"),
    ("/var/run/php/php8.3-fpm.sock", "unix:/run/php/php8.3-fpm.sock"),
    ("proxy:unix:/run/php/php8.3-fpm.sock|fcgi://localhost", "unix:/run/php/php8.3-fpm.sock"),
    ("unix:/run/php/php8.3-fpm.sock|fcgi://localhost/var/www/", "unix:/run/php/php8.3-fpm.sock"),
    ("proxy:fcgi://127.0.0.1:9000", "tcp:local:9000"),
    ("fcgi://localhost:9000/var/www/html/$1", "tcp:local:9000"),
    ("9000", "tcp:local:9000"),
    ("[::]:9000", "tcp:local:9000"),
    ("203.0.113.20:9000", "tcp:203.0.113.20:9000"),
    ("$backend", None),
    ("legacy_php", None),
])
def test_address_key(raw, key):
    assert webconfig.address_key(raw) == key


@pytest.mark.parametrize("raw, value", [
    (' "Europe/Paris" ; set by ops', "Europe/Paris"), (" E_ALL & ~E_DEPRECATED ; comment", "E_ALL & ~E_DEPRECATED"),
    (" 'x'", "x"), ("", ""), (' "unclosed', "unclosed"),
])
def test_ini_value(raw, value):
    assert webconfig.ini_value(raw) == value


def test_path_sections_are_left_out_and_said():
    configuration = webconfig.parse("@@ php\n/etc/php/8.3/fpm/php.ini:1:memory_limit = 128M\n"
                                    "/etc/php/8.3/fpm/php.ini:9:[PATH=/var/www/acme]\n"
                                    "/etc/php/8.3/fpm/php.ini:10:memory_limit = 1G\n"
                                    "/etc/php/8.3/fpm/php.ini:11:[PHP]\n/etc/php/8.3/fpm/php.ini:12:precision = 14\n")
    layer = webconfig.ini_layer(configuration, webconfig.php_build("/etc/php/8.3/fpm/"))
    assert [setting.value for setting in layer.settings] == ["128M", "14"]
    assert layer.notes == ("/etc/php/8.3/fpm/php.ini:9: [PATH=/var/www/acme] section not evaluated",)


def test_the_rhel_layout_has_no_version_in_its_paths():
    configuration = webconfig.parse("@@ nginx\n/etc/nginx/conf.d/acme.conf:1:server { server_name acme.example; "
                                    "root /srv/acme; location ~ \\.php$ { fastcgi_pass unix:/run/php-fpm/www.sock; } }\n"
                                    "@@ php\n/etc/php.ini:1:memory_limit = 128M\n/etc/php.d/10-opcache.ini:1:"
                                    "zend_extension=opcache\n/etc/php-fpm.d/www.conf:1:[www]\n"
                                    "/etc/php-fpm.d/www.conf:2:listen = /run/php-fpm/www.sock\n")
    site, = configuration.find("acme.example")
    handler = site.handlers[0]
    assert handler.pool.version is None and "PHP version not in the path" in handler.pool.summary()
    layers = webconfig.php_layers(configuration, site, handler)
    assert [setting.source for setting in layers[0].settings] == ["/etc/php.ini:1", "/etc/php.d/10-opcache.ini:1"]


def test_a_clipped_output_is_said_incomplete(site_configuration):
    configuration = webconfig.parse(site_configuration + "\n[truncated: output exceeded 10 characters]")
    assert not configuration.complete
    assert webconfig.describe_sites(configuration).startswith("[the configuration was longer than the read limit")


def test_declared_logs_name_what_writes_each_one(site_configuration):
    logs = [log for log in webconfig.declared_logs(webconfig.parse(site_configuration)) if not log.presumed]
    assert [(log.path, log.kind, log.owner, log.source) for log in logs] == [
        ("/var/log/nginx/acme.access.log", "access", "access log of nginx site acme.example www.acme.example",
         "/etc/nginx/sites-enabled/acme:7"),
        ("/var/log/nginx/acme.error.log", "errors", "error log of nginx site acme.example www.acme.example",
         "/etc/nginx/sites-enabled/acme:8"),
        ("/var/log/php/acme.error.log", "errors", "PHP error_log of pool acme (PHP 8.3)",
         "/etc/php/8.3/fpm/pool.d/acme.conf:8"),
        ("/var/log/php8.3-fpm.log", "errors", "error_log of PHP-FPM", "/etc/php/8.3/fpm/php-fpm.conf:2"),
    ]


def test_declared_logs_presume_the_logs_an_application_writes_next_to_a_docroot(site_configuration):
    """WordPress's debug.log in the docroot, Laravel's and Symfony's logs in the parent of a `public` docroot: after
    the logs a line declares, each with the sites of its docroot."""
    logs = webconfig.declared_logs(webconfig.parse(site_configuration))
    presumed = [log for log in logs if log.presumed]
    assert logs[-len(presumed):] == presumed and not any(log.presumed for log in logs[:-len(presumed)])
    owner = "nginx site acme.example www.acme.example"
    assert [(log.path, log.kind, log.owner, log.note) for log in presumed if log.path.startswith("/var/www/acme/")] == [
        ("/var/www/acme/current/public/wp-content/debug.log", "errors", f"WordPress debug.log of {owner}",
         webconfig.INSIDE_DOCROOT),
        ("/var/www/acme/current/public/app/debug.log", "errors", f"WordPress debug.log (Bedrock layout) of {owner}",
         webconfig.INSIDE_DOCROOT),
        ("/var/www/acme/current/public/wp/wp-content/debug.log", "errors",
         f"WordPress debug.log (WordPress in wp/) of {owner}", webconfig.INSIDE_DOCROOT),
        ("/var/www/acme/current/storage/logs/*.log", "errors", f"Laravel log of {owner}", ""),
        ("/var/www/acme/current/var/log/*.log", "errors", f"Symfony log of {owner}", ""),
    ]
    legacy = [log for log in presumed if log.path.startswith("/var/www/legacy/")]
    assert [log.path for log in legacy][-2:] == ["/var/www/legacy/storage/logs/*.log", "/var/www/legacy/var/log/*.log"]
    assert all(log.note == webconfig.INSIDE_DOCROOT for log in legacy)   # not public: the project is the docroot


def test_declared_logs_of_apache_read_its_log_dir_and_server_root(apache_configuration):
    text = apache_configuration.replace(
        "@@ php\n", "/etc/apache2/apache2.conf:5:ErrorLog ${APACHE_LOG_DIR}/error.log\n@@ php\n")
    logs = [log for log in webconfig.declared_logs(webconfig.parse(text)) if not log.presumed]
    assert [(log.path, log.kind, log.owner) for log in logs] == [
        ("/var/log/apache2/shop-access.log", "access", "access log of apache site shop.acme.example www.shop.acme.example"),
        ("/var/log/apache2/shop-error.log", "errors", "error log of apache site shop.acme.example www.shop.acme.example"),
        ("/var/log/apache2/error.log", "errors", "ErrorLog of Apache, outside virtual hosts"),
    ]
    assert all("${APACHE_LOG_DIR} read as /var/log/apache2" in log.note for log in logs)
    rhel = webconfig.parse("@@ apache\n/etc/httpd/conf/httpd.conf:182:ErrorLog \"logs/error_log\"\n"
                           "/etc/httpd/conf/httpd.conf:217:CustomLog \"logs/access_log\" combined\n")
    assert [(log.path, log.kind, log.note) for log in webconfig.declared_logs(rhel)] == [
        ("/etc/httpd/logs/error_log", "errors", "relative to the Apache ServerRoot, read as /etc/httpd"),
        ("/etc/httpd/logs/access_log", "access", "relative to the Apache ServerRoot, read as /etc/httpd")]


def test_nginx_logs_outside_server_blocks_and_pool_logs():
    text = ("@@ nginx\n/etc/nginx/nginx.conf:2:error_log /var/log/nginx/error.log warn;\n"
            "/etc/nginx/nginx.conf:3:http {\n/etc/nginx/nginx.conf:4:access_log /var/log/nginx/access.log;\n"
            "/etc/nginx/nginx.conf:5:server { access_log off; error_log /var/log/nginx/default.error.log; }\n"
            "/etc/nginx/nginx.conf:6:}\n@@ php\n/etc/php/8.3/fpm/pool.d/www.conf:1:[www]\n"
            "/etc/php/8.3/fpm/pool.d/www.conf:9:slowlog = /var/log/php-fpm/$pool.slow.log\n"
            "/etc/php/8.3/fpm/pool.d/www.conf:10:access.log = /var/log/php-fpm/$pool.access.log\n"
            "/etc/php/8.3/cli/php.ini:12:error_log = /var/log/php_cli_errors.log\n")
    logs = webconfig.declared_logs(webconfig.parse(text))
    assert [(log.path, log.owner, log.source) for log in logs] == [
        ("/var/log/nginx/default.error.log", "error log of nginx site (no name)", "/etc/nginx/nginx.conf:5"),
        ("/var/log/nginx/error.log", "error_log of nginx, outside server blocks", "/etc/nginx/nginx.conf:2"),
        ("/var/log/nginx/access.log", "access_log of nginx, outside server blocks", "/etc/nginx/nginx.conf:4"),
        ("/var/log/php-fpm/www.slow.log", "PHP-FPM slow log of pool www (PHP 8.3)", "/etc/php/8.3/fpm/pool.d/www.conf:9"),
        ("/var/log/php-fpm/www.access.log", "PHP-FPM access log of pool www (PHP 8.3)",
         "/etc/php/8.3/fpm/pool.d/www.conf:10"),
        ("/var/log/php_cli_errors.log", "PHP error_log of /etc/php/8.3/cli/php.ini", "/etc/php/8.3/cli/php.ini:12"),
    ]


def test_proxy_backends_keep_their_upstream_servers():
    configuration = webconfig.parse(NODE_CONFIGURATION)
    api, = configuration.find("api.acme.example")
    assert [(b.target, b.source, b.where, b.addresses) for b in api.backends] == [
        ("http://127.0.0.1:3000", "/etc/nginx/sites-enabled/api:3", "location /", ()),
        ("http://unix:/run/acme/ws.sock:/", "/etc/nginx/sites-enabled/api:4", "location /ws", ())]
    web, = configuration.find("www.acme.example")
    assert web.backends[0].addresses == ("127.0.0.1:3001",) and api.handlers == []


@pytest.mark.parametrize("target, name", [("http://acme_web", "acme_web"), ("https://acme_web/api/", "acme_web"),
                                          ("http://127.0.0.1:3000", None), ("http://unix:/run/a.sock:/", None),
                                          ("http://$backend", None), ("", None)])
def test_upstream_name(target, name):
    assert webconfig.upstream_name(target) == name


def test_passenger_lines_of_nginx_make_an_application():
    configuration = webconfig.parse(NODE_CONFIGURATION)
    site, = configuration.find("panel.acme.example")
    assert site.passenger == {"enabled": "on", "app_type": "node", "startup_file": "app.js",
                              "nodejs": "/opt/plesk/node/20/bin/node"}
    assert passenger.enabled(site.passenger)
    assert passenger.root(site.passenger, site.docroot) == "/var/www/vhosts/acme.example"
    assert ("  passenger: app root /var/www/vhosts/acme.example (the parent of the docroot), type node, startup file "
            "app.js, node /opt/plesk/node/20/bin/node (/etc/nginx/sites-enabled/plesk:4); node_apps describes it"
            ) in webconfig.describe_sites(configuration)
    site.passenger["enabled"] = "off"
    assert not passenger.enabled(site.passenger) and "passenger:" not in webconfig.describe_sites(configuration)


def test_passenger_lines_of_a_htaccess():
    lines = ('2:PassengerAppRoot "/home/acme/nodeapp"\n5:PassengerAppType node\n'
             "7:passengernodejs /opt/alt/alt-nodejs20/root/usr/bin/node\n9:RewriteEngine On\n")
    assert webconfig.htaccess_passenger(lines) == {"app_root": "/home/acme/nodeapp", "app_type": "node",
                                                   "nodejs": "/opt/alt/alt-nodejs20/root/usr/bin/node"}


def test_passenger_lines_of_apache_and_its_log_file():
    text = ("@@ apache\n/etc/apache2/mods-enabled/passenger.conf:2:PassengerLogFile /var/log/passenger.log\n"
            "/etc/apache2/sites-enabled/app.conf:1:<VirtualHost *:80>\n"
            "/etc/apache2/sites-enabled/app.conf:2:ServerName app.acme.example\n"
            "/etc/apache2/sites-enabled/app.conf:3:DocumentRoot /srv/app/public\n"
            "/etc/apache2/sites-enabled/app.conf:4:PassengerAppRoot /srv/app/current\n"
            "/etc/apache2/sites-enabled/app.conf:5:PassengerStartupFile dist/main.js\n"
            "/etc/apache2/sites-enabled/app.conf:6:ProxyPass /api unix:/run/app.sock|http://localhost/\n"
            "/etc/apache2/sites-enabled/app.conf:7:ProxyPass /php unix:/run/php/www.sock|fcgi://localhost/\n"
            "/etc/apache2/sites-enabled/app.conf:8:</VirtualHost>\n")
    configuration = webconfig.parse(text)
    site, = configuration.sites
    assert site.passenger == {"app_root": "/srv/app/current", "startup_file": "dist/main.js"}
    assert passenger.root(site.passenger, site.docroot) == "/srv/app/current"
    assert [handler.target for handler in site.handlers] == ["unix:/run/php/www.sock|fcgi://localhost/"]
    assert [backend.target for backend in site.backends] == ["unix:/run/app.sock|http://localhost/"]
    assert [(log.path, log.owner) for log in webconfig.declared_logs(configuration) if "passenger" in log.path] == [
        ("/var/log/passenger.log", "PassengerLogFile of Apache: the output of its applications")]


def test_an_nginx_passenger_log_file_is_declared():
    text = "@@ nginx\n/etc/nginx/nginx.conf:1:http {\n/etc/nginx/nginx.conf:2:passenger_log_file /var/log/p.log;\n" \
           "/etc/nginx/nginx.conf:3:}\n"
    log, = webconfig.declared_logs(webconfig.parse(text))
    assert (log.path, log.kind) == ("/var/log/p.log", "errors")


@pytest.mark.parametrize("target, fastcgi", [("fcgi://127.0.0.1:9000/var/www/$1", True),
                                             ("unix:/run/php/www.sock|fcgi://localhost/", True),
                                             ("unix:/run/app.sock|http://localhost/", False),
                                             ("http://127.0.0.1:3000/", False)])
def test_fastcgi_target(target, fastcgi):
    assert webconfig.fastcgi_target(target) is fastcgi


# -- include lines followed ------------------------------------------------------------------------------------------

def lines(*raws):
    return confparse.config_lines(raws)[0]


SNIPPET = "/etc/nginx/snippets/fastcgi-php.conf"


def test_the_lines_of_an_nginx_include_count_in_the_block_that_includes_it(site_configuration):
    text = site_configuration.replace("        fastcgi_pass unix:/var/run/php/php8.3-fpm-acme.sock;\n", "")
    assert not webconfig.parse(text).find("acme.example")[0].handlers
    configuration = webconfig.parse(text, webconfig.Included(
        {SNIPPET: webconfig.IncludeRead((SNIPPET,))},
        {SNIPPET: lines(f"{SNIPPET}:2:fastcgi_pass unix:/var/run/php/php8.3-fpm-acme.sock;")},
        frozenset({"/etc/nginx/sites-enabled/*"})))
    site = configuration.find("acme.example")[0]
    handler, = site.handlers
    assert handler.source == f"{SNIPPET}:2" and handler.where == r"location ~ \.php$" and handler.pool.name == "acme"
    assert site.includes == [webconfig.Include("snippets/fastcgi-php.conf", "/etc/nginx/sites-enabled/acme:10",
                                               (SNIPPET,))]
    assert configuration.includes == []   # nginx.conf includes sites-enabled/*: read with the configuration itself


def test_a_server_block_reached_through_two_levels_of_include_is_a_site():
    """Plesk: conf.d/zz010_psa_nginx.conf includes plesk.conf.d/vhosts/*.conf, links to each domain's nginx.conf,
    which includes the domain's vhost_nginx.conf."""
    conf = "/var/www/vhosts/system/acme.example/conf"
    text = ("@@ nginx\n/etc/nginx/nginx.conf:1:http {\n/etc/nginx/nginx.conf:2:include /etc/nginx/conf.d/*.conf;\n"
            "/etc/nginx/nginx.conf:3:}\n/etc/nginx/conf.d/zz010_psa_nginx.conf:1:include "
            "/etc/nginx/plesk.conf.d/vhosts/*.conf;\n")
    configuration = webconfig.parse(text, webconfig.Included(
        {"/etc/nginx/plesk.conf.d/vhosts/*.conf": webconfig.IncludeRead((f"{conf}/nginx.conf",)),
         f"{conf}/vhost_nginx.conf": webconfig.IncludeRead((f"{conf}/vhost_nginx.conf",))},
        {f"{conf}/nginx.conf": lines(f"{conf}/nginx.conf:1:server {{", f"{conf}/nginx.conf:2:listen 203.0.113.5:443 ssl;",
                                     f"{conf}/nginx.conf:3:server_name acme.example;",
                                     f"{conf}/nginx.conf:4:include \"{conf}/vhost_nginx.conf\";",
                                     f"{conf}/nginx.conf:5:location ~ \\.php(/.*)?$ {{",
                                     f"{conf}/nginx.conf:6:fastcgi_pass \"unix:///var/www/vhosts/system/acme.example/"
                                     "php-fpm.sock\";", f"{conf}/nginx.conf:7:}}", f"{conf}/nginx.conf:8:}}"),
         f"{conf}/vhost_nginx.conf": lines(f"{conf}/vhost_nginx.conf:1:client_max_body_size 128m;",
                                           f"{conf}/vhost_nginx.conf:2:error_log /var/log/acme-extra.log;")},
        frozenset({"/etc/nginx/conf.d/*.conf"})))
    site, = configuration.sites
    assert site.source == f"{conf}/nginx.conf:1" and site.listen == ["203.0.113.5:443 ssl"]
    assert site.error_logs == ["/var/log/acme-extra.log"]
    assert site.handlers[0].target == "unix:///var/www/vhosts/system/acme.example/php-fpm.sock"
    assert configuration.includes == []
    assert [include.describe() for include in site.includes] == [
        f"include: {conf}/vhost_nginx.conf -> {conf}/vhost_nginx.conf"]


def test_a_loop_and_a_depth_beyond_the_bound_are_said():
    loop = "/etc/nginx/loop.conf"
    configuration = webconfig.parse(
        f"@@ nginx\n/etc/nginx/nginx.conf:1:include {loop};\n",
        webconfig.Included({loop: webconfig.IncludeRead((loop,))},
                           {loop: lines(f"{loop}:1:include {loop};", f"{loop}:2:worker_connections 10;")}))
    assert configuration.include_notes == [f"include loop: {loop}:1 leads back to {loop}, not read again there"]
    deep = {f"/etc/nginx/{n}.conf": webconfig.IncludeRead((f"/etc/nginx/{n}.conf",)) for n in range(6)}
    files = {f"/etc/nginx/{n}.conf": lines(f"/etc/nginx/{n}.conf:1:include /etc/nginx/{n + 1}.conf;")
             for n in range(6)}
    configuration = webconfig.parse("@@ nginx\n/etc/nginx/nginx.conf:1:include /etc/nginx/0.conf;\n",
                                    webconfig.Included(deep, files))
    assert configuration.include_notes == [
        f"/etc/nginx/3.conf:1: more than {webconfig.MAX_INCLUDE_DEPTH} levels of include, /etc/nginx/4.conf not "
        "read there"]


def test_an_include_not_followed_says_why():
    text = ("@@ nginx\n/etc/nginx/nginx.conf:1:http {\n/etc/nginx/nginx.conf:2:include /home/deploy/sites/*.conf;\n"
            "/etc/nginx/nginx.conf:3:include $prefix/x.conf;\n/etc/nginx/nginx.conf:4:include /etc/nginx/a.conf;\n"
            "/etc/nginx/nginx.conf:5:}\n")
    configuration = webconfig.parse(text, webconfig.Included(
        {"/home/deploy/sites/*.conf": webconfig.IncludeRead((), (
            "/home/deploy/sites/a.conf is outside the readable roots",))},
        unfollowed={"/etc/nginx/a.conf": "the include lines could not be expanded: exit 255"},
        notes=["the include lines could not be expanded: exit 255"]))
    assert [include.describe() for include in configuration.includes] == [
        "include, not read: /home/deploy/sites/*.conf (/home/deploy/sites/a.conf is outside the readable roots)",
        "include, not read: $prefix/x.conf (written with a variable)",
        "include, not read: /etc/nginx/a.conf (the include lines could not be expanded: exit 255)"]
    out = webconfig.describe_sites(configuration)
    assert ("include lines outside the sites, not read in full: sites or logs they declare are missing above:\n"
            "  /etc/nginx/nginx.conf:2: include, not read: /home/deploy/sites/*.conf (") in out
    assert "\nthe include lines could not be expanded: exit 255\n" in out
    assert webconfig.parse(text).includes == []   # without following, nothing is said about them


def test_an_apache_include_in_a_virtual_host_is_read_from_the_server_root():
    text = ("@@ apache\n/etc/httpd/conf/httpd.conf:1:ServerRoot \"/etc/httpd\"\n"
            "/etc/httpd/conf/httpd.conf:2:<VirtualHost *:443>\n/etc/httpd/conf/httpd.conf:3:ServerName shop.acme.example\n"
            "/etc/httpd/conf/httpd.conf:4:Include 'conf/ssl/*.conf'\n/etc/httpd/conf/httpd.conf:5:</VirtualHost>\n"
            "/etc/httpd/conf/httpd.conf:6:IncludeOptional conf.d/extra/*.conf\n")
    assert webconfig.apache_server_root(webconfig.first_lines(text)["apache"]) == "/etc/httpd"
    ssl = "/etc/httpd/conf/ssl/shop.conf"
    configuration = webconfig.parse(text, webconfig.Included(
        {"/etc/httpd/conf/ssl/*.conf": webconfig.IncludeRead((ssl,)),
         "/etc/httpd/conf.d/extra/*.conf": webconfig.IncludeRead((), ("no file matches /etc/httpd/conf.d/extra/*.conf",))},
        {ssl: lines(f"{ssl}:1:SSLEngine on", f"{ssl}:2:SSLCertificateFile /etc/pki/tls/certs/shop.crt",
                    f"{ssl}:3:ErrorLog logs/shop-ssl.log")}))
    site, = configuration.sites
    assert site.tls and site.certificates == ["/etc/pki/tls/certs/shop.crt"] and site.error_logs == ["logs/shop-ssl.log"]
    assert configuration.includes[0].note == "no file matches /etc/httpd/conf.d/extra/*.conf"


@pytest.mark.parametrize("server, written, root, expected", [
    ("nginx", "snippets/fastcgi-php.conf", "/etc/apache2", "/etc/nginx/snippets/fastcgi-php.conf"),
    ("nginx", '"/etc/nginx//a/../b.conf"', "/etc/apache2", "/etc/nginx/b.conf"),
    ("apache", "sites-enabled/*.conf", "/etc/apache2", "/etc/apache2/sites-enabled/*.conf"),
    ("apache", "conf.d/*.conf", "/etc/httpd", "/etc/httpd/conf.d/*.conf"),
    ("apache", "//etc/apache2/x", "/etc/apache2", "/etc/apache2/x"),
    ("apache", "${APACHE_ROOT}/x", "/etc/apache2", None), ("nginx", '""', "/etc/apache2", None),
])
def test_the_absolute_pattern_of_an_include_line(server, written, root, expected):
    assert webconfig.include_pattern(server, written, root)[0] == expected


@pytest.mark.parametrize("file, version, ini, scan", [
    ("/etc/php/8.3/fpm/pool.d/www.conf", "8.3", "/etc/php/8.3/fpm/php.ini", "/etc/php/8.3/fpm/conf.d/"),
    ("/opt/plesk/php/8.3/etc/php-fpm.d/acme.example.conf", "8.3", "/opt/plesk/php/8.3/etc/php.ini",
     "/opt/plesk/php/8.3/etc/php.d/"),
    ("/opt/cpanel/ea-php82/root/etc/php-fpm.d/acme.conf", "8.2", "/opt/cpanel/ea-php82/root/etc/php.ini",
     "/opt/cpanel/ea-php82/root/etc/php.d/"),
    ("/etc/php-fpm.d/www.conf", None, "/etc/php.ini", "/etc/php.d/"),
])
def test_the_php_build_of_a_file(file, version, ini, scan):
    assert webconfig.php_build(file) == webconfig.PhpBuild(version, ini, scan)


def test_a_plesk_pool_gives_its_version_and_ini_files():
    pool = "/opt/plesk/php/8.3/etc/php-fpm.d/acme.example.conf"
    configuration = webconfig.parse(
        "@@ nginx\n/etc/nginx/conf.d/acme.conf:1:server { listen 443 ssl; server_name acme.example; root /srv/acme; "
        "location ~ \\.php$ { fastcgi_pass \"unix:///var/www/vhosts/system/acme.example/php-fpm.sock\"; } }\n"
        "@@ php\n/opt/plesk/php/8.3/etc/php.ini:1:memory_limit = 128M\n/opt/plesk/php/8.3/etc/php.d/opcache.ini:1:"
        f"opcache.enable = 1\n{pool}:1:[acme.example]\n{pool}:2:listen = /var/www/vhosts/system/acme.example/"
        f"php-fpm.sock\n{pool}:3:php_admin_value[memory_limit] = 512M\n")
    site, = configuration.find("acme.example")
    handler = site.handlers[0]
    assert site.tls is False and handler.pool.name == "acme.example" and handler.pool.version == "8.3"
    layers = webconfig.php_layers(configuration, site, handler)
    assert layers[0].title == ("ini files: /opt/plesk/php/8.3/etc/php.ini, then 1 file(s) of "
                               "/opt/plesk/php/8.3/etc/php.d/ in name order")
    assert [setting.value for layer in layers for setting in layer.settings if setting.name == "memory_limit"] == [
        "128M", "512M"]


def test_ssl_on_and_sslengine_make_a_site_listen_with_tls():
    configuration = webconfig.parse("@@ nginx\n/etc/nginx/conf.d/a.conf:1:server { listen 8443; ssl on; "
                                    "server_name a.acme.example; }\n")
    assert configuration.sites[0].tls
    configuration = webconfig.parse("@@ apache\n/etc/apache2/sites-enabled/a.conf:1:<VirtualHost *:443>\n"
                                    "/etc/apache2/sites-enabled/a.conf:2:SSLEngine On\n"
                                    "/etc/apache2/sites-enabled/a.conf:3:</VirtualHost>\n")
    assert configuration.sites[0].tls
