"""tools/php.py: php_cli and php_ini."""
from servergate.tools.php import PHP_INI


def test_php_cli_filters_locally(tools, host):
    host.scripts["php -i"] = (0, "memory_limit => -1 => -1\nupload_max_filesize => 2M => 2M\n")
    assert tools.php_cli("acme-prod", "info", grep="MEMORY") == "memory_limit => -1 => -1"
    assert host.calls == ["php -i"]


def test_php_ini_reads_the_files_of_the_requested_sapi(tools, host):
    tools.php_ini("acme-prod", "fpm")
    assert "/etc/php/*/fpm/php.ini" in host.calls[-1] and "/etc/php/*/fpm/pool.d/*.conf" in host.calls[-1]
    assert "/cli/" not in host.calls[-1]
    tools.php_ini("acme-prod", "apache")
    assert "/etc/php/*/apache2/php.ini" in host.calls[-1] and "/fpm/" not in host.calls[-1]


def test_php_ini_grep_keeps_file_and_line(tools, host):
    host.scripts[PHP_INI["fpm"].template] =(0, "/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M\n"
                               "/etc/php/8.3/fpm/pool.d/www.conf:28:user = www-data\n"
                               "/etc/php/8.3/fpm/pool.d/www.conf:400:php_admin_value[memory_limit] = 512M\n")
    assert tools.php_ini("acme-prod", "fpm", grep="memory_limit").splitlines() == [
        "/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M",
        "/etc/php/8.3/fpm/pool.d/www.conf:400:php_admin_value[memory_limit] = 512M"]
