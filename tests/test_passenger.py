"""passenger.py: whether Passenger settings run an application, and from which root."""
import pytest

from servergate import passenger


@pytest.mark.parametrize("settings, runs", [
    ({}, False), ({"app_type": "node"}, True), ({"enabled": "on"}, True), ({"enabled": "Off", "app_root": "/srv/a"}, False),
])
def test_settings_run_an_application_unless_passenger_is_off(settings, runs):
    assert passenger.enabled(settings) is runs


@pytest.mark.parametrize("settings, docroot, root", [
    ({"app_root": "/srv/app/current/"}, "/srv/app/public", "/srv/app/current"),
    ({"app_root": "relative/app"}, "/srv/app/public", None),
    ({"app_root": "/home/$user/app"}, "/srv/app/public", None),
    ({"app_type": "node"}, "/var/www/vhosts/acme.example/httpdocs/", "/var/www/vhosts/acme.example"),
    ({"app_type": "node"}, "$document_root", None),
    ({"app_type": "node"}, None, None),
])
def test_the_app_root_else_the_parent_of_the_docroot(settings, docroot, root):
    assert passenger.root(settings, docroot) == root


def test_every_key_has_its_apache_directive():
    assert passenger.APACHE_PASSENGER["passengerapproot"] == "app_root"
    assert sorted(passenger.APACHE_PASSENGER.values()) == sorted(passenger.PASSENGER_KEYS)
