"""permissions.py: the owner, group and mode of each component of a path, against the user that runs the code,
from the output of tools/deployed.STAT_PATHS, without a host."""
from servergate import permissions
from servergate.output import redact
from servergate.permissions import Subject, Target

ROOTS = "755|root|root|directory|/srv|\n755|root|root|directory|/|\n"
LOGS = "755|root|root|directory|/var/log|\n755|root|root|directory|/var|\n755|root|root|directory|/|\n"
RELEASE = ("755|deploy|deploy|directory|/srv/releases/42/public|\n755|deploy|deploy|directory|/srv/releases/42|\n"
           "750|deploy|www-data|directory|/srv/releases|\n" + ROOTS)
# /srv/site is a link to the release /srv/releases/42; /srv/releases lets only deploy and the group www-data in.
STAT = (
    "@@m path /srv/site/public|\n@@m chain /srv/site/public|\n755|deploy|deploy|directory|/srv/site/public|\n"
    "777|root|root|symbolic link|/srv/site|\n" + ROOTS + "@@m chain /srv/releases/42/public|\n" + RELEASE
    + "@@m path /srv/site/public/wp-content/uploads|\n@@m chain /srv/site/public/wp-content/uploads|\n"
    "755|deploy|deploy|directory|/srv/site/public/wp-content/uploads|\n"
    "755|deploy|deploy|directory|/srv/site/public/wp-content|\n755|deploy|deploy|directory|/srv/site/public|\n"
    "777|root|root|symbolic link|/srv/site|\n" + ROOTS
    + "@@m chain /srv/releases/42/public/wp-content/uploads|\n"
    "775|deploy|www-data|directory|/srv/releases/42/public/wp-content/uploads|\n"
    "755|deploy|deploy|directory|/srv/releases/42/public/wp-content|\n" + RELEASE
    + "@@m path /srv/site/storage/logs|\n@@m chain /srv/site|\n777|root|root|symbolic link|/srv/site|\n" + ROOTS
    + "@@m chain /srv/releases/42|\n" + RELEASE.split("\n", 1)[1]
    + "@@m path /var/log/php/acme.error.log|\n@@m chain /var/log/php|\n755|root|root|directory|/var/log/php|\n" + LOGS
    + "@@m chain /var/log/php|\n755|root|root|directory|/var/log/php|\n" + LOGS
    + "@@m path /var/log/acme/app.log|\n@@m chain /var/log/acme/app.log|\n"
    "640|acme|adm|regular file|/var/log/acme/app.log|\n775|root|adm|directory|/var/log/acme|\n" + LOGS
    + "@@m chain /var/log/acme/app.log|\n640|acme|adm|regular file|/var/log/acme/app.log|\n"
    "775|root|adm|directory|/var/log/acme|\n" + LOGS
    + "@@m path /var/log/missing/x.log|\n@@m chain /var/log|\n" + LOGS + "@@m chain /var/log|\n" + LOGS
    + "@@m path /home/acme/app|\n@@m hidden /home/acme|\n@@m chain /home/acme|\n700|acme|acme|directory|/home/acme|\n"
    "755|root|root|directory|/home|\n755|root|root|directory|/|\n@@m chain /home/acme|\n"
    "700|acme|acme|directory|/home/acme|\n755|root|root|directory|/home|\n755|root|root|directory|/|\n"
    "@@m path /srv/unknown|\n@@m chain /srv/unknown|\n?|||unknown|/srv/unknown|\n" + ROOTS
    + "@@m chain /srv/unknown|\n?|||unknown|/srv/unknown|\n" + ROOTS
    + "@@m user acme|acme www-data|\n@@m user other|other|\n@@m user ghost||\n")

DOCROOT = Target("/srv/site/public", "read", "docroot", optional=False)


def describe(*subjects: Subject) -> list[str]:
    chains, groups = permissions.parse_stat(STAT, "@@m")
    return permissions.describe(list(subjects), chains, groups)


def test_each_target_says_which_component_allows_or_denies():
    acme = Subject("acme.example (pool acme)", "acme", None, [
        DOCROOT, Target("/srv/site/public/wp-content/uploads", "write", "WordPress uploads"),
        Target("/srv/site/storage/logs", "write", "Laravel logs"),
        Target("/var/log/php/acme.error.log", "write", "PHP error_log of pool acme", optional=False),
        Target("/var/log/acme/app.log", "write", "PM2 log", optional=False),
        Target("/var/log/missing/x.log", "write", "PM2 log", optional=False)])
    assert describe(acme) == [
        "acme.example (pool acme): runs as acme (groups acme www-data)",
        "  read  /srv/site/public -> /srv/releases/42/public (docroot): allowed",
        "  write /srv/site/public/wp-content/uploads -> /srv/releases/42/public/wp-content/uploads "
        "(WordPress uploads): allowed",
        "  write /var/log/php/acme.error.log (PHP error_log of pool acme): absent; cannot be created in /var/log/php: "
        "create DENIED at /var/log/php (755 root:root): acme is neither owner nor in group root, which has r-x",
        "  write /var/log/acme/app.log (PM2 log): allowed",
        "  write /var/log/missing/x.log (PM2 log): absent, and so is /var/log/missing: writing it fails until that "
        "directory exists",
        "",
    ]


def test_a_directory_on_the_way_denies_its_search():
    other = Subject("worker", "other", "other", [DOCROOT, Target("/var/log/acme/app.log", "write", "log", False)])
    assert describe(other) == [
        "worker: runs as other (groups other)",
        "  read  /srv/site/public -> /srv/releases/42/public (docroot): search DENIED at /srv/releases "
        "(750 deploy:www-data): other is neither owner nor in group www-data, which has ---",
        "  write /var/log/acme/app.log (log): write DENIED at /var/log/acme/app.log (640 acme:adm): other is neither "
        "owner nor in group adm, which has ---",
        "",
    ]


def test_the_owner_bits_apply_to_the_owner_even_when_the_group_grants_more():
    entry = permissions.Entry("/srv/x", 0o470, "acme", "www-data", "regular file")
    assert permissions.denial(entry, "acme", ["www-data"], 2, "write") == (
        "write DENIED at /srv/x (470 acme:www-data): acme is owner, which has r--")
    assert permissions.denial(entry, "deploy", ["www-data"], 2, "write") is None


def test_root_unknown_users_hidden_paths_and_unreadable_components():
    assert describe(Subject("cron", "root", None, [DOCROOT])) == [
        "cron: runs as root", "  read  /srv/site/public -> /srv/releases/42/public (docroot): allowed: root", ""]
    assert describe(Subject("ghost app", "ghost", None, [DOCROOT])) == [
        "ghost app: runs as ghost", "  ghost is not a user of this host (`id` does not know it): not compared", ""]
    assert describe(Subject("pool legacy", "", None, [], "its user is not set: not compared")) == [
        "pool legacy: its user is not set: not compared", ""]
    hidden = Subject("app", "acme", None, [Target("/home/acme/app", "read", "application root", optional=False),
                                           Target("/home/acme/app/storage", "write", "storage")])
    assert describe(hidden)[1:] == [
        "  read  /home/acme/app (application root): not checked: the login user cannot look inside /home/acme", ""]
    unknown = Subject("api", "acme", None, [Target("/srv/unknown", "read", "application root", optional=False)])
    assert describe(unknown)[1] == ("  read  /srv/unknown (application root): /srv/unknown cannot be checked: the login "
                                    "user cannot stat it")
    assert describe(Subject("site", "acme", None, [Target("/srv/site/storage/logs", "write", "logs")]))[1] == (
        "  none of the paths it needs exists")


def test_a_masked_line_is_left_out_with_what_follows_its_marker():
    text = redact("@@m path /srv/my password dir|\n@@m chain /srv/my password dir|\n"
                  "755|root|root|directory|/srv/my password dir|\n@@m user acme|acme|\n")
    chains, groups = permissions.parse_stat(text, "@@m")
    assert chains == {} and groups == {"acme": ["acme"]}


def test_a_masked_component_leaves_its_path_unchecked_rather_than_allowed():
    """/srv/secret 2 would deny the search; its line, masked, must not be skipped as if the path were open."""
    text = redact("@@m path /srv/x/public|\n@@m chain /srv/x/public|\n755|acme|acme|directory|/srv/x/public|\n"
                  "777|root|root|symbolic link|/srv/x|\n" + ROOTS + "@@m chain /srv/secret 2/public|\n"
                  "755|acme|acme|directory|/srv/secret 2/public|\n700|root|root|directory|/srv/secret 2|\n" + ROOTS
                  + "@@m user acme|acme|\n")
    chains, groups = permissions.parse_stat(text, "@@m")
    assert chains["/srv/x/public"].masked
    assert permissions.describe([Subject("site", "acme", None, [Target("/srv/x/public", "read", "docroot", False)])],
                                chains, groups)[1].endswith("not checked: redaction masked a component of its path "
                                                            "(a name holding password, secret, token... before a "
                                                            "space)")
    component = redact("@@m path /srv/y|\n@@m chain /srv/y|\n755|acme|acme|directory|/srv/y|\n" + ROOTS
                       + "@@m chain /srv/token 3/y|\n755|acme|acme|directory|/srv/token 3/y|\n")
    assert permissions.parse_stat(component, "@@m")[0]["/srv/y"].masked


def test_php_needs_its_docroot_and_the_directories_its_frameworks_write():
    targets = permissions.php_targets("/srv/site/public/", "/srv/site")
    assert targets[0] == Target("/srv/site/public", "read", "docroot", optional=False)
    paths = [target.path for target in targets[1:]]
    assert "/srv/site/public/wp-content/uploads" in paths and "/srv/site/storage/framework/sessions" in paths
    assert "/srv/site/bootstrap/cache" in paths and "/srv/site/var/cache" in paths
    assert all(target.need == "write" and target.optional for target in targets[1:])


def test_a_user_name_is_a_name():
    assert permissions.usable_user("www-data") and permissions.usable_user("acme_1") and permissions.usable_user("x$")
    for name in (None, "", "$pool", "-x", "a b", "../x", "a" * 40, "${APACHE_RUN_USER}"):
        assert not permissions.usable_user(name), name
