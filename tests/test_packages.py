"""packages.py: Composer's files and the Node.js lockfiles, as tools/deployed.DEPENDENCY_LINES prints them (sealed
`grep -n` lines), without a host."""
import json

from conftest import SERVER_CLOCK

from servergate import packages
from servergate.output import REDACTED, redact

NOW = int(SERVER_CLOCK.split()[0])
WRITTEN = NOW - 86400   # 2026-12-04 09:00 UTC

LOCK = redact("""4:    "packages": [|
6:            "name": "laravel/framework",|
7:            "version": "v11.9.2",|
60:            "name": "laravel/passport",|
61:            "version": "v12.2.0",|
120:    "packages-dev": [|
122:            "name": "fakerphp/faker",|
123:            "version": "v1.23.1",|
""")
INSTALLED = """2:    "packages": [|
4:            "name": "laravel/framework",|
5:            "version": "v11.9.3",|
200:            "name": "fakerphp/faker",|
201:            "version": "v1.23.1",|
300:            "name": "monolog/monolog",|
301:            "version": "3.0.0",|
900:    "dev": true,|
901:    "dev-package-names": [|
902:        "fakerphp/faker"|
"""


def test_composer_files_are_read_from_their_name_and_version_lines():
    lock = packages.parse_composer(LOCK)
    assert lock.sections == {"packages": {"laravel/framework": "v11.9.2", "laravel/passport": "v12.2.0"},
                             "packages-dev": {"fakerphp/faker": "v1.23.1"}}
    assert '"laravel/passport",[REDACTED]' in LOCK   # the mask stays on its line: the version after it is whole
    installed = packages.parse_composer(INSTALLED)
    assert installed.dev is True and installed.dev_names == ["fakerphp/faker"]
    assert installed.all() == {"laravel/framework": "v11.9.3", "fakerphp/faker": "v1.23.1", "monolog/monolog": "3.0.0"}
    composer1 = packages.parse_composer('3:        "name": "laravel/framework",|\n4:        "version": "v8.0.0",|\n')
    assert composer1.sections == {"packages": {"laravel/framework": "v8.0.0"}} and composer1.dev is None


def test_composer_says_what_differs_from_the_lock_and_which_development_packages_are_deployed():
    lines = packages.describe_composer((packages.parse_composer(LOCK), WRITTEN),
                                       (packages.parse_composer(INSTALLED), WRITTEN))
    assert lines == [
        "  composer.lock, written 2026-12-04 09:00 UTC: 2 packages, 1 for development",
        "  vendor/composer/installed.json, written 2026-12-04 09:00 UTC: 3 installed; development packages deployed "
        "(1, composer install without --no-dev): fakerphp/faker v1.23.1",
        "  installed differs from composer.lock: laravel/framework installed v11.9.3, locked v11.9.2",
        "  in composer.lock, not installed: laravel/passport",
        "  installed, not in composer.lock: monolog/monolog",
        "  installed: fakerphp/faker v1.23.1, laravel/framework v11.9.3, monolog/monolog 3.0.0",
    ]


def test_composer_without_development_packages_or_without_vendor():
    no_dev = packages.parse_composer('2:    "packages": [|\n4:            "name": "laravel/framework",|\n'
                                     '5:            "version": "v11.9.2",|\n6:            "name": "laravel/passport",|\n'
                                     '7:            "version": "v12.2.0",|\n9:    "dev": false,|\n')
    lines = packages.describe_composer((packages.parse_composer(LOCK), None), (no_dev, None))
    assert lines[1] == ("  vendor/composer/installed.json: 2 installed, without the development packages "
                        "(composer install --no-dev)")
    assert lines[2] == "  installed as composer.lock pins it"
    assert packages.describe_composer(None, None) == [
        "  composer.lock: absent",
        "  vendor/composer/installed.json: absent: the dependencies are not installed here, or vendor is elsewhere"]
    composer1 = packages.parse_composer('3:        "name": "fakerphp/faker",|\n4:        "version": "v1.23.1",|\n')
    assert packages.describe_composer((packages.parse_composer(LOCK), None), (composer1, None))[1] == (
        "  vendor/composer/installed.json: 1 installed; Composer 1 does not record which are for development; "
        "packages-dev of composer.lock installed: fakerphp/faker")


NPM_LOCK = redact("""3:  "lockfileVersion": 3,|
5:    "": {|
6-      "name": "acme-web",|
7-      "version": "1.0.0",|
--|
20:    "node_modules/express": {|
21-      "version": "4.18.2",|
22-      "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",|
--|
40:    "node_modules/jsonwebtoken": {|
41-      "version": "9.0.2",|
42-      "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz",|
--|
60:    "node_modules/@babel/core": {|
61-      "version": "7.24.0",|
62-      "dev": true,|
--|
70:    "node_modules/jest": {|
71-      "version": "29.7.0",|
72-      "dev": true,|
""")


def test_an_npm_lockfile_gives_the_version_of_each_top_level_package():
    lock = packages.parse_npm(NPM_LOCK)
    assert '"node_modules/jsonwebtoken": [REDACTED]' in NPM_LOCK   # masked where the brace was, the name is whole
    assert lock.version == "3"
    assert lock.versions == {"express": "4.18.2", "jsonwebtoken": "9.0.2", "@babel/core": "7.24.0", "jest": "29.7.0"}
    old = packages.parse_npm('3:  "lockfileVersion": 1,|\n6:    "express": {|\n7-      "version": "4.17.1",|\n'
                             '30:    "a/node_modules/b": {|\n31-      "version": "1.0.0",|\n')
    assert old.version == "1" and old.versions == {"express": "4.17.1"}


def test_yarn_lockfiles_of_yarn_1_and_berry():
    classic = packages.parse_yarn("5:express@^4.17.1, express@^4.18.0:|\n6-  version \"4.18.2\"|\n--|\n"
                                  "10:\"@babel/core@^7.0.0\":|\n11-  version \"7.24.0\"|\n--|\n"
                                  "20:jsonwebtoken@^9.0.0:|\n21-  version \"9.0.2\"|\n")
    assert classic.find("express", "^4.18.0") == "4.18.2" and classic.find("@babel/core", "^7.0.0") == "7.24.0"
    assert classic.find("jsonwebtoken", "^9.0.0") == "9.0.2" and classic.find("lodash", "^4") is None
    berry = packages.parse_yarn('3:__metadata:|\n4-  version: 6|\n--|\n'
                                '8:"express@npm:^4.17.1, express@npm:^4.18.2":|\n9-  version: 4.18.2|\n')
    assert berry.ranges == {("express", "^4.17.1"): "4.18.2", ("express", "^4.18.2"): "4.18.2"}


PNPM_9 = redact("""lockfileVersion: '9.0'|
|
settings:|
  autoInstallPeers: true|
|
importers:|
|
  .:|
    dependencies:|
      express:|
        specifier: ^4.18.2|
        version: 4.18.2|
      jsonwebtoken:|
        specifier: ^9.0.0|
        version: 9.0.2(supports-color@5.5.0)|
    devDependencies:|
      typescript:|
        specifier: ^5.4.0|
        version: 5.4.5|
|
  packages/lib:|
    dependencies:|
      lodash:|
        specifier: ^4.17.21|
        version: 4.17.21|
""")


def test_pnpm_lockfiles_give_the_dependencies_of_the_root_project():
    assert "      jsonwebtoken:[REDACTED]" in PNPM_9
    lock = packages.parse_pnpm(PNPM_9)
    assert (lock.version, lock.others) == ("9.0", 1)
    assert lock.versions == {"express": "4.18.2", "jsonwebtoken": "9.0.2", "typescript": "5.4.5"}
    v6 = packages.parse_pnpm("lockfileVersion: '6.0'|\n|\ndependencies:|\n  express:|\n    specifier: ^4.18.2|\n"
                             "    version: 4.18.2|\n|\ndevDependencies:|\n  typescript:|\n    specifier: ^5.4.0|\n"
                             "    version: 5.4.5|\n")
    assert v6.versions == {"express": "4.18.2", "typescript": "5.4.5"}
    v5 = packages.parse_pnpm(redact("lockfileVersion: 5.4|\n|\nspecifiers:|\n  express: ^4.18.2|\n|\ndependencies:|\n"
                                    "  express: 4.18.2_supports-color@5.5.0|\n  jsonwebtoken: 9.0.2|\n"
                                    "  token-types: 5.0.1|\n"))
    # pnpm 5 writes a version after its name: a masked one shows as masked, the lines after it are whole
    assert v5.versions == {"express": "4.18.2", "jsonwebtoken": REDACTED, "token-types": "5.0.1"}


PACKAGE_JSON = json.dumps({"name": "acme-web", "dependencies": {"express": "^4.18.2", "jsonwebtoken": "^9.0.0"},
                           "devDependencies": {"jest": "^29.0.0"}})


def test_each_direct_dependency_with_its_pinned_and_installed_versions():
    installed = packages.parse_npm(NPM_LOCK.replace('21-      "version": "4.18.2"', '21-      "version": "4.18.3"'))
    lines = packages.describe_lockfiles(PACKAGE_JSON, {"package-lock.json": (packages.parse_npm(NPM_LOCK), WRITTEN),
                                                       "node_modules/.package-lock.json": (installed, WRITTEN)})
    assert lines == [
        "  package-lock.json (lockfile, lockfileVersion 3, written 2026-12-04 09:00 UTC)",
        "  node_modules/.package-lock.json (what npm installed, lockfileVersion 3, written 2026-12-04 09:00 UTC)",
        "  package.json: 2 dependencies, 1 devDependencies",
        "  express ^4.18.2: package-lock.json 4.18.2, installed 4.18.3 (installed differs from the lockfile)",
        "  jsonwebtoken ^9.0.0: package-lock.json 9.0.2, installed 9.0.2",
        "  development dependencies installed (1, deployed without --omit=dev): jest 29.7.0",
    ]


def test_no_lockfile_several_lockfiles_and_an_unreadable_package_json():
    none = packages.describe_lockfiles(PACKAGE_JSON, {})
    assert none[0] == "  no lockfile: each install resolves the ranges of package.json again"
    assert "  express ^4.18.2: no lockfile" in none
    several = packages.describe_lockfiles(PACKAGE_JSON, {
        "package-lock.json": (packages.parse_npm(NPM_LOCK), None), "pnpm-lock.yaml": (packages.parse_pnpm(PNPM_9), None)})
    assert "  2 lockfiles: the package manager that deploys uses one, the others are stale" in several
    assert "  pnpm-lock.yaml: 1 workspace packages besides the root, not shown" in several
    assert "  express ^4.18.2: package-lock.json 4.18.2, pnpm-lock.yaml 4.18.2" in several
    assert packages.describe_lockfiles("{not json", {})[-1] == (
        "  package.json not read: the direct dependencies are not known")
