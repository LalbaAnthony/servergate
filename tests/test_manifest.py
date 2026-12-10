"""manifest.py: the files of a deployed directory against a directory of the repository, without a host."""
import hashlib
from pathlib import Path

from servergate import manifest
from servergate.output import redact

ROOT = "/srv/releases/42"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def host_lines(files: dict[str, bytes]) -> str:
    """What tools/deployed.MANIFEST prints for these files of ROOT: one stat, then one sha256sum, sealed."""
    sizes = "".join(f"size {len(data)} {ROOT}/{path}|\n" for path, data in files.items())
    return sizes + "".join(f"{sha(data)}  {ROOT}/{path}|\n" for path, data in files.items())


def write(directory: Path, files: dict[str, bytes]) -> None:
    for path, data in files.items():
        (directory / path).parent.mkdir(parents=True, exist_ok=True)
        (directory / path).write_bytes(data)


def test_the_host_manifest_keeps_whole_lines_of_regular_files():
    text = (host_lines({"index.php": b"<?php\n", "src/App.php": b"class App {}\n", "config/.env.local": b"X=1\n"})
            + f"size 9 {ROOT}/unreadable.php|\n@@m link {ROOT}/storage|\n@@m deep {ROOT}/a/b|\n@@m stopped time|\n"
            + redact(f"size 4 {ROOT}/password notes.txt|\n") + "size 5 /elsewhere/x.php|\n")
    side = manifest.parse_host(text, "@@m", ROOT)
    assert side.files == {"index.php": (6, sha(b"<?php\n")), "src/App.php": (13, sha(b"class App {}\n"))}
    assert side.unreadable == ["unreadable.php"] and side.links == ["storage"] and side.deep == ["a/b"]
    assert side.stopped == "time" and side.masked == 1


def test_the_local_manifest_leaves_out_what_the_host_walk_leaves_out(tmp_path):
    write(tmp_path, {"index.php": b"<?php\n", "src/App.php": b"x", ".env": b"SECRET=1\n", "auth.json": b"{}",
                     "vendor/autoload.php": b"x", "web/app/uploads/a.jpg": b"x", "node_modules/a/index.js": b"x",
                     "storage/logs/laravel.log": b"x", "storage/app/file.txt": b"x", "src/cache/x.php": b"x",
                     ".git/HEAD": b"x", "public/build/app.js": b"x"})
    side = manifest.local_side(tmp_path)
    assert sorted(side.files) == ["index.php", "src/App.php", "storage/app/file.txt"]
    assert side.files["index.php"] == (6, sha(b"<?php\n"))
    limited = manifest.local_side(tmp_path, limit=2)
    assert limited.stopped == "files" and len(limited.files) == 2


def test_a_local_file_whose_host_line_redaction_masks_is_counted_not_listed(tmp_path):
    write(tmp_path, {"password reset.php": b"x", "tokens/a.php": b"x", "index.php": b"x"})
    side = manifest.local_side(tmp_path)
    assert sorted(side.files) == ["index.php", "tokens/a.php"] and side.masked == 1


def test_the_local_walk_stops_at_the_depth_of_the_host_walk(tmp_path):
    deep = tmp_path.joinpath(*[f"d{level}" for level in range(1, manifest.DEPTH + 2)])
    deep.mkdir(parents=True)
    (deep / "x.txt").write_bytes(b"x")
    (deep.parent / "y.txt").write_bytes(b"y")
    side = manifest.local_side(tmp_path)
    assert side.deep == ["/".join(f"d{level}" for level in range(1, manifest.DEPTH + 1))]
    assert not side.files


def test_the_comparison_lists_hotfixes_injected_files_and_files_never_deployed(tmp_path):
    local = {"index.php": b"<?php\r\necho 1;\r\n", "src/App.php": b"class App {}\n", "src/New.php": b"new\n",
             "README.md": b"same\n"}
    write(tmp_path, local)
    host = manifest.parse_host(host_lines({"index.php": b"<?php\necho 1;\n", "src/App.php": b"class App { }\n",
                                           "src/shell.php": b"<?php eval($_POST[1]);\n", "README.md": b"same\n"})
                               + f"@@m link {ROOT}/storage|\n", "@@m", ROOT)
    lines = manifest.compare(host, manifest.local_side(tmp_path), tmp_path)
    assert lines == [
        "host: 4 files; repository: 4 files; the same content: 2",
        "different on the host (a hotfix, or a deployment from another commit): 1",
        "  src/App.php  host 14 B, repository 13 B",
        "only on the host (injected, generated, or deleted from the repository): 1",
        "  src/shell.php",
        "only in the repository (not deployed, or built elsewhere): 1",
        "  src/New.php",
        "the same but for CRLF line ends in the checkout (core.autocrlf): 1",
        "symbolic links on the host, not followed: storage",
    ]


def test_a_long_list_is_counted_by_directory(tmp_path):
    host = manifest.parse_host(host_lines({f"injected/{n}.php": b"x" for n in range(manifest.SHOWN + 3)}), "@@m", ROOT)
    lines = manifest.compare(host, manifest.Side(), tmp_path)
    assert lines[1:5] == ["different on the host (a hotfix, or a deployment from another commit): 0, none",
                          f"only on the host (injected, generated, or deleted from the repository): {manifest.SHOWN + 3}",
                          "  injected/0.php", "  injected/1.php"]
    assert lines[3 + manifest.SHOWN] == "  and 3 more, by directory: injected/ 3"
