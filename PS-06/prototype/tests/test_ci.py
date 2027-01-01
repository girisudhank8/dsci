import shutil
from pathlib import Path

import pytest

from lab import ci

SHOP = Path(ci.__file__).parent / "shop"


@pytest.fixture
def version(tmp_path):
    def make(name, groups):
        folder = tmp_path / name / "shop"
        shutil.copytree(SHOP, folder)
        shutil.copytree(SHOP.parent / "clients", tmp_path / name / "clients")
        text = (folder / "nginx.conf").read_text(encoding="utf-8")
        (folder / "nginx.conf").write_text(ci.re.sub(r"ssl_ecdh_curve [^;]+", f"ssl_ecdh_curve {groups}", text), encoding="utf-8")
        return folder
    return make


@pytest.fixture
def server(monkeypatch):
    """OpenSSL in place of nginx, with the same group list, because nginx is not on every computer."""
    from lab.tls_server import LabServer, find_openssl
    if not find_openssl():
        pytest.skip("needs OpenSSL 3.5 or later")

    def start(folder):
        groups = ci.re.search(r"ssl_ecdh_curve ([^;]+)", (folder / "nginx.conf").read_text(encoding="utf-8"))[1]
        if "no-such" in groups:
            raise ci.Refused("nginx does not accept this file: unknown group")
        return LabServer([folder / "certs" / f"shop.{x}" for x in ("pem", "key")], groups.replace("prime256v1", "P-256"), ("TLSv1.3",), 18481).start()
    monkeypatch.setattr(ci, "start_nginx", start)


@pytest.mark.parametrize("old,new,code,words", [
    ("X25519:prime256v1", "X25519MLKEM768:X25519:prime256v1", 0, "Post-quantum connections: 0 before, 3 now"),
    ("X25519MLKEM768:X25519", "X25519MLKEM768", 1, "java-26 can no longer connect to shop"),
    ("X25519MLKEM768:X25519", "X25519", 1, "blocked-upgrade"),
    ("X25519MLKEM768:X25519", "no-such:X25519", 1, "does not accept this file")])
def test_a_change_is_judged_by_what_clients_get(version, server, capsys, tmp_path, monkeypatch, old, new, code, words):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    assert ci.main([str(version("old", old)), str(version("new", new))]) == code
    assert words in capsys.readouterr().out and words in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_github_shows_the_reason_on_the_run_page(version, server, capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    ci.main([str(version("old", "X25519MLKEM768:X25519")), str(version("new", "X25519MLKEM768"))])
    lines = [x for x in capsys.readouterr().out.splitlines() if x.startswith("::")]
    assert "::error title=Client cut off::java-26 can no longer connect to shop (127.0.0.1:18481)" in lines
    assert lines[-1].startswith("::notice title=Result::Post-quantum connections: ")


def test_the_first_version_has_nothing_to_compare_with(version, server, capsys, tmp_path):
    assert ci.main([str(tmp_path / "missing"), str(version("new", "X25519"))]) == 0
    assert "first version" in capsys.readouterr().out


def test_nothing_is_written_into_the_deployment(version, server):
    new = version("new", "X25519")
    ci.main([str(version("old", "X25519")), str(new)])
    assert sorted(p.name for p in new.iterdir()) == ["app", "estate.toml", "nginx.conf"]
