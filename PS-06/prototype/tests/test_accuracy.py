import csv

import pytest

from lab import accuracy as a


def scan(*seen, libraries=()):
    """seen: (name, family, params, view, evidence, file, line)"""
    return {"assets": [{"name": n, "family": f, "params": p, "scheme": None, "occurrences": [{"view": v, "evidence": e, "file": file, "line": line}]} for n, f, p, v, e, file, line in seen],
            "images": [{"file": "p.tar", "libraries": [{"name": "OpenSSL", "version": "3.0.17"}]}] if "image" in libraries else [],
            "programs": [{"file": "app/tool", "libraries": [{"name": "OpenSSL", "version": "1.1"}]}] if "program" in libraries else []}


MD5 = ("MD5 hash", "MD5", None, "code", "called", "app/a.py", 3)


def truth(tmp_path, *rows):
    (tmp_path / "app").mkdir(exist_ok=True)
    (tmp_path / "app" / "a.py").write_text("import hashlib\n\nhashlib.md5(b'')\n" + "x = 1\n" * 20)
    for name in ("app/A.java", "app/a.go", "nginx.conf", "k.yaml", "p.tar", "app/tool", "a.pem", "a.p12"):
        (tmp_path / name).write_text("x\n" * 20)
    with open(tmp_path / "truth.csv", "w", newline="") as f:
        csv.writer(f).writerows([["type", "place", "line", "what", "note"], *[[*r, ""][:5] if len(r) == 4 else r for r in rows]])
    return tmp_path


@pytest.mark.parametrize("what,name,family,params,same", [
    ("MD5", "MD5 hash", "MD5", None, True), ("md-5", "MD5 hash", "MD5", None, True), ("RSA", "RSA-2048 key", "RSA", "2048", True), ("RSA-2048", "RSA-2048 key", "RSA", "2048", True),
    ("RSA-3072", "RSA-2048 key", "RSA", "2048", False), ("RSA-2048", "RSA key", "RSA", None, False), ("X25519", "ECDH-X25519 key-exchange", "ECDH", "X25519", True),
    ("X25519", "X25519MLKEM768 key-exchange", "X25519MLKEM768", None, False), ("P-256", "ECDSA-P-256 signature", "ECDSA", "P-256", True), ("SHA-256", "SHA-256 hash", "SHA-256", None, True),
    ("SHA-2", "SHA-256 hash", "SHA-256", None, False), ("AES", "AES GCM cipher", "AES", None, True), ("ECDH", "ECDH-P-256 key-exchange", "ECDH", "P-256", True)])
def test_when_a_planted_word_means_a_finding(what, name, family, params, same):
    assert a.same(what, {"name": name, "family": family, "params": params, "scheme": None}) is same


def test_right_missed_and_wrong_per_source_type(tmp_path):
    rows = a.read_truth(truth(tmp_path, ("python", "app/a.py", "3", "MD5"), ("python", "app/a.py", "9", "RSA"), ("go", "app/a.go", "4", "MD5")))
    result = a.score(rows, scan(MD5, ("SHA-1 hash", "SHA-1", None, "code", "called", "app/a.py", 5)), tmp_path)
    python = result["python"]
    assert (python.found, python.planted, python.right, python.reported) == (1, 2, 1, 2)
    assert python.missed == ["app/a.py:9 RSA"] and python.wrong == ["app/a.py:5 SHA-1 hash"]
    assert (result["go"].found, result["go"].planted, result["go"].reported) == (0, 1, 0)


def test_the_right_place_with_the_wrong_name_is_both_missed_and_wrong(tmp_path):
    rows = a.read_truth(truth(tmp_path, ("python", "app/a.py", "3", "SHA-1")))
    r = a.score(rows, scan(MD5), tmp_path)["python"]
    assert len(r.missed) == len(r.wrong) == 1


def test_a_place_marked_either_counts_for_nobody(tmp_path):
    rows = a.read_truth(truth(tmp_path, ("python", "app/a.py", "3", "? MD5")))
    r = a.score(rows, scan(MD5), tmp_path)["python"]
    assert (r.planted, r.reported, r.wrong, r.missed) == (0, 0, [], [])


def test_an_import_line_is_no_mistake(tmp_path):
    rows = a.read_truth(truth(tmp_path, ("python", "app/a.py", "3", "MD5")))
    r = a.score(rows, scan(MD5, ("MD5 hash", "MD5", None, "code", "linked", "app/a.py", 1)), tmp_path)["python"]
    assert r.reported == 1 and r.wrong == []


def test_every_source_type_has_its_own_row(tmp_path):
    rows = a.read_truth(truth(
        tmp_path, ("java", "app/A.java", "2", "AES"), ("configuration", "nginx.conf", "2", "X25519"), ("infrastructure", "k.yaml", "2", "RSA"), ("image", "p.tar", "", "library OpenSSL 3.0.17"),
        ("binary", "app/tool", "", "library OpenSSL"), ("binary", "app/tool", "", "MD5"), ("certificate", "a.pem", "", "RSA-2048"), ("keystore", "a.p12", "", "RSA"), ("endpoint", "127.0.0.1:1", "", "X25519")))
    x25519 = ("ECDH-X25519 key-exchange", "ECDH", "X25519")
    rsa = ("RSA-2048 key", "RSA", "2048")
    found = scan(("AES GCM cipher", "AES", None, "code", "called", "app/A.java", 2), (*x25519, "config", "configured", "nginx.conf", 2), (*rsa, "config", "configured", "k.yaml", 2),
                 ("MD5 hash", "MD5", None, "binary", "imported", "app/tool", None), (*rsa, "certificate", "present", "a.pem", None), (*rsa, "keystore", "present", "a.p12#key", None),
                 (*x25519, "endpoint", "accepted", "127.0.0.1:1", None), libraries=("image", "program"))
    result = a.score(rows, found, tmp_path)
    assert {t: (r.found, r.planted, len(r.wrong)) for t, r in result.items()} == {
        "java": (1, 1, 0), "configuration": (1, 1, 0), "infrastructure": (1, 1, 0), "image": (1, 1, 0), "binary": (2, 2, 0), "certificate": (1, 1, 0), "keystore": (1, 1, 0), "endpoint": (1, 1, 0)}


def test_a_library_version_has_to_match_if_it_is_planted(tmp_path):
    rows = a.read_truth(truth(tmp_path, ("image", "p.tar", "", "library OpenSSL 3.0.1")))
    r = a.score(rows, scan(libraries=("image",)), tmp_path)["image"]
    assert r.missed and r.wrong == ["p.tar library OpenSSL 3.0.17"]


def test_settings_inside_an_image_belong_to_the_image(tmp_path):
    found = scan(("ECDH-X25519 key-exchange", "ECDH", "X25519", "config", "configured", "p.tar!/etc/nginx/nginx.conf", 4))
    rows = a.read_truth(truth(tmp_path, ("image", "p.tar!/etc/nginx/nginx.conf", "4", "X25519")))
    assert a.score(rows, found, tmp_path)["image"].found == 1


@pytest.mark.parametrize("row,message", [
    (("perl", "app/a.py", "3", "MD5"), "perl"), (("python", "app/b.py", "3", "MD5"), "does not exist"), (("python", "app/a.py", "99", "MD5"), "has no line 99"),
    (("python", "app/a.py", "", "MD5"), "needs a line"), (("python", "app/a.py", "3", ""), "what"), (("python", "app/a.py", "3", "MD55"), "MD55")])
def test_mistakes_in_the_answers_are_explained(tmp_path, row, message):
    with pytest.raises(a.Mistake, match=message) as error:
        a.read_truth(truth(tmp_path, row))
    assert "row 2" in str(error.value)


def test_the_interval_is_wilson():
    low, high = a.interval(27, 30)
    assert (round(low, 3), round(high, 3)) == (.744, .965)
    assert a.interval(0, 0) is None and a.interval(10, 10)[1] == 1


def test_the_seal_notices_every_change(tmp_path):
    folder = truth(tmp_path, ("python", "app/a.py", "3", "MD5"))
    with pytest.raises(a.Mistake, match="not sealed"):
        a.check_seal(folder)
    a.seal(folder)
    a.check_seal(folder)
    with pytest.raises(a.Mistake, match="already sealed"):
        a.seal(folder)
    (folder / "out").mkdir()
    (folder / "out" / "scan.json").write_text("x")          # results of a run do not break it
    a.check_seal(folder)
    (folder / "app" / "a.py").write_text("changed")
    with pytest.raises(a.Mistake, match="app/a.py"):
        a.check_seal(folder)


def test_only_the_first_run_is_called_the_result(tmp_path):
    folder = truth(tmp_path, ("python", "app/a.py", "3", "MD5"), ("go", "app/a.go", "4", "MD5"))
    a.seal(folder)
    rows = a.read_truth(folder)
    first, second = a.report(folder, a.score(rows, scan(MD5), tmp_path)), a.report(folder, a.score(rows, scan(MD5), tmp_path))
    assert "First run" in first and "Run 2" in second and "not an independent result" in second and "not an independent" not in first
    assert "| python | 1 | 100% (21% to 100%) | 100% (21% to 100%) |" in first and "| go | 1 | nothing reported | 0% (0% to 79%) |" in first
    assert "fewer than 30" in first
    assert (folder / "results.md").read_text(encoding="utf-8").count("## ") == 2
