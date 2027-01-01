from cbomviews.source import scan_tree


def write(root, **files):
    for name, text in files.items():
        path = root / name.replace("__", "/").replace("_dot_", ".")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_python_and_java_in_one_service_share_identities(tmp_path):
    write(tmp_path, a_dot_py="import hashlib\nhashlib.md5(b'x')\n",
          src__App_dot_java='class App { void f() throws Exception { java.security.MessageDigest.getInstance("MD5"); } }')
    r = scan_tree(tmp_path)
    assert {(f.identity.name, f.file) for f in r.findings} == {("MD5 hash", "a.py"), ("MD5 hash", "src/App.java")}
    assert r.gaps == []


def test_spring_port_is_read_from_the_properties_file(tmp_path):
    write(tmp_path, src__main__resources__application_dot_properties="# server.port=1\nspring.x=1\nserver.port = 8085\n")
    assert scan_tree(tmp_path).listens == [(8085, 3)]


def test_spring_port_set_by_the_environment_is_a_gap(tmp_path):
    write(tmp_path, application_dot_properties="server.port=${PORT}\n")
    r = scan_tree(tmp_path)
    assert r.listens == [] and "run time" in r.gaps[0]


def test_other_languages_are_listed_as_gaps(tmp_path):
    write(tmp_path, main_dot_rs="fn main() {}")
    assert "main.rs" in scan_tree(tmp_path).gaps[0]


def test_go_is_read_without_its_tests_and_copied_packages(tmp_path):
    code = 'package a\nimport "crypto/md5"\nfunc f() { md5.New() }\n'
    write(tmp_path, cmd__main_dot_go=code, cmd__main_test_dot_go=code, vendor__x__x_dot_go=code)
    r = scan_tree(tmp_path)
    assert [(f.identity.name, f.file, f.line) for f in r.findings] == [("MD5 hash", "cmd/main.go", 3)]
    assert r.gaps == ["vendor/x/x.go: copied packages in vendor/ are not read"]
