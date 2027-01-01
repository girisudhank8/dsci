import struct

import pytest

from cbomviews.binary import is_program, read_file, read_program
from lab.binaries import write_elf, write_pe

AES_TABLE = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
SHA256_TABLE = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)


def names(program):
    return [f.identity.name for f in program.findings]


def libraries(program):
    return [(x.name, x.version, x.post_quantum) for x in program.libraries]


def test_a_linux_program_names_its_libraries_and_functions():
    p = read_program(write_elf(["libcrypto.so.1.1", "libc.so.6"], ["EVP_md5", "RSA_sign", "EVP_aes_256_gcm", "printf"]), "bin/app")
    assert (p.format, p.gaps) == ("ELF", [])
    assert libraries(p) == [("OpenSSL", "1.1", False)]
    assert names(p) == ["MD5 hash", "RSA PKCS1v15 signature", "AES-256 GCM cipher"]
    f = p.findings[0]
    assert (f.view, f.evidence, f.file, f.line, f.symbol) == ("binary", "imported", "bin/app", None, "EVP_md5")


@pytest.mark.parametrize("delayed", [False, True])
def test_a_windows_program(delayed):
    p = read_program(write_pe({"libcrypto-3-x64.dll": ["EVP_sha256", "DH_compute_key"], "KERNEL32.dll": ["Sleep"]}, delayed=delayed), "app.exe")
    assert p.format == "PE" and libraries(p) == [("OpenSSL", "3", None)] and names(p) == ["SHA-256 hash", "DH key-exchange"]


def test_windows_own_crypto_is_chosen_by_name_so_names_are_only_hints():
    text = "RSA".encode("utf-16-le") + b"\0\0" + "MD5".encode("utf-16-le") + b"\0\0" + "ML-KEM".encode("utf-16-le") + b"\0\0"
    p = read_program(write_pe({"bcrypt.dll": ["BCryptOpenAlgorithmProvider"]}, text), "app.exe")
    assert libraries(p) == [("Windows CNG", "", None)] and p.findings == []
    assert [h["name"] for h in p.hints] == ["MD5", "ML-KEM", "RSA"]
    assert read_program(write_pe({"x.dll": ["f"]}, text), "app.exe").hints == []


def test_functions_the_program_offers_itself_are_not_imports():
    assert names(read_program(write_elf(["libc.so.6"], ["EVP_sha1"], defined=["EVP_md5"]), "a.so")) == ["SHA-1 hash"]


@pytest.mark.parametrize("function,name", [
    ("SHA512_Init", "SHA-512 hash"), ("EVP_sha3_256", "SHA3-256 hash"), ("MD4_Update", "MD4 hash"), ("EVP_des_ede3_cbc", "3DES CBC cipher"), ("EVP_rc4", "RC4 cipher"),
    ("EVP_chacha20_poly1305", "ChaCha20-Poly1305 cipher"), ("EVP_aes_128_ecb", "AES-128 ECB cipher"), ("RSA_public_encrypt", "RSA encryption"),
    ("RSA_generate_key_ex", "RSA key"), ("ECDSA_sign", "ECDSA signature"), ("ECDH_compute_key", "ECDH key-exchange"), ("DSA_do_verify", "DSA signature"),
    ("HMAC_Init_ex", "HMAC mac"), ("PKCS5_PBKDF2_HMAC", "PBKDF2 key-derivation"), ("crypto_sign_detached", "EdDSA-Ed25519 signature"),
    ("crypto_box_easy", "ECDH-X25519 key-exchange"), ("OQS_KEM_ml_kem_768_encaps", "MLKEM768 key-exchange"), ("OQS_SIG_ml_dsa_65_sign", "ML-DSA-65 signature"),
    ("mbedtls_md5_starts", "MD5 hash"), ("AES_encrypt", "AES cipher"), ("DES_ecb_encrypt", "DES cipher")])
def test_function_names(function, name):
    assert names(read_program(write_elf(["libx.so"], [function]), "a")) == [name]


def test_functions_that_say_nothing_certain():
    for function in ("EVP_DigestInit_ex", "SSL_CTX_new", "RSA_free", "EVP_sha", "MD5ish", "my_EVP_md5", "HMAC_CTX_free", "EVP_get_cipherbyname"):
        assert read_program(write_elf(["libx.so"], [function]), "a").findings == [], function


def test_one_algorithm_is_listed_once_with_the_first_function():
    assert [f.symbol for f in read_program(write_elf(["libcrypto.so.3"], ["MD5_Init", "MD5_Update", "MD5_Final"]), "a").findings] == ["MD5_Init"]


def test_tables_are_hints_and_never_findings():
    p = read_program(write_elf(["libc.so.6"], ["printf"], AES_TABLE + b"xx" + SHA256_TABLE), "a")
    assert p.findings == [] and [h["name"] for h in p.hints] == ["AES", "SHA-256"] and "table" in p.hints[0]["why"]


def test_a_library_built_into_the_program():
    p = read_program(write_elf(["libc.so.6"], [], b"\0OpenSSL 1.1.1w  11 Sep 2023\0"), "a")
    assert libraries(p) == [("OpenSSL", "1.1.1w", False)]
    p = read_program(write_elf(["libcrypto.so.3"], [], b"\0OpenSSL 3.5.1 1 Jul 2025\0"), "a")
    assert libraries(p) == [("OpenSSL", "3", None)]             # the text is from the headers it was built with; another version may be loaded


@pytest.mark.parametrize("version,knows", [("go1.23.4", False), ("go1.24", True), ("devel go1.25-abc", True)])
def test_go_programs_say_which_go_built_them(version, knows):
    modules = b"0123456789abcdefpath\tx\ndep\tgolang.org/x/crypto\tv0.31.0\th1:x\ndep\texample.com/y\tv1.0.0\n0123456789abcdef"
    info = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + bytes([len(version)]) + version.encode() + bytes([len(modules) & 127 | 128, len(modules) >> 7]) + modules
    p = read_program(write_elf([], [], bytes(-len(write_elf()) % 16) + info), "a")
    assert libraries(p) == [("Go standard library", version.split("go")[1].split("-")[0], knows), ("golang.org/x/crypto", "0.31.0", None)]


@pytest.mark.parametrize("data", [b"\x7fELF", b"\x7fELF" + bytes(60), write_elf(["a"], ["EVP_md5"])[:200], b"MZ" + bytes(70), write_pe({"a.dll": ["EVP_md5"]})[:0x410]])
def test_damaged_programs_are_gaps(data):
    p = read_program(data, "a")
    assert p.findings == [] and len(p.gaps) == 1


def test_damaged_tables_never_hang_or_crash():
    for make in (write_elf(["libcrypto.so.3"], ["EVP_md5"] * 3), write_pe({"a.dll": ["EVP_md5"]})):
        for at in range(0, len(make), 7):
            read_program(make[:at] + b"\xff\xff\xff\xff" + make[at + 4:], "a")


def test_what_counts_as_a_program():
    assert is_program(write_elf()) and is_program(write_pe({})) and not is_program(b"#!/bin/sh\n") and not is_program(b"MZ is a text") and not is_program(b"")


def test_an_unversioned_libcrypto_can_be_openssl_or_a_relative():
    assert libraries(read_program(write_pe({"libcrypto.dll": ["EVP_md5"]}), "a")) == [("libcrypto (OpenSSL or LibreSSL)", "", None)]
    assert libraries(read_program(write_elf(["libcrypto.so", "libssl.so"]), "a")) == [("libcrypto (OpenSSL or LibreSSL)", "", None)]


def test_a_dotnet_program_is_marked_as_only_partly_read():
    data = bytearray(write_pe({"mscoree.dll": ["_CorExeMain"]}))
    struct.pack_into("<II", data, 64 + 24 + 112 + 14 * 8, 0x1000, 72)
    assert ".NET" in read_program(bytes(data), "a").gaps[0]


def test_a_mac_program_is_a_gap():
    data = b"\xcf\xfa\xed\xfe" + bytes(40)
    assert is_program(data) and "macOS" in read_program(data, "a").gaps[0]


def test_only_whole_names_are_hints():
    text = b"".join(n.encode("utf-16-le") + b"\0\0" for n in ("XRSA", "ECDH_P256", "AES-KW"))
    assert [h["name"] for h in read_program(write_pe({"bcrypt.dll": ["f"]}, text), "a").hints] == ["ECDH_P256"]


@pytest.mark.parametrize("file,version", [("libcrypto.so.10", "1.0"), ("libssl.so.1.0.0", "1.0"), ("libcrypto-1_1-x64.dll", "1.1"), ("libssl.so.3", "3")])
def test_file_names_of_openssl(file, version):
    assert libraries(read_program(write_elf([file]), "a")) == [("OpenSSL", version, False if version[0] == "1" else None)]


def test_a_go_header_has_to_be_at_the_right_place_and_ends_where_it_says():
    version, modules = b"go1.24.1", b"path\tx\n" + b"z" * 200
    info = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + bytes([len(version)]) + version + bytes([len(modules) & 127 | 128, len(modules) >> 7]) + modules
    wrong = info.replace(b"1.24.1", b"1.11.1")
    data = write_elf([], [], bytes(-len(write_elf()) % 16) + b"x" + wrong + bytes(-(len(wrong) + 1) % 16) + info + b"\ndep\tgolang.org/x/crypto\tv9.9.9\th\n")
    assert libraries(read_program(data, "a")) == [("Go standard library", "1.24.1", True)]


def test_old_windows_tables():
    """Without the first column the functions are in the second one, and old delay tables hold full addresses."""
    data = bytearray(write_pe({"a.dll": ["EVP_md5"]}))
    struct.pack_into("<I", data, 0x400, 0)
    assert names(read_program(bytes(data), "a")) == ["MD5 hash"]
    base, data = 0x400000, bytearray(write_pe({"a.dll": ["EVP_md5"]}, delayed=True))
    struct.pack_into("<Q", data, 64 + 24 + 24, base)
    row = list(struct.unpack_from("<8I", data, 0x400))
    thunk = 0x400 + row[4] - 0x1000
    struct.pack_into("<Q", data, thunk, struct.unpack_from("<Q", data, thunk)[0] + base)
    struct.pack_into("<8I", data, 0x400, 0, row[1] + base, 0, 0, row[4] + base, 0, 0, 0)
    assert names(read_program(bytes(data), "a")) == ["MD5 hash"]


def test_files_that_are_no_programs_or_too_large(tmp_path, monkeypatch):
    (tmp_path / "text").write_text("hello")
    (tmp_path / "app").write_bytes(write_elf(["libcrypto.so.3"], ["EVP_md5"]))
    assert read_file(tmp_path / "text", "text") is None and names(read_file(tmp_path / "app", "app")) == ["MD5 hash"]
    monkeypatch.setattr("cbomviews.binary.MAX_PROGRAM", 10)
    assert "too large" in read_file(tmp_path / "app", "app").gaps[0]
