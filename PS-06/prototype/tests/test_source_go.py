from textwrap import dedent

from cbomviews.source_go import scan_files


def scan(body, imports=(), **more):
    lines = "".join(f'\t{i if " " in i else chr(34) + i + chr(34)}\n' for i in imports)
    files = {"main.go": f"package main\nimport (\n{lines})\n" + dedent(body)}
    return scan_files(files | {f"{n}.go": "package main\n" + dedent(t) for n, t in more.items()})


def names(result, evidence="called"):
    return [f.identity.name for f in result.findings if f.evidence == evidence]


def test_go_rsa_gets_the_same_identity_as_python_and_java():
    r = scan("""
        const bits = 2048
        func sign(d []byte) ([]byte, error) {
            key, err := rsa.GenerateKey(rand.Reader, bits)
            if err != nil { return nil, err }
            h := sha256.Sum256(d)
            return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
        }
    """, ["crypto", "crypto/rsa", "crypto/rand", "crypto/sha256"])
    assert names(r) == ["RSA-2048 PKCS1v15 signature", "SHA-256 hash", "RSA-2048 PKCS1v15 signature", "SHA-256 hash"]
    assert [f.line for f in r.findings] == [11, 13, 14, 14]
    assert {f.symbol for f in r.findings} == {"sign"}


def test_one_key_used_two_ways_and_a_key_method():
    r = scan("""
        func run() {
            key, _ := rsa.GenerateKey(rand.Reader, 3072)
            rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, m, nil)
            key.Sign(rand.Reader, d, &rsa.PSSOptions{Hash: crypto.SHA512})
        }
    """, ["crypto", "crypto/rsa", "crypto/rand", "crypto/sha256"])
    assert {"RSA-3072 OAEP encryption", "RSA-3072 PSS signature", "SHA-256 hash", "SHA-512 hash"} == set(names(r))


def test_curves_and_key_agreement():
    r = scan("""
        func run() {
            k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
            ecdsa.SignASN1(rand.Reader, k, d)
            ecdh.X25519().GenerateKey(rand.Reader)
            ed25519.Sign(priv, d)
        }
    """, ["crypto/ecdsa", "crypto/elliptic", "crypto/ecdh", "crypto/ed25519", "crypto/rand"])
    assert names(r) == ["ECDSA-P-384 signature"] * 2 + ["ECDH-X25519 key-exchange", "EdDSA-Ed25519 signature"]


def test_import_aliases_and_lookalikes():
    r = scan("""
        type md5 struct{}
        // sha1.New() was removed
        func run(sha1 helper) {
            h.Sum(nil)
            digest.New()
            sha1.New()
            _ = "des.NewCipher(key)"
        }
    """, ['digest "crypto/md5"', "crypto/sha1", "example.com/des"])
    assert names(r) == ["MD5 hash"]


def test_cipher_takes_its_mode_from_where_the_block_goes():
    r = scan("""
        func a(key []byte) {
            block, _ := aes.NewCipher(key)
            cipher.NewGCM(block)
            old, _ := des.NewTripleDESCipher(key)
            cipher.NewCBCEncrypter(old, iv)
            alone, _ := aes.NewCipher(key)
            alone.Encrypt(x, y)
        }
    """, ["crypto/aes", "crypto/des", "crypto/cipher"])
    assert names(r) == ["AES GCM cipher", "3DES CBC cipher", "AES cipher"]


def test_hmac_and_key_derivation():
    r = scan("""
        func a() {
            hmac.New(sha256.New, k)
            old.Key(p, s, 4096, 32, sha1.New)
            pbkdf2.Key(sha512.New384, "p", s, 9, 32)
            bcrypt.GenerateFromPassword(p, 12)
            scrypt.Key(p, s, 32768, 8, 1, 32)
            argon2.IDKey(p, s, 1, 64, 4, 32)
            hkdf.New(pick, k, s, i)
        }
    """, ["crypto/hmac", "crypto/sha256", "crypto/sha1", "crypto/sha512", "crypto/pbkdf2", 'old "golang.org/x/crypto/pbkdf2"',
          "golang.org/x/crypto/bcrypt", "golang.org/x/crypto/scrypt", "golang.org/x/crypto/argon2", "golang.org/x/crypto/hkdf"])
    assert names(r) == ["HMAC-SHA256 mac", "PBKDF2-SHA1 key-derivation", "PBKDF2-SHA384 key-derivation", "bcrypt key-derivation",
                        "scrypt key-derivation", "Argon2id key-derivation", "HKDF key-derivation"]
    assert names(r, "linked") == []


def test_a_hash_that_is_only_handed_on_is_linked():
    r = scan("""
        var choices = map[string]func() hash.Hash{"md5": md5.New, "sha512": sha512.New}
    """, ["crypto/md5", "crypto/sha512", "hash"])
    assert names(r, "linked") == ["MD5 hash", "SHA-512 hash"] and names(r) == []


def test_post_quantum_code():
    r = scan("""
        func a() {
            mlkem.GenerateKey768()
            mldsa65.GenerateKey(nil)
            kyber768.GenerateKeyPair(nil)
        }
    """, ["crypto/mlkem", "github.com/cloudflare/circl/sign/mldsa/mldsa65", "github.com/cloudflare/circl/kem/kyber/kyber768"])
    assert names(r) == ["MLKEM768 key-exchange", "ML-DSA-65 signature", "Kyber-768 key-exchange"]
    assert [f.identity.pre_standard for f in r.findings] == [False, False, True]


def test_tokens_and_certificates():
    r = scan("""
        func a() {
            jwt.NewWithClaims(jwt.SigningMethodRS256, c)
            t := x509.Certificate{SignatureAlgorithm: x509.SHA256WithRSA}
            u := x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA384}
        }
    """, ["github.com/golang-jwt/jwt/v5", "crypto/x509"])
    assert names(r) == ["RSA PKCS1v15 signature"] * 2 + ["SHA-256 hash", "ECDSA signature", "SHA-384 hash"]


def test_server_and_client_tls_groups():
    r = scan("""
        func serve() {
            cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}
            s := &http.Server{Addr: ":15012", TLSConfig: cfg}
            s.ListenAndServeTLS("a", "b")
        }
        func call() {
            t := &http.Transport{TLSClientConfig: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}}
        }
        func harden(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} }
    """, ["crypto/tls", "net/http"])
    assert [(f.identity.name, f.role) for f in r.findings] == [
        ("X25519MLKEM768 key-exchange", "server"), ("ECDH-P-256 key-exchange", "server"),
        ("ECDH-X25519 key-exchange", "client"), ("ECDH-P-384 key-exchange", None)]
    assert [p for p, _ in r.listens] == [15012]
    assert any("server or a client" in g for g in r.gaps)


def test_listening_ports():
    r = scan("""
        const addr = "127.0.0.1:15013"
        func main() {
            http.ListenAndServe(addr, nil)
            net.Listen("tcp", ":"+"15014")
            net.Listen("tcp", ":0")
            tls.Listen("tcp", os.Getenv("ADDR"), cfg)
            net.Listen("unix", "/tmp/s.sock")
            net.Dial("tcp", "127.0.0.1:15001")
        }
    """, ["net", "net/http", "os", "crypto/tls"])
    assert [p for p, _ in r.listens] == [15013, 15014]
    assert len([g for g in r.gaps if "port" in g]) == 1


def test_values_cross_files_and_functions_of_one_package():
    r = scan("""
        func main() { keep(small); newKey(1024) }
        func newKey(bits int) { rsa.GenerateKey(rand.Reader, bits) }
        func keep(bits int) { rsa.GenerateKey(rand.Reader, bits) }
    """, ["crypto/rsa", "crypto/rand"], sizes="const small = 4096\n")
    assert names(r) == ["RSA-1024 key", "RSA-4096 key"]


def test_a_size_decided_at_run_time_is_not_guessed():
    r = scan("""
        func a(bits int) { rsa.GenerateKey(rand.Reader, bits) }
        func b() { n := 2048; n = 1024; rsa.GenerateKey(rand.Reader, n) }
    """, ["crypto/rsa", "crypto/rand"])
    assert names(r) == ["RSA key", "RSA-1024 key", "RSA-2048 key"]          # both values of n are possible


def test_unused_shape_and_broken_files():
    r = scan_files({"a.go": "package a\nfunc {{{", "b/b.go": 'package b\nimport "crypto/md5"\nfunc x() { md5.Sum(nil) }'})
    assert names(r) == ["MD5 hash"] and any("a.go" in g for g in r.gaps)


def test_same_names_in_two_packages_stay_apart():
    r = scan_files({"a/a.go": 'package a\nimport "crypto/rsa"\nconst n = 2048\nfunc x() { rsa.GenerateKey(r, n) }',
                    "b/b.go": 'package b\nimport "crypto/rsa"\nconst n = 4096\nfunc x() { rsa.GenerateKey(r, n) }'})
    assert names(r) == ["RSA-2048 key", "RSA-4096 key"]


def test_a_hash_called_through_a_function_value_is_called():
    r = scan("""
        func digest(build func() hash.Hash) { build().Write(nil) }
        func main() { digest(md5.New) }
    """, ["crypto/md5", "hash"])
    assert [(f.identity.name, f.evidence, f.line, f.symbol) for f in r.findings] == [("MD5 hash", "called", 7, "digest")]


def test_a_port_put_together_by_a_function():
    for call, ports in (('fmt.Sprintf(":%d", 8443)', [8443]), ('net.JoinHostPort("127.0.0.1", "8444")', [8444]), ('strings.ToLower(":8445")', []),
                        ('fmt.Sprintf("%d", 8446)', [])):
        r = scan(f"func main() {{ http.ListenAndServe({call}, nil) }}", ["fmt", "net", "net/http", "strings"])
        assert [p for p, _ in r.listens] == ports, call
