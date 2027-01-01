import time
from textwrap import dedent

from cbomviews.source_java import scan_files


def scan(code, **more):
    files = {"App.java": dedent(code)} | {f"{n}.java": dedent(t) for n, t in more.items()}
    return scan_files(files)


def called(result):
    return [f.identity.name for f in result.findings if f.evidence == "called"]


def in_method(body, imports="import java.security.*; import javax.crypto.*;"):
    return f"{imports}\nclass App {{\n  void run(String[] args) throws Exception {{\n{body}\n  }}\n}}\n"


# --- normalisation ---

def test_java_rsa_signature_gets_the_same_identity_as_the_python_one():
    r = scan("""
        import java.security.*;
        class App {
          byte[] sign(byte[] d) throws Exception {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            KeyPair pair = g.generateKeyPair();
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(pair.getPrivate());
            s.update(d);
            return s.sign();
          }
        }
    """)
    rsa = [f for f in r.findings if f.identity.family == "RSA"]
    assert {f.identity.name for f in rsa} == {"RSA-2048 PKCS1v15 signature"}
    assert {f.line for f in rsa} == {5, 8}
    assert {f.symbol for f in rsa} == {"App.sign"}
    assert "SHA-256 hash" in called(r)


def test_elliptic_curve_name_reaches_the_signature():
    r = scan(in_method("""
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        PrivateKey k = g.generateKeyPair().getPrivate();
        Signature s = Signature.getInstance("SHA1withECDSA");
        s.initSign(k);
    """))
    assert called(r).count("ECDSA-P-256 signature") == 2
    assert "SHA-1 hash" in called(r)


def test_rsa_encryption_takes_the_key_size():
    r = scan(in_method("""
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        KeyPair p = g.generateKeyPair();
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        c.init(Cipher.ENCRYPT_MODE, p.getPublic());
    """))
    assert set(called(r)) == {"RSA-1024 PKCS1v15 encryption"}


def test_provider_argument_does_not_matter():
    r = scan(in_method('Cipher.getInstance("AES/CBC/PKCS5Padding", "BC"); MessageDigest.getInstance("MD5", "SUN");'))
    assert called(r) == ["AES CBC cipher", "MD5 hash"]


def test_post_quantum_calls():
    r = scan(in_method("""
        KeyPairGenerator.getInstance("ML-KEM-768");
        KEM.getInstance("ML-KEM-768");
        Signature.getInstance("ML-DSA-65");
        KeyPairGenerator.getInstance("Kyber768", "BCPQC");
    """))
    assert called(r) == ["MLKEM768 key-exchange", "MLKEM768 key-exchange", "ML-DSA-65 signature", "Kyber-768 key-exchange"]


def test_key_agreement_and_mac():
    r = scan(in_method('KeyAgreement.getInstance("X25519"); KeyAgreement.getInstance("ECDH"); Mac.getInstance("HmacSHA256");'))
    assert called(r) == ["ECDH-X25519 key-exchange", "ECDH key-exchange", "HMAC-SHA256 mac"]


def test_jwt_libraries():
    r = scan("""
        import io.jsonwebtoken.SignatureAlgorithm;
        import com.auth0.jwt.algorithms.Algorithm;
        class App {
          Object a = SignatureAlgorithm.RS256;
          Object b(Object k) { return Algorithm.ECDSA256(k, null); }
          Object c(String s) { return Algorithm.HMAC256(s); }
        }
    """)
    assert called(r) == ["RSA PKCS1v15 signature", "ECDSA-P-256 signature", "HMAC-SHA256 mac"]


# --- following values ---

def test_constant_from_the_same_class_and_from_another_file():
    r = scan("""
        import java.security.MessageDigest;
        class App {
          private static final String OLD = "MD" + "5";
          void run() throws Exception {
            MessageDigest.getInstance(OLD);
            MessageDigest.getInstance(Names.STRONG);
          }
        }
    """, Names='package x; public interface Names { String STRONG = "SHA-512"; }')
    assert called(r) == ["MD5 hash", "SHA-512 hash"]


def test_wrapper_method_is_resolved_from_its_callers():
    r = scan("""
        import java.security.MessageDigest;
        class App {
          byte[] hash(String name, byte[] d) throws Exception { return MessageDigest.getInstance(name).digest(d); }
          void run() throws Exception { hash("MD5", null); hash("SHA-256", null); }
        }
    """)
    assert sorted(called(r)) == ["MD5 hash", "SHA-256 hash"]


def test_wrapper_with_one_unknown_caller_keeps_the_known_value_and_says_so():
    r = scan("""
        import java.security.MessageDigest;
        class App {
          byte[] hash(String name) throws Exception { return MessageDigest.getInstance(name).digest(); }
          void run(String[] a) throws Exception { hash("MD5"); hash(a[0]); }
        }
    """)
    assert "MD5 hash" in called(r)
    assert any(not f.identity.resolved for f in r.findings)


def test_value_stored_by_a_constructor():
    r = scan("""
        import javax.crypto.Cipher;
        class App {
          private final String alg;
          App(String alg) { this.alg = alg; }
          void go() throws Exception { Cipher.getInstance(alg); }
          static void run() throws Exception { new App("DES/ECB/PKCS5Padding").go(); }
        }
    """)
    assert called(r) == ["DES ECB cipher"]


def test_every_value_a_variable_may_hold_is_listed():
    r = scan(in_method("""
        String alg = "SHA-256";
        if (args.length > 0) alg = "MD5";
        MessageDigest.getInstance(alg);
    """))
    assert sorted(called(r)) == ["MD5 hash", "SHA-256 hash"]


def test_run_time_choice_is_unresolved_not_guessed():
    r = scan(in_method("Cipher.getInstance(args[0]);"))
    assert [f.identity.resolved for f in r.findings] == [False]


def test_a_method_that_calls_itself_does_not_hang():
    r = scan("""
        import java.security.MessageDigest;
        class App {
          void f(String a, int n) throws Exception { MessageDigest.getInstance(a); f(a, n - 1); }
          void run() throws Exception { f("SHA-1", 3); }
        }
    """)
    assert called(r) == ["SHA-1 hash"]


# --- things that must not count ---

def test_comments_strings_and_lookalike_classes_are_not_findings():
    r = scan("""
        import com.acme.Cipher;
        class App {
          // MessageDigest.getInstance("MD5")
          String note = "Cipher.getInstance(\\"DES\\")";
          void run() { Cipher.getInstance("DES"); Signature.getInstance("SHA1withRSA"); }
        }
        class Signature { static void getInstance(String s) {} }
    """)
    assert r.findings == []


def test_fully_qualified_name_counts():
    r = scan('class App { void run() throws Exception { java.security.MessageDigest.getInstance("MD5"); } }')
    assert called(r) == ["MD5 hash"]


def test_broken_file_is_reported_and_the_rest_is_still_scanned():
    r = scan_files({"Bad.java": "class Bad { void f( { ", "Good.java": in_method('MessageDigest.getInstance("MD5");')})
    assert called(r) == ["MD5 hash"]
    assert any("Bad.java" in g for g in r.gaps)


# --- ports ---

def test_listening_ports():
    r = scan("""
        import java.net.*;
        import com.sun.net.httpserver.HttpServer;
        class App {
          static final int PORT = 9001;
          void run(javax.net.ssl.SSLServerSocketFactory f) throws Exception {
            new ServerSocket(PORT);
            HttpServer.create(new InetSocketAddress("127.0.0.1", 9002), 0);
            f.createServerSocket(9003);
            new ServerSocket().bind(new InetSocketAddress(9004));
          }
        }
    """)
    assert [p for p, _ in r.listens] == [9001, 9002, 9003, 9004]


def test_outgoing_connections_and_free_ports_are_not_listening_ports():
    r = scan("""
        import java.net.*;
        class App { void run() throws Exception {
          new Socket("db", 5432); new Socket().connect(new InetSocketAddress("api", 443)); new ServerSocket(0);
        } }
    """)
    assert r.listens == [] and r.gaps == []


def test_port_decided_at_run_time_is_a_gap():
    r = scan(in_method("new java.net.ServerSocket(Integer.parseInt(args[0]));"))
    assert r.listens == []
    assert any("App.java:4" in g and "run time" in g for g in r.gaps)


# --- TLS groups ---

TLS = """
    import javax.net.ssl.*;
    class App {{
      void run({kind} socket) throws Exception {{
        SSLParameters p = socket.getSSLParameters();
        p.setNamedGroups(new String[] {{"X25519MLKEM768", "x25519"}});
        socket.setSSLParameters(p);
      }}
    }}
"""


def test_server_and_client_tls_groups_are_told_apart():
    for kind, role in (("SSLServerSocket", "server"), ("SSLSocket", "client")):
        r = scan(TLS.format(kind=kind))
        assert [(f.identity.name, f.role) for f in r.findings] == [
            ("X25519MLKEM768 key-exchange", role), ("ECDH-X25519 key-exchange", role)]


def test_tls_groups_with_unknown_direction_are_a_gap():
    r = scan("""
        class App { void run() { System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,secp256r1"); } }
    """)
    assert [f.role for f in r.findings] == [None, None]
    assert any("server or a client" in g for g in r.gaps)


# --- size and precision of the search ---

def test_many_layers_of_wrappers_stay_fast():
    """Six callers at each of nine layers is ten million paths, but only 54 places to look."""
    layers = "\n".join(f"void f{i}(String a) throws Exception {{ {f'f{i-1}(a);' * 6} }}" for i in range(1, 10))
    start = time.perf_counter()
    r = scan(f"""
        class App {{
          void f0(String a) throws Exception {{ java.security.MessageDigest.getInstance(a); }}
          {layers}
          void run() throws Exception {{ f9("MD5"); }}
        }}
    """)
    assert called(r) == ["MD5 hash"]
    assert time.perf_counter() - start < 2


def test_same_method_name_in_an_unrelated_class_is_not_a_caller():
    r = scan("""
        class App {
          private void load(String a) throws Exception { java.security.MessageDigest.getInstance(a); }
          void run(Other o) throws Exception { load("SHA-256"); o.load("settings.txt"); }
        }
    """, Other='class Other { void load(String file) {} void run() { load("users.txt"); } }')
    assert [f.identity.name for f in r.findings] == ["SHA-256 hash"]


def test_a_call_through_the_parent_type_still_counts():
    r = scan("""
        class App extends Base {
          void load(String a) throws Exception { java.security.MessageDigest.getInstance(a); }
        }
    """, Base='abstract class Base { abstract void load(String a); void run(Base b) { b.load("MD5"); load("SHA-1"); } }')
    assert sorted(called(r)) == ["MD5 hash", "SHA-1 hash"]


def test_key_generator_names_are_never_dropped():
    r = scan(in_method("""
        KeyGenerator.getInstance("DESede"); KeyGenerator.getInstance("HmacSHA256"); KeyGenerator.getInstance("Vendor");
    """))
    assert called(r) == ["3DES key", "HMAC-SHA256 mac", "unresolved(Vendor) key"]


def test_a_number_is_never_taken_for_an_algorithm_name():
    r = scan("""
        class App {
          private Object get(Object a) throws Exception { return java.security.MessageDigest.getInstance((String) a); }
          void run() throws Exception { get("MD5"); get(200); }
        }
    """)
    assert called(r)[0] == "MD5 hash" and not any("200" in n for n in called(r))


def test_own_class_in_the_same_package_wins_over_a_wildcard_import():
    r = scan("""
        import java.security.*;
        class App { void run() { Signature.getInstance("SHA1withRSA"); } }
        class Signature { static void getInstance(String s) {} }
    """)
    assert r.findings == []


def test_tls_direction_is_taken_from_the_same_method_only():
    r = scan("""
        import javax.net.ssl.*;
        class App {
          void in(SSLServerSocket s, SSLParameters p) { p.setNamedGroups(new String[] {"X25519MLKEM768"}); s.setSSLParameters(p); }
          void out(SSLSocket c, SSLParameters p) { p.setNamedGroups(new String[] {"x25519"}); c.setSSLParameters(p); }
        }
    """)
    assert [(f.symbol, f.role) for f in r.findings] == [("App.in", "server"), ("App.out", "client")]


def test_create_on_some_other_class_does_not_listen():
    r = scan(in_method('Client.create(new java.net.InetSocketAddress("api", 443));'))
    assert r.listens == []


def test_password_based_key_derivation():
    r = scan(in_method('SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); SecretKeyFactory.getInstance("PBEWithMD5AndDES"); SecretKeyFactory.getInstance("DESede"); SecretKeyFactory.getInstance("Vendor");'))
    assert called(r) == ["PBKDF2-SHA256 key-derivation", "DES key", "3DES key", "unresolved(Vendor) key"]
