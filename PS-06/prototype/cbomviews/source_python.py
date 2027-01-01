"""Find cryptography and listening ports in Python source, without running it.

It walks the syntax tree, so comments and strings never count. It follows import
aliases, constants that are set once, and key variables inside one function.
Anything decided at run time is reported as unresolved.
"""
import ast

from .identity import Identity, curve, group_identity, hash_identity, jwt_identity, parse_group_list, unresolved
from .model import Finding, SourceResult

ASYM = "cryptography.hazmat.primitives.asymmetric."
CIPHERS = "cryptography.hazmat.primitives.ciphers."
HASHES = "cryptography.hazmat.primitives.hashes."

# Calls whose name alone tells the algorithm.
FIXED = {
    ASYM + "x25519.X25519PrivateKey.generate": Identity("ECDH", "X25519", None, "key-exchange"),
    ASYM + "x448.X448PrivateKey.generate": Identity("ECDH", "X448", None, "key-exchange"),
    ASYM + "ed25519.Ed25519PrivateKey.generate": Identity("EdDSA", "Ed25519", None, "signature"),
    ASYM + "ed448.Ed448PrivateKey.generate": Identity("EdDSA", "Ed448", None, "signature"),
    CIPHERS + "aead.AESGCM": Identity("AES", None, "GCM", "cipher"),
    CIPHERS + "aead.ChaCha20Poly1305": Identity("ChaCha20-Poly1305", None, None, "cipher"),
}
for _n in ("768", "1024"):
    FIXED[f"{ASYM}mlkem.MLKEM{_n}PrivateKey.generate"] = Identity(f"MLKEM{_n}", None, None, "key-exchange")
for _n in ("44", "65", "87"):
    FIXED[f"{ASYM}mldsa.MLDSA{_n}PrivateKey.generate"] = Identity("ML-DSA", _n, None, "signature")

FIXED |= {f"cryptography.hazmat.primitives.keywrap.aes_key_{n}": Identity("AES", None, "key-wrap", "cipher")
          for n in ("wrap", "unwrap", "wrap_with_padding", "unwrap_with_padding")}
KEY = ASYM + "rsa."
FIXED |= {KEY + "RSAPublicNumbers": Identity("RSA", None, None, "key"), KEY + "RSAPrivateNumbers": Identity("RSA", None, None, "key")}
for _module, _class in (("x25519", "X25519"), ("x448", "X448"), ("ed25519", "Ed25519"), ("ed448", "Ed448")):     # keys that are loaded
    _made = FIXED[f"{ASYM}{_module}.{_class}PrivateKey.generate"]
    FIXED[f"{ASYM}{_module}.{_class}PrivateKey.from_private_bytes"] = FIXED[f"{ASYM}{_module}.{_class}PublicKey.from_public_bytes"] = _made

# Key derivation: name -> (family, which argument holds the hash, its name)
_KDF = "cryptography.hazmat.primitives.kdf."
DERIVE = {
    "hashlib.pbkdf2_hmac": ("PBKDF2", 0, "hash_name"), "hashlib.scrypt": ("scrypt", None, None),
    _KDF + "pbkdf2.PBKDF2HMAC": ("PBKDF2", 0, "algorithm"), _KDF + "scrypt.Scrypt": ("scrypt", None, None),
    _KDF + "hkdf.HKDF": ("HKDF", 0, "algorithm"), _KDF + "hkdf.HKDFExpand": ("HKDF", 0, "algorithm"),
    _KDF + "argon2.Argon2id": ("Argon2id", None, None),
    "Crypto.Protocol.KDF.PBKDF2": ("PBKDF2", 5, "hmac_hash_module"), "Crypto.Protocol.KDF.scrypt": ("scrypt", None, None),
    "Crypto.Protocol.KDF.HKDF": ("HKDF", 3, "hashmod"),
}

# PyCryptodome wraps a key object: which use of RSA is it?
RSA_WRAPPERS = {
    "Crypto.Signature.pkcs1_15.new": ("PKCS1v15", "signature"),
    "Crypto.Signature.PKCS1_v1_5.new": ("PKCS1v15", "signature"),
    "Crypto.Signature.pss.new": ("PSS", "signature"),
    "Crypto.Cipher.PKCS1_OAEP.new": ("OAEP", "encryption"),
    "Crypto.Cipher.PKCS1_v1_5.new": ("PKCS1v15", "encryption"),
}
CIPHER_NAMES = {"AES": "AES", "DES": "DES", "DES3": "3DES", "TripleDES": "3DES", "ARC4": "RC4", "ARC2": "RC2",
                "Blowfish": "Blowfish", "ChaCha20": "ChaCha20"}

# Imports that name an algorithm, so an unused one means "present but dormant".
IMPORTS = {f"Crypto.Cipher.{k}": Identity(v, None, None, "cipher") for k, v in CIPHER_NAMES.items()}
IMPORTS |= {f"{CIPHERS}algorithms.{k}": Identity(v, None, None, "cipher") for k, v in CIPHER_NAMES.items()}
IMPORTS |= {f"hashlib.{h}": hash_identity(h) for h in ("md5", "sha1", "sha256", "sha512")}
IMPORTS |= {f"Crypto.Hash.{h}": hash_identity(h) for h in ("MD5", "SHA1", "SHA256", "SHA512")}
IMPORTS |= {f"{HASHES}{h}": hash_identity(h) for h in ("MD5", "SHA1", "SHA256", "SHA512")}
IMPORTS |= {"Crypto.PublicKey.RSA": Identity("RSA", None, None, "key"), ASYM + "rsa": Identity("RSA", None, None, "key")}

SERVERS = ("HTTPServer", "ThreadingHTTPServer", "TCPServer", "ThreadingTCPServer")


class _Key:
    """A key variable. Its identity is settled by how the key is used."""
    def __init__(self, family, params, index):
        self.family, self.params, self.index, self.used = family, params, index, False


class _Context:
    """A TLS context variable: does it serve or connect?"""
    def __init__(self, role):
        self.role = role


class _Scanner(ast.NodeVisitor):
    def __init__(self, tree, path):
        self.path, self.out = path, SourceResult()
        self.imports, self.import_lines, self.called = {}, {}, set()
        self.scopes, self.symbols, self.done = [{}], [], set()
        stores, self.constants = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                stores[node.id] = stores.get(node.id, 0) + 1
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for t in node.targets:
                    if isinstance(t, ast.Name) and stores[t.id] == 1:
                        self.constants[t.id] = node.value.value
        self.loads = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}

    # --- names and values ---
    def dotted(self, node):
        if isinstance(node, ast.Name):
            if any(node.id in s for s in self.scopes[1:]):
                return f"<local>.{node.id}"                 # a parameter or variable that hides an import
            return self.imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def value(self, node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and not any(node.id in s for s in self.scopes[1:]):
            return self.constants.get(node.id)
        return None

    def tracked(self, node):
        """The key or context behind a variable; sees through .public_key()."""
        while isinstance(node, (ast.Call, ast.Attribute)):
            inner = node.func if isinstance(node, ast.Call) else node
            if not (isinstance(inner, ast.Attribute) and inner.attr in ("public_key", "publickey")):
                return None
            node = inner.value
        if isinstance(node, ast.Name):
            for scope in reversed(self.scopes):
                if node.id in scope:
                    return scope[node.id]
        return None

    def add(self, node, identity, evidence="called", **extra):
        self.out.findings.append(Finding("code", evidence, identity, self.path, node.lineno,
                                         ".".join(self.symbols), **extra))
        return len(self.out.findings) - 1

    def use_key(self, node, key_node, family, scheme, function):
        """Record a key's use, and give the line that made the key the same identity."""
        key = self.tracked(key_node)
        key = key if isinstance(key, _Key) else None
        identity = Identity(family, key.params if key else None, scheme, function)
        if key and not key.used:
            made = self.out.findings[key.index]
            self.out.findings[key.index] = Finding(made.view, made.evidence, identity, made.file, made.line, made.symbol)
            key.used = True
        self.add(node, identity)

    # --- scopes ---
    def visit_Import(self, node):
        for a in node.names:
            self.bind_import(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0], node)

    def visit_ImportFrom(self, node):
        for a in node.names:
            if node.module and not node.level:
                self.bind_import(a.asname or a.name, f"{node.module}.{a.name}", node)

    def bind_import(self, local, target, node):
        target = target.replace("Cryptodome.", "Crypto.", 1)
        self.imports[local], self.import_lines[local] = target, node

    def visit_FunctionDef(self, node):
        for d in node.decorator_list:
            self.visit(d)
        args = node.args
        names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]]
        self.scopes.append(dict.fromkeys(names))
        self.symbols.append(node.name)
        for default in args.defaults + [d for d in args.kw_defaults if d]:
            self.visit(default)
        for child in node.body:
            self.visit(child)
        self.symbols.pop()
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.symbols.append(node.name)
        self.generic_visit(node)
        self.symbols.pop()

    def visit_Assign(self, node):
        result = self.visit(node.value)
        for t in node.targets:
            if isinstance(t, ast.Name):
                self.scopes[-1][t.id] = result if isinstance(result, (_Key, _Context)) else None
            else:
                self.visit(t)

    # --- calls ---
    def visit_Call(self, node):
        name = self.dotted(node.func) or ""
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        arg = lambda i, key=None: node.args[i] if len(node.args) > i else kw.get(key)
        self.called.add(name)
        self.done.add(id(node.func))
        made = None if id(node) in self.done else self.crypto(node, name, arg, kw)
        self.ports(node, name, arg, kw)
        self.generic_visit(node)
        return made

    def crypto(self, node, name, arg, kw):
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        owner = node.func.value if method else None
        if name in FIXED:
            self.add(node, FIXED[name])
        elif name in (ASYM + "rsa.generate_private_key", "Crypto.PublicKey.RSA.generate"):
            size = self.value(arg(1, "key_size") if name.startswith(ASYM) else arg(0, "bits"))
            params = str(size) if isinstance(size, int) else None
            return _Key("RSA", params, self.add(node, Identity("RSA", params, None, "key")))
        elif name == ASYM + "ec.generate_private_key":
            c = arg(0, "curve")
            c = c.func if isinstance(c, ast.Call) else c
            params = curve((self.dotted(c) or "").rsplit(".", 1)[-1])
            return _Key("EC", params, self.add(node, Identity("EC", params, None, "key")))
        elif name in RSA_WRAPPERS:
            self.use_key(node, arg(0, "rsa_key") or arg(0, "key"), "RSA", *RSA_WRAPPERS[name])
        elif method in ("sign", "verify", "encrypt", "decrypt", "exchange"):
            self.key_method(node, owner)
        elif name in DERIVE:
            family, place, key = DERIVE[name]
            self.add(node, Identity(family, self.inner_hash(arg(place, key)) if key else None, None, "key-derivation"))
        elif name in ("hmac.new", "hmac.digest", "hmac.HMAC"):
            self.add(node, Identity("HMAC", self.inner_hash(arg(2, "digest" if name == "hmac.digest" else "digestmod")), None, "mac"))
        elif name == "cryptography.hazmat.primitives.hmac.HMAC":
            self.add(node, Identity("HMAC", self.inner_hash(arg(1, "algorithm")), None, "mac"))
        elif name.startswith("hashlib."):
            self.hashlib_call(node, name, arg, kw)
        elif name.startswith(HASHES) and hash_identity(name.rsplit(".", 1)[-1]).resolved:
            self.add(node, hash_identity(name.rsplit(".", 1)[-1]))
        elif name.startswith("Crypto.Hash.") and method == "new":
            self.add(node, hash_identity(name.split(".")[2]))
        elif name == "Crypto.Cipher.ARC4.ARC4Cipher":
            self.add(node, Identity("RC4", None, None, "cipher"))
        elif name.startswith("Crypto.Cipher.") and method == "new":
            mode = (self.dotted(arg(1, "mode")) or "").rpartition("MODE_")[2] or None
            family = CIPHER_NAMES.get(name.split(".")[2])
            self.add(node, Identity(family, None, mode, "cipher") if family else unresolved("cipher", name))
        elif name.endswith(("ciphers.Cipher", "ciphers.base.Cipher")) or ".ciphers.algorithms." in name:
            self.cipher_call(node, name, arg)
        elif name in ("jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode"):
            self.jwt_call(node, arg, kw, name.removeprefix("jose."))
        elif name in ("authlib.jose.jwt.encode", "joserfc.jwt.encode"):         # these name the algorithm in the token's header
            header = arg(0, "header")
            chosen = [self.value(v) for k, v in zip(header.keys, header.values) if self.value(k) == "alg"] if isinstance(header, ast.Dict) else []
            self.add(node, jwt_identity(chosen[0]) if chosen and isinstance(chosen[0], str) else unresolved("signature"))
        elif name == "getattr" and len(node.args) > 1 and self.dotted(node.args[0]) == "hashlib" and isinstance(self.value(node.args[1]), str):
            if (identity := hash_identity(self.value(node.args[1]))).resolved:
                self.add(node, identity, "linked")
        elif name == "ssl.SSLContext":
            protocol = (self.dotted(arg(0, "protocol")) or "").rsplit(".", 1)[-1]
            return _Context({"PROTOCOL_TLS_SERVER": "server", "PROTOCOL_TLS_CLIENT": "client"}.get(protocol))
        elif name == "ssl.create_default_context":
            return _Context("server" if (self.dotted(arg(0, "purpose")) or "").endswith("CLIENT_AUTH") else "client")
        elif method in ("set_groups", "set_ecdh_curve") and node.args:
            self.tls_groups(node, method, owner)
        return None

    def key_method(self, node, owner):
        """key.sign(data, padding.PSS(...)) and friends: the argument tells the scheme."""
        for a in node.args + [k.value for k in node.keywords]:
            full = self.dotted(a.func if isinstance(a, ast.Call) else a) or ""
            leaf = full.rsplit(".", 1)[-1]
            if full.startswith(ASYM + "padding."):
                function = "signature" if node.func.attr in ("sign", "verify") else "encryption"
                return self.use_key(node, owner, "RSA", leaf, function)
            if full == ASYM + "ec.ECDSA":
                return self.use_key(node, owner, "ECDSA", None, "signature")
            if full == ASYM + "ec.ECDH":
                return self.use_key(node, owner, "ECDH", None, "key-exchange")

    def inner_hash(self, node):
        """The hash inside an HMAC or a key derivation, written the way the other modules write it, or None."""
        text = self.value(node)
        inner = node.func if isinstance(node, ast.Call) else node
        full = self.dotted(inner) or ""
        if not isinstance(text, str) and full.startswith(("hashlib.", HASHES, "Crypto.Hash.")):
            text = full.rsplit(".", 1)[-1]
        identity = hash_identity(text) if isinstance(text, str) else None
        if not identity or not identity.resolved:
            return None
        self.done |= {id(node), id(inner)}
        self.called.add(full)               # counted here, so its import is not listed as well
        return identity.family.replace("SHA-", "SHA")

    def visit_Attribute(self, node):
        """hashlib.md5 without a call: handed to something else, so present but not seen in use."""
        full = self.dotted(node) or ""
        if id(node) not in self.done and full.startswith(("hashlib.", HASHES)):
            identity = hash_identity(full.rsplit(".", 1)[-1])
            if identity.resolved:
                self.add(node, identity, "linked")
        self.generic_visit(node)

    def hashlib_call(self, node, name, arg, kw):
        leaf = name.split(".", 1)[1]
        if leaf == "new":
            chosen = self.value(arg(0, "name"))
            identity = hash_identity(chosen) if isinstance(chosen, str) else unresolved("hash")
        else:
            identity = hash_identity(leaf)
            if not identity.resolved:      # pbkdf2_hmac, file_digest ... are not plain hashes
                return
        flag = kw.get("usedforsecurity")
        self.add(node, identity, security_use=not (isinstance(flag, ast.Constant) and flag.value is False))

    def cipher_call(self, node, name, arg):
        algorithm, mode = node, None
        if name.endswith(".Cipher"):
            algorithm, m = arg(0, "algorithm"), arg(1, "mode")
            mode = (self.dotted(m.func if isinstance(m, ast.Call) else m) or "").rsplit(".", 1)[-1] or None
        if isinstance(algorithm, ast.Call):
            family = CIPHER_NAMES.get((self.dotted(algorithm.func) or "").rsplit(".", 1)[-1])
            if family:
                self.done.add(id(algorithm))
                self.add(node, Identity(family, None, mode, "cipher"))

    def jwt_call(self, node, arg, kw, name):
        chosen = arg(2, "algorithm") if name == "jwt.encode" else kw.get("algorithms")
        chosen = chosen.elts if isinstance(chosen, (ast.List, ast.Tuple)) else [chosen]
        for c in chosen:
            alg = self.value(c)
            identity = jwt_identity(alg) if isinstance(alg, str) else unresolved("signature")
            if identity.family == "RSA":
                self.use_key(node, arg(1, "key"), "RSA", identity.scheme, "signature")
            else:
                self.add(node, identity)

    def tls_groups(self, node, method, owner):
        context = self.tracked(owner)
        role = context.role if isinstance(context, _Context) else None
        if method == "set_ecdh_curve":      # Python applies this to server sockets only
            role = "server"
        if role is None:
            self.out.gaps.append(f"{self.path}:{node.lineno}: cannot tell if this TLS setting is for a server or a client")
        text = self.value(node.args[0])
        if not isinstance(text, str):
            self.add(node, unresolved("key-exchange"), role=role)
            return
        for group in parse_group_list(text):
            self.add(node, group_identity(group), role=role)

    def ports(self, node, name, arg, kw):
        leaf = name.rsplit(".", 1)[-1] or getattr(node.func, "attr", "")
        port = None
        if leaf in SERVERS or leaf == "bind":
            address = arg(0, "server_address")
            port = address.elts[1] if isinstance(address, ast.Tuple) and len(address.elts) > 1 else None
        elif leaf in ("run", "serve") and "port" in kw:
            port = kw["port"]
        if port is None:
            return
        number = self.value(port)
        if number == 0:             # "any free port": says nothing about where it listens
            return
        if isinstance(number, int):
            self.out.listens.append((number, node.lineno))
        else:
            self.out.gaps.append(f"{self.path}:{node.lineno}: listening port is decided at run time")

    # --- imports that were never called ---
    def finish(self):
        for local, target in self.imports.items():
            identity = IMPORTS.get(target)
            if identity and not any(c == target or c.startswith(target + ".") for c in self.called):
                self.symbols = []
                self.add(self.import_lines[local], identity, "linked", unused=local not in self.loads)
        self.out.findings.sort(key=lambda f: f.line)
        return self.out


def scan_source(text, path):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError) as error:
        return SourceResult(gaps=[f"{path}: could not be parsed ({error.__class__.__name__})"])
    scanner = _Scanner(tree, path)
    scanner.visit(tree)
    return scanner.finish()
