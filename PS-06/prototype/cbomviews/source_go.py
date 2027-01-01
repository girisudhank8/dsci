"""Find cryptography and listening ports in Go source, without compiling it.

Go picks an algorithm by package and function, as in md5.New() or
rsa.GenerateKey(rand.Reader, 2048), so the work is knowing which package a name
stands for and following values. It follows constants, variables and parameters
inside one package, which is one folder. As in the Java module, the order of
statements is ignored: a variable that may hold two values lists both.
"""
import re
from dataclasses import dataclass, field

import tree_sitter_go
from tree_sitter import Language, Parser

from .identity import Identity, curve, group_identity, hash_identity, jca_signature, jwt_identity, pqc_identity, unresolved
from .model import Finding, SourceResult

PARSER = Parser(Language(tree_sitter_go.language()))
MAX_DEPTH = 50

HASH_PACKAGES = {"crypto/md5": "MD5", "crypto/sha1": "SHA1", "crypto/sha256": "SHA", "crypto/sha512": "SHA", "crypto/sha3": "SHA3-",
                 "golang.org/x/crypto/sha3": "SHA3-", "golang.org/x/crypto/md4": "MD4", "golang.org/x/crypto/blake2b": "BLAKE2b",
                 "golang.org/x/crypto/blake2s": "BLAKE2s"}
RSA_USE = {"SignPKCS1v15": ("PKCS1v15", "signature", 1), "VerifyPKCS1v15": ("PKCS1v15", "signature", 0), "SignPSS": ("PSS", "signature", 1),
           "VerifyPSS": ("PSS", "signature", 0), "EncryptOAEP": ("OAEP", "encryption", 2), "DecryptOAEP": ("OAEP", "encryption", 2),
           "EncryptPKCS1v15": ("PKCS1v15", "encryption", 1), "DecryptPKCS1v15": ("PKCS1v15", "encryption", 1)}     # last: which argument is the key
ECDSA_USE = {"Sign": 1, "SignASN1": 1, "Verify": 0, "VerifyASN1": 0}
BLOCKS = {"crypto/aes.NewCipher": "AES", "crypto/des.NewCipher": "DES", "crypto/des.NewTripleDESCipher": "3DES",
          "golang.org/x/crypto/blowfish.NewCipher": "Blowfish"}
MODES = {"NewGCM": "GCM", "NewGCMWithNonceSize": "GCM", "NewGCMWithTagSize": "GCM", "NewGCMWithRandomNonce": "GCM", "NewCBCEncrypter": "CBC",
         "NewCBCDecrypter": "CBC", "NewCTR": "CTR", "NewCFBEncrypter": "CFB", "NewCFBDecrypter": "CFB", "NewOFB": "OFB"}
MAKERS = {"crypto/rsa.GenerateKey", "crypto/ecdsa.GenerateKey", *BLOCKS}
XC = "golang.org/x/crypto/"
FIXED = {"crypto/rc4.NewCipher": Identity("RC4", None, None, "cipher"),
         XC + "chacha20poly1305.New": Identity("ChaCha20-Poly1305", None, None, "cipher"),
         XC + "chacha20poly1305.NewX": Identity("ChaCha20-Poly1305", None, None, "cipher"),
         XC + "scrypt.Key": Identity("scrypt", None, None, "key-derivation"),
         XC + "argon2.IDKey": Identity("Argon2id", None, None, "key-derivation"), XC + "argon2.Key": Identity("Argon2i", None, None, "key-derivation"),
         XC + "bcrypt.GenerateFromPassword": Identity("bcrypt", None, None, "key-derivation"),
         XC + "bcrypt.CompareHashAndPassword": Identity("bcrypt", None, None, "key-derivation")}
for _package in ("crypto/ed25519", XC + "ed25519"):
    FIXED |= {f"{_package}.{n}": Identity("EdDSA", "Ed25519", None, "signature") for n in ("GenerateKey", "Sign", "Verify", "NewKeyFromSeed")}
for _size in ("768", "1024"):
    FIXED |= {f"crypto/mlkem.{n}{_size}": Identity(f"MLKEM{_size}", None, None, "key-exchange")
              for n in ("GenerateKey", "NewDecapsulationKey", "NewEncapsulationKey")}
# What takes a hash function: name -> (family, function, which argument)
TAKES_HASH = {"crypto/hmac.New": ("HMAC", "mac", 0), XC + "pbkdf2.Key": ("PBKDF2", "key-derivation", 4),
              "crypto/pbkdf2.Key": ("PBKDF2", "key-derivation", 0)}
TAKES_HASH |= {f"{p}hkdf.{n}": ("HKDF", "key-derivation", 0) for p in ("crypto/", XC) for n in ("New", "Key", "Extract", "Expand")}
TLS_USE = {"Listen": (2, "server"), "NewListener": (1, "server"), "Server": (1, "server"), "QUICServer": (0, "server"),
           "Dial": (2, "client"), "DialWithDialer": (3, "client"), "Client": (1, "client")}         # which argument is the tls.Config
TLS_FIELDS = {"TLSConfig": "server", "TLSClientConfig": "client"}
CIRCL = re.compile(r"github\.com/cloudflare/circl/(?:kem|sign|pke)/(?:\w+/)*(\w+)\.(\w+)")
STARTS = ("GenerateKey", "GenerateKeyPair", "NewKeyFromSeed", "Scheme", "Sign", "SignTo", "Verify")
ADDRESS = re.compile(r"[\w.\-\[\]:*]*:(\d+)")


@dataclass
class _Function:
    name: str
    params: list = field(default_factory=list)
    stores: dict = field(default_factory=dict)      # local name -> [_At or None]


@dataclass
class _Package:
    stores: dict = field(default_factory=dict)      # package constants and variables
    fields: dict = field(default_factory=dict)      # struct field -> [_At]
    calls: dict = field(default_factory=dict)       # (function name, number of arguments) -> [_At]


@dataclass(frozen=True)
class _At:
    """A syntax node together with the place it sits in."""
    node: object
    path: str
    package: object
    imports: object             # local name -> import path
    function: object            # _Function or None

    def to(self, node):
        return _At(node, self.path, self.package, self.imports, self.function) if node else None

    def child(self, name):
        return self.to(self.node.child_by_field_name(name))

    @property
    def id(self):
        return self.path, self.node.start_byte, self.node.end_byte, self.node.type

    @property
    def kind(self):
        return self.node.type

    @property
    def text(self):
        return self.node.text.decode("utf-8", "replace")

    @property
    def line(self):
        """The line of the function name, because a chained call can start much earlier."""
        name = self.node.child_by_field_name("function") if self.kind == "call_expression" else self.node
        return ((name and name.child_by_field_name("field")) or self.node).start_point[0] + 1

    @property
    def args(self):
        return _named(self.child("arguments"))

    def local(self, name):
        return bool(self.function) and (name in self.function.params or name in self.function.stores)


def _named(at):
    return [at.to(n) for n in at.node.named_children if n.type != "comment"] if at else []


def _package_name(path):
    """What an import is called in the code: the last part, without a version such as /v5 or .v3."""
    parts = [p for p in path.split("/") if not re.fullmatch(r"v\d+", p)]
    return re.sub(r"\.v\d+$", "", parts[-1]) if parts else path


class _Scanner:
    def __init__(self, files):
        self.out, self.places, self.done = SourceResult(), [], set()
        self.packages, self.settled = {}, {}        # settled: maker -> identities its key or block is used as
        for path, text in files.items():
            root = PARSER.parse(text.encode("utf-8", "replace")).root_node
            if root.has_error:
                self.out.gaps.append(f"{path}: some of this file could not be parsed")
            self._index(root, path, self.packages.setdefault(path.rpartition("/")[0], _Package()))

    # --- index ---
    def _index(self, root, path, package):
        imports, stack = {}, [(root, None)]
        while stack:
            node, function = stack.pop()
            at, kind = _At(node, path, package, imports, function), node.type
            if kind == "import_spec":
                target, name = at.child("path").text[1:-1], at.child("name")
                imports[name.text if name else _package_name(target)] = target
                continue
            if kind in ("function_declaration", "method_declaration"):
                function = _Function(at.child("name").text if at.child("name") else "?")
                receiver = at.child("receiver")
                function.stores.update((n, [None]) for n in self._names(receiver))
                function.params = self._names(at.child("parameters"))
            elif kind == "func_literal" and function:
                function.stores.update((n, [None]) for n in self._names(at.child("parameters")))
            elif kind in ("const_spec", "var_spec"):
                values = _named(at.child("value"))
                names = [at.to(n) for n in node.children_by_field_name("name") if n.type == "identifier"]
                self._store(at, names, values, declares=True)
            elif kind in ("short_var_declaration", "assignment_statement"):
                self._store(at, _named(at.child("left")), _named(at.child("right")), declares=kind[0] == "s")
            elif kind == "range_clause":
                self._store(at, _named(at.child("left")), [], declares=True)
            elif kind == "keyed_element" and len(_named(at)) == 2:
                key, value = _named(at)
                package.fields.setdefault(key.text, []).append(value.to(value.node.named_children[0]) if value.node.named_children else value)
            elif kind == "call_expression":
                called = at.child("function")
                name = called.child("field") if called.kind == "selector_expression" else called
                package.calls.setdefault((name.text if name else "", len(at.args)), []).append(at)
            if kind in ("call_expression", "selector_expression", "composite_literal", "assignment_statement"):
                self.places.append(at)
            stack += [(c, function) for c in reversed(node.named_children)]

    @staticmethod
    def _names(parameters):
        """Parameter names in order. One declaration can name several: (a, b int)."""
        found = []
        for p in _named(parameters):
            names = [n.text.decode() for n in p.node.children_by_field_name("name")]
            found += names or ["_"]
        return found

    @staticmethod
    def _store(at, names, values, declares):
        for i, name in enumerate(names):
            value = values[i] if len(values) == len(names) else values[0] if values and i == 0 else None    # key, err := f()
            if name.kind == "selector_expression":
                at.package.fields.setdefault(name.child("field").text, []).append(value)
            elif name.kind == "identifier" and name.text != "_":
                local = at.function and (declares or at.local(name.text))
                (at.function if local else at.package).stores.setdefault(name.text, []).append(value)

    # --- names and values ---
    def full(self, at):
        """"crypto/md5.New" for md5.New, or None if the name does not belong to an import."""
        if at is None or at.kind != "selector_expression":
            return None
        holder = at.child("operand")
        if holder.kind != "identifier" or holder.text not in at.imports or at.local(holder.text):
            return None
        return f"{at.imports[holder.text]}.{at.child('field').text}"

    def sources(self, at):
        """Every expression this one takes its value from, or None if it is a value itself."""
        kind = at.kind
        if kind in ("parenthesized_expression", "unary_expression", "literal_element"):
            return [at.to(at.node.named_children[-1])]
        if kind == "type_assertion_expression":
            return [at.child("operand")]
        if kind == "call_expression" and at.child("function").kind == "selector_expression" and at.child("function").child("field").text == "Public":
            return [at.child("function").child("operand")]
        if kind == "selector_expression" and not self.full(at):
            name = at.child("field").text
            return [at.child("operand")] if name == "PublicKey" else at.package.fields.get(name) or [None]
        if kind != "identifier" or at.text in ("nil", "true", "false"):
            return None
        name, function = at.text, at.function
        if function and name in function.stores:
            return function.stores[name]
        if function and name in function.params:
            place = function.params.index(name)
            calls = at.package.calls.get((function.name, len(function.params)), [])
            return [c.args[place] for c in calls] or [None]
        return at.package.stores.get(name) or [None]

    def leaves(self, at):
        """Follow every source, visiting each place once. An unknown source gives None."""
        seen, todo, found = set(), [at], []
        while todo:
            x = todo.pop()
            if x is None:
                found.append(None)
            elif x.id not in seen:
                seen.add(x.id)
                more = self.sources(x)
                if more is None:
                    found.append(x)
                else:
                    todo += more
        return found

    def values(self, at, depth=0):
        """(every known number or text, True if there can be no others)."""
        known, complete = set(), True
        for x in self.leaves(at) if at and depth < MAX_DEPTH else [None]:
            if x and x.kind == "int_literal":
                known.add(int(x.text.replace("_", ""), 0) if not re.match(r"0\d", x.text) else int(x.text, 8))
            elif x and x.kind in ("interpreted_string_literal", "raw_string_literal"):
                known.add(x.text[1:-1])
            elif x and x.kind == "binary_expression" and x.child("operator").text == "+":
                (left, a), (right, b) = self.values(x.child("left"), depth + 1), self.values(x.child("right"), depth + 1)
                known |= {p + q for p in left for q in right if type(p) is type(q)}
                complete = complete and a and b
            else:
                complete = False
        return known, complete

    def origin(self, at, makers=MAKERS):
        """The call that made this key or block, if there is exactly one."""
        found = {x.id: x for x in self.leaves(at) if x and x.kind == "call_expression" and self.full(x.child("function")) in makers} if at else {}
        return next(iter(found.values())) if len(found) == 1 else None

    def function_hash(self, name):
        """The hash behind crypto/sha256.New, crypto/sha256.Sum224 or crypto.SHA256."""
        package, _, leaf = (name or "").rpartition(".")
        if package == "crypto":
            leaf = leaf.replace("SHA3_", "SHA3-").replace("SHA512_", "SHA512/").replace("BLAKE2b_", "BLAKE2b ").split()[0]
            identity = hash_identity(leaf)
            return identity if identity.resolved else None
        m = re.fullmatch(r"(?:New|Sum)(\d*)(?:_(\d+))?", leaf)
        if package not in HASH_PACKAGES or not m:
            return None
        family = HASH_PACKAGES[package]
        if family.startswith("SHA") and family != "SHA1":
            size = m[1] or package[-3:]                         # sha256.New, sha512.Sum512_256
            family += f"{size}/{m[2]}" if m[2] else size
        return hash_identity(family)

    # --- findings ---
    def add(self, at, identity, evidence="called", **extra):
        self.out.findings.append(Finding("code", evidence, identity, at.path, at.line, at.function.name if at.function else "", **extra))

    def run(self):
        calls = [p for p in self.places if p.kind == "call_expression"]
        for at in calls:
            self.done.add(at.child("function").id)
        for at in calls:
            self.call(at, self.full(at.child("function")))
        for at in calls:                            # makers last: how the key is used settles what it is
            self.maker(at, self.full(at.child("function")))
        for at in self.places:
            if at.kind == "selector_expression":
                self.mention(at, self.full(at))
        self.tls_groups()
        for at in self.places:
            self.port(at)
        self.out.findings[:] = sorted(dict.fromkeys(self.out.findings), key=lambda f: (f.file, f.line))
        self.out.listens[:] = sorted(set(self.out.listens), key=lambda x: x[1])
        return self.out

    def call(self, at, name):
        package, _, leaf = (name or "").rpartition(".")
        if name in FIXED:
            self.add(at, FIXED[name])
        elif name in TAKES_HASH:
            family, function, place = TAKES_HASH[name]
            self.add(at, Identity(family, self.inner_hash(at.args[place] if len(at.args) > place else None), None, function))
        elif package == "crypto/rsa" and leaf in RSA_USE and len(at.args) > RSA_USE[leaf][2]:
            scheme, function, place = RSA_USE[leaf]
            self.use(at, at.args[place], "RSA", scheme, function)
            self.hashes_in(at)
        elif package == "crypto/ecdsa" and leaf in ECDSA_USE and len(at.args) > ECDSA_USE[leaf]:
            self.use(at, at.args[ECDSA_USE[leaf]], "ECDSA", None, "signature")
        elif package == "crypto/cipher" and leaf in MODES and at.args:
            if made := self.origin(at.args[0], set(BLOCKS)):
                self.settled.setdefault(made.id, []).append(Identity(BLOCKS[self.full(made.child("function"))], None, MODES[leaf], "cipher"))
        elif package == "crypto/ecdh" and (size := curve(leaf)):
            self.add(at, Identity("ECDH", size, None, "key-exchange"))
        elif leaf.startswith("MLDSA") and package in ("crypto/mldsa", "filippo.io/mldsa"):
            self.add(at, Identity("ML-DSA", leaf[5:], None, "signature"))
        elif (m := CIRCL.fullmatch(name or "")) and m[2] in STARTS:
            if identity := pqc_identity(re.sub(r"^(ml|slh)(kem|dsa)", r"\1-\2-", m[1]).rstrip("-")):
                self.add(at, identity)
        elif identity := self.function_hash(name):
            self.add(at, identity)
        elif at.child("function").kind == "identifier":         # build(), where build holds md5.New
            for x in self.leaves(at.child("function")):
                if x and (identity := self.function_hash(self.full(x))):
                    self.done.add(x.id)
                    self.add(at, identity)
        elif name is None and at.child("function").kind == "selector_expression":
            self.method(at, at.child("function"))

    def method(self, at, called):
        """crypto.SHA256.New(), or key.Sign(rand, digest, options) where the options say which scheme."""
        holder, leaf = called.child("operand"), called.child("field").text
        if leaf == "New" and self.full(holder) and (identity := self.function_hash(self.full(holder))):
            self.done.add(holder.id)
            self.add(at, identity)
        elif leaf in ("Sign", "Decrypt") and (made := self.origin(holder)):
            if self.full(made.child("function")) == "crypto/rsa.GenerateKey":
                wide = "PSSOptions" in at.args[-1].text or "OAEPOptions" in at.args[-1].text if at.args else False
                scheme = ("PSS" if leaf == "Sign" else "OAEP") if wide else "PKCS1v15"
                self.use(at, holder, "RSA", scheme, "signature" if leaf == "Sign" else "encryption")
            elif leaf == "Sign":
                self.use(at, holder, "ECDSA", None, "signature")
            self.hashes_in(at)

    def use(self, at, key, family, scheme, function):
        """Record a key's use, and give the line that made the key the same identity."""
        made = self.origin(key)
        for params in self.sizes(made) if made else [None]:
            identity = Identity(family, params, scheme, function)
            self.add(at, identity)
            if made:
                self.settled.setdefault(made.id, []).append(identity)

    def sizes(self, made):
        if self.full(made.child("function")) == "crypto/rsa.GenerateKey":
            known, complete = self.values(made.args[1]) if len(made.args) > 1 else (set(), False)
            return [str(v) for v in sorted(x for x in known if type(x) is int)] + ([] if complete else [None])
        named = (self.full(x.child("function")) for x in self.leaves(made.args[0]) if x and x.kind == "call_expression") if made.args else ()
        return sorted({curve(n.rpartition(".")[2]) for n in named if n and n.startswith("crypto/elliptic.")} - {None}) or [None]

    def maker(self, at, name):
        if name not in MAKERS:
            return
        if name in BLOCKS:
            found = self.settled.get(at.id) or [Identity(BLOCKS[name], None, None, "cipher")]
        else:
            found = self.settled.get(at.id) or [Identity("RSA" if "rsa" in name else "EC", s, None, "key") for s in self.sizes(at)]
        for identity in found:
            self.add(at, identity)

    def inner_hash(self, at):
        """The hash handed to an HMAC or a key derivation, written the way the other modules write it, or None."""
        found = {}
        for x in self.leaves(at) if at else []:
            identity = self.function_hash(self.full(x)) if x else None
            if not identity:
                return None
            found[identity.family] = x
        if len(found) != 1:
            return None
        self.done |= {x.id for x in found.values()}
        return next(iter(found)).replace("SHA-", "SHA")

    def hashes_in(self, at):
        """crypto.SHA256 as an argument of a signature: that hash really is used."""
        todo = list(at.args)
        while todo:
            x = todo.pop()
            identity = self.function_hash(self.full(x)) if (self.full(x) or "").startswith("crypto.") else None
            if identity:
                self.done.add(x.id)
                self.add(x, identity)
            todo += _named(x)

    def mention(self, at, name):
        """A name that is used without calling it: a token method, a certificate setting, or a hash handed on."""
        package, _, leaf = (name or "").rpartition(".")
        if at.id in self.done or not package:
            return
        if leaf.startswith("SigningMethod") and re.search(r"(golang-jwt|dgrijalva)/", package + "/") and re.search(r"\d$|EdDSA$", leaf):
            self.add(at, jwt_identity(leaf.removeprefix("SigningMethod")))
        elif package == "crypto/x509" and re.fullmatch(r"(MD2|MD5|SHA\d+)WithRSA(PSS)?|(EC)?DSAWithSHA\d+|PureEd25519", leaf):
            flipped = re.sub(r"^((?:EC)?DSA)With(SHA\d+)$", r"\2With\1", leaf).replace("RSAPSS", "RSAandMGF1").replace("Pure", "")
            for identity in jca_signature(flipped):
                if identity:
                    self.add(at, identity)
        elif identity := self.function_hash(name):
            self.add(at, identity, "linked")

    # --- TLS groups and ports ---
    def tls_groups(self):
        roles = {}                          # tls.Config -> {role}
        for at in self.places:
            name = self.full(at.child("function")) if at.kind == "call_expression" else None
            package, _, leaf = (name or "").rpartition(".")
            if package == "crypto/tls" and leaf in TLS_USE and len(at.args) > TLS_USE[leaf][0]:
                self._role(roles, at.args[TLS_USE[leaf][0]], TLS_USE[leaf][1])
        for package in self.packages.values():
            for name, role in TLS_FIELDS.items():
                for value in package.fields.get(name, []):
                    self._role(roles, value, role)
        for at in self.places:
            if at.kind == "composite_literal":
                for element in _named(at.child("body")):
                    pair = _named(element) if element.kind == "keyed_element" else []
                    if len(pair) == 2 and pair[0].text == "CurvePreferences":
                        self._groups(pair[1], roles.get(at.id, set()), element.line)
            elif at.kind == "assignment_statement":
                for left, right in zip(_named(at.child("left")), _named(at.child("right"))):
                    if left.kind == "selector_expression" and left.child("field").text == "CurvePreferences":
                        found = [roles.get(x.id, set()) for x in self.leaves(left.child("operand")) if x]
                        self._groups(right, set().union(*found), at.line)

    def _role(self, roles, value, role):
        for x in self.leaves(value):
            if x and x.kind == "composite_literal":
                roles.setdefault(x.id, set()).add(role)

    def _groups(self, value, roles, line):
        role = next(iter(roles)) if len(roles) == 1 else None
        for x in self.leaves(value):
            items = _named(x.child("body")) if x and x.kind == "composite_literal" else [None]
            for item in items:
                name = next((n for n in map(self.full, filter(None, self.leaves(item))) if n and n.startswith("crypto/tls.")), None) if item else None
                group = name.rpartition(".")[2].removeprefix("Curve") if name else None
                self.add(item or value, group_identity(group) if group else unresolved("key-exchange"), role=role)
        if role is None:
            self.out.gaps.append(f"{value.path}:{line}: cannot tell if this TLS setting is for a server or a client")

    def port(self, at):
        place, sure = None, True
        if at.kind == "call_expression":
            called, args = at.child("function"), at.args
            leaf = called.child("field").text if called.kind == "selector_expression" else ""
            name = self.full(called)
            if leaf in ("ListenAndServe", "ListenAndServeTLS") and name and args:
                place = args[0]
            elif name in ("net.Listen", "crypto/tls.Listen") and len(args) > 1:
                place = args[1] if any(str(v).startswith("tcp") for v in self.values(args[0])[0]) else None
            elif leaf in ("Run", "RunTLS", "Start", "StartTLS", "Listen") and not name and args:        # gin, echo, fiber
                place, sure = args[0], False
        elif at.kind == "composite_literal" and self.type_name(at) == "net/http.Server":
            pairs = [_named(e) for e in _named(at.child("body")) if e.kind == "keyed_element"]
            place = next((p[1] for p in pairs if len(p) == 2 and p[0].text == "Addr"), None)
        if place is None:
            return
        found = [self.address(x) for x in self.leaves(place)]
        self.out.listens += [(n, at.line) for n in found if n]
        if sure and None in found:
            self.out.gaps.append(f"{at.path}:{at.line}: listening port is decided at run time")

    def type_name(self, at):
        kind = at.child("type")
        if kind is None or kind.kind != "qualified_type":
            return ""
        return f"{at.imports.get(kind.child('package').text, '?')}.{kind.child('name').text}"

    def address(self, at):
        """The port in ":8080", host + ":8080", fmt.Sprintf(":%d", port) or net.JoinHostPort(host, port). None: not known."""
        if at is None:
            return None
        if at.kind == "binary_expression":
            known, complete = self.values(at)
            if not complete:                # the host is unknown, but the port may still be written there
                return self.address(at.child("right"))
        else:
            known, complete = self.values(at)
        if at.kind == "call_expression" and at.args:
            name, last = self.full(at.child("function")), self.values(at.args[-1])
            pattern = self.values(at.args[0])[0]
            if name == "net.JoinHostPort" or name == "fmt.Sprintf" and any(re.search(r":%[dsv]$", str(p)) for p in pattern):
                known, complete = {f":{v}" for v in last[0]}, last[1]
        ports = {int(m[1]) for v in known if isinstance(v, str) and (m := ADDRESS.fullmatch(v))}
        return next(iter(ports)) if complete and len(ports) == 1 else None


def scan_files(files):
    """Scan {path: Go text}. Files in one folder are one package."""
    return _Scanner(files).run()
