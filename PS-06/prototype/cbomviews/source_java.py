"""Find cryptography and listening ports in Java source, without compiling it.

Java picks algorithms by text, as in Cipher.getInstance("RSA/ECB/PKCS1Padding"),
so the work is finding every value that text can have. It follows constants,
fields, wrapper methods and constructors across all files of one service. The
order of statements is ignored: if a variable may hold two values, both are
listed. Anything decided at run time is reported as unresolved.
"""
import re
from dataclasses import dataclass, field

import tree_sitter_java
from tree_sitter import Language, Parser

from .identity import (Identity, curve, group_identity, hash_identity, java_family, jca_cipher, jca_signature,
                       jwt_identity, parse_group_list, pqc_identity, unresolved)
from .model import Finding, SourceResult

PARSER = Parser(Language(tree_sitter_java.language()))
MAX_JOINED = 200                    # parts in one "a" + "b" + ... before giving up
MAX_VALUES = 64                     # texts one expression may build before giving up
NOTHING = (frozenset(), False)      # no known value, and there may be others

# Classes whose getInstance(name) picks an algorithm, and what an unknown name would be for.
FACTORIES = {
    "java.security.MessageDigest": "hash", "java.security.Signature": "signature",
    "java.security.KeyPairGenerator": "key", "javax.crypto.Cipher": "cipher", "javax.crypto.Mac": "mac",
    "javax.crypto.KeyAgreement": "key-exchange", "javax.crypto.KEM": "key-exchange", "javax.crypto.KeyGenerator": "key",
    "javax.crypto.SecretKeyFactory": "key",
}
KNOWN = set(FACTORIES) | {
    "java.net.ServerSocket", "java.net.InetSocketAddress", "com.sun.net.httpserver.HttpServer",
    "com.sun.net.httpserver.HttpsServer", "io.jsonwebtoken.SignatureAlgorithm", "com.auth0.jwt.algorithms.Algorithm",
}
KEY_EXCHANGE_CURVES = {"X25519", "X448"}
SYMMETRIC = {"KeyGenerator", "SecretKeyFactory"}         # these make keys for ciphers and MACs
SAME_KEY = {"generateKeyPair", "genKeyPair", "getPrivate", "getPublic"}
SERVER_TYPES = {"SSLServerSocket": "server", "HttpsParameters": "server", "SSLSocket": "client"}
METHODS = ("method_declaration", "constructor_declaration", "compact_constructor_declaration")
CLASSES = ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration")
SPRING_PORT = re.compile(r"^\s*server\.port\s*[=:]\s*(.*?)\s*$", re.M)


@dataclass
class _Method:
    name: str
    owner: object = None                            # _Class
    params: list = field(default_factory=list)      # names, in order
    types: dict = field(default_factory=dict)       # variable or parameter -> declared type
    stores: dict = field(default_factory=dict)      # local variable -> [value node]
    returns: list = field(default_factory=list)


@dataclass
class _Class:
    name: str
    outer: object = None
    within: object = None                           # the method an anonymous class was written in
    parents: set = field(default_factory=set)       # names after extends and implements
    fields: dict = field(default_factory=dict)      # field -> [_At]
    types: dict = field(default_factory=dict)
    methods: dict = field(default_factory=dict)     # name -> [_Method]


@dataclass
class _File:
    path: str
    package: str = ""
    imports: dict = field(default_factory=dict)     # simple name -> full name
    wildcards: list = field(default_factory=list)
    static: dict = field(default_factory=dict)      # member -> class it comes from


@dataclass(frozen=True)
class _At:
    """A syntax node together with the place it sits in."""
    node: object
    file: object
    owner: object       # _Class
    method: object      # _Method or None

    def to(self, node):
        return _At(node, self.file, self.owner, self.method)

    @property
    def id(self):
        return self.file.path, self.node.start_byte, self.node.end_byte, self.node.type

    def child(self, name):
        node = self.node.child_by_field_name(name)
        return self.to(node) if node else None

    @property
    def text(self):
        return self.node.text.decode("utf-8", "replace")

    @property
    def line(self):
        """The line of the method name, because a chained call can start much earlier."""
        name = self.node.child_by_field_name("name")
        return (name or self.node).start_point[0] + 1

    @property
    def args(self):
        node = self.node.child_by_field_name("arguments")
        return [self.to(n) for n in node.named_children if "comment" not in n.type] if node else []

    @property
    def symbol(self):
        parts, c = [self.method.name] if self.method else [], self.owner
        while c:
            parts, c = [c.name] + parts, c.outer
        return ".".join(parts)

    @property
    def called(self):
        return self.child("name").text if self.node.type == "method_invocation" else ""


def _parents(node):
    """Every type named after extends or implements."""
    found, todo = set(), [c for c in node.children if c.type in ("superclass", "super_interfaces", "extends_interfaces")]
    while todo:
        n = todo.pop()
        if n.type == "type_identifier":
            found.add(n.text.decode())
        todo += n.named_children
    return found


def _identifiers(node):
    return [c.text.decode() for c in node.named_children if c.type in ("identifier", "scoped_identifier")]


class _Project:
    """Everything known about one service before looking for cryptography."""

    def __init__(self, files):
        self.out, self.classes, self.packages = SourceResult(), {}, set()
        self.invocations, self.creations, self.accesses = [], [], []    # _At
        self.by_name, self.memo, self.origins = {}, {}, {}
        for path, text in files.items():
            tree = PARSER.parse(text.encode("utf-8", "replace"))
            if tree.root_node.has_error:
                self.out.gaps.append(f"{path}: some of this file could not be parsed")
            self._index(tree.root_node, _File(path))
        for at in self.invocations:
            self.by_name.setdefault((at.called, len(at.args)), []).append(at)
        for at in self.creations:
            self.by_name.setdefault((_simple(at.child("type")), len(at.args)), []).append(at)

    # --- index ---
    def _index(self, root, file):
        stack = [(root, None, None)]
        while stack:
            node, owner, method = stack.pop()
            kind = node.type
            at = _At(node, file, owner, method)
            if kind == "package_declaration":
                file.package = _identifiers(node)[0]
            elif kind == "import_declaration":
                self._import(node, file)
                continue
            elif kind in CLASSES:
                owner, method = _Class(at.child("name").text if at.child("name") else "?", owner, None, _parents(node)), None
                self.classes.setdefault(owner.name, []).append(owner)
                self.packages.add((file.package, owner.name))
            elif kind in METHODS and owner:
                method = self._method(at, owner)
            elif kind == "variable_declarator":
                self._declare(at)
            elif kind == "assignment_expression":
                self._assign(at)
            elif kind == "return_statement" and method and node.named_children:
                method.returns.append(at.to(node.named_children[0]))
            elif kind == "method_invocation" and at.child("name"):
                self.invocations.append(at)
            elif kind == "object_creation_expression" and at.child("type"):
                self.creations.append(at)
                if any(c.type == "class_body" for c in node.named_children):
                    owner, method = _Class(_simple(at.child("type")), owner, method, {_simple(at.child("type"))}), None
            elif kind == "field_access":
                self.accesses.append(at)
            stack += [(c, owner, method) for c in reversed(node.named_children)]

    def _import(self, node, file):
        name = _identifiers(node)
        if not name:
            return
        words = {c.type for c in node.children}
        if "static" in words and "asterisk" not in words:
            holder, _, member = name[0].rpartition(".")
            file.static[member] = holder.rpartition(".")[2]
        elif "asterisk" in words:
            file.wildcards.append(name[0])
        else:
            file.imports[name[0].rpartition(".")[2]] = name[0]

    def _method(self, at, owner):
        method = _Method(at.child("name").text if at.child("name") else owner.name, owner)
        params = at.child("parameters")
        for p in params.node.named_children if params else []:
            name, kind = p.child_by_field_name("name"), p.child_by_field_name("type")
            if name:
                method.params.append(name.text.decode())
                method.types[method.params[-1]] = kind.text.decode() if kind else ""
        owner.methods.setdefault(method.name, []).append(method)
        return method

    def _declare(self, at):
        name, value, kind = at.child("name"), at.child("value"), at.node.parent.child_by_field_name("type")
        if at.owner is None or name is None:
            return
        holder = at.method or at.owner
        holder.types[name.text] = kind.text.decode() if kind else ""
        slot = holder.stores if at.method else holder.fields
        slot.setdefault(name.text, [])
        if value:
            slot[name.text].append(value)

    def _assign(self, at):
        left, value, method = at.child("left"), at.child("right"), at.method
        if at.owner is None or left is None or value is None:
            return
        if left.node.type == "identifier" and method and (left.text in method.stores or left.text in method.params):
            method.stores.setdefault(left.text, []).append(value)
        elif left.node.type == "identifier":
            at.owner.fields.setdefault(left.text, []).append(value)
        elif left.node.type == "field_access" and left.child("object").text == "this":
            at.owner.fields.setdefault(left.child("field").text, []).append(value)

    # --- names ---
    def full_name(self, at):
        """The class a name stands for, using Java's own order: import, same package, wildcard."""
        text = at.text.split("<")[0]
        if "." in text:
            return text
        if text in at.file.imports:
            return at.file.imports[text]
        if (at.file.package, text) in self.packages:
            return f"{at.file.package}.{text}"
        return next((k for k in KNOWN if k.rpartition(".")[2] == text and k.rpartition(".")[0] in at.file.wildcards), text)

    def sources(self, at):
        """Every expression that can supply this name, or [None] if the name is unknown."""
        name, method, owner = at.text, at.method, at.owner
        if at.node.type == "field_access":
            holder, name = at.child("object").text, at.child("field").text
            return self._field([owner] if holder == "this" else self.classes.get(holder.rpartition(".")[2], []), name)
        while owner:
            if method and name in method.params:
                place = method.params.index(name)
                calls = [c for c in self.by_name.get((method.name, len(method.params)), []) if self.may_call(c, method)]
                return method.stores.get(name, []) + [c.args[place] for c in calls] or [None]
            if method and name in method.stores:
                return method.stores[name]
            if name in owner.fields:
                return owner.fields[name]
            method, owner = owner.within, owner.outer
        return self._field(self.classes.get(at.file.static.get(name), []), name)

    @staticmethod
    def _field(owners, name):
        return [v for o in owners if o for v in o.fields.get(name, [])] or [None]

    # --- who can call what ---
    def ancestors(self, names):
        found, todo = set(), list(names)
        while todo:
            name = todo.pop()
            if name not in found:
                found.add(name)
                todo += [p for c in self.classes.get(name, []) for p in c.parents]
        return found

    def may_call(self, call, method):
        """Could this call reach this method? Unknown receivers count as yes."""
        if call.node.type == "object_creation_expression":
            return True
        target, receiver, callers = self.ancestors({method.owner.name} | method.owner.parents), call.child("object"), []
        if receiver is None or receiver.text in ("this", "super"):
            owner = call.owner
            while owner:
                callers.append(owner)
                owner = owner.outer
            return (call.called in call.file.static or
                    any(c.name in target or method.owner.name in self.ancestors({c.name} | c.parents) for c in callers))
        kind = self.declared_type(receiver) if receiver.node.type == "identifier" else ""
        kind = kind or (receiver.text if receiver.text in self.classes else "")
        kind = kind.split("<")[0]
        return kind in ("", "var") or kind in target or method.owner.name in self.ancestors({kind})

    # --- values ---
    def supply(self, at):
        """The expressions this one takes its value from. None means it is a value itself."""
        kind = at.node.type
        if kind == "parenthesized_expression":
            return [at.to(at.node.named_children[0])]
        if kind == "cast_expression":
            return [at.child("value")]
        if kind == "ternary_expression":
            return [at.child("consequence"), at.child("alternative")]
        if kind in ("identifier", "field_access"):
            return self.sources(at)
        if kind == "method_invocation":
            holder = at.child("object")
            owners = [at.owner] if holder is None or holder.text == "this" else self.classes.get(holder.text, [])
            methods = [m for o in owners if o for m in o.methods.get(at.called, []) if len(m.params) == len(at.args)]
            if methods:
                return [r for m in methods for r in m.returns] or [None]
            return [holder] if at.called in SAME_KEY else None
        return None

    def leaves(self, at):
        """Follow every supplier, visiting each place once. An unknown supplier gives None."""
        seen, todo, found = set(), [at], []
        while todo:
            x = todo.pop()
            if x is None:
                found.append(None)
            elif x.id not in seen:
                seen.add(x.id)
                more = self.supply(x)
                if more is None:
                    found.append(x)
                else:
                    todo += more
        return found

    def values(self, at, depth=0):
        """(every known value, True if there can be no others)."""
        if at is None or depth > MAX_JOINED:
            return NOTHING
        if at.id not in self.memo:
            self.memo[at.id] = NOTHING          # what a value built from itself sees
            parts = [self._value(leaf, depth) for leaf in self.leaves(at)]
            self.memo[at.id] = self._merge(parts)
        return self.memo[at.id]

    @staticmethod
    def _merge(parts):
        return frozenset().union(*(v for v, _ in parts)), bool(parts) and all(done for _, done in parts)

    def _value(self, at, depth):
        if at is None:
            return NOTHING
        kind = at.node.type
        if kind == "string_literal":
            return frozenset([at.text[1:-1]]), True
        if kind == "decimal_integer_literal":
            return frozenset([int(at.text.replace("_", "").rstrip("lL"))]), True
        if kind in ("true", "false"):
            return frozenset([kind == "true"]), True
        if kind == "binary_expression" and at.child("operator").text == "+":
            (left, a), (right, b) = self.values(at.child("left"), depth + 1), self.values(at.child("right"), depth + 1)
            if len(left) * len(right) > MAX_VALUES:
                return NOTHING
            return frozenset(x + y if type(x) is type(y) is int else f"{x}{y}" for x in left for y in right), a and b
        return NOTHING

    def origin(self, at):
        """The getInstance(...) call that an object came from, if there is exactly one."""
        if at is None:
            return None
        if at.id not in self.origins:
            found = {x.id: x for x in self.leaves(at) if x and x.called == "getInstance" and x.child("object")
                     and self.full_name(x.child("object")) in FACTORIES}
            self.origins[at.id] = next(iter(found.values())) if len(found) == 1 else None
        return self.origins[at.id]

    def declared_type(self, at):
        method, owner = at.method, at.owner
        while owner:
            for holder in (method, owner):
                if holder and at.text in holder.types:
                    return holder.types[at.text].rpartition(".")[2]
            method, owner = owner.within, owner.outer
        return ""


def _simple(at):
    return at.text.split("<")[0].rpartition(".")[2]


class _Scanner:
    def __init__(self, project):
        self.p, self.out = project, project.out
        self.sizes, self.keys = {}, {}      # generator -> {size}; user of a key -> generator

    def add(self, at, identity, **extra):
        self.out.findings.append(Finding("code", "called", identity, at.file.path, at.line, at.symbol, **extra))

    def run(self):
        for at in self.p.invocations:
            self.key_use(at)
        settled = {}                        # generator -> identities its key is used as
        for at in self.p.invocations:
            if at.called == "getInstance" and at.child("object"):
                self.factory(at, FACTORIES.get(self.p.full_name(at.child("object"))), settled)
        for at in self.p.invocations:       # generators last: how the key is used settles what it is
            if at.called == "getInstance" and self.kind(at) == "key" and _simple(at.child("object")) not in SYMMETRIC:
                for identity in settled.get(at.id) or self.generator(at):
                    self.add(at, identity)
        for at in self.p.accesses + self.p.invocations:
            self.jwt(at)
        for at in self.p.invocations + self.p.creations:
            self.port(at)
        for at in self.p.invocations:
            self.tls_groups(at)
        order = list(dict.fromkeys(self.out.findings))      # a value reached by two paths counts once
        self.out.findings[:] = sorted(order, key=lambda f: (f.file, f.line))
        self.out.listens.sort(key=lambda x: x[1])
        return self.out

    def names(self, at):
        """The algorithm names getInstance may receive. Only text counts."""
        values, complete = self.p.values(at.args[0]) if at.args else NOTHING
        texts = sorted(v for v in values if isinstance(v, str))
        return texts, complete and len(texts) == len(values)

    def kind(self, at):
        return FACTORIES.get(self.p.full_name(at.child("object"))) if at.child("object") else None

    # --- keys ---
    def key_use(self, at):
        """Remember generator sizes, and which key each Signature, Cipher and KeyAgreement gets."""
        place = {"initialize": 0, "initSign": 0, "initVerify": 0, "init": None}
        if at.called not in place or not at.args:
            return
        user = self.p.origin(at.child("object"))
        if user is None:
            return
        if at.called == "initialize":
            self.sizes.setdefault(user.id, set()).update(self.size(at.args[0]))
        elif self.kind(user) != "key":
            index = place[at.called]
            if index is None:
                index = 0 if self.kind(user) == "key-exchange" else 1       # KeyAgreement.init(key), Cipher.init(mode, key)
            made = self.p.origin(at.args[index]) if len(at.args) > index else None
            if made:
                self.keys[user.id] = made

    def size(self, at):
        """initialize(2048), new ECGenParameterSpec("secp256r1"), NamedParameterSpec.X25519 ..."""
        if at.node.type == "object_creation_expression" and at.args:
            return self.size(at.args[0])
        if at.node.type == "field_access" and _simple(at.child("object")) == "NamedParameterSpec":
            return {at.child("field").text.replace("_", "-")}
        return {str(v) for v in self.p.values(at)[0]}

    def generator(self, at):
        names, complete = self.names(at)
        sizes = self.sizes.get(at.id) or {None}
        found = [self.key_identity(n, s) for n in names for s in sorted(sizes, key=str)]
        return found + ([] if complete else [unresolved("key")])

    @staticmethod
    def key_identity(name, size):
        if post_quantum := pqc_identity(size or "") or pqc_identity(name):
            return post_quantum
        upper = name.upper()
        if upper in ("RSA", "RSASSA-PSS"):
            return Identity("RSA", size, None, "key")
        if upper in ("DSA", "DH", "DIFFIEHELLMAN"):
            return Identity("DSA" if upper == "DSA" else "DH", size, None, "key")
        if upper in ("EC", "ECDSA", "ECDH"):
            return Identity("EC", curve(size or "") or size, None, "key")
        if upper == "XDH" or upper in KEY_EXCHANGE_CURVES:
            return Identity("ECDH", size if upper == "XDH" else upper, None, "key-exchange")
        return jca_signature(name)[0] if upper.startswith("ED") else unresolved("key", name)

    # --- algorithms ---
    def factory(self, at, kind, settled):
        if kind is None or not at.args:
            return
        if kind == "key":
            if _simple(at.child("object")) in SYMMETRIC:
                self.symmetric_key(at)
            return
        names, complete = self.names(at)
        made = self.keys.get(at.id)
        for name in names:
            identity, digest = self.named(kind, name)
            if made and identity.resolved and identity.params is None:
                size = next(iter(self.sizes.get(made.id, ())), None) if len(self.sizes.get(made.id, ())) == 1 else None
                params = (curve(size or "") or size) if identity.family.startswith("EC") else size
                identity = Identity(identity.family, params, identity.scheme, identity.function)
            if made:
                settled.setdefault(made.id, []).append(identity)
            self.add(at, identity)
            if digest:
                self.add(at, digest)
        if not complete:
            self.add(at, unresolved(kind))

    @staticmethod
    def named(kind, name):
        if kind == "hash":
            return hash_identity(name), None
        if kind == "signature":
            return jca_signature(name)
        if kind == "cipher":
            return jca_cipher(name), None
        if kind == "mac":
            digest = re.fullmatch(r"Hmac(.+)", name, re.I)
            return Identity("HMAC", digest[1].upper().replace("-", ""), None, "mac") if digest else unresolved("mac", name), None
        if post_quantum := pqc_identity(name):
            return post_quantum, None
        upper = name.upper()
        if upper in ("ECDH", "XDH") or upper in KEY_EXCHANGE_CURVES:
            return Identity("ECDH", upper if upper in KEY_EXCHANGE_CURVES else None, None, "key-exchange"), None
        if upper in ("DH", "DIFFIEHELLMAN"):
            return Identity("DH", None, None, "key-exchange"), None
        return unresolved(kind, name), None

    def symmetric_key(self, at):
        names, complete = self.names(at)
        for name in names:
            based = re.fullmatch(r"PBEWith.+And(\w+)", name, re.I)
            family, size = java_family(based[1] if based else name)
            if derived := re.fullmatch(r"PBKDF2WithHmac(.+)", name, re.I):
                self.add(at, Identity("PBKDF2", derived[1].upper().replace("-", ""), None, "key-derivation"))
            elif family:
                self.add(at, Identity(family, size, None, "key"))
            else:
                self.add(at, self.named("mac", name)[0] if name.lower().startswith("hmac") else unresolved("key", name))
        if not complete:
            self.add(at, unresolved("key"))

    def jwt(self, at):
        """SignatureAlgorithm.RS256 (jjwt) and Algorithm.RSA256(...) (auth0)."""
        holder = at.child("object")
        if holder is None:
            return
        name = self.p.full_name(holder) if holder.node.type in ("identifier", "scoped_type_identifier", "field_access") else ""
        if at.node.type == "field_access" and name == "io.jsonwebtoken.SignatureAlgorithm":
            self.add(at, jwt_identity(at.child("field").text))
        elif name == "com.auth0.jwt.algorithms.Algorithm" and (m := re.fullmatch(r"(RSA|ECDSA|HMAC)(\d+)", at.called)):
            self.add(at, jwt_identity({"RSA": "RS", "ECDSA": "ES", "HMAC": "HS"}[m[1]] + m[2]))

    # --- ports and TLS groups ---
    def port(self, at):
        place = None
        if at.node.type == "object_creation_expression":
            if self.p.full_name(at.child("type")) == "java.net.ServerSocket" and at.args:
                place = at.args[0]
        elif at.called == "createServerSocket" and at.args:
            place = at.args[0]
        elif at.called in ("bind", "create") and at.args and at.args[0].node.type == "object_creation_expression":
            address, holder = at.args[0], at.child("object")
            serves = at.called == "bind" or (holder and self.p.full_name(holder).startswith("com.sun.net.httpserver."))
            if serves and _simple(address.child("type")) == "InetSocketAddress" and address.args:
                place = address.args[-1]
        if place is None:
            return
        numbers, complete = self.p.values(place)
        self.out.listens += [(n, at.line) for n in sorted(x for x in numbers if type(x) is int and x)]
        if not complete:
            self.out.gaps.append(f"{at.file.path}:{at.line}: listening port is decided at run time")

    def tls_groups(self, at):
        if at.called == "setNamedGroups" and at.args:
            places = []
            for x in self.p.leaves(at.args[0]):
                inner = x.child("value") if x and x.node.type == "array_creation_expression" else x
                places += [x.to(n) for n in inner.node.named_children] if inner and inner.node.type == "array_initializer" else []
            role = self.role(at)
        elif at.called == "setProperty" and len(at.args) == 2 and "jdk.tls.namedGroups" in self.p.values(at.args[0])[0]:
            places, role = [at.args[1]], None           # this property applies to both directions
        else:
            return
        complete = bool(places) and all(self.p.values(p)[1] for p in places)
        ordered = [v for p in places for v in sorted(map(str, self.p.values(p)[0]))]
        for name in ordered:
            for group in name.split(","):
                self.add(at, group_identity(parse_group_list(group)[0]), role=role)
        if not complete:
            self.add(at, unresolved("key-exchange"), role=role)
        if role is None:
            self.out.gaps.append(f"{at.file.path}:{at.line}: cannot tell if this TLS setting is for a server or a client")

    def role(self, at):
        """Find who receives these SSLParameters in the same method."""
        settings = at.child("object")
        for x in self.p.invocations:
            if x.called == "setSSLParameters" and x.method is at.method and x.args and settings and x.args[0].text == settings.text:
                receiver = x.child("object")
                return SERVER_TYPES.get(self.p.declared_type(receiver)) if receiver else None
        return None


def scan_files(files):
    """Scan {path: Java text} as one program."""
    return _Scanner(_Project(files)).run()


def spring_port(text, path):
    """server.port in application.properties."""
    result = SourceResult()
    for m in SPRING_PORT.finditer(text):
        line = text.count("\n", 0, m.start(1)) + 1
        if m[1].isdigit():
            result.listens += [(int(m[1]), line)] if int(m[1]) else []
        else:
            result.gaps.append(f"{path}:{line}: listening port is decided at run time")
    return result
