"""Read TLS settings and keys from Kubernetes files (YAML) and Terraform files (HCL).

Both become the same server blocks as an nginx file, so every later step works on them unchanged.
These files never say at which address a service is reached. The owner writes that in estate.toml:

    [addresses]
    "Ingress/permits" = "127.0.0.1:18454"
    "aws_lb_listener.forms" = "127.0.0.1:18455"

A value that only exists at run time is reported as a gap and never guessed. Helm templates are not rendered.
"""
import base64
import binascii
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml
from cryptography import x509

from .certs import public_facts
from .config_nginx import ConfigResult, ServerBlock, scan_config
from .identity import Identity, curve, group_identity, group_name, parse_group_list, pqc_identity, unresolved
from .model import Finding, Protocol

GO_CURVES = {"P-256": "CurveP256", "P-384": "CurveP384", "P-521": "CurveP521"}
INGRESS = Protocol("TLS", "ssl-ecdh-curve", "a controller image with OpenSSL 3.5 or later", group_name, "the ConfigMap of the ingress controller for",
                   "Check that the controller has loaded its ConfigMap and that its image has OpenSSL 3.5 or later")
TRAEFIK = Protocol("TLS", "curvePreferences", "Traefik built with Go 1.24 or later", lambda i: GO_CURVES.get(i.params) or group_name(i), "the TLSOption at",
                   "Check that the router uses this TLSOption and that Traefik was built with Go 1.24 or later", separator=", ")
ENVOY = Protocol("TLS", "ecdhCurves", "an Envoy release that supports X25519MLKEM768", group_name, "the ClientTrafficPolicy at",
                 "Check that the gateway has accepted this policy and that its Envoy supports X25519MLKEM768", separator=", ")
AWS_WORDS = Protocol("TLS", "ssl_policy", "a security policy with PQ in its name", group_name, "the listener at",
                     "Run terraform plan to see whether the listener was changed by hand")


def _policies():
    for line in (Path(__file__).parent / "aws-policies.txt").read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            name, versions, groups, nearest = line.split(" | ")
            yield "ELBSecurityPolicy-" + name, groups.split(), versions.split(), nearest


_TABLE = list(_policies())
AWS = {name: (groups, versions) for name, groups, versions, _ in _TABLE}
_NEAREST = {name: "ELBSecurityPolicy-" + nearest for name, _, _, nearest in _TABLE}
AWS_DEFAULT = "ELBSecurityPolicy-2016-08"       # what Terraform uses if the file names none
UNREAD = {"google_compute_ssl_policy", "azurerm_application_gateway", "aws_cloudfront_distribution", "aws_api_gateway_domain_name", "aws_elb"}


def better_policy(name):
    """The nearest policy with post-quantum key exchange that keeps every client of the old one."""
    return _NEAREST.get(name)


def _key(text):
    """Identity of a key type as the clouds write it: RSA_2048, ECC_NIST_P256, EC_prime256v1, RSA_SIGN_PKCS1_4096_SHA512."""
    name = text.upper().replace("-", "_")
    if m := re.search(r"(ML_DSA|ML_KEM|SLH_DSA)_(\w+)", name):
        return pqc_identity(f"{m[1].replace('_', '-')}-{m[2].replace('_', '-')}")
    if "RSA" in name:
        size = re.search(r"(?<!\d)([1-8]\d{3})(?!\d)", name)
        return Identity("RSA", size and size[1], None, "key")
    if "ED25519" in name:
        return Identity("EdDSA", "Ed25519", None, "key")
    if name.startswith(("EC_", "ECC_")):
        if m := re.search(r"P_?(256K1|256|384|521)|(PRIME256V1|SECP\d{3}[RK]1)", name):
            return Identity("EC", curve(f"secp{m[1]}" if m[1] == "256K1" else m[2] or f"P-{m[1]}"), None, "key")
    if m := re.match(r"HMAC_(?:SHA)?(\d{3})", name):
        return Identity("HMAC", f"SHA{m[1]}", None, "mac")
    if name in ("SYMMETRIC_DEFAULT", "GOOGLE_SYMMETRIC_ENCRYPTION"):
        return Identity("AES", "256", None, "key")
    return unresolved("key", text)


class _Result(ConfigResult):
    def __init__(self, at):
        super().__init__()
        self.findings, self.at, self.used = [], at, set()

    def key(self, text, file, line, symbol):
        self.findings.append(Finding("config", "configured", _key(text), file, line, symbol))
        return self.findings[-1]

    def server(self, file, line, words, *names, **more):
        """`names` are the ways the owner may write this object in [addresses], most exact first."""
        s = ServerBlock(file, line, words=words, **more)
        known = next((n for n in names if n in self.at), None)
        if known:
            host, _, port = self.at[known].rpartition(":")
            s.listens = [(host, int(port), True)]
            self.used.add(known)
        else:
            self.gaps.append(f'{s.where}: this file does not say where {names[-1]} is reached; add "{names[-1]}" = "address:port" to [addresses]')
        self.servers.append(s)
        return s


# --- Kubernetes ---

class _Y:
    """One YAML node that remembers its line. A missing node behaves like an empty one."""
    def __init__(self, node=None):
        self.node = node
        self.line = node.start_mark.line + 1 if node else None
        self.text = node.value if isinstance(node, yaml.ScalarNode) else ""

    def pairs(self):
        return [(k.value, _Y(v)) for k, v in self.node.value if isinstance(k, yaml.ScalarNode)] if isinstance(self.node, yaml.MappingNode) else []

    def items(self):
        return [_Y(n) for n in self.node.value] if isinstance(self.node, yaml.SequenceNode) else []

    def get(self, *path):
        at = self
        for name in path:
            at = next((v for k, v in at.pairs() if k == name), _Y())
        return at

    def list(self, *path):
        return self.get(*path).items()

    def __bool__(self):
        return self.node is not None


@dataclass
class _Object:
    file: str
    kind: str
    namespace: str
    name: str
    at: _Y

    @property
    def line(self):
        return self.at.get("kind").line


class _Cluster:
    def __init__(self, files, result):
        self.result, self.objects = result, []
        for file, text in files.items():
            if not re.search(r"^\s*(?:apiVersion|kind):", text, re.M):
                continue
            if re.search(r"(?<!\$)\{\{", text):
                result.gaps.append(f"{file}: this is a helm template, so its values are not known; scan the output of `helm template`")
                continue
            try:
                for document in yaml.compose_all(text, Loader=yaml.SafeLoader):
                    at = _Y(document)
                    for one in at.list("items") if at.get("kind").text == "List" else [at]:
                        meta = one.get("metadata")
                        self.objects.append(_Object(file, one.get("kind").text, meta.get("namespace").text or "default", meta.get("name").text, one))
            except (yaml.YAMLError, RecursionError) as error:
                mark = getattr(error, "problem_mark", None)
                result.gaps.append(f"{file}{f':{mark.line + 1}' if mark else ''}: this is not valid YAML")

    def of(self, kind, namespace=None, name=None):
        return [o for o in self.objects if o.kind == kind and namespace in (None, o.namespace) and name in (None, o.name)]

    def server(self, o, words, **more):
        return self.result.server(o.file, o.line, words, f"{o.kind}/{o.namespace}/{o.name}", f"{o.kind}/{o.name}", **more)

    def run(self):
        for o in self.of("ConfigMap"):
            for name, text in o.at.get("data").pairs():
                if re.search(r"^\s*(?:server|http)\s*\{", text.text, re.M):
                    inner = scan_config("\n" * text.line + text.text, o.file)       # the text starts one line after its name
                    self.result.servers += inner.servers
                    self.result.gaps += inner.gaps
        for o in self.of("Ingress"):
            self.ingress(o)
        for o in self.of("TLSOption"):
            routes = [r for r in self.of("IngressRoute", o.namespace) if r.at.get("spec", "tls") and
                      (r.at.get("spec", "tls", "options", "name").text or "default") == o.name]
            versions = {"": "1.2", "VersionTLS10": "1.0", "VersionTLS11": "1.1", "VersionTLS12": "1.2", "VersionTLS13": "1.3"}
            s = self.option(o, TRAEFIK, o.at.get("spec"), "curvePreferences", "Go's own list applies, which has post-quantum groups since Go 1.24", versions)
            for r in routes:
                s.names += re.findall(r"Host\(`([^`]+)`\)", " ".join(x.get("match").text for x in r.at.list("spec", "routes")))
                self.behind(s, r, [b for x in r.at.list("spec", "routes") for b in x.list("services")])
                self.secret(s, r.namespace, r.at.get("spec", "tls", "secretName").text)
        for o in self.of("ClientTrafficPolicy"):
            versions = {"": "1.2", "Auto": "1.2", "1.0": "1.0", "1.1": "1.1", "1.2": "1.2", "1.3": "1.3"}
            s = self.option(o, ENVOY, o.at.get("spec", "tls"), "ecdhCurves", "Envoy's own list applies, which is classical (X25519 and P-256)", versions)
            gateways = {t.get("name").text for t in o.at.list("spec", "targetRefs") + [o.at.get("spec", "targetRef")]} - {""}
            for g in (g for name in gateways for g in self.of("Gateway", o.namespace, name)):
                for c in (c for x in g.at.list("spec", "listeners") for c in x.list("tls", "certificateRefs")):
                    self.secret(s, c.get("namespace").text or g.namespace, c.get("name").text)
            for r in self.of("HTTPRoute"):
                if gateways & {p.get("name").text for p in r.at.list("spec", "parentRefs")}:
                    s.names += [h.text for h in r.at.list("spec", "hostnames")]
                    self.behind(s, r, [b for x in r.at.list("spec", "rules") for b in x.list("backendRefs")])
        for o in self.of("Certificate"):
            self.request(o)
        for o in self.of("Secret"):
            for name, _, value in self._tls_data(o):
                if name == "tls.key":
                    self.result.gaps.append(f"{o.file}:{value.line}: a private key is stored in this file (not read). Anyone who can read the file has the key")

    def option(self, o, words, spec, name, otherwise, versions):
        s = self.server(o, words)
        lowest = spec.get("minVersion")
        wanted = versions.get(lowest.text)
        s.protocols = [p for p in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3") if (p[4:] if "." in p else "1.0") >= (wanted or "1.2")]
        s.protocols_at = f"{o.file}:{lowest.line or spec.line or o.line}"
        groups = spec.list(name)
        if groups:
            s.groups = [Finding("config", "configured", group_identity(g.text.removeprefix("Curve")), o.file, g.line, f"{o.kind}/{o.name}") for g in groups]
        else:
            self.result.gaps.append(f"{s.where}: {name} is not set. {otherwise}")
        return s

    def ingress(self, o):
        spec, result = o.at.get("spec"), self.result
        if not spec.get("tls"):
            return
        s = self.server(o, INGRESS)
        s.names = list(dict.fromkeys(h for h in [r.get("host").text for r in spec.list("rules")] + [h.text for t in spec.list("tls") for h in t.list("hosts")] if h))
        s.protocols_at = "ingress-nginx default"
        backends = [p.get("backend", "service") for r in spec.list("rules") for p in r.list("http", "paths")] + [spec.get("defaultBackend", "service")]
        self.behind(s, o, [b for b in backends if b])
        for t in spec.list("tls"):
            self.secret(s, o.namespace, t.get("secretName").text)
        controller = spec.get("ingressClassName").text or "nginx"
        settings = [m for m in self.of("ConfigMap") if m.name in ("ingress-nginx-controller", "nginx-configuration") or m.at.get("data", "ssl-ecdh-curve")]
        if "nginx" not in controller or len(settings) != 1:
            why = f"its controller is {controller}" if "nginx" not in controller else "more than one ConfigMap fits" if settings else "the controller's ConfigMap is not here"
            result.gaps.append(f"{s.where}: the TLS settings of this Ingress are not known, because {why}")
            return
        m = settings[0]
        versions, groups = m.at.get("data", "ssl-protocols"), m.at.get("data", "ssl-ecdh-curve")
        if versions:
            s.protocols, s.protocols_at = versions.text.split(), f"{m.file}:{versions.line}"
        if groups.text in ("", "auto"):
            result.gaps.append(f"{m.file}:{m.line}: ssl-ecdh-curve is not set, so the groups depend on the controller's OpenSSL")
        else:
            s.groups = [Finding("config", "configured", group_identity(g), m.file, groups.line, f"{o.kind}/{o.name}") for g in parse_group_list(groups.text)]

    def behind(self, s, o, backends):
        """From the name of a Service to the port the container really listens on."""
        for b in backends:
            name, port = b.get("name").text, b.get("port")
            wanted = port.get("number").text or port.get("name").text or port.text
            service = next(iter(self.of("Service", b.get("namespace").text or o.namespace, name)), None)
            fits = [p for p in service.at.list("spec", "ports") if wanted in (p.get("port").text, p.get("name").text)] if service else []
            target = (fits[0].get("targetPort").text or fits[0].get("port").text) if fits else ""
            if target and not target.isdigit():
                target = next((p.get("containerPort").text for w in self._workloads(service) for c in w.list("spec", "containers") for p in c.list("ports")
                               if p.get("name").text == target), "")
            if target.isdigit():
                s.targets += [(name, int(target))] if (name, int(target)) not in s.targets else []
            else:
                self.result.gaps.append(f"{o.file}:{b.line}: the port of Service {name} could not be followed to a container")

    def _workloads(self, service):
        wanted = {(k, v.text) for k, v in service.at.get("spec", "selector").pairs()}
        for w in self.objects:
            pod = w.at if w.kind == "Pod" else w.at.get("spec", "template")
            if wanted and w.namespace == service.namespace and wanted <= {(k, v.text) for k, v in pod.get("metadata", "labels").pairs()}:
                yield pod

    @staticmethod
    def _tls_data(secret):
        return [(name, encoded, value) for encoded, part in ((True, "data"), (False, "stringData")) for name, value in secret.at.get(part).pairs()
                if name in ("tls.crt", "tls.key") and value.text]

    def secret(self, s, namespace, name):
        """Show the certificate that a Secret holds, and the key type that a cert-manager request asks for."""
        for o in self.of("Secret", namespace, name) if name else []:
            for part, encoded, value in self._tls_data(o):
                if part == "tls.crt":
                    try:
                        text = base64.b64decode(value.text) if encoded else value.text.encode()
                        s.certificates.append(public_facts(x509.load_pem_x509_certificates(text)[0], f"{o.file}:{value.line}"))
                    except (ValueError, binascii.Error):
                        self.result.gaps.append(f"{o.file}:{value.line}: the certificate in Secret {name} could not be read")
        s.also += [self.request(o) for o in self.of("Certificate", namespace) if name and o.at.get("spec", "secretName").text == name]

    def request(self, o):
        """cert-manager. Without a size it makes RSA-2048, P-384 or ML-DSA-44 (its API reference)."""
        known = next((f for f in self.result.findings if f.symbol == f"Certificate/{o.name}" and f.file == o.file), None)
        key = o.at.get("spec", "privateKey")
        kind, size = key.get("algorithm"), key.get("size").text
        name = (kind.text or "RSA").upper()
        text = {"ECDSA": f"EC_P{size or 384}", "MLDSA": f"ML_DSA_{size or 44}", "RSA": f"RSA_{size or 2048}"}.get(name, name)
        return known or self.result.key(text, o.file, kind.line or o.line, f"Certificate/{o.name}")


# --- Terraform ---

@dataclass
class _Block:
    kind: str
    labels: list
    line: int
    file: str = ""
    attributes: dict = field(default_factory=dict)      # name -> (line, tokens)
    blocks: list = field(default_factory=list)

    @property
    def address(self):
        return ".".join(self.labels)

    def line_of(self, name):
        return self.attributes[name][0] if name in self.attributes else self.line

    def deep(self, name):
        """This attribute here and in every block inside."""
        found, waiting = [], [self]
        while waiting:
            b = waiting.pop(0)
            found += [b.attributes[name][1]] if name in b.attributes else []
            waiting += b.blocks
        return found


_HCL = re.compile(r"(?P<skip>[ \t\r\ufeff]+|\#[^\n]*|//[^\n]*|/\*.*?\*/)|(?P<end>\n)"
                  r"|(?P<text><<-?(?P<tag>\w+)[^\n]*\n(?:.*?\n)??[ \t]*(?P=tag)[ \t]*(?=\n|\Z))|(?P<word>[A-Za-z_][\w.-]*|\d[\w.]*)|(?P<mark>.)", re.S)


def _string_end(text, i):
    """Position after the closing quote. `${...}` may hold further strings."""
    while (c := text[i]) != '"':
        if c == "\n":
            raise ValueError("a string is not closed")
        if text.startswith(("$${", "%%{"), i):
            i += 3
        elif text.startswith(("${", "%{"), i):
            depth, i = 1, i + 2
            while depth:
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i = _string_end(text, i + 1) if text[i] == '"' else i + 1
        else:
            i += 2 if c == "\\" else 1
    return i + 1


def _hcl_tokens(text):
    i, line = 0, 1
    while i < len(text):
        m = _HCL.match(text, i)
        kind, end = m.lastgroup, m.end()
        if m["mark"] == '"':
            kind, end = "string", _string_end(text, i + 1)
        if kind != "skip":
            yield kind, text[i:end], line
        line += text.count("\n", i, end)
        i = end
    yield "end", "", line


def _hcl(text, file):
    """Blocks and attributes. Uses no recursion, so deep nesting cannot crash it."""
    stack, head, value, depth = [_Block("", [], 1, file)], [], None, 0
    for kind, part, line in _hcl_tokens(text):
        if value is not None:
            if depth == 0 and (kind == "end" or part in ("}", ",")):
                stack[-1].attributes[head[0][1]] = (head[0][2], value)
                head, value = [], None
                if part != "}":
                    continue
            else:
                depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(part, 0) if kind == "mark" else 0
                value += [(kind, part)] if kind != "end" else []
                continue
        if kind in ("word", "string"):
            head.append((kind, part, line))
        elif part == "=" and len(head) == 1:
            value, depth = [], 0
        elif part == "{" and head:
            b = _Block(head[0][1], [p.strip('"') for _, p, _ in head[1:]], head[0][2], file)
            stack[-1].blocks.append(b)
            stack.append(b)
            head = []
        elif part == "}" and len(stack) > 1 and not head:
            stack.pop()
        elif head or kind != "end":
            raise ValueError(f"line {line} could not be read")
    if len(stack) > 1 or value is not None:
        raise ValueError("a block is not closed")
    return stack[0]


class _Module:
    """All Terraform files of one folder. They share variables, locals and resources."""
    def __init__(self, files, result):
        self.result, self.resources, self.known = result, [], {}
        for file, text in sorted(files.items(), key=lambda x: x[0].endswith(".tfvars")):        # values given in .tfvars win over defaults
            try:
                top = _hcl(text, file)
            except (ValueError, IndexError, RecursionError):
                result.gaps.append(f"{file}: this Terraform file could not be read")
                continue
            if file.endswith(".tfvars"):
                self.known |= {f"var.{n}": v for n, (_, v) in top.attributes.items()}
            for b in top.blocks:
                if b.kind == "variable" and b.labels and "default" in b.attributes:
                    self.known[f"var.{b.labels[0]}"] = b.attributes["default"][1]
                elif b.kind == "locals":
                    self.known |= {f"local.{n}": v for n, (_, v) in b.attributes.items()}
                elif b.kind == "resource" and len(b.labels) == 2:
                    self.resources.append(b)

    def value(self, tokens, depth=0):
        """The text or number, or None if only Terraform knows it."""
        if not tokens or len(tokens) > 1 or depth > 20:
            return None
        kind, text = tokens[0]
        if kind == "string":
            inner = re.fullmatch(r"\$\{\s*([\w.-]+)\s*\}", text[1:-1])
            if not inner:
                return None if re.search(r"(?<!\$)\$\{|(?<!%)%\{", text) else text[1:-1]
            text = inner[1]
        if text in self.known:
            return self.value(self.known[text], depth + 1)
        return text if kind == "word" and "." not in text or text.isdigit() else None

    def read(self, block, name, otherwise=None):
        return self.value(block.attributes[name][1]) if name in block.attributes else otherwise

    def refers(self, tokens):
        """`aws_lb_target_group.forms[0].arn` -> that resource."""
        names = {".".join(re.sub(r'^"?\$\{', "", t).split(".")[:2]) for _, t in tokens[:1]}
        return next((r for r in self.resources if r.address in names), None)

    def run(self):
        for r in self.resources:
            kind = r.labels[0]
            if kind in ("aws_lb_listener", "aws_alb_listener"):
                self.listener(r)
            elif kind in UNREAD:
                self.result.gaps.append(f"{r.file}:{r.line}: {r.address} can hold TLS settings that this tool does not read yet")
            else:
                self.key(r)

    def key(self, r):
        """The key that a resource makes. Defaults come from the provider documentation."""
        kind, name, otherwise = {
            "tls_private_key": ("tls", "algorithm", None), "aws_kms_key": ("kms", "customer_master_key_spec", "SYMMETRIC_DEFAULT"),
            "aws_acm_certificate": ("acm", "key_algorithm", "RSA_2048"), "azurerm_key_vault_key": ("azure", "key_type", None),
            "google_kms_crypto_key": ("google", "algorithm", "GOOGLE_SYMMETRIC_ENCRYPTION")}.get(r.labels[0], (None,) * 3)
        if kind is None:
            return None
        known = next((f for f in self.result.findings if f.symbol == r.address and f.file == r.file), None)
        if known or kind == "acm" and "private_key" in r.attributes:       # an imported certificate: its key type is not in this file
            return known
        b = next((b for b in r.blocks if b.kind == "version_template"), r) if kind == "google" else r
        text, line = self.read(b, name, otherwise), b.line_of(name)
        if text and kind == "tls":
            size = self.read(r, "rsa_bits", "2048") if text == "RSA" else self.read(r, "ecdsa_curve", "P224")
            text = {"RSA": f"RSA_{size}", "ECDSA": f"EC_{size}"}.get(text, text)
        elif text and kind == "azure":
            text = f"EC_{self.read(r, 'curve')}" if text.startswith("EC") else f"{text}_{self.read(r, 'key_size')}"
        if text is None:
            self.result.gaps.append(f"{r.file}:{line}: the key type of {r.address} is decided at run time")
            return None
        return self.result.key(text, r.file, line, r.address)

    def listener(self, r):
        protocol = self.read(r, "protocol")
        if protocol not in ("HTTPS", "TLS") and (protocol or "certificate_arn" not in r.attributes):
            return
        s = self.result.server(r.file, r.line, AWS_WORDS, r.address)
        place = f"{r.file}:{r.line_of('ssl_policy')}"
        s.policy, s.protocols_at = self.read(r, "ssl_policy", AWS_DEFAULT), place
        if s.policy in AWS:
            groups, s.protocols = AWS[s.policy]
            s.better_policy = better_policy(s.policy)
            s.better_groups = AWS[s.better_policy][0]
            s.groups = [Finding("config", "configured", group_identity(g), r.file, r.line_of("ssl_policy"), r.address) for g in groups]
            if "ssl_policy" not in r.attributes:
                self.result.gaps.append(f"{place}: ssl_policy is not set, so Terraform uses its default, {AWS_DEFAULT}")
        else:
            why = f"{s.policy} is not in the list of AWS policies we know" if s.policy else "ssl_policy is decided at run time"
            self.result.gaps.append(f"{place}: {why}, so the key-exchange groups are not known")
        certificate = self.refers(r.attributes["certificate_arn"][1]) if "certificate_arn" in r.attributes else None
        if certificate:
            s.names += [n for n in [self.read(certificate, "domain_name")] if n]
            s.also += [f for f in [self.key(certificate)] if f]
        rules = [x for x in self.resources if x.labels[0].endswith("lb_listener_rule") and "listener_arn" in x.attributes and self.refers(x.attributes["listener_arn"][1]) is r]
        for action in [b for x in [r] + rules for b in x.blocks if b.kind in ("default_action", "action")]:
            for tokens in action.deep("target_group_arn") + [t for b in action.blocks for c in b.blocks for t in c.deep("arn")]:
                group = self.refers(tokens)
                port = self.read(group, "port") if group else None
                if port and port.isdigit():
                    s.targets += [(group.address, int(port))] if (group.address, int(port)) not in s.targets else []
                else:
                    self.result.gaps.append(f"{r.file}:{action.line}: the port behind {r.address} is not known")


def scan_infrastructure(files, addresses):
    """`files` maps a shown name to its text. `addresses` is the owner's [addresses] table."""
    result = _Result(addresses)
    _Cluster({f: t for f, t in files.items() if f.endswith((".yaml", ".yml"))}, result).run()
    folders = {}
    for file, text in files.items():
        name = PurePosixPath(file).name
        if name.endswith(".tf") or name == "terraform.tfvars" or name.endswith(".auto.tfvars"):
            folders.setdefault(str(PurePosixPath(file).parent), {})[file] = text
        elif name.endswith(".tf.json"):
            result.gaps.append(f"{file}: Terraform in JSON form is not read")
    for folder in folders.values():
        _Module(folder, result).run()
    result.gaps += [f'[addresses]: no file describes "{n}"' for n in addresses if n not in result.used]
    return result


def read_infrastructure(paths, root, addresses):
    """Read every Kubernetes and Terraform file in these files and folders."""
    found = []
    for path in paths:
        found += [path] if path.is_file() else [p for p in sorted(path.rglob("*")) if p.is_file() and ".terraform" not in p.parts]
    return scan_infrastructure({p.relative_to(root).as_posix(): p.read_text(encoding="utf-8", errors="replace") for p in dict.fromkeys(found)
                                if p.name.endswith((".yaml", ".yml", ".tf", ".tfvars", ".tf.json"))}, addresses)
