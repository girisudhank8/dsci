"""Read a container image saved with `docker save NAME -o file.tar`. Docker itself is not needed.

Shows which crypto libraries are inside, whether they can do post-quantum, which certificates and settings are
there, and which layer brought each one. Nothing is unpacked to disk, and nothing in the image is ever run.
Private keys are only noticed, never kept. That includes keys a later layer deleted, because the earlier layer still has them.
"""
import json
import posixpath
import re
import tarfile
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from cryptography import x509

from .certs import public_facts
from .config_nginx import scan_config
from .config_ssh import scan_sshd_config
from .keystore import NAMES, read_keystore

MAX_FILE = 30_000_000
ML_KEM_SINCE = {"OpenSSL": (3, 5), "OpenSSH": (9, 9)}       # release notes of both projects
PACKAGES = [(re.compile(pattern), name) for pattern, name in (
    (r"openssl|openssl-libs|libssl[\d.]+(?:t64)?|libcrypto[\d.]+", "OpenSSL"), (r"openssh(?:-server|-client|-client-default)?", "OpenSSH"),
    (r"libgcrypt(?:20)?", "Libgcrypt"), (r"gnutls|libgnutls30(?:t64)?", "GnuTLS"), (r"nettle|libnettle8(?:t64)?", "Nettle"),
    (r"libsodium(?:23)?", "libsodium"), (r"nss|libnss3", "NSS"), (r"mbedtls\d?|libmbedcrypto\d+(?:t64)?", "Mbed TLS"),
    (r"wolfssl|libwolfssl\d+(?:t64)?", "wolfSSL"), (r"krb5-libs|libk5crypto3", "MIT Kerberos crypto"),
    (r"libssh2(?:-1)?(?:t64)?", "libssh2"), (r"libssh(?:-4)?(?:t64)?", "libssh"), (r"liboqs\d*", "liboqs"))]
BY_PATH = [(re.compile(pattern), name) for pattern, name in (
    (r"/cryptography-([\d.]+)\.dist-info/METADATA$", "cryptography (Python)"), (r"/pycryptodomex?-([\d.]+)\.dist-info/METADATA$", "PyCryptodome"),
    (r"/(?i:pynacl)-([\d.]+)\.dist-info/METADATA$", "PyNaCl"), (r"/bc(?:prov|pkix|tls)[\w-]*?-([\d.]+)\.jar$", "Bouncy Castle"))]
LIBRARY_FILE = re.compile(r"/libcrypto\.so[\d.]*$")
OPENSSL_TEXT = re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?) +\d{1,2} [A-Z][a-z]{2} \d{4}")
PACKAGE_LIST = re.compile(r"var/lib/dpkg/status|var/lib/dpkg/status\.d/[^/]+|(?:usr/)?lib/apk/db/installed")
RPM_LIST = re.compile(r"(?:var|usr)/lib/(?:sysimage/)?rpm/(?:rpmdb\.sqlite|Packages(?:\.db)?)")
TRUSTED = re.compile(r"(?:etc/ssl/certs|usr/share/ca-certificates|etc/pki|etc/ca-certificates)/|etc/ssl/cert\.pem$|.*/certifi/cacert\.pem$|.*/pip/_vendor/")
CERTIFICATE_FILE = re.compile(r".*\.(?:pem|crt|cer|cert)$", re.I)
KEY_FILE = re.compile(r".*(?:\.(?:key|pem|p8)|/id_(?:rsa|dsa|ecdsa|ed25519)|/ssh_host_\w+_key)$", re.I)
KEY_TEXT = re.compile(rb"-----BEGIN (?:[A-Z]+ ){0,2}PRIVATE KEY-----")
SETTINGS = re.compile(r"etc/(?:nginx|ssh)/.+")


@dataclass(frozen=True)
class Library:
    name: str
    version: str
    file: str                       # the package list or the library file that names it
    layer: int | None               # None for a program outside an image
    post_quantum: bool | None       # can it do ML-KEM? None: not known

    @property
    def label(self):
        return f"{self.name} {self.version}".strip()

    @property
    def image(self):
        return self.file.partition("!/")[0]

    @property
    def update(self):
        return f"Update {self.label} in {self.image} to {'.'.join(map(str, ML_KEM_SINCE[self.name]))} or later"


@dataclass
class Image:
    file: str
    tags: list = field(default_factory=list)
    layers: list = field(default_factory=list)          # the build command of each layer
    libraries: list = field(default_factory=list)
    servers: list = field(default_factory=list)
    certificates: list = field(default_factory=list)
    keystores: list = field(default_factory=list)
    trusted: int = 0                                    # size of the public trust list, which is not listed one by one
    gaps: list = field(default_factory=list)
    used: set = field(default_factory=set)              # entries of [addresses] that belong to this image
    came_with: dict = field(default_factory=dict, repr=False)

    def layer_of(self, shown):
        return self.came_with.get(shown)


def version_of(text):
    """"1:9.2p1-2+deb12u7" -> "9.2", "1.1.1w-0" -> "1.1.1w"."""
    m = re.match(r"(?:\d+:)?(\d+(?:\.\d+)*(?:[a-z](?![a-z0-9]))?)", text)
    return m[1] if m else text


def knows_ml_kem(name, version):
    """Judged by the version number alone. A distribution may have added or removed it."""
    since = ML_KEM_SINCE.get(name)
    return tuple(map(int, re.findall(r"\d+", version)))[:2] >= since if since else None


class _Files:
    """The files that are visible in the finished image, as (layer, content)."""
    def __init__(self, prefix):
        self.prefix, self.seen, self.links, self.past, self.keys = prefix, {}, {}, {}, []

    def remove(self, path, layer):
        """A deletion hides what earlier layers brought, and nothing of its own layer."""
        for table in (self.seen, self.links):
            for gone in [p for p, (n, _) in table.items() if n < layer and (p == path or p.startswith(path + "/"))]:
                del table[gone]
        for k in self.keys:
            if k["gone"] is None and k["layer"] < layer and (k["path"] == path or k["path"].startswith(path + "/")):
                k["gone"] = layer

    def add(self, path, layer, content):
        self.remove(path, layer)
        if KEY_FILE.fullmatch("/" + path) and KEY_TEXT.search(content):
            self.keys.append({"path": path, "layer": layer, "gone": None})
            content = b"".join(re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", content, re.S))      # drop the key at once
        self.seen[path] = (layer, content)
        if PACKAGE_LIST.fullmatch(path):
            self.past.setdefault(path, []).append((layer, content))

    def read(self, path):
        for _ in range(10):
            if path in self.seen:
                return self.seen[path]
            if path not in self.links:
                return None
            path = posixpath.normpath(posixpath.join("/" + posixpath.dirname(path), self.links[path][1])).lstrip("/")
        return None

    def inside(self, folder):
        return _Folder(self, folder)


@dataclass
class _Folder:
    """Answers `include` lines from the image, never from this computer."""
    files: _Files
    folder: str

    def find(self, pattern):
        wanted = posixpath.normpath(posixpath.join("/" + self.folder, pattern)).lstrip("/").split("/")
        for path in sorted({*self.files.seen, *self.files.links}):
            parts = path.split("/")
            if len(parts) == len(wanted) and all(map(fnmatchcase, parts, wanted)) and (found := self.files.read(path)):
                yield self.files.prefix + path, found[1].decode("utf-8", "replace")


def _wanted(path):
    return SETTINGS.fullmatch(path) or PACKAGE_LIST.fullmatch(path) or LIBRARY_FILE.search("/" + path) or CERTIFICATE_FILE.fullmatch(path) or \
        KEY_FILE.fullmatch("/" + path) or posixpath.splitext(path)[1].lower() in NAMES


def _open(path, image):
    """Go through the layers from first to last. Returns (files, every path that stands for a library)."""
    files, by_path = _Files(image.file + "!/"), {}
    with tarfile.open(path) as outer:
        manifest = json.load(outer.extractfile("manifest.json"))[0]
        image.tags = manifest.get("RepoTags") or []
        steps = [h.get("created_by", "") for h in json.load(outer.extractfile(manifest["Config"])).get("history", []) if not h.get("empty_layer")]
        image.layers = [(steps[n] if n < len(steps) else "").removeprefix("/bin/sh -c #(nop) ").strip() for n in range(len(manifest["Layers"]))]
        for layer, name in enumerate(manifest["Layers"], 1):
            with tarfile.open(fileobj=outer.extractfile(name)) as tar:
                for m in tar:
                    at = posixpath.normpath(m.name).lstrip("/")
                    if at.startswith(".."):
                        continue
                    folder, base = posixpath.split(at)
                    if base.startswith(".wh."):
                        gone = folder if base == ".wh..wh..opq" else posixpath.join(folder, base[4:])
                        files.remove(gone, layer)
                        by_path = {p: v for p, v in by_path.items() if v == layer or p != gone and not p.startswith(gone + "/")}
                    elif m.issym():
                        files.remove(at, layer)
                        files.links[at] = (layer, m.linkname)
                    elif m.isfile():
                        if any(p.search("/" + at) for p, _ in BY_PATH):
                            by_path[at] = layer
                        elif RPM_LIST.fullmatch(at):
                            image.gaps.append(f"{image.file}!/{at}: the RPM package list is not read, so its libraries are not known")
                        elif _wanted(at):
                            if m.size <= MAX_FILE:
                                files.add(at, layer, tar.extractfile(m).read())
                            else:
                                image.gaps.append(f"{image.file}!/{at}: this file is too large to read")
    return files, by_path


def _packages(content):
    """(package, version) pairs from a Debian or Alpine list."""
    for entry in content.decode("utf-8", "replace").split("\n\n"):
        fields = dict(re.findall(r"^(Package|Version|Status|P|V): ?(.+)$", entry, re.M))
        name, version = fields.get("Package") or fields.get("P"), fields.get("Version") or fields.get("V")
        if name and version and fields.get("Status", "install ok installed").endswith(" installed"):
            yield name, version


def _libraries(files, by_path):
    found = {}

    def add(name, version, path, layer):
        found.setdefault((name, version), Library(name, version, files.prefix + path, layer, knows_ml_kem(name, version)))

    for path, past in files.past.items():
        if path not in files.seen:
            continue
        for package, text in _packages(files.seen[path][1]):
            name = next((n for p, n in PACKAGES if p.fullmatch(package)), None)
            if name:                # a later layer rewrites the whole list, so look for the layer that brought this version
                layer = past[-1][0]
                for n, content in reversed(past):
                    if (package, text) not in _packages(content):
                        break
                    layer = n
                add(name, version_of(text), path, layer)
    for path, layer, content in [(p, n, c) for p, (n, c) in files.seen.items() if LIBRARY_FILE.search("/" + p)]:
        if m := OPENSSL_TEXT.search(content):
            add("OpenSSL", m[1].decode(), path, layer)
    for path, layer in by_path.items():
        name, version = next((n, m[1]) for p, n in BY_PATH if (m := p.search("/" + path)))
        add(name, version, path, layer)
    return list(found.values())


def _certificates(content, shown):
    return [public_facts(c, shown) for c in x509.load_pem_x509_certificates(content)]


def _servers(image, files, addresses):
    """Settings of the nginx and sshd in this image, tied to the library they run on."""
    library = {x.name: x for x in reversed(image.libraries)}
    for path, read in (("etc/nginx/nginx.conf", scan_config), ("etc/ssh/sshd_config", scan_sshd_config)):
        main = files.read(path)
        if main is None:
            continue
        result = read(main[1].decode("utf-8", "replace"), files.prefix + path, files.inside(posixpath.dirname(path)))
        image.gaps += result.gaps
        for s in result.servers:
            s.library = library.get("OpenSSH" if s.protocol == "SSH" else "OpenSSL")
            ports = [p for _, p, tls in s.listens if tls]
            s.listens = []
            for name in dict.fromkeys(f"{image.file}:{p}" for p in ports):
                if name in addresses:
                    host, _, port = addresses[name].rpartition(":")
                    s.listens.append((host, int(port), True))
                    image.used.add(name)
                else:
                    image.gaps.append(f'{s.where}: the image does not say where this port is reached; add "{name}" = "address:port" to [addresses]')
            s.certificates = [c for shown in s.certificates for c in _shown_certificate(image, files, s, shown)]
            image.servers += [s] if ports else []


def _shown_certificate(image, files, server, name):
    path = posixpath.normpath(posixpath.join("/etc/nginx", name)).lstrip("/")
    found = next((c for c in image.certificates if c.file == files.prefix + path), None)
    if found is None:
        image.gaps.append(f"{server.where}: certificate {name} is not in the image, so it is added when the container starts")
    return [found] if found else []


def read_image(path, shown, addresses, password=None):
    """`addresses` is the owner's [addresses] table, with entries such as "images/proxy.tar:443"."""
    image = Image(shown)
    try:
        files, by_path = _open(path, image)
    except (OSError, EOFError, KeyError, IndexError, TypeError, AttributeError, ValueError, tarfile.TarError) as error:
        return Image(shown, gaps=[f"{shown}: this is not an image written by `docker save` ({type(error).__name__})"])
    image.came_with = {files.prefix + p: n for p, (n, _) in files.seen.items()}
    image.libraries = _libraries(files, by_path)
    for p, (_, content) in files.seen.items():
        if TRUSTED.match(p):
            image.trusted = max(image.trusted, content.count(b"-----BEGIN CERTIFICATE-----"))
        elif posixpath.splitext(p)[1].lower() in NAMES:
            image.keystores.append(read_keystore(None, files.prefix + p, password, content))
        elif b"-----BEGIN CERTIFICATE-----" in content and CERTIFICATE_FILE.fullmatch(p):
            try:
                image.certificates += _certificates(content, files.prefix + p)[:1]
            except ValueError:
                image.gaps.append(f"{files.prefix}{p}: this certificate could not be read")
    for k in sorted(files.keys, key=lambda k: (k["path"], k["layer"])):
        image.gaps.append(f"{files.prefix}{k['path']}: a private key " + (
            f"was deleted from this image in layer {k['gone']}, but layer {k['layer']} still holds it (not read)" if k["gone"] else
            f"is stored in layer {k['layer']} of this image (not read)"))
    _servers(image, files, addresses)
    return image
