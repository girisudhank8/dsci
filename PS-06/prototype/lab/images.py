"""Container images for the lab, written by hand in the format of `docker save`. Docker is not needed."""
import gzip
import hashlib
import io
import json
import tarfile


def package(version, name="libssl3"):
    return f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\n\n"


def write_image(path, layers, tag="lab:1", packed=False):
    """`layers` holds (the build command, {path: bytes or text, or a link as ("->", target)}). A file called .wh.NAME removes NAME."""
    blobs, names = {}, []
    for _, files in layers:
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as tar:
            for name, content in files.items():
                info = tarfile.TarInfo(name)
                if isinstance(content, tuple):
                    info.type, info.linkname = tarfile.SYMTYPE, content[1]
                    tar.addfile(info)
                else:
                    content = content.encode() if isinstance(content, str) else content
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
        body = gzip.compress(data.getvalue()) if packed else data.getvalue()
        names.append("blobs/sha256/" + hashlib.sha256(body).hexdigest())
        blobs[names[-1]] = body
    config = json.dumps({"config": {}, "history": [{"created_by": "ENV A=b", "empty_layer": True}] + [{"created_by": by} for by, _ in layers]}).encode()
    blobs["config.json"] = config
    blobs["manifest.json"] = json.dumps([{"Config": "config.json", "RepoTags": [tag], "Layers": names}]).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as tar:
        for name, body in blobs.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return path
