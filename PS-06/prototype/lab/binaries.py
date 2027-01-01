"""Tiny compiled programs for the lab, written by hand. They cannot do anything, but their headers are correct:
they name the libraries and functions they would use. So no compiler is needed."""
import struct


def write_elf(libraries=(), functions=(), extra=b"", defined=()):
    """A 64-bit Linux program without section headers, like one that was stripped."""
    text, at = b"\0", {}
    for s in (*libraries, *functions, *defined):
        at[s] = len(text)
        text += s.encode() + b"\0"
    symbols = bytes(24) + b"".join(struct.pack("<IBBHQQ", at[f], 0x12, 0, 0, 0, 0) for f in functions) + \
        b"".join(struct.pack("<IBBHQQ", at[f], 0x12, 0, 1, 0x10, 0) for f in defined)
    count = len(symbols) // 24
    table = struct.pack("<II", 1, count) + struct.pack("<I", 1 if count > 1 else 0) + b"".join(struct.pack("<I", n + 1 if 0 < n < count - 1 else 0) for n in range(count))
    table += bytes(-len(table) % 8)
    start = 64 + 2 * 56
    where = {"text": start, "symbols": start + len(text) + -(start + len(text)) % 8}
    where["hash"] = where["symbols"] + len(symbols)
    where["dynamic"] = where["hash"] + len(table)
    entries = [(1, at[x]) for x in libraries] + [(5, where["text"]), (6, where["symbols"]), (4, where["hash"]), (10, len(text)), (11, 24), (0, 0)]
    dynamic = b"".join(struct.pack("<QQ", *e) for e in entries)
    size = where["dynamic"] + len(dynamic) + len(extra)
    head = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    head += struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, size, size, 4096)
    head += struct.pack("<IIQQQQQQ", 2, 6, *[where["dynamic"]] * 3, len(dynamic), len(dynamic), 8)
    body = head + text
    return body + bytes(where["symbols"] - len(body)) + symbols + table + dynamic + extra


def write_pe(imports, extra=b"", delayed=False):
    """A 64-bit Windows program. `imports` maps a DLL to its functions."""
    base, size = 0x1000, 32 if delayed else 20
    blob, rows = bytearray((len(imports) + 1) * size), []
    for dll, functions in imports.items():
        names = []
        for f in functions:
            names.append(base + len(blob))
            blob += struct.pack("<H", 0) + f.encode() + b"\0"
        blob += bytes(-len(blob) % 8)
        thunks = base + len(blob)
        blob += b"".join(struct.pack("<Q", n) for n in names) + struct.pack("<Q", 1 << 63 | 7) + bytes(8)      # one import by number, too
        rows.append((thunks, base + len(blob)))
        blob += dll.encode() + b"\0"
    for n, (thunks, name) in enumerate(rows):
        if delayed:
            struct.pack_into("<IIIIIIII", blob, n * size, 1, name, 0, 0, thunks, 0, 0, 0)
        else:
            struct.pack_into("<IIIII", blob, n * 20, thunks, 0, 0, name, thunks)
    blob += extra
    directories = [(0, 0)] * 16
    directories[13 if delayed else 1] = (base, len(rows) * size)
    optional = struct.pack("<H", 0x20B) + bytes(106) + struct.pack("<I", 16) + b"".join(struct.pack("<II", *d) for d in directories)
    head = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(optional), 0x22) + optional
    head += b".idata\0\0" + struct.pack("<IIII", len(blob), base, len(blob), 0x400) + bytes(16)
    return head + bytes(0x400 - len(head)) + bytes(blob)
