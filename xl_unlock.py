#!/usr/bin/env python3
"""Remove every protection from an encrypted .xlsb or .xlsm workbook, and put it back later.

  python xl_unlock.py unprotect pricing.xlsb
      -> pricing.unprotected.xlsb                   edit this one in Excel
      -> pricing.unprotected.xlsb.protection.json   keep it next to the file

  python xl_unlock.py restore pricing.unprotected.xlsb
      -> pricing.restored.xlsb

  python xl_unlock.py status pricing.xlsb

Run it with no arguments (or double-click XlUnlock.exe) to open the GUI instead.

All three commands work the same way with an .xlsm file. The JSON file records the
original file type, and "restore" always returns to that type.

  python xl_unlock.py unprotect pricing.xlsb --xlsm
      -> pricing.unprotected.xlsm                   converted to .xlsm for editing

Handles agile encryption (Excel 2010+) and the older Standard AES (Excel 2007).
The input file is never modified. Requires: pip install cryptography
Excel (on Windows) is needed only to convert between .xlsb and .xlsm.

Only the workbook password is asked for. Sheet and VBA passwords are not needed:
their hashes are saved in the JSON file and written back unchanged, so the same
passwords work after a restore. The JSON file holds no clear-text password.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import html
import io
import json
import os
import posixpath
import re
import struct
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

# Written by the release build (GitHub Actions). "dev" when run from source.
try:
    from xl_unlock_version import __version__
except ImportError:
    __version__ = "dev"

APP_NAME = "xl-unlock"
REPO = "tirlibibi17/xl-unlock"
INSTALLER_NAME = "XlUnlock-Setup-{version}.exe"   # release file name

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class ToolError(Exception):
    pass


# ---------------------------------------------------------------- compound file
# MS-CFB: the "OLE" container used by encrypted workbooks and by vbaProject.bin.

FREE, EOC, FATSECT, DIFSECT, NOSTREAM = (
    0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC, 0xFFFFFFFF)
CFB_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")


class Node:
    """A storage (kids is a list) or a stream (data is bytes)."""

    def __init__(self, name, data=None, kids=None, clsid=bytes(16), state=0, times=bytes(16)):
        self.name, self.data, self.kids = name, data, kids
        self.clsid, self.state, self.times = clsid, state, times

    def find(self, *path):
        node = self
        for part in path:
            node = next((k for k in node.kids or [] if k.name.lower() == part.lower()), None)
            if node is None:
                return None
        return node

    def get(self, *path):
        node = self.find(*path)
        if node is None:
            raise ToolError("Missing stream or storage: " + "/".join(path))
        return node


def cfb_read(blob):
    if blob[:8] != CFB_MAGIC:
        raise ToolError("Not a compound file")
    shift, mini_shift = struct.unpack_from("<HH", blob, 30)
    size, mini_size = 1 << shift, 1 << mini_shift
    dir_start, = struct.unpack_from("<I", blob, 48)
    cutoff, minifat_start, _, difat_start, _ = struct.unpack_from("<5I", blob, 56)
    per = size // 4

    def sector(n):
        return blob[(n + 1) * size:(n + 2) * size].ljust(size, b"\0")

    difat = list(struct.unpack_from("<109I", blob, 76))
    seen = set()
    while difat_start < DIFSECT:
        if difat_start in seen:
            raise ToolError("Corrupt compound file (DIFAT loop)")
        seen.add(difat_start)
        chunk = struct.unpack(f"<{per}I", sector(difat_start))
        difat += chunk[:-1]
        difat_start = chunk[-1]
    fat = []
    for s in difat:
        if s < DIFSECT:
            fat += struct.unpack(f"<{per}I", sector(s))

    def chain(start, table):
        out, n = [], start
        while n < DIFSECT:
            if n >= len(table) or len(out) > len(table):
                raise ToolError("Corrupt compound file (bad sector chain)")
            out.append(n)
            n = table[n]
        return out

    def read(start):
        return b"".join(sector(n) for n in chain(start, fat))

    directory = read(dir_start)
    raw_minifat = read(minifat_start)
    minifat = struct.unpack(f"<{len(raw_minifat) // 4}I", raw_minifat)
    root_start, = struct.unpack_from("<I", directory, 116)
    mini = read(root_start)

    def build(i):
        e = directory[i * 128:(i + 1) * 128]
        name = e[:max(struct.unpack_from("<H", e, 64)[0] - 2, 0)].decode("utf-16-le")
        kind = e[66]
        left, right, child = struct.unpack_from("<3I", e, 68)
        start, = struct.unpack_from("<I", e, 116)
        length, = struct.unpack_from("<Q", e, 120)
        if shift == 9:
            length &= 0xFFFFFFFF
        node = Node(name, clsid=e[80:96], state=struct.unpack_from("<I", e, 96)[0], times=e[100:116])
        if kind == 2:
            if length < cutoff:
                data = b"".join(mini[n * mini_size:(n + 1) * mini_size]
                                for n in chain(start, minifat)) if length else b""
            else:
                data = read(start)
            node.data = data[:length]
        else:
            node.kids, todo, visited = [], [child], set()
            while todo:
                k = todo.pop()
                if k == NOSTREAM or k in visited:
                    continue
                visited.add(k)
                kid, l, r = build(k)
                node.kids.append(kid)
                todo += [l, r]
        return node, left, right

    return build(0)[0]


def cfb_write(root):
    S = 512
    entries = []

    def add(node):
        entries.append([node, NOSTREAM, NOSTREAM, NOSTREAM, 1, 0, 0])
        return len(entries) - 1

    def tree(ids, depth, red_depth):
        if not ids:
            return NOSTREAM
        m = len(ids) // 2
        e = entries[ids[m]]
        e[1] = tree(ids[:m], depth + 1, red_depth)
        e[2] = tree(ids[m + 1:], depth + 1, red_depth)
        e[4] = 0 if depth == red_depth else 1
        return ids[m]

    def expand(idx):
        kids = sorted(entries[idx][0].kids,
                      key=lambda k: (len(k.name.encode("utf-16-le")), k.name.upper()))
        ids = [add(k) for k in kids]
        # Balanced tree: only an incomplete last level is red, which keeps it valid.
        levels = len(ids).bit_length()
        full = len(ids) == (1 << levels) - 1
        entries[idx][3] = tree(ids, 0, -1 if full else levels - 1)
        for i in ids:
            if entries[i][0].kids is not None:
                expand(i)

    expand(add(root))
    body, fat, mini, minifat = [], [], bytearray(), []

    def put(data):
        if not data:
            return EOC
        first, n = len(fat), -(-len(data) // S)
        body.append(data.ljust(n * S, b"\0"))
        fat.extend(range(first + 1, first + n))
        fat.append(EOC)
        return first

    for e in entries[1:]:
        data = e[0].data
        if data is None:
            continue
        e[6] = len(data)
        if not data:
            e[5] = EOC
        elif len(data) < 4096:
            e[5], n = len(minifat), -(-len(data) // 64)
            minifat.extend(range(e[5] + 1, e[5] + n))
            minifat.append(EOC)
            mini += data.ljust(n * 64, b"\0")
        else:
            e[5] = put(data)
    entries[0][5], entries[0][6] = put(bytes(mini)), len(mini)
    raw = struct.pack(f"<{len(minifat)}I", *minifat)
    n_minifat = -(-len(raw) // S)
    minifat_start = put(raw.ljust(n_minifat * S, b"\xff"))

    out = bytearray()
    for i, (node, left, right, child, color, start, length) in enumerate(entries):
        name = node.name.encode("utf-16-le") + b"\0\0"
        kind = 5 if i == 0 else 2 if node.kids is None else 1
        out += name.ljust(64, b"\0") + struct.pack("<HBB3I", len(name), kind, color, left, right, child)
        out += node.clsid + struct.pack("<I", node.state) + node.times + struct.pack("<IQ", start, length)
    while len(out) % S:
        out += bytes(68) + b"\xff" * 12 + bytes(48)
    dir_start = put(bytes(out))

    used, n_fat, n_dif = len(fat), 0, 0
    while True:
        need = -(-(used + n_fat + n_dif) // 128)
        dif = -(-max(need - 109, 0) // 127)
        if (need, dif) == (n_fat, n_dif):
            break
        n_fat, n_dif = need, dif
    fat_ids = list(range(used, used + n_fat))
    dif_ids = list(range(used + n_fat, used + n_fat + n_dif))
    fat += [FATSECT] * n_fat + [DIFSECT] * n_dif
    fat += [FREE] * (n_fat * 128 - len(fat))
    body.append(struct.pack(f"<{len(fat)}I", *fat))
    rest = fat_ids[109:]
    for i in range(n_dif):
        part = rest[i * 127:(i + 1) * 127]
        part += [FREE] * (127 - len(part))
        body.append(struct.pack("<128I", *part, dif_ids[i + 1] if i + 1 < n_dif else EOC))
    head = CFB_MAGIC + bytes(16) + struct.pack("<5H6x", 0x3E, 3, 0xFFFE, 9, 6)
    head += struct.pack("<9I", 0, n_fat, dir_start, 0, 4096, minifat_start, n_minifat,
                        dif_ids[0] if dif_ids else EOC, n_dif)
    first = fat_ids[:109]
    head += struct.pack("<109I", *first, *[FREE] * (109 - len(first)))
    return head + b"".join(body)


# ----------------------------------------------------------- workbook encryption
# MS-OFFCRYPTO "agile" encryption, the default since Excel 2010.

NS_E = "http://schemas.microsoft.com/office/2006/encryption"
NS_P = "http://schemas.microsoft.com/office/2006/keyEncryptor/password"
BLK_VERIFIER = bytes.fromhex("fea7d2763b4b9e79")
BLK_VALUE = bytes.fromhex("d7aa0f6d3061344e")
BLK_KEY = bytes.fromhex("146e0be7abacd0d6")
BLK_HMAC_KEY = bytes.fromhex("5fb2ad010cb9e1f6")
BLK_HMAC_VALUE = bytes.fromhex("a0677f02b22c8433")


def _fit(raw, size):
    return raw[:size].ljust(size, b"\x36")


def _aes(key, iv, data, encrypt):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


def _pad(data, block=16):
    return data + bytes(-len(data) % block)


def _password_keys(password, salt, spin, algo, key_len):
    h = hashlib.new(algo, salt + password.encode("utf-16-le")).digest()
    for i in range(spin):
        h = hashlib.new(algo, struct.pack("<I", i) + h).digest()
    return lambda block: _fit(hashlib.new(algo, h + block).digest(), key_len)


def _crypt_package(data, key, salt, algo, block, encrypt):
    out = []
    for i in range(0, len(data), 4096):
        iv = _fit(hashlib.new(algo, salt + struct.pack("<I", i // 4096)).digest(), block)
        out.append(_aes(key, iv, _pad(data[i:i + 4096]), encrypt))
    return b"".join(out)


def _params(el):
    if el.get("cipherAlgorithm") != "AES" or el.get("cipherChaining") != "ChainingModeCBC":
        raise ToolError("Unsupported cipher: %s / %s" % (el.get("cipherAlgorithm"), el.get("cipherChaining")))
    return {"algo": el.get("hashAlgorithm").replace("-", "").lower(), "key_bits": int(el.get("keyBits")),
            "block": int(el.get("blockSize")), "salt_size": int(el.get("saltSize"))}


def _dump_extra(root):
    def dump(node):
        d = {"name": node.name}
        if node.kids is None:
            d["data"] = base64.b64encode(node.data).decode()
        else:
            d["kids"] = [dump(c) for c in node.kids]
        return d
    return [dump(n) for n in root.kids if n.name not in ("EncryptionInfo", "EncryptedPackage")]


def _rebuild_root(extra, info, package):
    def load(d):
        if "data" in d:
            return Node(d["name"], data=base64.b64decode(d["data"]))
        return Node(d["name"], kids=[load(c) for c in d["kids"]])
    root = Node("Root Entry", kids=[load(d) for d in extra])
    root.kids.append(Node("EncryptionInfo", data=info))
    root.kids.append(Node("EncryptedPackage", data=package))
    return cfb_write(root)


# ------------------------------------------------- MS-OFFCRYPTO Standard (v x.2)
# The older encryption (Excel 2007): AES in ECB mode, SHA-1 key derivation, a
# binary EncryptionInfo. A re-saved 2007 file keeps it. RC4 is not supported.

STD_ITER = 50000
ALG_BY_BITS = {128: 0x660E, 192: 0x660F, 256: 0x6610}
DEFAULT_CSP = "Microsoft Enhanced RSA and AES Cryptographic Provider"


def _aes_ecb(key, data, encrypt):
    c = Cipher(algorithms.AES(key), modes.ECB())
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


def _standard_key(password, salt, key_bytes, block_index=0):
    h = hashlib.sha1(salt + password.encode("utf-16-le")).digest()
    for i in range(STD_ITER):
        h = hashlib.sha1(struct.pack("<I", i) + h).digest()
    h = hashlib.sha1(h + struct.pack("<I", block_index)).digest()

    def block(pad):
        buf = bytearray([pad]) * 64
        for i, c in enumerate(h):
            buf[i] ^= c
        return hashlib.sha1(bytes(buf)).digest()
    return (block(0x36) + block(0x5C))[:key_bytes]


def _decrypt_standard(root, info, password):
    major, minor, flags = struct.unpack_from("<HHI", info)
    header_size, = struct.unpack_from("<I", info, 8)
    (h_flags, _extra, alg_id, alg_id_hash, key_bits,
     provider_type, _r1, _r2) = struct.unpack_from("<8I", info, 12)
    csp = info[12 + 32:12 + header_size].decode("utf-16-le", "replace").rstrip("\x00")
    if not (flags & 0x20) and not (h_flags & 0x20):
        raise ToolError("Unsupported Standard encryption: this file uses RC4, not AES")
    key_bits = key_bits or 128
    pos = 12 + header_size
    salt_size, = struct.unpack_from("<I", info, pos)
    salt = info[pos + 4:pos + 4 + salt_size]
    enc_verifier = info[pos + 4 + salt_size:pos + 4 + salt_size + 16]
    vhash_size, = struct.unpack_from("<I", info, pos + 4 + salt_size + 16)
    enc_vhash = info[pos + 4 + salt_size + 20:pos + 4 + salt_size + 20 + 32]
    key = _standard_key(password, salt, key_bits // 8)
    verifier = _aes_ecb(key, enc_verifier, False)
    if hashlib.sha1(verifier).digest() != _aes_ecb(key, enc_vhash, False)[:20]:
        raise ToolError("Wrong workbook password")
    package = root.get("EncryptedPackage").data
    size, = struct.unpack_from("<Q", package)
    body = package[8:]
    plain = _aes_ecb(key, body[:len(body) // 16 * 16], False)[:size]
    b = lambda raw: base64.b64encode(raw).decode()
    std = {"major": major, "minor": minor, "flags": flags, "alg_id_hash": alg_id_hash or 0x8004,
           "key_bits": key_bits, "provider_type": provider_type or 0x18, "csp": csp or DEFAULT_CSP,
           "salt_size": salt_size, "vhash_size": vhash_size}
    check = {"kind": "standard", "salt": b(salt), "verifier": b(enc_verifier),
             "vhash": b(enc_vhash), "key_bits": key_bits}
    return plain, {"kind": "standard", "standard": std, "check": check, "extra": _dump_extra(root)}


def _encrypt_standard(plain, password, cfg):
    std = cfg["standard"]
    key_bits = std.get("key_bits") or 128
    salt = os.urandom(std.get("salt_size") or 16)
    key = _standard_key(password, salt, key_bits // 8)
    verifier = os.urandom(16)
    enc_verifier = _aes_ecb(key, verifier, True)
    enc_vhash = _aes_ecb(key, hashlib.sha1(verifier).digest().ljust(32, b"\0"), True)
    package = struct.pack("<Q", len(plain)) + _aes_ecb(key, _pad(plain), True)
    header = struct.pack("<8I", std.get("flags", 0x24), 0, ALG_BY_BITS[key_bits],
                         std.get("alg_id_hash") or 0x8004, key_bits,
                         std.get("provider_type") or 0x18, 0, 0)
    header += (std.get("csp") or DEFAULT_CSP).encode("utf-16-le") + b"\x00\x00"
    verifier_blob = (struct.pack("<I", len(salt)) + salt + enc_verifier
                     + struct.pack("<I", std.get("vhash_size") or 20) + enc_vhash)
    info = (struct.pack("<HHI", std.get("major", 4), std.get("minor", 2), std.get("flags", 0x24))
            + struct.pack("<I", len(header)) + header + verifier_blob)
    return _rebuild_root(cfg["extra"], info, package)


def decrypt(blob, password):
    """Return (package bytes, encryption settings needed to encrypt again)."""
    root = cfb_read(blob)
    if root.find("EncryptionInfo") is None:
        raise ToolError("This is an old binary .xls file or another OLE document, not an encrypted workbook")
    info = root.get("EncryptionInfo").data
    major, minor = struct.unpack_from("<HH", info)
    if minor == 2 and major in (2, 3, 4):
        return _decrypt_standard(root, info, password)
    if (major, minor) != (4, 4):
        raise ToolError("Unsupported encryption version %d.%d (supported: agile 4.4, the Excel 2010+ "
                        "default, and Standard x.2 AES from Excel 2007)" % (major, minor))
    xml = ET.fromstring(info[8:].rstrip(b"\0"))
    kd, di = xml.find(f"{{{NS_E}}}keyData"), xml.find(f"{{{NS_E}}}dataIntegrity")
    ek = xml.find(f".//{{{NS_P}}}encryptedKey")
    if ek is None:
        raise ToolError("The file is not encrypted with a password")
    b64 = lambda el, name: base64.b64decode(el.get(name))
    p, k, spin = _params(kd), _params(ek), int(ek.get("spinCount"))
    salt, ksalt = b64(kd, "saltValue"), b64(ek, "saltValue")
    keys = _password_keys(password, ksalt, spin, k["algo"], k["key_bits"] // 8)
    iv = _fit(ksalt, k["block"])
    verifier = _aes(keys(BLK_VERIFIER), iv, b64(ek, "encryptedVerifierHashInput"), False)[:k["salt_size"]]
    expected = _aes(keys(BLK_VALUE), iv, b64(ek, "encryptedVerifierHashValue"), False)
    digest = hashlib.new(k["algo"], verifier).digest()
    if expected[:len(digest)] != digest:
        raise ToolError("Wrong workbook password")
    key = _aes(keys(BLK_KEY), iv, b64(ek, "encryptedKeyValue"), False)[:p["key_bits"] // 8]
    package = root.get("EncryptedPackage").data
    if di is not None:
        def unwrap(name, blk):
            div = _fit(hashlib.new(p["algo"], salt + blk).digest(), p["block"])
            return _aes(key, div, b64(di, name), False)[:hashlib.new(p["algo"]).digest_size]
        mac = hmac.new(unwrap("encryptedHmacKey", BLK_HMAC_KEY), package, p["algo"]).digest()
        if mac != unwrap("encryptedHmacValue", BLK_HMAC_VALUE):
            raise ToolError("Integrity check failed: the encrypted file is damaged")
    size, = struct.unpack_from("<Q", package)
    body = package[8:]
    plain = _crypt_package(body[:len(body) // 16 * 16], key, salt, p["algo"], p["block"], False)[:size]

    def dump(node):
        d = {"name": node.name}
        if node.kids is None:
            d["data"] = base64.b64encode(node.data).decode()
        else:
            d["kids"] = [dump(c) for c in node.kids]
        return d
    extra = [dump(n) for n in root.kids if n.name not in ("EncryptionInfo", "EncryptedPackage")]
    check = {"kind": "agile", "salt": ek.get("saltValue"), "input": ek.get("encryptedVerifierHashInput"),
             "hash": ek.get("encryptedVerifierHashValue"), "spin": spin, **k}
    return plain, {"kind": "agile", "package": p, "key": k, "spin": spin, "check": check, "extra": extra}


def encrypt(plain, password, cfg):
    """Encrypt with the original algorithms and fresh random salts."""
    if cfg.get("kind") == "standard":
        return _encrypt_standard(plain, password, cfg)
    p, k, spin = cfg["package"], cfg["key"], cfg["spin"]
    salt, ksalt = os.urandom(p["salt_size"]), os.urandom(k["salt_size"])
    key = os.urandom(p["key_bits"] // 8)
    package = struct.pack("<Q", len(plain)) + _crypt_package(plain, key, salt, p["algo"], p["block"], True)
    b64 = lambda b: base64.b64encode(b).decode()
    hsize = hashlib.new(p["algo"]).digest_size
    hkey = os.urandom(hsize)

    def wrap(value, blk):
        div = _fit(hashlib.new(p["algo"], salt + blk).digest(), p["block"])
        return b64(_aes(key, div, _pad(value), True))
    keys = _password_keys(password, ksalt, spin, k["algo"], k["key_bits"] // 8)
    iv = _fit(ksalt, k["block"])
    verifier = os.urandom(k["salt_size"])
    lock = lambda blk, value: b64(_aes(keys(blk), iv, _pad(value), True))

    def attrs(q, s):
        name = q["algo"].upper()
        return (f'saltSize="{q["salt_size"]}" blockSize="{q["block"]}" keyBits="{q["key_bits"]}" '
                f'hashSize="{hashlib.new(q["algo"]).digest_size}" cipherAlgorithm="AES" '
                f'cipherChaining="ChainingModeCBC" hashAlgorithm="{name}" saltValue="{b64(s)}"')
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
        f'<encryption xmlns="{NS_E}" xmlns:p="{NS_P}" '
        'xmlns:c="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">'
        f'<keyData {attrs(p, salt)}/>'
        f'<dataIntegrity encryptedHmacKey="{wrap(hkey, BLK_HMAC_KEY)}" '
        f'encryptedHmacValue="{wrap(hmac.new(hkey, package, p["algo"]).digest(), BLK_HMAC_VALUE)}"/>'
        f'<keyEncryptors><keyEncryptor uri="{NS_P}"><p:encryptedKey spinCount="{spin}" {attrs(k, ksalt)} '
        f'encryptedVerifierHashInput="{lock(BLK_VERIFIER, verifier)}" '
        f'encryptedVerifierHashValue="{lock(BLK_VALUE, hashlib.new(k["algo"], verifier).digest())}" '
        f'encryptedKeyValue="{lock(BLK_KEY, key)}"/></keyEncryptor></keyEncryptors></encryption>')

    def load(d):
        if "data" in d:
            return Node(d["name"], data=base64.b64decode(d["data"]))
        return Node(d["name"], kids=[load(c) for c in d["kids"]])
    root = Node("Root Entry", kids=[load(d) for d in cfg["extra"]])
    root.kids.append(Node("EncryptionInfo", data=struct.pack("<HHI", 4, 4, 0x40) + xml.encode()))
    root.kids.append(Node("EncryptedPackage", data=package))
    return cfb_write(root)


def password_matches(password, check):
    if check.get("kind") == "standard":
        d = {k: base64.b64decode(check[k]) for k in ("salt", "verifier", "vhash")}
        key = _standard_key(password, d["salt"], check["key_bits"] // 8)
        verifier = _aes_ecb(key, d["verifier"], False)
        return hashlib.sha1(verifier).digest() == _aes_ecb(key, d["vhash"], False)[:20]
    d = {k: base64.b64decode(check[k]) for k in ("salt", "input", "hash")}
    keys = _password_keys(password, d["salt"], check["spin"], check["algo"], check["key_bits"] // 8)
    iv = _fit(d["salt"], check["block"])
    verifier = _aes(keys(BLK_VERIFIER), iv, d["input"], False)[:check["salt_size"]]
    digest = hashlib.new(check["algo"], verifier).digest()
    return _aes(keys(BLK_VALUE), iv, d["hash"], False)[:len(digest)] == digest


# ------------------------------------------------- sheet and workbook protection
# .xlsb parts are a flat list of (record type, payload); .xlsm parts are XML.
# The functions below accept both and look at the content to tell them apart.

BUNDLE_SHEET, BEGIN_BOOK_VIEWS, WS_PROP = 156, 135, 147
END_SHEET_DATA, SHEET_CALC_PROP, END_CHART_VIEWS = 146, 663, 140
SHEET_PROT, SHEET_PROT_ISO = 535, 678      # legacy hash / salted SHA hash
CHART_PROT, CHART_PROT_ISO = 669, 679
BOOK_PROT, BOOK_PROT_ISO = 534, 677
ISO_TYPES = {SHEET_PROT_ISO, CHART_PROT_ISO, BOOK_PROT_ISO}
SHEET_TYPES = {SHEET_PROT, SHEET_PROT_ISO, CHART_PROT, CHART_PROT_ISO}
BOOK_TYPES = {BOOK_PROT, BOOK_PROT_ISO}


def records(data):
    """Yield (type, payload, start, end)."""
    i = 0
    while i < len(data):
        start, kind = i, data[i]
        i += 1
        if kind & 0x80:
            kind = (kind & 0x7F) | (data[i] << 7)
            i += 1
        size = 0
        for shift in range(0, 28, 7):
            b = data[i]
            i += 1
            size |= (b & 0x7F) << shift
            if not b & 0x80:
                break
        yield kind, data[i:i + size], start, i + size
        i += size


def is_active(kind, payload):
    """Excel also writes these records for sheets that are NOT protected (lock flag 0)."""
    if kind in ISO_TYPES:
        return True
    if kind == BOOK_PROT:
        return any(payload)
    return struct.unpack_from("<I", payload, 2)[0] != 0


def is_xml(data):
    return data.removeprefix(b"\xef\xbb\xbf")[:1] == b"<"


def xml_element(names):
    """Pattern for an element without content, with or without a namespace prefix."""
    return re.compile(rb"<(?:\w+:)?(?:%s)\b[^>]*?(?:/>|>\s*</(?:\w+:)?(?:%s)\s*>)" % (names, names))


XML_SHEET_PROT, XML_BOOK_PROT = xml_element(b"sheetProtection"), xml_element(b"workbookProtection")
XML_BEFORE_SHEET_PROT = re.compile(rb"</(?:\w+:)?(?:%s)\s*>|<(?:\w+:)?(?:%s)\b[^>]*/>"
                                   % ((b"sheetViews|sheetFormatPr|sheetData|sheetCalcPr",) * 2))
XML_AFTER_BOOK_PROT = re.compile(rb"<(?:\w+:)?(?:bookViews|sheets)\b")


def xml_protection(types):
    return XML_BOOK_PROT if types is BOOK_TYPES else XML_SHEET_PROT


def xml_is_active(element, types):
    # A worksheet is locked by "sheet"; a chart sheet, which has no such attribute, by "content".
    flags = rb"lock\w+" if types is BOOK_TYPES else rb"sheet|content"
    return bool(re.search(rb"\s(?:%s)\s*=\s*[\"'](?:1|true)[\"']" % flags, element))


def take_protection(data, types):
    """Return (data without protection, removed records). Inactive records stay in place."""
    if is_xml(data):
        found = xml_protection(types).findall(data)
        if not any(xml_is_active(e, types) for e in found):
            return data, []
        return drop(data, types), [base64.b64encode(e).decode() for e in found]
    found = [(k, p, s, e) for k, p, s, e in records(data) if k in types]
    if not any(is_active(k, p) for k, p, _, _ in found):
        return data, []
    return drop(data, types), [base64.b64encode(data[s:e]).decode() for _, _, s, e in found]


def drop(data, types):
    if is_xml(data):
        return xml_protection(types).sub(b"", data)
    out, last = [], 0
    for k, _, s, e in records(data):
        if k in types:
            out.append(data[last:s])
            last = e
    return b"".join(out) + data[last:]


def put_protection(data, types, saved):
    data = drop(data, types)
    pos = None
    if is_xml(data):
        if types is BOOK_TYPES:
            m = XML_AFTER_BOOK_PROT.search(data)
            pos = m and m.start()
        else:
            pos = max((m.end() for m in XML_BEFORE_SHEET_PROT.finditer(data)), default=None)
    for k, _, s, e in [] if is_xml(data) else records(data):
        if types is BOOK_TYPES:
            if k == BEGIN_BOOK_VIEWS:
                pos = s
                break
        elif k in (END_SHEET_DATA, SHEET_CALC_PROP, END_CHART_VIEWS):
            pos = e
    if pos is None:
        raise ToolError("Cannot find where to insert the protection record")
    return data[:pos] + b"".join(base64.b64decode(r) for r in saved) + data[pos:]


def wide(data, i):
    n, = struct.unpack_from("<I", data, i)
    if n == 0xFFFFFFFF:
        return "", i + 4
    return data[i + 4:i + 4 + 2 * n].decode("utf-16-le"), i + 4 + 2 * n


def list_sheets(parts):
    """Return [(sheet name, part name)] in tab order, hidden sheets included."""
    main = main_part(parts)
    rels = {r.get("Id"): r.get("Target")
            for r in ET.fromstring(parts[main.replace("xl/", "xl/_rels/") + ".rels"])}
    found = []
    if is_xml(parts[main]):
        for el in ET.fromstring(parts[main]).iterfind("{*}sheets/{*}sheet"):
            rid = next(v for k, v in el.attrib.items() if k.endswith("}id"))
            found.append((el.get("name"), rid))
    else:
        for kind, payload, _, _ in records(parts[main]):
            if kind == BUNDLE_SHEET:
                rid, i = wide(payload, 8)
                found.append((wide(payload, i)[0], rid))
    return [(name, rels[rid].lstrip("/") if rels[rid].startswith("/") else posixpath.normpath("xl/" + rels[rid]))
            for name, rid in found]


def code_name(data):
    """VBA code name of a worksheet: survives a tab rename."""
    if is_xml(data):
        m = re.search(rb"<(?:\w+:)?sheetPr\b[^>]*?\scodeName\s*=\s*[\"']([^\"']*)", data)
        return html.unescape(m[1].decode("utf-8")) if m else ""
    for kind, payload, _, _ in records(data):
        if kind == WS_PROP:
            return wide(payload, 19)[0]
    return ""


# -------------------------------------------------------------------------- VBA
# MS-OVBA: compressed source, project directory, project password.

def vba_decompress(data):
    if not data or data[0] != 1:
        raise ToolError("Corrupt VBA stream")
    out, i = bytearray(), 1
    while i + 2 <= len(data):
        head, = struct.unpack_from("<H", data, i)
        end, start = min(i + (head & 0xFFF) + 3, len(data)), len(out)
        i += 2
        if not head & 0x8000:
            out += data[i:i + 4096]
            i = end
            continue
        while i < end:
            flags = data[i]
            i += 1
            for bit in range(8):
                if i >= end:
                    break
                if flags >> bit & 1:
                    token, = struct.unpack_from("<H", data, i)
                    i += 2
                    bits = max((len(out) - start - 1).bit_length(), 4)
                    offset = (token >> (16 - bits)) + 1
                    for _ in range((token & (0xFFFF >> bits)) + 3):
                        out.append(out[-offset])
                else:
                    out.append(data[i])
                    i += 1
    return bytes(out)


def vba_compress(data):
    out = bytearray(b"\x01")
    for base in range(0, len(data), 4096):
        chunk = data[base:base + 4096]
        body, seen, i = bytearray(), {}, 0
        while i < len(chunk):
            flag_pos, flags = len(body), 0
            body.append(0)
            for bit in range(8):
                if i >= len(chunk):
                    break
                bits = max((i - 1).bit_length(), 4) if i else 4
                limit = min((0xFFFF >> bits) + 3, len(chunk) - i)
                best, best_at = 0, 0
                for at in reversed(seen.get(chunk[i:i + 3], ())):
                    n = 3
                    while n < limit and chunk[at + n] == chunk[i + n]:
                        n += 1
                    if n > best:
                        best, best_at = n, at
                    if best >= limit:
                        break
                if limit >= 3 and best >= 3:
                    body += struct.pack("<H", (i - best_at - 1) << (16 - bits) | (best - 3))
                    flags |= 1 << bit
                else:
                    best = 1
                    body.append(chunk[i])
                for j in range(i, i + best):
                    seen.setdefault(chunk[j:j + 3], []).append(j)
                i += best
            body[flag_pos] = flags
        if len(body) > 4096:
            out += struct.pack("<H", 0x3FFF) + chunk.ljust(4096, b"\0")
        else:
            out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)


def dir_records(d):
    """Yield (id, payload offset, size) of the decompressed 'dir' stream."""
    i = 0
    while i + 6 <= len(d):
        rid, size = struct.unpack_from("<HI", d, i)
        if rid == 0x0009:       # PROJECTVERSION: its size field is 4, its payload 6
            size = 6
        yield rid, i + 6, size
        i += 6 + size


class VbaProject:
    def __init__(self, blob):
        self.root = cfb_read(blob)
        self.dir = bytearray(vba_decompress(self.root.get("VBA", "dir").data))
        self.modules, cp = [], 1252          # each: name, stream node, source, is_document
        name = stream = None
        for rid, at, size in dir_records(self.dir):
            value = bytes(self.dir[at:at + size])
            if rid == 0x0003:
                cp = struct.unpack("<H", value)[0]
            elif rid == 0x0019:
                name = value.decode(f"cp{cp}", "replace")
            elif rid == 0x0032:
                stream = value.decode("utf-16-le")
            elif rid == 0x0031:
                node = self.root.get("VBA", stream)
                offset, = struct.unpack("<I", value)
                # latin-1 maps bytes one to one, so any code page survives the round trip
                self.modules.append([name, node, vba_decompress(node.data[offset:]).decode("latin-1"), False])
            elif rid == 0x0022:
                self.modules[-1][3] = True

    def save_sources(self):
        """Write sources back and drop the compiled code, so Excel recompiles from source."""
        for _, node, text, _ in self.modules:
            node.data = vba_compress(text.encode("latin-1"))
        for rid, at, size in list(dir_records(self.dir)):
            if rid == 0x0031:                         # source now starts at offset 0
                self.dir[at:at + 4] = bytes(4)
            elif rid in (0x0013, 0x002C):             # cookies: 0xFFFF as the spec requires
                self.dir[at:at + 2] = b"\xff\xff"
        vba = self.root.get("VBA")
        self.root.get("VBA", "dir").data = vba_compress(bytes(self.dir))
        self.root.get("VBA", "_VBA_PROJECT").data = bytes.fromhex("cc61ffff000000")
        vba.kids = [k for k in vba.kids if not k.name.upper().startswith("__SRP_")]

    def fields(self):
        text = self.root.get("PROJECT").data.decode("latin-1")
        found = {k: re.search(rf'^{k}="([^"]*)"', text, re.M) for k in ("ID", "CMG", "DPB", "GC")}
        if not all(found.values()):
            raise ToolError("Unexpected PROJECT stream in the VBA project")
        return {k: m[1] for k, m in found.items()}

    def set_fields(self, values):
        node = self.root.get("PROJECT")
        text = node.data.decode("latin-1")
        for k, v in values.items():
            text = re.sub(rf'^{k}="[^"]*"', lambda _: f'{k}="{v}"', text, count=1, flags=re.M)
        node.data = text.encode("latin-1")

    def is_locked(self):
        f = self.fields()
        return any(_ovba_decode(f["CMG"])) or _ovba_decode(f["DPB"]) != b"\0"

    def unlock(self):
        pid = "{%s}" % str(uuid.uuid4()).upper()      # a locked project has an all-zero ID
        self.set_fields({"ID": pid, "CMG": _ovba_encode(pid, bytes(4)),
                         "DPB": _ovba_encode(pid, b"\0"), "GC": _ovba_encode(pid, b"\xff")})

    def save(self):
        return cfb_write(self.root)


def _ovba_decode(text):
    b = bytes.fromhex(text)
    prev, e1, e2, out = b[2] ^ b[0], b[2], b[1], bytearray()
    for c in b[3:]:
        prev = c ^ ((e2 + prev) & 0xFF)
        out.append(prev)
        e2, e1 = e1, c
    out = out[(b[0] & 6) // 2:]
    return bytes(out[4:4 + struct.unpack_from("<I", out)[0]])


def _ovba_encode(project_id, data):
    seed, key = os.urandom(1)[0], sum(project_id.encode()) & 0xFF
    out = bytearray([seed, seed ^ 2, seed ^ key])
    prev, e1, e2 = key, out[2], out[1]
    for p in os.urandom((seed & 6) // 2) + struct.pack("<I", len(data)) + data:
        c = p ^ ((e2 + prev) & 0xFF)
        out.append(c)
        e2, e1, prev = e1, c, p
    return out.hex().upper()


# ------------------------------------------------------- commenting .Protect calls

MARK = "'@@PROTECT@@ "           # prefix of a commented-out call
MARK_ORIG = "'@@PROTECT-ORIG@@ " # original of a line that had to be rewritten
MARK_NEW = " '@@PROTECT-NEW@@"   # suffix of the rewritten line
NO_OP = "VBA.IsEmpty 0"
CONTINUED = re.compile(r"[ \t]_[ \t]*\r?\n?$")


def split_lines(text):
    """str.splitlines would also cut at byte 0x85, which is an ellipsis in Windows-1252."""
    return re.findall(r"[^\n]*\n|[^\n]+$", text)


def mask(text):
    """Same length as text, with strings, nested parentheses, continuations and comments neutralised."""
    text = re.sub(r"[ \t]_[ \t]*\r?\n", lambda m: " " * len(m[0]), text)
    out, i, depth, stmt_start = [], 0, 0, True
    while i < len(text):
        c = text[i]
        if c == '"':
            j = i + 1
            while j < len(text) and text[j] != '"':
                j += 1
            out.append("s" * (min(j + 1, len(text)) - i))
            i, stmt_start = j + 1, False
            continue
        if c == "'" or (stmt_start and re.match(r"rem(\s|$)", text[i:], re.I)):
            out.append("\0" * (len(text) - i))
            break
        if c == "(":
            depth += 1
        out.append("x" if depth else c)
        if c == ")":
            depth = max(depth - 1, 0)
        if c == ":":
            stmt_start = True
        elif not c.isspace():
            stmt_start = False
        i += 1
    return "".join(out)


DELIM = re.compile(r":(?!=)|(?<![\w.])(?:Then|Else)(?!\w)", re.I)
KEYWORD = r"(?!(?:If|ElseIf|With|While|Until|Do|Loop|Select|Case|Set|Let|Debug)\b)"
CALL = re.compile(rf"^\s*(?:Call\s+)?{KEYWORD}[^\s=<>&+*/,;]*\s*\.\s*Protect(?=[\sx,]|$)(?!\s*=)", re.I)
BARE = re.compile(r"^\s*(?:Call\s+)?Protect(?=[\sx,]|$)(?!\s*=)", re.I)


def edit_line(line, in_document):
    """Return the edited logical line, or None when it has no .Protect call."""
    m = mask(line)
    code = m[:m.index("\0")] if "\0" in m else m.rstrip("\r\n")
    pieces, pos, before = [], 0, ""             # each: start, end, text, delimiter before
    number = re.match(r"\s*\d+(?=\s)", code)
    if number:
        pos, before = number.end(), "number"
    for d in DELIM.finditer(code):
        if d.start() < pos:
            continue
        pieces.append((pos, d.start(), code[pos:d.start()], before))
        pos, before = d.end(), d[0].lower()
    pieces.append((pos, len(code), code[pos:], before))
    pieces = [p for p in pieces if p[2].strip()]
    hits = [bool(CALL.match(p[2]) or (in_document and BARE.match(p[2]))) for p in pieces]
    if not any(hits):
        return None
    physical = split_lines(line)

    def prefix(lines, mark):
        return "".join(re.sub(r"^([ \t]*)", lambda s: s[1] + mark, x, count=1) for x in lines)

    label = pieces[0][3] == "number" or re.match(r"\s*Else\b", code, re.I)
    one_line_if = re.match(r"\s*If\b", pieces[0][2], re.I)
    if not label and (all(hits) or (one_line_if and all(hits[1:]))):
        return prefix(physical, MARK)
    first = hits.index(True)
    start, _, _, before = pieces[first]
    block_else = re.match(r"\s*Else", code, re.I)
    if all(hits[first:]) and (before not in ("then", "else") or block_else):
        start += len(code[start:]) - len(code[start:].lstrip())
        head = line[:start] if line[:start][-1:].isspace() else line[:start] + " "
        tail = split_lines(line[start:])
        return head + MARK + tail[0] + prefix(tail[1:], MARK)
    new = line[:len(code)]
    for (s, e, text, _), hit in reversed(list(zip(pieces, hits))):
        if hit:
            new = new[:s] + " " + NO_OP + " " + new[e:]
    new = re.sub(r"[ \t]_[ \t]*\r?\n[ \t]*", " ", new).rstrip()
    orig = prefix(physical, MARK_ORIG)
    if not orig.endswith("\n"):
        orig += "\r\n"
    return orig + new + MARK_NEW + line[len(line.rstrip("\r\n")):]


def comment_protect(text, in_document):
    """Return (new text, [edited original lines], [suspicious lines])."""
    out, done, odd, logical = [], [], [], ""
    for physical in split_lines(text):
        logical += physical
        if CONTINUED.search(physical):
            continue
        new = edit_line(logical, in_document)
        if new is not None:
            done.append(" ".join(logical.split()))
        elif re.search(r'\bCallByName\b.*"Protect"', logical, re.I | re.S):
            odd.append(" ".join(logical.split()))
        out.append(logical if new is None else new)
        logical = ""
    return "".join(out) + logical, done, odd


def uncomment_protect(text):
    """Return (new text, number of calls put back)."""
    out, count, run = [], 0, False
    for line in split_lines(text):
        if line.rstrip().endswith(MARK_NEW.strip()):
            continue
        hit = MARK in line or MARK_ORIG in line
        line = line.replace(MARK_ORIG, "", 1) if MARK_ORIG in line else line.replace(MARK, "", 1)
        if hit and not run:
            count += 1
        run = hit and bool(CONTINUED.search(line))
        out.append(line)
    return "".join(out), count


# --------------------------------------------------------------------- commands

VBA_PART = "xl/vbaProject.bin"
MAIN_PARTS = {"xlsb": "xl/workbook.bin", "xlsm": "xl/workbook.xml"}
EXCEL_FORMATS = {"xlsb": 50, "xlsm": 52}      # Excel's XlFileFormat values

# Paths go through environment variables, so no character in them needs escaping.
# Macros and events are off: opening the file runs none of its code.
EXCEL_SCRIPT = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$xl = $null; $wb = $null; $code = 0
try {
    $xl = New-Object -ComObject Excel.Application
    $xl.Visible = $false
    $xl.DisplayAlerts = $false
    $xl.EnableEvents = $false
    $xl.AutomationSecurity = 3
    $wb = $xl.Workbooks.Open($env:XLSB_TOOL_SRC, 0, $true)
    $wb.SaveAs($env:XLSB_TOOL_DST, [int]$env:XLSB_TOOL_FORMAT)
} catch {
    [Console]::Out.WriteLine($_.Exception.Message); $code = 1
} finally {
    if ($wb) { try { $wb.Close($false) } catch {} }
    if ($xl) { $xl.Quit(); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($xl) }
}
exit $code
"""


def excel_convert(data, target):
    """Convert workbook bytes to "xlsb" or "xlsm" with the installed Excel."""
    if sys.platform != "win32":
        raise ToolError("Converting between .xlsb and .xlsm needs Windows with Excel installed")
    source = "xlsm" if target == "xlsb" else "xlsb"
    print(f"Converting to .{target} with Excel...", flush=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        src, dst = Path(tmp).resolve() / f"in.{source}", Path(tmp).resolve() / f"out.{target}"
        src.write_bytes(data)
        env = dict(os.environ, XLSB_TOOL_SRC=str(src), XLSB_TOOL_DST=str(dst), XLSB_TOOL_FORMAT=str(EXCEL_FORMATS[target]))
        run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", EXCEL_SCRIPT],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if run.returncode or not dst.exists():
            raise ToolError("Excel could not convert the file: "
                            + (run.stdout.decode("utf-8", "replace").strip() or "no message"))
        return dst.read_bytes()


def main_part(parts):
    return next(p for p in MAIN_PARTS.values() if p in parts)


def file_type(parts):
    return next(t for t, p in MAIN_PARTS.items() if p in parts)


def open_package(plain):
    try:
        z = zipfile.ZipFile(io.BytesIO(plain))
    except zipfile.BadZipFile:
        raise ToolError("Not an Excel workbook")
    infos = z.infolist()
    parts = {i.filename: z.read(i) for i in infos}
    macro_xml = "xl/workbook.xml" in parts and b"sheet.macroEnabled.main+xml" in parts["[Content_Types].xml"]
    if "xl/workbook.bin" not in parts and not macro_xml:
        raise ToolError("This is not an .xlsb or .xlsm workbook")
    return infos, parts


def close_package(infos, parts):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in infos:
            info = zipfile.ZipInfo(i.filename, i.date_time)
            info.compress_type = i.compress_type
            z.writestr(info, parts[i.filename])
    return buf.getvalue()


def load(path, password):
    blob = Path(path).read_bytes()
    if blob[:8] == CFB_MAGIC:
        if password is None:
            password = getpass.getpass("Workbook password: ")
        return decrypt(blob, password)
    return blob, None


def write(path, data, force):
    if path.exists() and not force:
        raise ToolError(f"{path} already exists (use --force to replace it)")
    path.write_bytes(data)


def cmd_status(a):
    plain, enc = load(a.file, a.password)
    _, parts = open_package(plain)
    print("File type          :", "." + file_type(parts))
    print("Workbook encrypted :", "yes" if enc else "no")
    print("Structure protected:", "yes" if take_protection(parts[main_part(parts)], BOOK_TYPES)[1] else "no")
    for name, part in list_sheets(parts):
        print(f"Sheet {name!r}: {'protected' if take_protection(parts[part], SHEET_TYPES)[1] else 'not protected'}")
    if VBA_PART in parts:
        vba = VbaProject(parts[VBA_PART])
        print("VBA project locked :", "yes" if vba.is_locked() else "no")
        for name, _, text, doc in vba.modules:
            for call in comment_protect(text, doc)[1]:
                print(f"  active call in {name}: {call}")
            n = uncomment_protect(text)[1]
            if n:
                print(f"  {n} call(s) commented out by this tool in {name}")


def cmd_unprotect(a):
    src = Path(a.file)
    plain, enc = load(src, a.password)
    infos, parts = open_package(plain)
    source_type = file_type(parts)
    target = "xlsm" if a.xlsm else source_type
    out = Path(a.output) if a.output else src.with_suffix(f".unprotected.{target}")
    if out.suffix.lower() != "." + target:
        raise ToolError(f"The output file must end in .{target}")
    state_path = Path(a.state) if a.state else Path(str(out) + ".protection.json")
    for p in (out, state_path):
        if p.exists() and not a.force:
            raise ToolError(f"{p} already exists (use --force to replace it)")
    if out.resolve() == src.resolve():
        raise ToolError("The output file must differ from the input file")
    state = {"format": 1, "source": src.name, "source_type": source_type, "encryption": enc,
             "workbook": [], "sheets": [], "vba": None}

    main = main_part(parts)
    parts[main], state["workbook"] = take_protection(parts[main], BOOK_TYPES)
    sheets = list_sheets(parts)
    for name, part in sheets:
        parts[part], saved = take_protection(parts[part], SHEET_TYPES)
        if saved:
            state["sheets"].append({"name": name, "code_name": code_name(parts[part]), "records": saved})
    print("Encryption removed" if enc else "The workbook was not encrypted")
    if state["workbook"]:
        print("Workbook structure unprotected")
    print(f"{len(state['sheets'])} protected sheet(s) out of {len(sheets)}: "
          + (", ".join(s["name"] for s in state["sheets"]) or "none"))

    if VBA_PART in parts:
        vba = VbaProject(parts[VBA_PART])
        locked, total = vba.is_locked(), 0
        for m in vba.modules:
            if any(x.strip() in m[2] for x in (MARK, MARK_ORIG, MARK_NEW)):
                raise ToolError(f"Module {m[0]} already holds calls commented out by this tool")
            m[2], done, odd = comment_protect(m[2], m[3])
            total += len(done)
            for line in done:
                print(f"  commented in {m[0]}: {line}")
            for line in odd:
                print(f"  WARNING, not handled in {m[0]}: {line}")
        state["vba"] = {"fields": vba.fields() if locked else None, "commented": total}
        if total:
            vba.save_sources()
        if locked:
            vba.unlock()
            print("VBA project unlocked")
        if total or locked:
            parts[VBA_PART] = vba.save()
        if any("vbaProjectSignature" in n for n in parts):
            print("  WARNING: the VBA project is digitally signed; sign it again after the restore")
    data = close_package(infos, parts)
    if target != source_type:
        data = excel_convert(data, target)
    write(state_path, json.dumps(state, indent=1).encode(), a.force)
    write(out, data, a.force)
    print(f"Wrote {out}\nWrote {state_path}")


def cmd_restore(a):
    src = Path(a.file)
    state_path = Path(a.state) if a.state else Path(str(src) + ".protection.json")
    if not state_path.exists():
        raise ToolError(f"Protection file not found: {state_path} (use --state)")
    state = json.loads(state_path.read_text("utf-8"))
    if state.get("format") != 1:
        raise ToolError("Unknown protection file format")
    source_type = state.get("source_type", "xlsb")      # older JSON files: always .xlsb
    out = (Path(a.output) if a.output
           else src.with_name(f"{src.stem.removesuffix('.unprotected')}.restored.{source_type}"))
    if out.suffix.lower() != "." + source_type:
        raise ToolError(f"The original file was an .{source_type}: the output name must end in .{source_type}")
    if out.resolve() == src.resolve():
        raise ToolError("The output file must differ from the input file")
    if out.exists() and not a.force:
        raise ToolError(f"{out} already exists (use --force to replace it)")
    enc, password = state["encryption"], a.password
    if enc:
        if password is None:
            password = getpass.getpass("Original workbook password: ")
        if not password_matches(password, enc["check"]):
            raise ToolError("This is not the original workbook password")
    blob = src.read_bytes()
    if blob[:8] == CFB_MAGIC:
        raise ToolError("This file is still encrypted: give the unprotected one")
    infos, parts = open_package(blob)
    if file_type(parts) != source_type:
        infos, parts = open_package(excel_convert(blob, source_type))
    warnings = []

    if state["workbook"]:
        main = main_part(parts)
        parts[main] = put_protection(parts[main], BOOK_TYPES, state["workbook"])
        print("Workbook structure protected")
    sheets = dict(list_sheets(parts))
    codes = {code_name(parts[p]): n for n, p in sheets.items() if code_name(parts[p])}
    done = set()
    for s in state["sheets"]:
        # The code name survives a rename; the tab name is the fallback.
        name = codes.get(s["code_name"]) if s["code_name"] else None
        name = name or (s["name"] if s["name"] in sheets else None)
        if name is None:
            warnings.append(f"sheet {s['name']!r} no longer exists")
            continue
        parts[sheets[name]] = put_protection(parts[sheets[name]], SHEET_TYPES, s["records"])
        done.add(name)
    print(f"{len(done)} sheet(s) protected: " + (", ".join(n for n in sheets if n in done) or "none"))

    if state["vba"]:
        if VBA_PART not in parts:
            warnings.append("the VBA project is gone")
        else:
            vba, total = VbaProject(parts[VBA_PART]), 0
            for m in vba.modules:
                m[2], n = uncomment_protect(m[2])
                total += n
            if total:
                vba.save_sources()
            print(f"{total} .Protect call(s) uncommented")
            if total != state["vba"]["commented"]:
                warnings.append(f"{state['vba']['commented']} call(s) had been commented out, {total} found")
            if state["vba"]["fields"]:
                vba.set_fields(state["vba"]["fields"])
                print("VBA project locked")
            parts[VBA_PART] = vba.save()

    data = plain = close_package(infos, parts)
    if enc:
        data = encrypt(plain, password, enc)
        if decrypt(data, password)[0] != plain:
            raise ToolError("Self-check failed, nothing written")
        print("Workbook encrypted")
    write(out, data, a.force)
    print(f"Wrote {out}")
    for w in warnings:
        print("WARNING:", w)


def cmd_update(a):
    """Check GitHub for a newer release and, if the installed exe asked, install it.

    Uses the shared app-updater module (the same one Toolbox uses). The portable
    exe and a run from source show the releases page address instead of self-installing."""
    try:
        from updater import Releases, parse_version
    except ImportError:
        raise ToolError("the update feature needs the app-updater package "
                        "(pip install -r requirements.txt)")
    releases = Releases(REPO, INSTALLER_NAME)
    tag = releases.latest_tag()
    if not tag:
        print("No release found on GitHub.")
        return
    latest, current = parse_version(tag), parse_version(__version__)
    number = tag.lstrip("v")
    if current is None:
        print(f"Latest release: {number}. This build ({__version__}) is not a released "
              f"version, so there is nothing to update.\n{releases.page(tag)}")
        return
    if latest is None or latest <= current:
        print(f"xl-unlock is up to date ({__version__}).")
        return
    print(f"A new version is available: {number} (you have {__version__}).")
    missing = releases.missing_files(tag)
    if missing:
        print(f"Release {number} is not ready yet (missing: {', '.join(missing)}). "
              f"Try again in a few minutes.\n{releases.page(tag)}")
        return
    installed = (getattr(sys, "frozen", False)
                 and any(n.lower().startswith("unins") and n.lower().endswith(".exe")
                         for n in os.listdir(os.path.dirname(sys.executable))))
    if not installed:
        print(f"Open the releases page to download it:\n{releases.page(tag)}")
        return
    if not a.yes and input("Download and install it now? [y/N]: ").strip().lower() not in ("y", "yes", "o", "oui"):
        print("Nothing installed.")
        return
    print("Downloading...")
    path = releases.download_installer(tag)          # verified against SHA256SUMS.txt
    print("Starting the installer...")
    subprocess.Popen([path, "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"],
                     close_fds=True)
    print(f"Installing xl-unlock {number}.")


def attach_console():
    """XlUnlock.exe is built windowed (no console). When it is launched from a
    terminal with arguments, attach to that terminal so output is visible."""
    if sys.platform != "win32":
        return
    import ctypes
    if sys.stdout is None or getattr(sys, "frozen", False):
        if ctypes.windll.kernel32.AttachConsole(-1):
            try:
                sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)
                sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
                sys.stdin = open("CONIN$", "r", encoding="utf-8")
            except OSError:
                pass


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    # No arguments: open the GUI (XlUnlock.exe double-clicked, or `python xl_unlock.py`).
    if not args:
        import xl_unlock_gui
        return xl_unlock_gui.run_window()
    attach_console()
    if args == ["--smoketest"]:
        import xl_unlock_smoketest
        sys.exit(xl_unlock_smoketest.run())
    if args == ["--guicheck"]:
        import xl_unlock_gui
        sys.exit(xl_unlock_gui.guicheck())

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"xl-unlock {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    for name, func, text in (("unprotect", cmd_unprotect, "remove all protections and save their state"),
                             ("restore", cmd_restore, "put the original protections back"),
                             ("status", cmd_status, "show the current protections")):
        p = sub.add_parser(name, help=text)
        p.add_argument("file")
        p.add_argument("-p", "--password", help="workbook password (asked for when omitted)")
        if name != "status":
            p.add_argument("-o", "--output", help="output file")
            p.add_argument("-s", "--state", help="protection JSON file")
            p.add_argument("-f", "--force", action="store_true", help="replace existing output files")
        if name == "unprotect":
            p.add_argument("--xlsm", action="store_true", help="give an .xlsm for editing (needs Excel if the original is .xlsb)")
        p.set_defaults(func=func)
    up = sub.add_parser("update", help="check GitHub for a newer version and install it")
    up.add_argument("-y", "--yes", action="store_true", help="install without asking")
    up.set_defaults(func=cmd_update)
    a = ap.parse_args(args)
    try:
        a.func(a)
    except (ToolError, OSError) as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
