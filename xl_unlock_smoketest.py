"""
Smoke test for xl-unlock, used by the build (and runnable by hand).

    python xl_unlock.py --smoketest        or        dist\\XlUnlock.exe --smoketest

It builds its own encrypted .xlsb in a temp folder (no real workbook, throwaway
passwords), then checks a full unprotect -> restore round trip:
  * the workbook is decrypted and every protection removed;
  * the VBA project is unlocked and its .Protect calls are commented out;
  * restore reproduces the original byte for byte (VBA source and lock included);
  * a wrong workbook password is rejected.

Exit code 0 = OK. Otherwise the reason is printed and written to
smoketest-errors.txt. Needs only the 'cryptography' package.
"""
import base64
import hashlib
import io
import os
import struct
import sys
import tempfile
import traceback
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xl_unlock as x

WB_PW, SHEET_PW = "wb-smoketest-pw", "sheet-smoketest-pw"


def legacy_hash(pw):
    h = 0
    for c in reversed(pw.encode()):
        h = ((h >> 14) & 1 | (h << 1) & 0x7FFF) ^ c
    return ((h >> 14) & 1 | (h << 1) & 0x7FFF) ^ len(pw) ^ 0xCE4B


def rec(k, p):
    head = bytes([k & 127 | 128, k >> 7]) if k > 127 else bytes([k])
    size = bytes([len(p)]) if len(p) < 128 else bytes([len(p) & 127 | 128, len(p) >> 7])
    return head + size + p


def ws(s):
    return struct.pack("<I", len(s)) + s.encode("utf-16-le")


def make_enc_config():
    """A valid agile-encryption config (SHA-512, AES-256) built from scratch."""
    p = {"algo": "sha512", "key_bits": 256, "block": 16, "salt_size": 16}
    ksalt = os.urandom(16)
    keys = x._password_keys(WB_PW, ksalt, 100000, "sha512", 32)
    iv = x._fit(ksalt, 16)
    v = os.urandom(16)
    check = {"salt": base64.b64encode(ksalt).decode(),
             "input": base64.b64encode(x._aes(keys(x.BLK_VERIFIER), iv, x._pad(v), True)).decode(),
             "hash": base64.b64encode(x._aes(keys(x.BLK_VALUE), iv, x._pad(hashlib.sha512(v).digest()), True)).decode(),
             "spin": 100000, **p}
    return {"package": p, "key": p, "spin": 100000, "check": check, "extra": []}


VBA_SOURCE = (
    'Attribute VB_Name = "Module1"\r\n'
    "Sub Lock()\r\n"
    '    ActiveSheet.Protect Password:="' + SHEET_PW + '"\r\n'
    "End Sub\r\n"
    "Sub LockBook()\r\n"
    "    With ActiveWorkbook.Sheets(1)\r\n"
    '        .Protect Password:="' + SHEET_PW + '"\r\n'
    "    End With\r\n"
    "End Sub\r\n"
)


def build_vba():
    """A minimal but valid vbaProject.bin (one standard module, locked project)."""
    def drec(rid, payload):
        return struct.pack("<HI", rid, len(payload)) + payload
    name = b"Module1"
    directory = (drec(0x0003, struct.pack("<H", 1252))
                 + drec(0x0019, name) + drec(0x0047, name) + drec(0x001A, name)
                 + b"\x32\x00" + struct.pack("<I", len(name) * 2) + name.decode("latin-1").encode("utf-16-le")
                 + drec(0x0031, struct.pack("<I", 0))
                 + drec(0x0010, b""))
    project = (
        'ID="{00000000-0000-0000-0000-000000000000}"\r\n'
        "Module=Module1\r\n"
        'Name="VBAProject"\r\n'
        'HelpContextID="0"\r\n'
        'VersionCompatible32="393222000"\r\n'
        'CMG="0406A8B6A8BEACBEACBAB0BAB0"\r\n'
        'DPB="080AA4ABC1ABC1543FAD42EDD5E3BC057DC62930B82CB09A2389F48B85AF1AED8DC7A199"\r\n'
        'GC="0C0EA0BEA0C3A1C3A1C3"\r\n'
    ).encode("latin-1")
    vba = x.Node("VBA", kids=[
        x.Node("dir", data=x.vba_compress(directory)),
        x.Node("Module1", data=x.vba_compress(VBA_SOURCE.encode("latin-1"))),
        x.Node("_VBA_PROJECT", data=bytes.fromhex("cc61ffff000000")),
    ])
    root = x.Node("Root Entry", kids=[x.Node("PROJECT", data=project),
                                      x.Node("PROJECTwm", data=b"Module1\x00\x00M\x00o\x00d\x00u\x00l\x00e\x001\x00\x00\x00\x00\x00"),
                                      vba])
    return x.cfb_write(root)


def build_xlsb():
    content = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
               b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
               b'<Default Extension="bin" ContentType="application/vnd.ms-excel.sheet.binary.macroEnabled.main"/>'
               b'<Override PartName="/xl/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>'
               b'</Types>')
    rels = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.bin"/>'
            b'</Relationships>')
    wb_rels = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.bin"/>'
               b'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.bin"/>'
               b'<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>'
               b'</Relationships>')
    flags = struct.pack("<16I", 1, 1, 1, *[0] * 13)
    book = rec(131, b"") + rec(128, b"")
    book += rec(534, struct.pack("<3H", legacy_hash(SHEET_PW), 0, 1))     # workbook structure, protected
    book += rec(135, b"")
    book += rec(156, struct.pack("<2I", 0, 1) + ws("rId1") + ws("Sheet1"))
    book += rec(156, struct.pack("<2I", 1, 2) + ws("rId2") + ws("Cach\u00e9"))   # hidden
    book += rec(136, b"") + rec(132, b"")

    def sheet(code, protect):
        s = rec(129, b"") + rec(147, bytes.fromhex("c90402004000000000000" "0ffffffffffffffff")[:19].ljust(19, b"\0") + ws(code))
        s += rec(148, b"") + rec(133, b"") + rec(137, b"")
        s += rec(0x0025, b"") + rec(0x0026, b"") + rec(146, b"")
        if protect:
            s += rec(535, struct.pack("<H", legacy_hash(SHEET_PW)) + flags)
        s += rec(130, b"")
        return s
    parts = {"[Content_Types].xml": content, "_rels/.rels": rels, "xl/workbook.bin": book,
             "xl/_rels/workbook.bin.rels": wb_rels,
             "xl/worksheets/sheet1.bin": sheet("Feuil1", True),
             "xl/worksheets/sheet2.bin": sheet("Feuil2", True),
             "xl/vbaProject.bin": build_vba()}
    infos = [zipfile.ZipInfo(n) for n in parts]
    for i in infos:
        i.compress_type = zipfile.ZIP_DEFLATED
    return x.encrypt(x.close_package(infos, parts), WB_PW, make_enc_config())


def expect(what, got, wanted=True):
    if got != wanted:
        raise RuntimeError(f"{what}: got {got!r}, expected {wanted!r}")


def test():
    tmp = tempfile.mkdtemp(prefix="xl-unlock-smoke-")
    blob = build_xlsb()
    src = os.path.join(tmp, "demo.xlsb")
    with open(src, "wb") as f:
        f.write(blob)

    x.main(["unprotect", src, "-p", WB_PW])
    u = os.path.join(tmp, "demo.unprotected.xlsb")
    with open(u, "rb") as f:
        unprotected = f.read()
    expect("output no longer encrypted", unprotected[:8] != x.CFB_MAGIC)
    _, parts = x.open_package(unprotected)
    for name, part in x.list_sheets(parts):
        expect(f"sheet {name} unprotected", x.take_protection(parts[part], x.SHEET_TYPES)[1], [])
    expect("workbook structure unprotected", x.take_protection(parts["xl/workbook.bin"], x.BOOK_TYPES)[1], [])
    vba = x.VbaProject(parts["xl/vbaProject.bin"])
    expect("VBA project unlocked", vba.is_locked(), False)
    expect("Protect calls commented out", x.MARK in vba.modules[-1][2])

    x.main(["restore", u, "-p", WB_PW])
    r = os.path.join(tmp, "demo.restored.xlsb")
    with open(r, "rb") as f:
        restored = f.read()
    _, a = x.open_package(x.decrypt(blob, WB_PW)[0])
    _, b = x.open_package(x.decrypt(restored, WB_PW)[0])
    for n in a:
        if n != x.VBA_PART:
            expect(f"part {n} identical after restore", a[n] == b[n])
    va, vb = x.VbaProject(a[x.VBA_PART]), x.VbaProject(b[x.VBA_PART])
    expect("VBA source identical after restore", [m[2] for m in va.modules], [m[2] for m in vb.modules])
    expect("VBA lock identical after restore", va.root.get("PROJECT").data, vb.root.get("PROJECT").data)

    # Standard (v4.2) encryption: AES-ECB, the older Excel 2007 format. Build a
    # 4.2 file from the same plaintext and check a full round trip.
    plain, agile = x.decrypt(blob, WB_PW)
    std_cfg = {"kind": "standard", "extra": agile["extra"],
               "standard": {"major": 4, "minor": 2, "flags": 0x24, "alg_id_hash": 0x8004,
                            "key_bits": 128, "provider_type": 0x18, "csp": x.DEFAULT_CSP,
                            "salt_size": 16, "vhash_size": 20}}
    std_blob = x.encrypt(plain, WB_PW, std_cfg)
    expect("4.2 file reports version 4.2",
           x.struct.unpack_from("<HH", x.cfb_read(std_blob).get("EncryptionInfo").data), (4, 2))
    back, cfg2 = x.decrypt(std_blob, WB_PW)
    expect("4.2 round trip", back, plain)
    expect("4.2 recognised as standard", cfg2["kind"], "standard")
    expect("4.2 password check", x.password_matches(WB_PW, cfg2["check"]))
    expect("4.2 wrong password rejected", x.password_matches("nope", cfg2["check"]), False)
    try:
        x.decrypt(std_blob, "nope")
    except x.ToolError as exc:
        expect("4.2 wrong password raises", "Wrong workbook password" in str(exc))
    else:
        raise RuntimeError("a wrong password was accepted for the 4.2 file")

    try:
        x.main(["restore", u, "-p", "wrong-password", "-f"])
    except SystemExit as exc:
        expect("wrong password rejected", "original workbook password" in str(exc))
    else:
        raise RuntimeError("a wrong workbook password was accepted")


def run():
    try:
        test()
    except Exception:
        report = traceback.format_exc()
        print(report, file=sys.stderr)
        try:
            with open("smoketest-errors.txt", "w", encoding="utf-8") as f:
                f.write(report)
        except OSError:
            pass
        return 1
    print("Smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(run())
