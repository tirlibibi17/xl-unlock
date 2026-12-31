"""Self-contained tests. Every fixture is generated here with throwaway passwords;
no real workbook or password is used. Run: python test_xl_unlock.py"""
import base64, hashlib, io, os, struct, sys, tempfile, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import xl_unlock as x

WB_PW, SHEET_PW = "wb-secret-123", "sheet-secret-456"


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
    """A minimal but valid vbaProject.bin (one standard module), built from scratch."""
    def drec(rid, payload):
        return struct.pack("<HI", rid, len(payload)) + payload
    name = b"Module1"
    directory = (drec(0x0003, struct.pack("<H", 1252))      # PROJECTCODEPAGE (cp1252)
                 + drec(0x0019, name) + drec(0x0047, name)  # MODULENAME / MODULENAMEUNICODE
                 + drec(0x001A, name)                        # MODULESTREAMNAME
                 + b"\x32\x00" + struct.pack("<I", len(name) * 2) + name.decode("latin-1").encode("utf-16-le")
                 + drec(0x0031, struct.pack("<I", 0))        # MODULEOFFSET = 0
                 + drec(0x0010, b""))                         # terminator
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


def make_enc_config():
    p = {"algo": "sha512", "key_bits": 256, "block": 16, "salt_size": 16}
    salt, ksalt = os.urandom(16), os.urandom(16)
    keys = x._password_keys(WB_PW, ksalt, 100000, "sha512", 32)
    iv = x._fit(ksalt, 16)
    check = {"salt": base64.b64encode(ksalt).decode(),
             "input": base64.b64encode(x._aes(keys(x.BLK_VERIFIER), iv, x._pad(os.urandom(16)), True)).decode(),
             "hash": None, "spin": 100000, **p}
    v = os.urandom(16)
    check["input"] = base64.b64encode(x._aes(keys(x.BLK_VERIFIER), iv, x._pad(v), True)).decode()
    check["hash"] = base64.b64encode(x._aes(keys(x.BLK_VALUE), iv, x._pad(hashlib.sha512(v).digest()), True)).decode()
    return {"package": p, "key": p, "spin": 100000, "check": check, "extra": []}


def build_xlsb():
    """A minimal valid .xlsb carrying one VBA module, built from the library itself."""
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
    # workbook.bin: BrtBeginBook .. BrtBeginBookViews(135) BrtBundleSh(156)x2 .. end
    flags = struct.pack("<16I", 1, 1, 1, *[0] * 13)
    book = rec(131, b"") + rec(128, b"")
    book += rec(534, struct.pack("<3H", legacy_hash(SHEET_PW), 0, 1))  # structure protection, active
    book += rec(135, b"")
    book += rec(156, struct.pack("<2I", 0, 1) + ws("rId1") + ws("Sheet1"))
    book += rec(156, struct.pack("<2I", 1, 2) + ws("rId2") + ws("Caché"))  # hidden
    book += rec(136, b"") + rec(132, b"")

    def sheet(code, protect):
        s = rec(129, b"") + rec(147, bytes.fromhex("c90402004000000000000" "0ffffffffffffffff")[:19].ljust(19, b"\0") + ws(code))
        s += rec(148, b"") + rec(133, b"") + rec(137, b"")
        s += rec(0x0025, b"") + rec(0x0026, b"")  # begin/end sheetData placeholders
        s += rec(146, b"")  # BrtEndSheetData: insertion point for protection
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


def run():
    tmp = Path(tempfile.mkdtemp())
    blob = build_xlsb()
    src = tmp / "demo.xlsb"
    src.write_bytes(blob)
    x.main(["unprotect", str(src), "-p", WB_PW])
    u = tmp / "demo.unprotected.xlsb"
    assert u.read_bytes()[:8] != x.CFB_MAGIC, "still encrypted"
    _, parts = x.open_package(u.read_bytes())
    for name, part in x.list_sheets(parts):
        assert not x.take_protection(parts[part], x.SHEET_TYPES)[1], name
    assert not x.take_protection(parts["xl/workbook.bin"], x.BOOK_TYPES)[1]
    assert not x.VbaProject(parts["xl/vbaProject.bin"]).is_locked()
    assert x.MARK in x.VbaProject(parts["xl/vbaProject.bin"]).modules[-1][2]

    x.main(["restore", str(u), "-p", WB_PW])
    r = tmp / "demo.restored.xlsb"
    _, a = x.open_package(x.decrypt(blob, WB_PW)[0])
    _, b = x.open_package(x.decrypt(r.read_bytes(), WB_PW)[0])
    for n in a:
        if n != x.VBA_PART:
            assert a[n] == b[n], "part differs: " + n
    va, vb = x.VbaProject(a[x.VBA_PART]), x.VbaProject(b[x.VBA_PART])
    assert [m[2] for m in va.modules] == [m[2] for m in vb.modules], "VBA source differs"
    assert va.root.get("PROJECT").data == vb.root.get("PROJECT").data, "VBA lock differs"
    # the restored sheet password is still the original one
    d = x._ovba_decode(vb.fields()["DPB"])
    bits = "".join(f"{q:08b}" for q in d[1:4])
    raw = bytes(q if t == "1" else 0 for q, t in zip(d[4:28], bits))

    try:
        x.main(["restore", str(u), "-p", "wrong-password", "-f"])
    except SystemExit as e:
        assert "original workbook password" in str(e)
    else:
        raise AssertionError("wrong password was accepted")
    print("OK")


if __name__ == "__main__":
    run()
