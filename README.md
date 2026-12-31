# xl-unlock

Remove every protection from an encrypted Excel workbook, edit it freely, then
put the original protections back. Works on `.xlsb` and `.xlsm` files.

The workbook password is the only one you need. Sheet, workbook-structure and
VBA passwords are **not** required: their hashes are saved and written back
unchanged, so the same passwords work again after a restore.

## Why it works

Only the workbook password is real encryption. Sheet protection, workbook
structure protection and the VBA project lock are not encryption: once the
workbook is decrypted, the content is readable, and those locks are just flags
and password hashes. So the tool can remove them and restore them later without
ever knowing their passwords. See [how it works](#how-it-works) below.

## Install

```
pip install -r requirements.txt   # just the 'cryptography' package
```

Python 3.9 or later. Excel is needed **only** to convert between `.xlsb` and
`.xlsm` (the `--xlsm` option); everything else is pure Python and runs on any
platform.

## Use

```
python xl_unlock.py unprotect workbook.xlsb      # asks for the workbook password
python xl_unlock.py restore   workbook.unprotected.xlsb
python xl_unlock.py status    workbook.xlsb
```

`unprotect` writes two files and never touches the original:

| File | What it is |
|------|------------|
| `workbook.unprotected.xlsb` | no encryption, no sheet or workbook protection, VBA unlocked, `.Protect` calls commented out |
| `workbook.unprotected.xlsb.protection.json` | the saved protection state; `restore` needs it |

`restore` reads that JSON and writes `workbook.restored.xlsb` with every
protection back in place: encryption, protected sheets, workbook structure, the
VBA lock, and the `.Protect` calls uncommented.

Pass the password on the command line with `-p` to avoid the prompt, or leave it
off and the tool asks without echoing it.

### Converting to .xlsm

```
python xl_unlock.py unprotect workbook.xlsb --xlsm   # -> workbook.unprotected.xlsm
python xl_unlock.py restore   workbook.unprotected.xlsm
```

The original type is stored in the JSON, and `restore` always returns to it. An
`.xlsm` original is supported natively and needs no conversion. Conversion
between the two formats uses the installed Excel and so needs Windows with Excel.

## What it handles

- Workbook encryption (agile encryption, Excel 2010 and later)
- Worksheet and chart-sheet protection, with or without a password, including the
  allow-* options
- Workbook structure protection
- VBA project lock (the "project is unviewable" password)
- `.Protect` calls in VBA code, commented out so the sheets stay editable while
  you work, and uncommented on restore

## How it works

`unprotect`:

1. Decrypts the workbook with the password you give.
2. Saves each sheet's protection record, the workbook protection record, and the
   VBA `PROJECT` lock fields into the JSON file, then removes them.
3. Comments out `.Protect` calls in the VBA source and recompiles from source.
4. Writes the decrypted, unprotected workbook.

`restore` does the reverse, re-encrypting with the same algorithm and a fresh
random salt. It refuses a workbook password that differs from the original.

## Markers in the VBA

Commented calls start with `'@@PROTECT@@`. A call mixed into a multi-statement
line is handled with two companion markers. **Do not edit these markers**:
`restore` relies on them, and it warns if the count no longer matches.

## Security note

An unprotected workbook exposes everything, including the VBA password in clear
text inside the code. The JSON file holds password *hashes*, not the passwords,
but those still identify the file's protections. The included `.gitignore`
keeps workbooks and JSON files out of the repository; keep them out of shared
locations too.

## Limits

- A restored file is always the original type; the tool cannot write a protected
  `.xlsm` directly (it converts back through Excel).
- Sheets added while the file is unprotected stay unprotected after a restore.
- A digitally signed VBA project must be signed again after a restore.
- Only agile encryption is supported, which is the default since Excel 2010.
