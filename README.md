# xl-unlock

Remove every protection from an encrypted Excel workbook, edit it freely, then
put the original protections back. Works on `.xlsb` and `.xlsm` files.

The workbook password is the only one you need. Sheet, workbook-structure and
VBA passwords are **not** required: their hashes are saved and written back
unchanged, so the same passwords work again after a restore.

![icon](docs/icon_preview.png)

## Download (Windows)

The [Releases](../../releases) page has two files. Neither needs Python.

- **XlUnlock-Setup-x.y.z.exe**: the installer. It installs for the current user
  without admin rights, can add `XlUnlock` to your `Path`, and has an
  uninstaller.
- **XlUnlock.exe**: the portable version. Just run it from a terminal.

To run from source instead, see [Install](#install-from-source).

## Why it works

Only the workbook password is real encryption. Sheet protection, workbook
structure protection and the VBA project lock are not encryption: once the
workbook is decrypted, the content is readable, and those locks are just flags
and password hashes. So the tool can remove them and restore them later without
ever knowing their passwords. See [how it works](#how-it-works) below.

## Install from source

```
pip install -r requirements.txt
```

Python 3.10 or later. The core needs only `cryptography`; `app-updater` powers
the `update` command. Excel is needed **only** to convert between `.xlsb` and
`.xlsm` (the `--xlsm` option); everything else is pure Python and runs on any
platform.

## The window

Run `XlUnlock` with no arguments, or double-click it, to open the window. Choose a
workbook (or drag one onto the window), type the workbook password, and use
**Unprotect**, **Restore** or **Status**. Restore turns on only when the matching
`.protection.json` file sits next to the workbook, and the window warns before it
overwrites an existing output. The same window also offers **Help > Check for
updates**.

The one exe is both the window and the command line: double-clicked it shows the
window with no console; run from a terminal with a command below it behaves as a
command-line tool and prints there.

## Command line

With the installer, run `XlUnlock` (the installer can add it to your `Path`).
From source, run `python xl_unlock.py`. The examples use `XlUnlock`.

```
XlUnlock unprotect workbook.xlsb      # asks for the workbook password
XlUnlock restore   workbook.unprotected.xlsb
XlUnlock status    workbook.xlsb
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
XlUnlock unprotect workbook.xlsb --xlsm   # -> workbook.unprotected.xlsm
XlUnlock restore   workbook.unprotected.xlsm
```

The original type is stored in the JSON, and `restore` always returns to it. An
`.xlsm` original is supported natively and needs no conversion. Conversion
between the two formats uses the installed Excel and so needs Windows with Excel.

### Updates

The installed version can update itself:

```
XlUnlock update
```

It checks GitHub for a newer release, and, for the installed version, downloads
the installer (checked against `SHA256SUMS.txt`) and runs it. The portable
version and a run from source show the link to the releases page instead. The update check
comes from [app-updater](https://github.com/tirlibibi17/app-updater), shared
with the other tools. On the PCs that run
[Toolbox](https://github.com/tirlibibi17/toolbox), xl-unlock also appears there
and updates with one click.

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

- A restored file always has the original file type.
- Sheets added while the file is unprotected stay unprotected after a restore.
- A digitally signed VBA project must be signed again after a restore.
- Two encryption formats are supported: agile (the default since Excel 2010) and
  the older Standard AES (Excel 2007, version x.2). RC4 encryption is not supported.
  Restore keeps whichever format the file used.

## Build and release

GitHub Actions builds `XlUnlock.exe` and the installer on every push to `main`,
and smoke-tests both (a full unprotect/restore round trip on a workbook it
builds itself) and the installer. To publish a release, push your changes, then
run:

```
python tools/new_release.py
```

The script asks which number to increase, then publishes the release with
[GitHub CLI](https://cli.github.com) (signed in with `gh auth login`). The build
attaches the files, and the release notes come from the commit history. Add
`--dry-run` to publish nothing.

`tools/make_icon.py` redraws the icon and needs Pillow. The packaging (exe,
installer, Actions build, Toolbox updates) follows the same pattern as
[Desk Clock](https://github.com/tirlibibi17/desk-clock) and
[Who Locks](https://github.com/tirlibibi17/who-locks).

## License

[MIT](LICENSE)
