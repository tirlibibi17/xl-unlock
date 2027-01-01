"""
Tkinter GUI for xl-unlock.

The command-line tool lives in xl_unlock.py; this window opens when XlUnlock.exe
(or `python xl_unlock.py`) is run with no arguments. Everything the window does
goes through the same core functions as the CLI, so the two always agree.

Full workflow:
  * pick a workbook (button or drag-and-drop), type the workbook password;
  * Unprotect / Restore / Status, with an "also convert to .xlsm" option;
  * Restore stays disabled until the matching .protection.json sits next to the
    file; it warns before overwriting an existing output;
  * the last folder is remembered in %APPDATA%\\xl-unlock.
"""
import contextlib
import io
import json
import os
import queue
import sys
import threading
import types
import webbrowser

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

import xl_unlock as core

HERE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "xl-unlock")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
UPDATE_STATE_PATH = os.path.join(CONFIG_DIR, "update.json")
WORKBOOK_TYPES = [("Excel workbooks", "*.xlsb *.xlsm"), ("All files", "*.*")]


def state_json_for(path):
    return path + ".protection.json"


def load_config():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_config(data):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except OSError:
        pass


def is_encrypted(path):
    try:
        with open(path, "rb") as f:
            return f.read(8) == core.CFB_MAGIC
    except OSError:
        return False


def run_operation(op, file, password, force, xlsm):
    """Run one core command and return its printed output. Raises ToolError/OSError."""
    a = types.SimpleNamespace(file=file, password=password, output=None,
                              state=None, force=force, xlsm=xlsm, yes=True)
    command = {"unprotect": core.cmd_unprotect, "restore": core.cmd_restore,
               "status": core.cmd_status}[op]
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        command(a)
    return buffer.getvalue().strip() or "Done."


# --------------------------------------------------------- Windows drag-and-drop
# Reuses the native approach from Who Locks: no extra dependency. No-op elsewhere.

def _install_drop_handler(root, on_drop):
    """Call on_drop(paths) when files are dropped on the window.

    on_drop runs inside Windows' message handling: it must not call Tk, not even
    root.after(), or Python aborts (PyEval_RestoreThread: the GIL is released).
    Keep the returned object as long as the window exists."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes
    WM_DROPFILES, WM_NCDESTROY = 0x0233, 0x0082
    shell32, comctl32 = ctypes.WinDLL("shell32"), ctypes.WinDLL("comctl32")
    proc_type = ctypes.WINFUNCTYPE(
        ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, ctypes.c_size_t,
        ctypes.c_ssize_t, ctypes.c_size_t, ctypes.c_size_t)
    comctl32.SetWindowSubclass.argtypes = [wintypes.HWND, proc_type, ctypes.c_size_t, ctypes.c_size_t]
    comctl32.RemoveWindowSubclass.argtypes = [wintypes.HWND, proc_type, ctypes.c_size_t]
    comctl32.DefSubclassProc.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
    comctl32.DefSubclassProc.restype = ctypes.c_ssize_t
    shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
    shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_wchar_p, wintypes.UINT]
    shell32.DragQueryFileW.restype = wintypes.UINT
    shell32.DragFinish.argtypes = [ctypes.c_void_p]

    def dropped_paths(drop):
        paths = []
        for index in range(shell32.DragQueryFileW(drop, 0xFFFFFFFF, None, 0)):
            size = shell32.DragQueryFileW(drop, index, None, 0) + 1
            buffer = ctypes.create_unicode_buffer(size)
            shell32.DragQueryFileW(drop, index, buffer, size)
            paths.append(buffer.value)
        return paths

    def handle(hwnd, message, wparam, lparam, _id, _data):
        if message == WM_DROPFILES:
            try:
                on_drop(dropped_paths(wparam))
            finally:
                shell32.DragFinish(wparam)
            return 0
        if message == WM_NCDESTROY:
            comctl32.RemoveWindowSubclass(hwnd, procedure, 1)
        return comctl32.DefSubclassProc(hwnd, message, wparam, lparam)

    try:
        root.update_idletasks()
        hwnd = int(root.wm_frame(), 16)
        procedure = proc_type(handle)
        if comctl32.SetWindowSubclass(hwnd, procedure, 1, 0):
            shell32.DragAcceptFiles(hwnd, True)
            return procedure           # keep a reference alive
    except (OSError, ValueError, tk.TclError):
        pass
    return None


# -------------------------------------------------------------------- the window

def run_window(initial=None, smoke=None):
    config = load_config()
    root = tk.Tk()
    root.title("xl-unlock")
    root.minsize(560, 420)
    try:
        root.iconbitmap(default=os.path.join(HERE, "xl_unlock.ico"))
    except tk.TclError:
        pass

    path_var = tk.StringVar(value=initial or "")
    pw_var = tk.StringVar()
    show_var = tk.BooleanVar(value=False)
    xlsm_var = tk.BooleanVar(value=False)
    status_var = tk.StringVar(value="Choose a workbook, or drag one onto the window.")
    results = queue.Queue()
    running = {"on": False}

    main = ttk.Frame(root, padding=10)
    main.pack(fill="both", expand=True)
    main.columnconfigure(1, weight=1)

    ttk.Label(main, text="Workbook:").grid(row=0, column=0, sticky="w")
    entry = ttk.Entry(main, textvariable=path_var)
    entry.grid(row=0, column=1, sticky="ew", padx=6)
    browse_btn = ttk.Button(main, text="Browse...")
    browse_btn.grid(row=0, column=2)

    ttk.Label(main, text="Workbook password:").grid(row=1, column=0, sticky="w", pady=(8, 0))
    pw_entry = ttk.Entry(main, textvariable=pw_var, show="\u2022")
    pw_entry.grid(row=1, column=1, sticky="ew", padx=6, pady=(8, 0))
    show_chk = ttk.Checkbutton(main, text="Show", variable=show_var,
                               command=lambda: pw_entry.configure(show="" if show_var.get() else "\u2022"))
    show_chk.grid(row=1, column=2, sticky="w", pady=(8, 0))

    options = ttk.Frame(main)
    options.grid(row=2, column=0, columnspan=3, sticky="w", pady=(8, 0))
    xlsm_chk = ttk.Checkbutton(options, text="Also convert to .xlsm (needs Excel)", variable=xlsm_var)
    xlsm_chk.pack(side="left")

    buttons = ttk.Frame(main)
    buttons.grid(row=3, column=0, columnspan=3, sticky="w", pady=10)
    unprotect_btn = ttk.Button(buttons, text="Unprotect")
    restore_btn = ttk.Button(buttons, text="Restore")
    status_btn = ttk.Button(buttons, text="Status")
    for b in (unprotect_btn, restore_btn, status_btn):
        b.pack(side="left", padx=(0, 6))

    output = scrolledtext.ScrolledText(main, height=12, wrap="word", state="disabled")
    output.grid(row=4, column=0, columnspan=3, sticky="nsew")
    main.rowconfigure(4, weight=1)

    ttk.Label(main, textvariable=status_var, anchor="w").grid(
        row=5, column=0, columnspan=3, sticky="ew", pady=(8, 0))

    def write_output(text):
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", text)
        output.configure(state="disabled")

    def refresh_state(*_):
        path = path_var.get().strip()
        has_file = bool(path) and os.path.isfile(path)
        can_restore = has_file and os.path.isfile(state_json_for(path))
        new = "disabled" if running["on"] else "normal"
        unprotect_btn.configure(state="disabled" if running["on"] or not has_file else "normal")
        status_btn.configure(state="disabled" if running["on"] or not has_file else "normal")
        restore_btn.configure(state="disabled" if running["on"] or not can_restore else "normal")
        for widget in (browse_btn, entry, pw_entry, show_chk, xlsm_chk):
            widget.configure(state=new)

    path_var.trace_add("write", refresh_state)

    def set_path(path):
        path_var.set(os.path.normpath(path))
        folder = os.path.dirname(path)
        if folder:
            config["last_dir"] = folder
            save_config(config)

    def browse():
        chosen = filedialog.askopenfilename(
            title="Choose a workbook", filetypes=WORKBOOK_TYPES,
            initialdir=config.get("last_dir") or os.path.expanduser("~"))
        if chosen:
            set_path(chosen)

    def on_drop(paths):
        # Runs inside Windows' message handling: no Tk here, poll() does the rest
        results.put(("drop", paths))

    browse_btn.configure(command=browse)

    def start(op):
        path = path_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showwarning("xl-unlock", "Choose a workbook first.")
            return
        password = pw_var.get()
        if not password and is_encrypted(path):
            messagebox.showwarning("xl-unlock", "This workbook is encrypted. "
                                   "Enter the workbook password.")
            pw_entry.focus_set()
            return
        running["on"] = True
        refresh_state()
        status_var.set({"unprotect": "Removing protections...",
                        "restore": "Restoring protections...",
                        "status": "Reading the workbook..."}[op])
        write_output("Working...")
        threading.Thread(target=worker, args=(op, path, password, xlsm_var.get()),
                         daemon=True).start()

    def worker(op, path, password, xlsm):
        try:
            try:
                text = run_operation(op, path, password, force=False, xlsm=xlsm)
            except core.ToolError as exc:
                if "already exists" in str(exc):
                    if ask_overwrite(str(exc)):
                        text = run_operation(op, path, password, force=True, xlsm=xlsm)
                    else:
                        results.put(("done", "Cancelled. Nothing was written.", None))
                        return
                else:
                    raise
            results.put(("done", text, None))
        except (core.ToolError, OSError) as exc:
            results.put(("done", "", str(exc)))

    def ask_overwrite(message):
        answer = {}
        event = threading.Event()
        results.put(("ask", message, answer, event))
        event.wait()
        return answer.get("ok", False)

    def poll():
        try:
            while True:
                item = results.get_nowait()
                if item[0] == "drop":
                    files = [p for p in item[1] if os.path.isfile(p)]
                    if files:
                        set_path(files[0])
                elif item[0] == "ask":
                    _, message, answer, event = item
                    answer["ok"] = messagebox.askyesno(
                        "Overwrite?", message + "\n\nOverwrite it?")
                    event.set()
                elif item[0] == "done":
                    _, text, error = item
                    running["on"] = False
                    if error:
                        write_output("Error: " + error)
                        status_var.set("Something went wrong.")
                    else:
                        write_output(text)
                        status_var.set("Done.")
                    refresh_state()
        except queue.Empty:
            pass
        root.after(100, poll)

    unprotect_btn.configure(command=lambda: start("unprotect"))
    restore_btn.configure(command=lambda: start("restore"))
    status_btn.configure(command=lambda: start("status"))
    entry.bind("<Return>", lambda e: start("unprotect") if not is_encrypted(path_var.get().strip() or " ")
               else pw_entry.focus_set())
    pw_entry.bind("<Return>", lambda e: start("unprotect"))

    menu = tk.Menu(root)
    help_menu = tk.Menu(menu, tearoff=False)
    menu.add_cascade(label="Help", menu=help_menu)
    root.configure(menu=menu)
    try:
        from updater import Updater
    except ImportError:
        pass
    else:
        updater = Updater(core.APP_NAME, core.REPO, core.__version__, core.INSTALLER_NAME,
                          UPDATE_STATE_PATH, lambda: root.after(0, root.destroy))
        help_menu.add_command(label=f"Check for updates...  ({core.__version__})",
                              command=updater.check_in_background)
        # One-shot check on launch, only for the installed exe: xl-unlock is a
        # tool you open briefly, so it doesn't need the daily check.
        if smoke is None and updater.is_installed():
            updater.check_in_background(manual=False)
    help_menu.add_command(label="xl-unlock on GitHub",
                          command=lambda: webbrowser.open(f"https://github.com/{core.REPO}"))

    handler = _install_drop_handler(root, on_drop)   # keep a reference
    refresh_state()
    poll()
    if smoke:
        smoke({"root": root, "path_var": path_var, "pw_var": pw_var, "xlsm_var": xlsm_var,
               "start": start, "idle": lambda: not running["on"],
               "output": lambda: output.get("1.0", "end").strip(), "status": status_var})
    root.mainloop()
    del handler


# ----------------------------------------------------------------- CI self-check

def _drop_file(root, path):
    """Send the window the same message as Explorer when a file is dropped on it."""
    import ctypes
    import struct
    from ctypes import wintypes
    kernel32, user32 = ctypes.WinDLL("kernel32"), ctypes.WinDLL("user32")
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_void_p, ctypes.c_void_p]
    # DROPFILES: offset of the names, point (x, y), non-client area, Unicode names
    data = struct.pack("<IiiII", 20, 0, 0, 0, 1) + (path + "\0\0").encode("utf-16-le")
    handle = kernel32.GlobalAlloc(0x42, len(data))          # moveable, zeroed
    ctypes.memmove(kernel32.GlobalLock(handle), data, len(data))
    kernel32.GlobalUnlock(handle)
    if not user32.PostMessageW(int(root.wm_frame(), 16), 0x0233, handle, None):
        raise OSError("could not post WM_DROPFILES")


def guicheck():
    """Open the real window and drive an Unprotect through it (used by the build).

    Builds a throwaway encrypted workbook, drops it into the window, runs
    Unprotect via the button, and checks the output file appears. Needs a desktop
    session (GitHub's windows-latest has one). Exit 0 = OK."""
    import tempfile
    import traceback
    import xl_unlock_smoketest as smoke

    folder = tempfile.mkdtemp(prefix="xl-unlock-gui-")
    src = os.path.join(folder, "demo.xlsb")
    with open(src, "wb") as f:
        f.write(smoke.build_xlsb())
    expected = os.path.join(folder, "demo.unprotected.xlsb")
    outcome = {"code": 1}

    def driver(ctx):
        root = ctx["root"]

        def fail(message):
            try:
                with open("guicheck-errors.txt", "w", encoding="utf-8") as f:
                    f.write(message)
            except OSError:
                pass
            print(message, file=sys.stderr)
            root.destroy()

        def drop(n=0):
            # Several times: a mistake in the drop handler doesn't crash every time
            if n == 5:
                return begin()
            ctx["path_var"].set("")
            _drop_file(root, src)
            dropped(n)

        def dropped(n, tries=0):
            if ctx["path_var"].get() == os.path.normpath(src):
                drop(n + 1)
            elif tries > 100:                   # ~10 s
                fail("the dropped file did not reach the window")
            else:
                root.after(100, lambda: dropped(n, tries + 1))

        def begin():
            ctx["pw_var"].set(smoke.WB_PW)
            ctx["start"]("unprotect")
            wait()

        def wait(n=0):
            if ctx["idle"]() and os.path.isfile(expected):
                outcome["code"] = 0
                print("GUI check passed")
                root.after(200, root.destroy)
            elif ctx["idle"]() and "error" in ctx["output"]().lower():
                fail("GUI reported: " + ctx["output"]())
            elif n > 300:                       # ~30 s
                fail("timed out; status=" + ctx["status"].get() + "; out=" + ctx["output"]())
            else:
                root.after(100, lambda: wait(n + 1))

        root.after(300, drop)

    try:
        run_window(smoke=driver)
    except Exception:
        report = traceback.format_exc()
        print(report, file=sys.stderr)
        with open("guicheck-errors.txt", "w", encoding="utf-8") as f:
            f.write(report)
        return 1
    return outcome["code"]


if __name__ == "__main__":
    run_window()
