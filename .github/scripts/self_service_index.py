#!/usr/bin/env python3
"""
Build the index the self-service bot uses to answer "where is ... in the patcher?".

Used by .github/workflows/self-service.yml (the "where" rule in
.github/self-service/rules/where.js). The index is built from the source on
every run, so it never goes out of date:

- GUI entries: the main menu buttons, every setting in the Settings, OpenCore
  and macOS Configuration windows (tab, section, description), and the buttons
  of the other windows listed in SCREENS, each with the clicks that lead there.
- Code entries: classes and functions in the bridgepatcher package, for
  "/where build_efi"-style questions about the source.

The source is only parsed with ast, never imported or run.
"""

import argparse
import ast
import json
import re
from pathlib import Path

GUI_DIR = "bridgepatcher/wx_gui"
CODE_DIR = "bridgepatcher"

MAIN = ["Main window"]

# Window file -> how to get there from the main window
SCREENS = {
    "gui_main_menu.py":                 MAIN,
    "gui_settings.py":                  MAIN + ["Settings"],
    "gui_oc_settings.py":               MAIN + ["OpenCore"],
    "gui_macos_configeration.py":       MAIN + ["macOS Configuration"],
    "gui_sys_patch_display.py":         MAIN + ["macOS Configuration", "Root Patching"],
    "gui_t2_wifi.py":                   MAIN + ["macOS Configuration", "Stage T2 Wi-Fi Firmware"],
    "gui_help.py":                      MAIN + ["Help"],
    "gui_macos_installer_download.py":  MAIN + ["Create macOS Installer"],
}

# Files whose `settings = {...}` dict (in `_settings()`) is shown as tabs
SETTINGS_FILES = ["gui_settings.py", "gui_oc_settings.py", "gui_macos_configeration.py"]

# What happens after a setting is changed in that window, in the languages the
# bot answers in. Every window saves the setting right away (_update_setting /
# _update_global_settings); OpenCore settings only reach the Mac once OpenCore
# is built and installed again.
AFTER_CHANGE = {
    "gui_settings.py": {
        "en": "The change is saved right away.",
        "de": "Die Änderung wird sofort gespeichert.",
    },
    "gui_oc_settings.py": {
        "en": "Click **Install OpenCore** at the bottom of the window to build and install OpenCore with the change, then restart. "
              "The setting is saved right away, but it only takes effect once OpenCore is installed again.",
        "de": "Unten im Fenster auf **Install OpenCore** klicken, damit OpenCore mit der Änderung erstellt und installiert wird, dann neu starten. "
              "Die Einstellung wird sofort gespeichert, wirkt aber erst, wenn OpenCore neu installiert ist.",
    },
    "gui_macos_configeration.py": {
        "en": "The change is saved right away. Settings that change root patches take effect the next time you run "
              "**Root Patching** → **Start Root Patching**.",
        "de": "Die Änderung wird sofort gespeichert. Einstellungen, die Root-Patches betreffen, wirken beim nächsten "
              "**Root Patching** → **Start Root Patching**.",
    },
}

# What happens after clicking a button that starts a longer flow (gui_build.py,
# gui_install_oc.py). A list becomes one numbered step per item.
BUTTON_AFTER = {
    # gui_build.BuildFrame(install=True) builds right away and, when done, opens
    # the disk list itself (on_install -> gui_install_oc.InstallOCFrame)
    ("gui_oc_settings.py", "Install OpenCore"): {
        "en": [
            "The build starts on its own and builds OpenCore for the model shown.",
            ("When it's done, the disk list opens. Pick the disk, then the partition to install to: normally its EFI partition. "
             "On T2 Macs whose EFI partition is shared with Linux, pick a separate FAT32 partition."),
            "Restart, hold <kbd>Option</kbd> and choose **EFI Boot**.",
        ],
        "de": [
            "Der Build startet von selbst und erstellt OpenCore für das angezeigte Modell.",
            ("Ist er fertig, öffnet sich die Laufwerksliste. Das Laufwerk wählen, dann die Partition für die Installation: normalerweise dessen EFI-Partition. "
             "Auf T2-Macs, deren EFI-Partition mit Linux geteilt ist, eine eigene FAT32-Partition wählen."),
            "Neu starten, <kbd>Option</kbd> gedrückt halten und **EFI Boot** wählen.",
        ],
    },
    ("gui_oc_settings.py", "Save OpenCore"): {
        "en": "Pick a folder. OpenCore is built for the model shown and saved there, without installing it to a disk.",
        "de": "Einen Ordner wählen. OpenCore wird für das angezeigte Modell erstellt und dort gespeichert, ohne es auf ein Laufwerk zu installieren.",
    },
}

# Other words people use for a setting or button, matched like its label
ALIASES = {
    "Verbose": [
        "verbose mode", "verbose boot", "boot text", "boot log", "text instead of the apple logo",
        "show text while booting", "boot text statt apple logo", "text statt apple logo", "ausführlicher modus",
    ],
    "Show OpenCore Boot Picker": ["boot menu", "boot picker", "bootmenü", "boot-menü", "startmenü"],
    "Revert Root Patches": ["remove root patches", "undo root patches", "root patches entfernen", "root patches rückgängig"],
    "Start Root Patching": ["install root patches", "apply root patches", "root patches installieren"],
    "Create macOS Installer": ["usb installer", "bootable usb", "installer stick", "usb stick", "boot stick"],
    "Install OpenCore": [
        "build opencore", "build and install opencore", "build efi", "install efi", "opencore efi",
        "opencore installieren", "opencore erstellen", "opencore bauen", "efi erstellen", "efi installieren",
    ],
    "Save OpenCore": ["save opencore build", "save efi", "opencore speichern", "efi speichern"],
}

# Tabs that are only shown with Experimental Features / developer mode on
HIDDEN_TABS = {("gui_macos_configeration.py", "Advanced")}

# Setting types that are layout, not something a user can click
LAYOUT_TYPES = {"title", "wrap_around", "populate"}

# Button labels that say nothing about a feature
GENERIC_LABELS = {"return", "return to main menu", "close", "cancel", "ok", "done", "back"}

# Buttons of pop-up dialogs (update prompt, end-of-life banner),
# not of the window itself
DIALOG_LABELS = {
    "gui_main_menu.py": {"download opencore legacy patcher from dortania", "view on github"},  # branding: keep - label of the upstream download banner
}


# Model identifiers of Intel Macs (Apple silicon ones are Mac14,7 and the like, or higher numbers)
INTEL_MAC = re.compile(r"(?:MacBook(?:[1-9]|10)|MacBookAir[1-9]|MacBookPro(?:[1-9]|1[0-6])|Macmini[1-8]|"
                       r"iMac(?:[4-9]|1\d|20)|iMacPro1|MacPro[1-7]|Xserve[1-3]),\d")


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _str_list(node):
    if isinstance(node, (ast.List, ast.Tuple)):
        return [s for s in (_const_str(e) for e in node.elts) if s]
    s = _const_str(node)
    return [s] if s else []


def _dict_get(node, key):
    if not isinstance(node, ast.Dict):
        return None
    for k, v in zip(node.keys, node.values):
        if _const_str(k) == key:
            return v
    return None


def _assigned_dicts(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict) \
                and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            yield node.value


def _settings_entries(file_name, tree):
    path = SCREENS[file_name]
    entries = []
    for settings in _assigned_dicts(tree, "settings"):
        for tab_key, tab in zip(settings.keys, settings.values):
            tab_name = _const_str(tab_key)
            if not tab_name or not isinstance(tab, ast.Dict):
                continue
            section = None
            for key, value in zip(tab.keys, tab.values):
                label = _const_str(key)
                kind_node = _dict_get(value, "type")
                kind = _const_str(kind_node) if kind_node is not None else None
                if not label or not kind:
                    continue
                if kind == "title":
                    section = label.strip()
                    continue
                if kind in LAYOUT_TYPES:
                    continue
                # Note codes; where.js has the text for each language
                notes = []
                if (file_name, tab_name) in HIDDEN_TABS:
                    notes.append("experimental_tab")
                if _dict_get(value, "condition") is not None:
                    notes.append("conditional")
                entries.append({
                    "kind": "setting" if kind != "button" else "button",
                    "control": kind,
                    "warning": _dict_get(value, "warning") is not None,
                    "after": AFTER_CHANGE.get(file_name, {}),
                    "label": label,
                    "path": path + [tab_name] + ([section] if section and section != tab_name else []),
                    "description": " ".join(_str_list(_dict_get(value, "description"))),
                    "notes": notes,
                    "file": f"{GUI_DIR}/{file_name}",
                    "line": key.lineno,
                })
    return entries


def _main_menu_entries(tree):
    entries = []
    for menu in _assigned_dicts(tree, "menu_buttons"):
        for key, value in zip(menu.keys, menu.values):
            label = _const_str(key)
            if not label:
                continue
            entries.append({
                "kind": "button",
                "label": label,
                "path": MAIN,
                "description": " ".join(_str_list(_dict_get(value, "description"))),
                "notes": [],
                "file": f"{GUI_DIR}/gui_main_menu.py",
                "line": key.lineno,
            })
    return entries


def _button_entries(file_name, tree):
    """wx.Button / wx.CheckBox calls with a fixed label, plus (label, url) link tables."""
    entries = []
    for node in ast.walk(tree):
        labels = []
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("Button", "CheckBox"):
            for kw in node.keywords:
                if kw.arg != "label":
                    continue
                label = _const_str(kw.value)
                # f"Model: {...}" -> "Model"
                if label is None and isinstance(kw.value, ast.JoinedStr) and kw.value.values:
                    prefix = _const_str(kw.value.values[0]) or ""
                    label = prefix.rstrip(": ") if prefix.rstrip().endswith(":") else None
                if label:
                    labels.append((label, node.lineno))
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.List) \
                and any(isinstance(t, ast.Name) and t.id.endswith("_links") for t in node.targets):
            for elt in node.value.elts:
                if isinstance(elt, ast.Tuple) and elt.elts and _const_str(elt.elts[0]):
                    labels.append((_const_str(elt.elts[0]), elt.lineno))
        for label, line in labels:
            key = label.strip().lower()
            if key in GENERIC_LABELS or key in DIALOG_LABELS.get(file_name, set()):
                continue
            if not any(c.isascii() and c.isalnum() for c in key):
                continue
            entries.append({
                "kind": "button",
                "label": label.strip(),
                "path": SCREENS[file_name],
                "description": "",
                "after": BUTTON_AFTER.get((file_name, label.strip()), {}),
                "notes": [],
                "file": f"{GUI_DIR}/{file_name}",
                "line": line,
            })
    return entries


def _code_entries(root):
    entries = []
    for path in sorted((root / CODE_DIR).rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in tree.body:
            nodes = [(node, None)]
            if isinstance(node, ast.ClassDef):
                nodes += [(n, node.name) for n in node.body]
            for item, owner in nodes:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if owner and item.name.startswith("__"):
                    continue
                doc = (ast.get_docstring(item) or "").strip().splitlines()
                entries.append({
                    "kind": "class" if isinstance(item, ast.ClassDef) else "function",
                    "label": f"{owner}.{item.name}" if owner else item.name,
                    "path": [],
                    "description": doc[0] if doc else "",
                    "notes": [],
                    "file": rel,
                    "line": item.lineno,
                })
    return entries


def _macs(root):
    """Every Intel Mac with the last macOS version Apple supports on it, whether it has a T2 chip, and
    whether BridgePatcher supports it, from the patcher's own datasets (rule macos-support.js)."""
    datasets = root / "bridgepatcher" / "datasets"
    supported = []
    for node in ast.parse((datasets / "model_array.py").read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SupportedSMBIOS" for t in node.targets):
            supported = ast.literal_eval(node.value)
    macs = {}
    for table in _assigned_dicts(ast.parse((datasets / "smbios_data.py").read_text(encoding="utf-8")), "smbios_dictionary"):
        for key, value in zip(table.keys, table.values):
            model = _const_str(key)
            if not model or not INTEL_MAC.fullmatch(model):
                continue
            last = _dict_get(value, "Max OS Supported")
            macs[model] = {
                "name": _const_str(_dict_get(value, "Marketing Name")) or "",
                "last": last.attr if isinstance(last, ast.Attribute) else "",
                "t2": _const_str(_dict_get(value, "SecureBootModel")) is not None,
                "supported": model in supported,
            }
    return macs


def build(root):
    gui = []
    seen = set()
    for file_name in SCREENS:
        path = root / GUI_DIR / file_name
        if not path.exists():
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = []
        if file_name == "gui_main_menu.py":
            found += _main_menu_entries(tree)
        if file_name in SETTINGS_FILES:
            found += _settings_entries(file_name, tree)
        found += _button_entries(file_name, tree)
        for entry in found:
            entry["aliases"] = ALIASES.get(entry["label"], [])
            key = (entry["label"].lower(), tuple(entry["path"]))
            if key not in seen:
                seen.add(key)
                gui.append(entry)
    return {"gui": gui, "code": _code_entries(root), "macs": _macs(root)}


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--out", required=True, help="where to write the JSON index")
    args = parser.parse_args()

    index = build(Path(args.root))
    Path(args.out).write_text(json.dumps(index, ensure_ascii=False))
    print(f"Indexed {len(index['gui'])} GUI entries and {len(index['code'])} code entries")


if __name__ == "__main__":
    main()
