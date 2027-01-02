#!/usr/bin/env python3
"""
check_parental_controls.py: find ways around a parent's Screen Time limits in the
patcher (static analysis - nothing in the tree is imported or executed).

BridgePatcher shows websites inside the app. macOS only blocks a website there, or
counts the time spent on it, when the app tells Screen Time which one is open. The
"Ask ChatGPT" window didn't (fixed in #1337), so a child could open ChatGPT, and
from the Google login page any other website, although a parent had blocked it.

Rules:
  limits-missing     a web view loads websites without screen_time.WebsiteLimits, or
                     another browser engine, which Screen Time doesn't know, is used
  limits-late        the first page is loaded before the limits are applied
  limits-optional    the limits are only applied under a condition, or the window is
                     used although applying them failed
  limits-outdated    the limits aren't updated after a navigation, so only the first
                     website is checked
  limits-disabled    WebsiteLimits itself no longer covers the page or reports its address
  unchecked-window   a window with limits is shown without checking that they were applied
  page-links         a page made by the app (release notes, README) can open its links
                     inside the window, where nothing limits them
  usage-hidden       time spent on a website isn't recorded while it's still open
  developer-tools    the web inspector is enabled, it can read a page Screen Time covers
  browser-choice     links open in a fixed browser or a private window instead of the
                     default browser
  ai-service         the app talks to an AI service directly, so there is no website
                     that a parent could block
  limits-tampering   the app touches Screen Time's or parental controls' settings or
                     services, configuration profiles, DNS, proxies or the hosts file,
                     which web filters use

Usage:
  check_parental_controls.py --root DIR [--baseline DIR] [--json OUT] [--summary OUT.md]
                             [--issue OUT.json] [--annotate]

--root      the tree to check (a PR checkout, or the repo itself)
--baseline  optional tree to compare against (main). Findings that also exist there are
            reported as "already on main" and don't fail.
--issue     explain the new findings, or why the check could not run, for the tracking
            issue: {"en": Markdown, "de": Markdown}
--annotate  also print new findings as GitHub annotations

Exit code: 0 = OK, 1 = findings (new ones, if --baseline is given),
           2 = the check itself could not run against --root.

It only knows these patterns, so passing doesn't prove that there is no way around the
limits. Whether macOS really blocks a website can only be tested on a Mac with Screen Time.
"""

import argparse
import ast
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

SCAN = ["bridgepatcher", "ci_tooling", "payloads"]
TEXT_SUFFIXES = {".c", ".command", ".h", ".m", ".mm", ".plist", ".sh", ".swift"}

LIMITS = "WebsiteLimits"
LOAD_CALLS = {"LoadURL", "loadRequest_", "loadFileURL_allowingReadAccessToURL_"}
OTHER_ENGINES = {"webview", "cefpython3", "PyQt5", "PyQt6", "PySide2", "PySide6", "playwright", "selenium"}
DEVELOPER_TOOLS = {"EnableAccessToDevTools", "setInspectable_", "ShowDevTools"}

BROWSERS = re.compile(r"\b(google chrome|chromium|firefox|microsoft edge|brave browser|opera|vivaldi|tor browser|arc|duckduckgo)\b"
                      r"|com\.google\.chrome|org\.mozilla|com\.microsoft\.edgemac|com\.brave\.browser|com\.operasoftware|org\.torproject", re.IGNORECASE)
PRIVATE_WINDOW = re.compile(r"^--?(incognito|inprivate|private|private-window)$", re.IGNORECASE)
AI_SERVICES = re.compile(r"\b(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai|api\.mistral\.ai"
                         r"|api\.deepseek\.com|api\.x\.ai|api\.groq\.com|api\.perplexity\.ai)\b", re.IGNORECASE)
TAMPERING = re.compile(r"ScreenTimeAgent|com\.apple\.ScreenTime|familycontrols|parentalcontrols|com\.apple\.applicationaccess"
                       r"|/etc/hosts\b|-setdnsservers|-set(secure)?webproxy|-setsocksfirewallproxy|-setautoproxyurl", re.IGNORECASE)

MESSAGES = {
    "limits-missing": "Websites open here without Screen Time's limits. Apply screen_time.WebsiteLimits before the first page loads, or open the link with network_handler.open_web_link()",
    "limits-late": "A page is loaded before screen_time.WebsiteLimits is applied. Apply the limits first",
    "limits-optional": "The window can be used without Screen Time's limits. Always apply them, and don't open the window if that fails",
    "limits-outdated": "The limits aren't updated after a navigation. Call WebsiteLimits.update() on every one",
    "limits-disabled": "WebsiteLimits no longer covers the page or no longer tells Screen Time its address",
    "unchecked-window": "The window is shown without checking that the limits were applied. Only show it if that succeeded",
    "page-links": "Links on this page can open inside the window without limits. Build it with gui_support.changelog_html(), or veto EVT_WEBVIEW_NAVIGATING and open links in the default browser",
    "usage-hidden": "Screen Time stops counting the time spent here. Only do that in WebsiteLimits.remove()",
    "developer-tools": "The web inspector can show a page although Screen Time blocks it. Keep it off",
    "browser-choice": "This opens a fixed browser or a private window, where a parent's limits may not apply. Use the default browser",
    "ai-service": "An AI service used directly by the app can't be blocked with Screen Time's website limits. Open its website with the limits applied instead",
    "limits-tampering": "This touches what parents use to restrict a Mac (Screen Time, profiles, DNS, proxies or the hosts file)",
}

# For the German part of the tracking issue
MESSAGES_DE = {
    "limits-missing": "Hier öffnen sich Websites ohne die Limits der Bildschirmzeit. screen_time.WebsiteLimits anwenden, bevor die erste Seite lädt, oder den Link mit network_handler.open_web_link() öffnen",
    "limits-late": "Eine Seite wird geladen, bevor screen_time.WebsiteLimits angewendet ist. Zuerst die Limits anwenden",
    "limits-optional": "Das Fenster lässt sich ohne die Limits der Bildschirmzeit benutzen. Sie immer anwenden und das Fenster nicht öffnen, wenn das fehlschlägt",
    "limits-outdated": "Die Limits werden beim Wechsel der Seite nicht aktualisiert. Jedes Mal WebsiteLimits.update() aufrufen",
    "limits-disabled": "WebsiteLimits verdeckt die Seite nicht mehr oder nennt der Bildschirmzeit ihre Adresse nicht mehr",
    "unchecked-window": "Das Fenster wird angezeigt, ohne zu prüfen, ob die Limits angewendet wurden. Nur anzeigen, wenn das geklappt hat",
    "page-links": "Links auf dieser Seite können sich ohne Limits im Fenster öffnen. Die Seite mit gui_support.changelog_html() erstellen, oder EVT_WEBVIEW_NAVIGATING mit Veto() abbrechen und Links im Standardbrowser öffnen",
    "usage-hidden": "Die Bildschirmzeit zählt die hier verbrachte Zeit nicht mehr. Das darf nur in WebsiteLimits.remove() passieren",
    "developer-tools": "Der Web-Inspektor kann eine Seite zeigen, obwohl die Bildschirmzeit sie sperrt. Ausgeschaltet lassen",
    "browser-choice": "Öffnet einen bestimmten Browser oder ein privates Fenster, wo die Limits der Eltern vielleicht nicht gelten. Den Standardbrowser verwenden",
    "ai-service": "Ein KI-Dienst, den die App direkt benutzt, lässt sich nicht über die Website-Limits der Bildschirmzeit sperren. Stattdessen seine Website mit Limits öffnen",
    "limits-tampering": "Greift in etwas ein, womit Eltern einen Mac einschränken (Bildschirmzeit, Profile, DNS, Proxys oder die hosts-Datei)",
}

# Findings listed in the tracking issue, GitHub limits how long an issue can be
ISSUE_LIMIT = 30


# ----------------------------------------------------------------------------
# One Python file
# ----------------------------------------------------------------------------

def last_name(node) -> str:
    """self.browser -> browser, popup -> popup, anything else -> empty"""
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def calls(node, *names) -> list:
    return [n for n in ast.walk(node) if isinstance(n, ast.Call) and last_name(n.func) in names]


def leaves(body: list) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise))


class PythonFile:

    def __init__(self, rel: str, source: str) -> None:
        self.rel = rel
        self.tree = ast.parse(source)
        self.findings = []
        self.views = 0
        self.parents = {child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)}

    def ancestors(self, node):
        while node in self.parents:
            child, node = node, self.parents[node]
            yield child, node

    def function(self, node):
        return next((n for _, n in self.ancestors(node) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))), self.tree)

    def scope(self, node):
        """The class a node is in, otherwise its function or the file"""
        return next((n for _, n in self.ancestors(node) if isinstance(n, ast.ClassDef)), self.function(node))

    def report(self, rule: str, node, detail: str = "") -> None:
        names = [n.name for _, n in self.ancestors(node) if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))]
        finding = {"rule": rule, "file": self.rel, "line": node.lineno, "where": ".".join(reversed(names)) or "file", "detail": detail}
        if finding not in self.findings:
            self.findings.append(finding)

    def limits_for(self, view: str, scope) -> list:
        return [c for c in calls(scope, LIMITS) if view and c.args and view in {last_name(n) for n in ast.walk(c.args[0])}]

    def handlers(self, scope, event: str) -> list:
        """Functions bound to a web view event"""
        names = {last_name(c.args[1]) for c in calls(scope, "Bind") if len(c.args) > 1 and last_name(c.args[0]) == event}
        return [n for n in ast.walk(scope) if isinstance(n, ast.FunctionDef) and n.name in names]

    def assigned_to(self, node) -> str:
        """Name of the variable the value ends up in, also through WKWebView.alloc().init...()"""
        for child, parent in self.ancestors(node):
            if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and parent.value is child:
                return last_name(parent.targets[0] if isinstance(parent, ast.Assign) else parent.target)
            if not (isinstance(parent, ast.Attribute) or (isinstance(parent, ast.Call) and parent.func is child)):
                return ""
        return ""

    def check_web_views(self, native_classes: set) -> None:
        for call in calls(self.tree, "New", "alloc", *LOAD_CALLS):
            scope, name = self.scope(call), last_name(call.func)
            owner = last_name(call.func.value) if isinstance(call.func, ast.Attribute) else ""

            if name in LOAD_CALLS:
                limits = self.limits_for(owner, scope)
                if not limits:
                    self.report("limits-missing", call, name)
                    continue
                function = self.function(call)
                here = [c for c in limits if self.function(c) is function]
                if (here or getattr(function, "name", "") == "__init__") and not any(c.lineno < call.lineno for c in here):
                    self.report("limits-late", call)
                continue

            native = name == "alloc" and owner in native_classes
            if not native and not (name == "New" and owner == "WebView"):
                continue
            self.views += 1
            view = self.assigned_to(call)
            limits = self.limits_for(view, scope)
            if limits:
                if native:
                    handlers = [n for n in ast.walk(scope) if isinstance(n, ast.FunctionDef) and n.name == "webView_didCommitNavigation_"]
                else:
                    handlers = self.handlers(scope, "EVT_WEBVIEW_NAVIGATED")
                if not any(calls(h, "update") for h in handlers):
                    self.report("limits-outdated", call)
            elif native or not view:
                self.report("limits-missing", call, view)
            elif not any(last_name(c.func.value) == view for c in calls(scope, *LOAD_CALLS) if isinstance(c.func, ast.Attribute)):
                # Loaded pages are reported where they're loaded
                self.check_own_page(call, view, scope)

    def check_own_page(self, call, view: str, scope) -> None:
        if any(calls(h, "Veto") for h in self.handlers(scope, "EVT_WEBVIEW_NAVIGATING")):
            return
        function = self.function(call)
        pages = [c for c in calls(scope, "SetPage") if isinstance(c.func, ast.Attribute) and last_name(c.func.value) == view]
        safe = {last_name(t) for n in ast.walk(function) if isinstance(n, ast.Assign) and calls(n.value, "changelog_html") for t in n.targets}
        for page in pages:
            if not page.args or not (calls(page.args[0], "changelog_html") or last_name(page.args[0]) in safe):
                self.report("page-links", page)
        if not pages:
            self.report("page-links", call)

    def check_limits_always_apply(self) -> None:
        for call in calls(self.tree, LIMITS):
            for child, parent in self.ancestors(call):
                if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    break
                optional = isinstance(parent, (ast.If, ast.IfExp, ast.BoolOp, ast.Match))
                if isinstance(parent, ast.Try) and child in parent.body:
                    for handler in parent.handlers:
                        end = handler.body[-1]
                        succeeds = isinstance(end, ast.Return) and end.value is not None and not (
                            isinstance(end.value, ast.Constant) and not end.value.value)
                        optional |= not leaves(handler.body) or succeeds
                if isinstance(parent, ast.With):
                    optional |= any(calls(item.context_expr, "suppress") for item in parent.items)
                if optional:
                    self.report("limits-optional", call)

    def check_limits_class(self) -> None:
        for cls in ast.walk(self.tree):
            if not isinstance(cls, ast.ClassDef) or cls.name != LIMITS:
                continue
            methods = {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}
            for method, needed in (("__init__", "addSubview_"), ("__init__", "setURL_"), ("update", "setURL_")):
                if method not in methods or not calls(methods[method], needed):
                    self.report("limits-disabled", methods.get(method, cls), f"{method}: {needed}")

    def check_release_notes(self) -> None:
        """Links only leave the window while changelog_html() makes them open a new one"""
        for function in ast.walk(self.tree):
            if isinstance(function, ast.FunctionDef) and function.name == "changelog_html" and not any(
                    isinstance(n, ast.Constant) and "target='_blank'" in str(n.value) for n in ast.walk(function)):
                self.report("page-links", function)

    def guarded_windows(self) -> dict:
        """{class: methods} whose result says whether the limits were applied"""
        found = {}
        for call in calls(self.tree, LIMITS):
            scope, function = self.scope(call), self.function(call)
            if isinstance(scope, ast.ClassDef) and any(
                    isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is False for n in ast.walk(function)):
                found.setdefault(scope.name, set()).add(function.name)
        return found

    def check_windows(self, guarded: dict) -> None:
        for call in calls(self.tree, *guarded):
            methods = guarded[last_name(call.func)]
            window, function = self.assigned_to(call), self.function(call)
            shows = [c for c in calls(function, "Show", "ShowModal") if isinstance(c.func, ast.Attribute) and last_name(c.func.value) == window]
            if not window:
                self.report("unchecked-window", call)
            for show in shows:
                if not self._checked(show, window, methods, function):
                    self.report("unchecked-window", show)
        for cls in ast.walk(self.tree):
            if isinstance(cls, ast.ClassDef) and cls.name in guarded:
                for show in calls(cls, "Show", "ShowModal"):
                    if isinstance(show.func, ast.Attribute) and last_name(show.func.value) == "self" and getattr(self.function(show), "name", "") == "__init__":
                        self.report("unchecked-window", show)

    def _checked(self, show, window: str, methods: set, function) -> bool:
        def applied(test) -> bool:
            return isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.func.attr in methods and last_name(test.func.value) == window

        for child, parent in self.ancestors(show):
            if isinstance(parent, ast.If) and applied(parent.test) and child in parent.body:
                return True
        return any(isinstance(n, ast.If) and isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not) and applied(n.test.operand)
                   and leaves(n.body) and n.end_lineno < show.lineno for n in ast.walk(function))

    def check_other_ways(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if not node.level else []
                for module in modules:
                    if module.split(".")[0] in OTHER_ENGINES:
                        self.report("limits-missing", node, module)
            elif isinstance(node, ast.Call):
                name = last_name(node.func)
                turned_off = bool(node.args) and isinstance(node.args[0], ast.Constant) and not node.args[0].value
                if name in DEVELOPER_TOOLS and not turned_off:
                    self.report("developer-tools", node, name)
                elif name == "setSuppressUsageRecording_" and not turned_off:
                    if getattr(self.scope(node), "name", "") != LIMITS or getattr(self.function(node), "name", "") != "remove":
                        self.report("usage-hidden", node)
                elif name == "get" and isinstance(node.func, ast.Attribute) and last_name(node.func.value) == "webbrowser" and node.args:
                    self.report("browser-choice", node)
            elif isinstance(node, (ast.List, ast.Tuple)):
                self.check_command(node)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and not isinstance(self.parents.get(node), ast.Expr):
                # An expression on its own is a docstring
                if "developerExtrasEnabled" in node.value:
                    self.report("developer-tools", node)
                if AI_SERVICES.search(node.value):
                    self.report("ai-service", node, AI_SERVICES.search(node.value)[0])
                if TAMPERING.search(node.value):
                    self.report("limits-tampering", node, TAMPERING.search(node.value)[0])

    def check_command(self, node) -> None:
        words = [n.value for n in node.elts if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        if not words:
            return
        programs = {w.rsplit("/", 1)[-1] for w in words if w.startswith("/")} | {words[0]}
        in_browser = any(BROWSERS.search(w) for w in words) and ("open" in programs or BROWSERS.search(words[0]))
        if in_browser or any(PRIVATE_WINDOW.match(w) for w in words):
            self.report("browser-choice", node)
        if "profiles" in programs and {"remove", "-R", "-D"} & set(words):
            self.report("limits-tampering", node, "profiles")


# ----------------------------------------------------------------------------
# One tree
# ----------------------------------------------------------------------------

def read_tree(root: Path):
    for top in SCAN:
        for folder, folders, files in os.walk(root / top, followlinks=False):
            folders[:] = sorted(f for f in folders if not f.startswith("."))
            for name in sorted(files):
                path = Path(folder, name)
                # A PR could point a link at any file of the runner
                if path.suffix in TEXT_SUFFIXES | {".py"} and not path.is_symlink():
                    yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8", errors="replace")


def check_text(rel: str, source: str) -> list:
    """Programs and scripts that aren't Python: only what can be found without parsing them"""
    findings = []
    for number, line in enumerate(source.splitlines(), 1):
        if line.lstrip().startswith(("//", "#", "*", "/*", "<!--")):
            continue
        for rule, pattern in (("ai-service", AI_SERVICES), ("limits-tampering", TAMPERING)):
            match = pattern.search(line)
            if match:
                findings.append({"rule": rule, "file": rel, "line": number, "where": "file", "detail": match[0]})
        if "WKWebView" in line and "alloc" in line:
            findings.append({"rule": "limits-missing", "file": rel, "line": number, "where": "file", "detail": "WKWebView"})
    return findings


def run_tree(root: Path) -> dict:
    result = {"findings": [], "fatal": None, "files": 0, "web_views": 0}
    files = []
    for rel, source in read_tree(root):
        result["files"] += 1
        if not rel.endswith(".py"):
            result["findings"] += check_text(rel, source)
            continue
        try:
            files.append(PythonFile(rel, source))
        except (SyntaxError, ValueError, RecursionError) as error:
            result["fatal"] = f"{rel} can't be read: {error}"
            return result
    if not any(f.rel.startswith("bridgepatcher/") for f in files):
        result["fatal"] = "no patcher code found, was it moved?"
        return result

    # Classes can be used in other files than the one they're in
    native_classes = {"WKWebView"}
    classes = [n for f in files for n in ast.walk(f.tree) if isinstance(n, ast.ClassDef)]
    while True:
        found = {c.name for c in classes if native_classes & {last_name(b) for b in c.bases}} - native_classes
        if not found:
            break
        native_classes |= found
    guarded = {}
    for file in files:
        guarded.update(file.guarded_windows())

    for file in files:
        file.check_web_views(native_classes)
        file.check_limits_always_apply()
        file.check_limits_class()
        file.check_release_notes()
        file.check_windows(guarded)
        file.check_other_ways()
        result["findings"] += file.findings
        result["web_views"] += file.views

    for finding in result["findings"]:
        finding["message"] = MESSAGES[finding["rule"]]
    result["findings"].sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return result


def compare(findings: list, baseline: list) -> tuple:
    """(new, known) - line numbers change all the time, so they don't count"""
    def key(finding):
        return tuple(finding[k] for k in ("rule", "file", "where", "detail"))

    remaining = Counter(key(f) for f in baseline)
    new, known = [], []
    for finding in findings:
        if remaining[key(finding)] > 0:
            remaining[key(finding)] -= 1
            known.append(finding)
        else:
            new.append(finding)
    return new, known


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------

def esc(text) -> str:
    """File and function names come from the PR"""
    return re.sub(r"[|`<>\[\]\\@&]", lambda m: f"&#{ord(m[0])};", re.sub(r"\s+", " ", str(text)))[:300]


def annotation(finding: dict) -> str:
    def prop(text):
        return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
    return f"::error file={prop(finding['file'])},line={finding['line']},title=Parental controls ({finding['rule']})::{finding['message']}"


def summary(result: dict) -> str:
    def table(findings):
        return ["| Rule | Where | Problem |", "|---|---|---|"] + [
            f"| <code>{f['rule']}</code> | <code>{esc(f['file'])}:{f['line']}</code> ({esc(f['where'])}) | {f['message']} |" for f in findings] + [""]

    lines = ["## Parental controls check", ""]
    if result["fatal"]:
        return "\n".join(lines + [f"❌ The check could not run: {esc(result['fatal'])}", ""])
    if result["new"]:
        lines += [f"❌ {len(result['new'])} possible way(s) around a parent's Screen Time limits:", ""] + table(result["new"])
    else:
        checked = f"{result['web_views']} web views in {result['files']} files checked"
        lines += [f"✅ No {'new ' if result['known'] else ''}way around a parent's Screen Time limits found ({checked}).", ""]
    if result["known"]:
        lines += [f"Already on the base branch ({len(result['known'])}), don't fail this check:", ""] + table(result["known"])
    lines.append("<sub>The code was only read. Whether macOS really blocks a website has to be tested on a Mac with Screen Time.</sub>")
    return "\n".join(lines) + "\n"


def issue_details(result: dict) -> dict:
    """Markdown list for the tracking issue, in both of its languages"""
    if result["fatal"]:
        return dict.fromkeys(("en", "de"), f"- {esc(result['fatal'])}")
    details = {}
    for language, messages, more in (("en", MESSAGES, "more, see the run"), ("de", MESSAGES_DE, "weitere, siehe Lauf")):
        lines = [f"- <code>{esc(f['file'])}:{f['line']}</code> ({esc(f['where'])}, <code>{f['rule']}</code>): {messages[f['rule']]}"
                 for f in result["new"][:ISSUE_LIMIT]]
        if len(result["new"]) > ISSUE_LIMIT:
            lines.append(f"- {len(result['new']) - ISSUE_LIMIT} {more}")
        details[language] = "\n".join(lines)
    return details


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--issue", type=Path)
    parser.add_argument("--annotate", action="store_true")
    args = parser.parse_args()

    result = run_tree(args.root)
    baseline = run_tree(args.baseline) if args.baseline else {"findings": []}
    result["new"], result["known"] = compare(result.pop("findings"), baseline["findings"])

    if args.json:
        args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    if args.issue:
        args.issue.write_text(json.dumps(issue_details(result)), encoding="utf-8")
    text = summary(result)
    if args.summary:
        args.summary.write_text(text, encoding="utf-8")
    print(text)
    if result["fatal"]:
        return 2
    if args.annotate:
        for finding in result["new"]:
            print(annotation(finding))
    return 1 if result["new"] else 0


if __name__ == "__main__":
    sys.exit(main())
