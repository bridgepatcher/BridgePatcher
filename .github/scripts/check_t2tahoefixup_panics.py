#!/usr/bin/env python3
"""
check_t2tahoefixup_panics.py: look for ways the bundled T2TahoeFixup can
panic a T2 Mac.

T2TahoeFixup runs inside the kernel. A memory error in its code, or a spoofed
board identity in the wrong process, ends in a kernel panic or a Cryptex that
can't be mounted. A real panic can't be reproduced in CI (hosted runners can't
load third-party kexts and aren't T2 Macs), so this tests what leads there,
with the kext's own source at the tag of the bundled version
(github.com/cook0001/T2TahoeFixup). Nothing kernel-side is built or run.

Checks, each turned on by its own option:

  always
    source-version          the source's Info.plist has the bundled version
    source-binary-mismatch  every process name list in the source is in the
                            bundled binary, so the source is what ships
    policy-gate-fail-open   the kext doesn't show the spoofed BORD when
                            AppleSecureBootPolicy can't be read, while the EFI
                            builder writes -t2tahoeforce (T2 Installer
                            Workaround). AppleImage4 only relaxes the BORD check
                            under "No Security", so a spoofed BORD under an
                            unknown policy can fail Cryptex/Image4 checks.
    msu-source-manifest-patched
                            incremental (delta) macOS updates check the SHA-256
                            of the installed system's BuildManifest.plist (the
                            copy under softwareupdate.*/source/) before they
                            apply. The kext patches BuildManifest.plist for
                            UpdateBrainService, so ensureManifestPatched() must
                            skip these paths through isHashVerifiedManifestPath()
                            (src/t2_manifest.cpp, tested with
                            t2tahoefixup_hashguard.cpp). Otherwise the update
                            fails with MSU_ERR_CONTENT_HASHES (21).

  --scan DIR ...  (a macOS installation, on a macOS runner)
    The kext's process matching (src/t2_manifest.cpp, compiled with
    t2tahoefixup_procmatch.cpp) is run on every executable and launchd job
    found, in every form the kernel reports a name (full, 32, 16 chars).
    cryptex-process         no executable inside a Cryptex (Safari, OS) gets
                            the spoofed BORD or the patched BuildManifest
    boot-process            processes that run on every boot (BOOT_PROCESSES)
                            don't get the spoofed BORD
    cryptex-unpack-alias    the tools that unpack Safari Cryptex packages
                            (UNPACK_PROCESSES) get no aliased BuildManifest paths
    unreviewed-spoof        a process that gets the spoofed BORD only through a
                            prefix/truncation match is listed in
                            .github/t2tahoefixup-spoof-reviewed.txt
    no-cryptex-found        the scan found executables inside a Cryptex

  --sanitizer-tests  (Linux or macOS)
    memory-error            T2TahoeFixup's own unit tests, built with ASan and
                            UBSan, report no memory error or undefined behavior
                            (in the kernel either one is a panic)
    unit-tests              ... and pass

  --static-analysis  (needs clang; fetches the SDKs pinned in the source's Makefile)
    static-analyzer         the clang static analyzer finds no null dereference,
                            use-after-free, OSObject over-release or other memory
                            bug (core, cplusplus, unix, osx, security checkers) in
                            the kernel-side sources of T2TahoeFixup and the Wi-Fi
                            kext T2WLANHashstore - the code the host tests can't run

    security-analyzer       the analyzer's security checkers (security.*, and the
                            out-of-bounds/overlap checkers in SECURITY_CHECKERS)
                            find nothing an attacker could exploit, panic or not

  --fuzz SECONDS  (needs clang with libFuzzer, i.e. Linux)
    fuzz-crash              T2TahoeFixup's own fuzzer for the BuildManifest and
                            VFS path parser finds no crash. This code parses
                            files from disk inside the kernel.

Possible security issues (SECURITY_RULES: memory errors, fuzz crashes and
analyzer findings) are never written to the log, --json or --summary in
detail, because SECURITY.md asks for private disclosure and logs and artifacts
of a public repository are public. They appear there only as a numbered
"possible security issue" without file, line or description. The details go to
--private-json alone, which the workflow turns into a private draft security
advisory and never uploads.

With --baseline (the base branch of a PR), problems that already exist there are
"known" and only new ones count; problems the baseline has and --root doesn't
are "fixed". --merge combines the result files of several runs.

Usage:
  check_t2tahoefixup_panics.py --root DIR --source DIR [--baseline DIR
      --baseline-source DIR] [--scan DIR ...] [--sanitizer-tests] [--fuzz N]
      [--private-json OUT] --json OUT [--summary OUT.md]
  check_t2tahoefixup_panics.py --merge A.json B.json ... --json OUT [--summary OUT.md]

Exit code: 0 = OK, 1 = new problems, 2 = the check itself could not run.
"""

import argparse
import ast
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.parsers.expat
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_secure_boot_model import _problem
from check_t2tahoefixup import MachO

CASE = "t2tahoefixup-panics"
REVIEWED_FILE = ".github/t2tahoefixup-spoof-reviewed.txt"
VERSION_RE = re.compile(r'self\.t2tahoefixup_version:\s*str\s*=\s*"([^"]+)"')
TARGET_LIST_RE = re.compile(r"constexpr const char \*(k\w+Targets)\[\]\s*=\s*\{(.*?)\};", re.DOTALL)
STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
POLICY_FAIL_OPEN_RE = re.compile(r"if\s*\(\s*!policyObj\s*\)\s*\{[^}]*?state\.isForced\s*\?\s*kPolicyGateAllowed", re.DOTALL)
SANITIZER_RE = re.compile(r"(ERROR: AddressSanitizer|ERROR: LeakSanitizer|runtime error:)")
ANALYZER_RE = re.compile(r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):\d+: warning: (?P<message>.*) \[(?P<checker>[\w.\-]+)\]$", re.MULTILINE)
# Checkers whose findings can crash kernel code. deadcode.* and optin.* aren't panics.
PANIC_CHECKERS = ("core.", "cplusplus.", "unix.", "osx.", "security.")
# Extra analyzer checkers for exploitable flaws that don't have to panic. Their
# names differ between clang versions (ArrayBoundV2 left alpha as
# security.ArrayBound), so only the ones the installed clang has are used.
SECURITY_CHECKERS = (
    "security", "security.ArrayBound", "alpha.security.ArrayBoundV2", "alpha.security.ReturnPtrRange",
    "alpha.unix.cstring.OutOfBounds", "alpha.unix.cstring.BufferOverlap",
)
# Rules whose findings are possible security issues: only reported privately
SECURITY_RULES = ("memory-error", "fuzz-crash", "static-analyzer", "security-analyzer")
KEXT_EXTRA_CXXFLAGS = ["-std=c++17", "-fapple-kext", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"]
MACHO_MAGICS = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}
OUTPUT_TAIL = 1500

# Run on every normal boot and verify, mount or use Cryptexes. None of them is
# an installer, so none may see a spoofed BORD.
BOOT_PROCESSES = [
    "kernel_task", "launchd", "mount_apfs", "fsck_apfs", "amfid", "syspolicyd",
    "trustd", "securityd", "WindowServer", "loginwindow", "Safari",
    "com.apple.WebKit.WebContent", "com.apple.WebKit.Networking",
    "com.apple.WebKit.GPU",
]

# Opt-in T2TahoeFixup boot-args whose default (off) is what fixed a boot failure.
# BridgePatcher must never write them; they're for testing on one Mac only.
RISKY_BOOT_ARGS = {
    "-t2spoofboard": "overwrites board-id everywhere, so X86PlatformPlugin, AGPM, TopCase and AppleMuxControl2 lose their "
                     "native tables; the iMac Pro hung at boot with it (#146)",
    "-t2acmfallback": "replaces the T2's hardware SEP/credential handling in AppleCredentialManager with a software fallback "
                      "(off by default so the real SEP stays active)",
}

# BuildManifest.plist copies that MobileSoftwareUpdate hash-checks before an
# incremental update. The first one is from a failed 25G342 -> 25G429 update on a
# Macmini8,1 ("SHA-256 mismatch for <path>", MSU_ERR_CONTENT_HASHES (21)); the
# second is the Recovery mount form used in T2TahoeFixup's tests/test_manifest.cpp.
HASH_VERIFIED_MANIFEST_PATHS = [
    "/System/Volumes/Update/softwareupdate.4007.wtDvSK/source/boot/BuildManifest.plist",
    "/Volumes/Update/softwareupdate.304/source/boot/BuildManifest.plist",
]
HASH_GUARD = "isHashVerifiedManifestPath"
ENSURE_PATCHED_RE = re.compile(r"\bbool\s+ensureManifestPatched\s*\([^)]*\)\s*\{")

# Unpack Safari Cryptex (downlevel) packages. Aliasing a BuildManifest path to
# the spoof target while they run puts the wrong model's files in place.
UNPACK_PROCESSES = [
    "pkgutil", "installer", "installd", "system_installd", "softwareupdated",
    "mobileassetd", "shove", "bsdtar", "tar", "ditto",
    "package_script_service", "com.apple.ArchiveService",
]


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def name_forms(name: str) -> list:
    """The forms proc_selfname() can return: p_name (32 chars) or p_comm (16)."""
    return list(dict.fromkeys(f for f in (name, name[:32], name[:16]) if f))


def tail(text: str) -> str:
    text = text.strip()
    return text if len(text) <= OUTPUT_TAIL else "…" + text[-OUTPUT_TAIL:]


def compiler(prefer_clang: bool = False):
    order = ("clang++", "g++") if prefer_clang else ("g++", "clang++")
    for name in order:
        path = shutil.which(name)
        if path:
            return path
    raise RuntimeError("no C++ compiler (g++ or clang++) found")


def read_version(root: Path) -> str:
    match = VERSION_RE.search((root / "bridgepatcher" / "constants.py").read_text(encoding="utf-8"))
    if not match:
        raise RuntimeError("couldn't find t2tahoefixup_version in bridgepatcher/constants.py")
    return match.group(1)


def read_target_lists(source: Path) -> dict:
    text = (source / "src" / "t2_manifest.cpp").read_text(encoding="utf-8")
    lists = {name: STRING_RE.findall(body) for name, body in TARGET_LIST_RE.findall(text)}
    if "kApBoardSpoofTargets" not in lists:
        raise RuntimeError("kApBoardSpoofTargets not found in src/t2_manifest.cpp - the source layout changed")
    return lists


def read_reviewed(root: Path) -> set:
    path = root / REVIEWED_FILE
    if not path.is_file():
        return set()
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(line)
    return names


def builder_writes_boot_arg(root: Path, arg: str) -> list:
    """Where the EFI builder puts arg into a string, except tuples/lists of args it removes."""
    found = []
    for path in sorted((root / "bridgepatcher" / "efi_builder").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        removal = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any("remove" in ast.unparse(t).lower() for t in node.targets):
                removal.update(id(n) for n in ast.walk(node.value))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in removal
                    and arg in node.value.split()):
                found.append(f"{path.relative_to(root)}:{node.lineno}")
    return found


def is_macho(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) in MACHO_MAGICS
    except OSError:
        return False


def scan(folders: list) -> dict:
    """name -> sorted paths it was found at (Mach-O executables and launchd jobs)."""
    found = {}

    def add(name, where):
        found.setdefault(name, set()).add(where)

    for folder in folders:
        for dirpath, _, filenames in os.walk(folder, followlinks=False):
            for filename in filenames:
                path = Path(dirpath) / filename
                if path.is_symlink() or not path.is_file():
                    continue
                if filename.endswith(".plist") and "Launch" in dirpath:
                    try:
                        job = plistlib.loads(path.read_bytes())
                    except (OSError, ValueError, plistlib.InvalidFileException, xml.parsers.expat.ExpatError) as error:
                        print(f"::warning::couldn't read launchd job {path}: {error}")
                        continue
                    program = job.get("Program") or (job.get("ProgramArguments") or [None])[0]
                    if isinstance(program, str) and program:
                        add(Path(program).name, str(path))
                    continue
                if os.access(path, os.X_OK) and is_macho(path):
                    add(filename, str(path))
    return {name: sorted(paths) for name, paths in found.items()}


def in_cryptex(paths: list) -> bool:
    return any("/Cryptexes/" in p for p in paths)


# ----------------------------------------------------------------------------
# Checks on one tree + its T2TahoeFixup source
# ----------------------------------------------------------------------------

class TreeCheck:
    def __init__(self, root: Path, source: Path, workdir: Path) -> None:
        self.root, self.source, self.workdir = root, source, workdir
        self.problems, self.notes = [], []
        self.version = read_version(root)
        self.subject = f"T2TahoeFixup {self.version}"

    def report(self, rule, subject, message):
        self.problems.append(_problem(CASE, subject, message, rule=rule))

    # --- always ------------------------------------------------------------
    def check_source(self) -> None:
        source_version = plistlib.loads((self.source / "Info.plist").read_bytes()).get("CFBundleVersion")
        if source_version != self.version:
            self.report("source-version", self.subject,
                        f"the checked-out source is version {source_version!r}, BridgePatcher bundles {self.version!r}")

        zip_path = self.root / "payloads" / "Kexts" / "T2" / f"T2TahoeFixup-{self.version}-Release.zip"
        with zipfile.ZipFile(zip_path) as archive:
            kext = MachO(archive.read("T2TahoeFixup.kext/Contents/MacOS/T2TahoeFixup"))
        self.lists = read_target_lists(self.source)
        for list_name, entries in self.lists.items():
            missing = [e for e in entries if not kext.has_string(e)]
            if missing:
                self.report("source-binary-mismatch", f"{self.subject} {list_name}",
                            f"{len(missing)} entries of the source aren't in the bundled binary ({', '.join(missing[:5])}) - "
                            "the bundled kext wasn't built from this source, so this check doesn't test what ships")

        identity = self.source / "src" / "t2_identity.cpp"
        if not identity.is_file() or "evaluateSecureBootPolicyObject" not in identity.read_text(encoding="utf-8"):
            self.notes.append("AppleSecureBootPolicy gate not found in src/t2_identity.cpp - policy-gate-fail-open wasn't checked")
        elif POLICY_FAIL_OPEN_RE.search(identity.read_text(encoding="utf-8")) and builder_writes_boot_arg(self.root, "-t2tahoeforce"):
            self.report("policy-gate-fail-open", f"{self.subject} evaluateSecureBootPolicyObject",
                        "when AppleSecureBootPolicy can't be read, -t2tahoeforce lets the kext show the spoofed ApBoardID/HardwareModel anyway, "
                        "and the EFI builder writes -t2tahoeforce (T2 Installer Workaround). AppleImage4 only relaxes the BORD check "
                        "under No Security (0x00), so with an unknown policy the spoofed BORD can fail Cryptex/Image4 checks")

        self.check_hash_verified_manifest()

        for arg, why in RISKY_BOOT_ARGS.items():
            places = builder_writes_boot_arg(self.root, arg)
            if places:
                self.report("risky-boot-arg", arg, f"the EFI builder writes it ({', '.join(places)}): it {why}")

    def check_hash_verified_manifest(self) -> None:
        vfs = self.source / "src" / "t2_vfs.cpp"
        text = vfs.read_text(encoding="utf-8") if vfs.is_file() else ""
        match = ENSURE_PATCHED_RE.search(text)
        if not match:
            self.notes.append("ensureManifestPatched() not found in src/t2_vfs.cpp - msu-source-manifest-patched wasn't checked")
            return
        body = text[match.end():]
        end = body.find("\n}")
        body = re.sub(r"//[^\n]*", "", body[:end] if end >= 0 else body)
        guard, patch = re.search(rf"\b{HASH_GUARD}\s*\(", body), body.find("autoPatchBuildManifest(")
        if not guard or (patch >= 0 and guard.start() > patch):
            self.report("msu-source-manifest-patched", f"{self.subject} ensureManifestPatched",
                        "the kext patches every BuildManifest.plist UpdateBrainService opens, including the installed system's "
                        "copy under softwareupdate.*/source/ that incremental macOS updates hash-check, so they fail with "
                        "MSU_ERR_CONTENT_HASHES (21) (\"SHA-256 mismatch for .../source/boot/BuildManifest.plist\"). "
                        f"It has to call {HASH_GUARD}(targetPath) before autoPatchBuildManifest() and skip those paths")
            return

        harness = self.workdir / "hashguard"
        build = subprocess.run(
            [compiler(), "-std=c++17", "-O1", "-Wall", "-Wextra", f"-I{self.source / 'src'}",
             str(self.source / "src" / "t2_manifest.cpp"), str(Path(__file__).resolve().parent / "t2tahoefixup_hashguard.cpp"),
             "-o", str(harness)],
            capture_output=True, text=True, timeout=300, check=False,
        )
        if build.returncode != 0:
            self.report("msu-source-manifest-patched", f"{self.subject} {HASH_GUARD}",
                        "must be declared in t2_manifest.hpp and defined in t2_manifest.cpp so it can be tested; "
                        f"building it failed: {tail(build.stderr)}")
            return
        output = subprocess.run([str(harness)], input="\n".join(HASH_VERIFIED_MANIFEST_PATHS) + "\n",
                                capture_output=True, text=True, check=True, timeout=300).stdout
        skipped = {line.split("\t", 1)[1] for line in output.splitlines() if line.startswith("1\t")}
        for path in HASH_VERIFIED_MANIFEST_PATHS:
            if path not in skipped:
                self.report("msu-source-manifest-patched", path,
                            f"{HASH_GUARD}() returns false, so the kext patches a BuildManifest.plist that incremental "
                            "macOS updates hash-check")

    # --- --scan -----------------------------------------------------------
    def check_processes(self, scanned: dict, scan_requested: bool) -> None:
        if scan_requested and not any(in_cryptex(paths) for paths in scanned.values()):
            self.report("no-cryptex-found", "scan",
                        "no executable inside a Cryptex was found in the scanned folders, so no Cryptex process was checked")

        names = set(BOOT_PROCESSES) | set(UNPACK_PROCESSES) | set(scanned)
        queries = sorted({form for name in names for form in name_forms(name)})
        harness = self.workdir / "procmatch"
        subprocess.run(
            [compiler(), "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror", f"-I{self.source / 'src'}",
             str(self.source / "src" / "t2_manifest.cpp"), str(Path(__file__).resolve().parent / "t2tahoefixup_procmatch.cpp"),
             "-o", str(harness)],
            check=True, timeout=300,
        )
        output = subprocess.run([str(harness)], input="\n".join(queries) + "\n",
                                capture_output=True, text=True, check=True, timeout=300).stdout
        decisions = {}
        for line in output.splitlines():
            apboard, manifest, alias, name = line.split("\t", 3)
            decisions[name] = {"apboard": apboard == "1", "manifest": manifest == "1", "alias": alias == "1"}

        def hits(name, key):
            return [form for form in name_forms(name) if decisions[form][key]]

        for name, paths in sorted(scanned.items()):
            if not in_cryptex(paths):
                continue
            for key, what in (("apboard", "the spoofed ApBoardID/HardwareModel (BORD)"), ("manifest", "the patched BuildManifest.plist")):
                forms = hits(name, key)
                if forms:
                    self.report("cryptex-process", name, f"ships inside a Cryptex ({paths[0]}) and gets {what} as {', '.join(forms)}")

        for name in BOOT_PROCESSES:
            forms = hits(name, "apboard")
            if forms:
                self.report("boot-process", name, f"runs on every boot and gets the spoofed BORD as {', '.join(forms)}")

        for name in UNPACK_PROCESSES:
            forms = hits(name, "alias")
            if forms:
                self.report("cryptex-unpack-alias", name,
                            f"unpacks Safari Cryptex packages but gets aliased BuildManifest paths as {', '.join(forms)}")

        spoof_list, reviewed = set(self.lists["kApBoardSpoofTargets"]), read_reviewed(self.root)
        for name in sorted(scanned):
            forms = hits(name, "apboard")
            if forms and name not in spoof_list and name not in reviewed:
                self.report("unreviewed-spoof", name,
                            f"gets the spoofed BORD only through a prefix/truncation match ({', '.join(forms)}), it isn't an entry of "
                            f"kApBoardSpoofTargets. Check that it's an installer/update process and add it to {REVIEWED_FILE}, "
                            "or get T2TahoeFixup's list fixed")
        for name in sorted(set(scanned) & spoof_list):
            self.notes.append(f"`{name}` gets the spoofed BORD by design")

    # --- --sanitizer-tests --------------------------------------------------
    def check_sanitizer_tests(self) -> None:
        test_source = self.source / "tests" / "test_manifest.cpp"
        if not test_source.is_file():
            self.notes.append("tests/test_manifest.cpp isn't in this T2TahoeFixup version - sanitizer tests weren't run")
            return
        binary = self.workdir / "test_manifest"
        build = subprocess.run(
            [compiler(), "-std=c++17", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
             "-Wall", "-Wextra", f"-I{self.source / 'src'}", str(self.source / "src" / "t2_manifest.cpp"), str(test_source),
             "-o", str(binary)],
            capture_output=True, text=True, timeout=600, check=False,
        )
        if build.returncode != 0:
            raise RuntimeError(f"couldn't build T2TahoeFixup's unit tests: {tail(build.stderr)}")
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=600, cwd=self.source, check=False)
        output = result.stdout + result.stderr
        if SANITIZER_RE.search(output):
            self.report("memory-error", f"{self.subject} t2_manifest.cpp",
                        f"the unit tests found a memory error or undefined behavior, which panics inside the kernel: {tail(output)}")
        elif result.returncode != 0:
            self.report("unit-tests", f"{self.subject} t2_manifest.cpp",
                        f"T2TahoeFixup's unit tests fail (exit {result.returncode}): {tail(output)}")

    # --- --static-analysis --------------------------------------------------
    def make_var(self, name: str) -> list:
        output = subprocess.run(
            ["make", "-s", "--no-print-directory", "--eval", "print-%: ; $(info $($*))", f"print-{name}"],
            cwd=self.source, capture_output=True, text=True, check=True, timeout=120,
        ).stdout
        return shlex.split(output.strip())

    @staticmethod
    def available_checkers(wanted: tuple) -> list:
        cc = shutil.which("clang")
        if not cc:
            raise RuntimeError("the static analyzer needs clang")
        names = set()
        for option in ("-analyzer-checker-help", "-analyzer-checker-help-alpha"):
            result = subprocess.run([cc, "-cc1", option], capture_output=True, text=True, timeout=60, check=False)
            names.update(line.split()[0] for line in result.stdout.splitlines() if line.startswith("  ") and line.split())
        packages = {name.split(".")[0] for name in names}
        return [c for c in wanted if c in names or ("." not in c and c in packages)]

    def check_static_analysis(self) -> None:
        if not (self.source / "Makefile").is_file():
            raise RuntimeError("the T2TahoeFixup source has no Makefile - can't get its compiler flags")
        # Its own target: fetches MacKernelSDK at a pinned commit and Lilu with a SHA-256 check
        deps = subprocess.run(["make", "deps"], cwd=self.source, capture_output=True, text=True, timeout=600, check=False)
        if deps.returncode != 0:
            raise RuntimeError(f"couldn't fetch the kernel SDKs (make deps): {tail(deps.stderr)}")

        files = [(f, self.make_var("CXXFLAGS")) for f in self.make_var("CXX_SRCS")]
        files += [(f, self.make_var("CFLAGS")) for f in self.make_var("C_SRCS")]
        wifi_flags = self.make_var("WIFI_COMMON_FLAGS")
        for wifi_source in sorted((self.source / "wifi").glob("*/*.cpp")):
            files.append((str(wifi_source.relative_to(self.source)), wifi_flags + KEXT_EXTRA_CXXFLAGS))
        for wifi_source in sorted((self.source / "wifi").glob("*/*.c")):
            files.append((str(wifi_source.relative_to(self.source)), wifi_flags + ["-std=c11"]))
        if not files:
            raise RuntimeError("no kernel sources found in the Makefile")

        checkers = self.available_checkers(SECURITY_CHECKERS)
        if not checkers:
            raise RuntimeError("the installed clang has none of the security checkers - security-analyzer can't run")
        self.notes.append(f"security checkers: {', '.join(checkers)}")

        for source_file, flags in files:
            if sys.platform == "darwin":
                target = []
            else:
                # Linux clang analyzes for macOS with an explicit target instead of -arch
                target = ["-target", "x86_64-apple-macos11"]
                flags = [f for i, f in enumerate(flags) if f != "-arch" and not (i and flags[i - 1] == "-arch")]
            cc = shutil.which("clang++" if source_file.endswith(".cpp") else "clang")
            if not cc:
                raise RuntimeError("the static analyzer needs clang")
            result = subprocess.run(
                [cc, *target, "--analyze", "-Xanalyzer", "-analyzer-output=text",
                 "-Xanalyzer", f"-analyzer-checker={','.join(checkers)}", "-Os", "-DNDEBUG", *flags,
                 source_file, "-o", os.devnull],
                cwd=self.source, capture_output=True, text=True, timeout=600, check=False,
            )
            if result.returncode != 0:
                raise RuntimeError(f"the static analyzer couldn't analyze {source_file}: {tail(result.stderr)}")
            for match in ANALYZER_RE.finditer(result.stderr):
                where = f"{self.subject} {match['file']}:{match['line']}"
                if match["checker"].startswith(("security.", "alpha.")):
                    self.report("security-analyzer", where,
                                f"[{match['checker']}] {match['message']} - kernel code an attacker could exploit")
                elif match["checker"].startswith(PANIC_CHECKERS):
                    self.report("static-analyzer", where,
                                f"[{match['checker']}] {match['message']} - in kernel code this can panic the Mac")
        self.notes.append(f"static analyzer: {len(files)} kernel source file(s) analyzed")

    # --- --fuzz -------------------------------------------------------------
    def check_fuzz(self, seconds: int) -> None:
        fuzz_source = self.source / "tests" / "fuzz_manifest.cpp"
        if not fuzz_source.is_file():
            self.notes.append("tests/fuzz_manifest.cpp isn't in this T2TahoeFixup version - nothing was fuzzed")
            return
        binary, corpus, crashes = self.workdir / "fuzz_manifest", self.workdir / "corpus", self.workdir / "crashes"
        corpus.mkdir()
        crashes.mkdir()
        for fixture in (self.source / "tests" / "fixtures").glob("*"):
            if fixture.is_file():
                shutil.copy(fixture, corpus)
        build = subprocess.run(
            [compiler(prefer_clang=True), "-std=c++17", "-O1", "-g", "-fsanitize=fuzzer,address,undefined",
             f"-I{self.source / 'src'}", str(self.source / "src" / "t2_manifest.cpp"), str(fuzz_source), "-o", str(binary)],
            capture_output=True, text=True, timeout=600, check=False,
        )
        if build.returncode != 0:
            raise RuntimeError(f"couldn't build T2TahoeFixup's fuzzer (needs clang with libFuzzer): {tail(build.stderr)}")
        result = subprocess.run(
            [str(binary), str(corpus), f"-artifact_prefix={crashes}/", f"-max_total_time={seconds}",
             "-max_len=65536", "-rss_limit_mb=2048"],
            capture_output=True, text=True, timeout=seconds + 600, check=False,
        )
        if result.returncode != 0:
            self.report("fuzz-crash", f"{self.subject} BuildManifest/VFS parser",
                        f"the fuzzer crashed the parser in {seconds}s, which would panic inside the kernel: {tail(result.stderr)}")


SOURCE_TEST_RULES = ("memory-error", "unit-tests", "fuzz-crash", "static-analyzer", "security-analyzer")


def run_tree(root: Path, source: Path, args, scanned: dict, source_tests: bool = True) -> dict:
    with tempfile.TemporaryDirectory() as workdir:
        check = TreeCheck(root, source, Path(workdir))
        try:
            check.check_source()
            if args.scan:
                check.check_processes(scanned, True)
            if args.sanitizer_tests and source_tests:
                check.check_sanitizer_tests()
            if args.static_analysis and source_tests:
                check.check_static_analysis()
            if args.fuzz and source_tests:
                check.check_fuzz(args.fuzz)
        except (OSError, RuntimeError, KeyError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
            return {"fatal": f"{type(error).__name__}: {error}", "problems": check.problems, "notes": check.notes}
    return {"version": check.version, "problems": check.problems, "notes": check.notes}


# ----------------------------------------------------------------------------
# Results
# ----------------------------------------------------------------------------

def _key(p):
    return (p.get("rule"), p.get("subject"))


def compare(head: dict, base: dict) -> dict:
    """new = only in head, known = in both, fixed = only in base."""
    if base is None or base.get("fatal"):
        return {"new": head["problems"], "known": [], "fixed": []}
    base_keys = {_key(p) for p in base["problems"]}
    head_keys = {_key(p) for p in head["problems"]}
    return {
        "new": [p for p in head["problems"] if _key(p) not in base_keys],
        "known": [p for p in head["problems"] if _key(p) in base_keys],
        "fixed": [p for p in base["problems"] if _key(p) not in head_keys],
    }


def split_security(result: dict) -> tuple:
    """Public result (security problems replaced by numbered placeholders) and the private details."""
    private = {key: [p for p in result[key] if p.get("rule") in SECURITY_RULES] for key in ("new", "known", "fixed")}
    public = dict(result)
    for key in ("new", "known", "fixed"):
        kept = [p for p in result[key] if p.get("rule") not in SECURITY_RULES]
        withheld = [
            _problem(CASE, f"{result.get('version') and 'T2TahoeFixup ' + result['version'] or 'T2TahoeFixup'} "
                           f"possible security issue #{number}",
                     "a possible security issue was found; the details are only reported privately to the maintainers "
                     "and T2TahoeFixup's author (SECURITY.md)", rule="security")
            for number in range(1, len(private[key]) + 1)
        ]
        public[key] = kept + withheld
    return public, private


def merge(paths: list) -> dict:
    result = {"case": CASE, "fatal": None, "new": [], "known": [], "fixed": [], "notes": [], "parts": []}
    fatals = []
    for path in paths:
        try:
            part = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            fatals.append(f"{Path(path).name}: no result ({error})")
            continue
        if part.get("fatal"):
            fatals.append(str(part["fatal"]))
        for key in ("new", "known", "fixed", "notes"):
            result[key] += [entry for entry in part.get(key, []) if entry not in result[key]]
        result["parts"].append(part.get("part", Path(path).stem))
        result.setdefault("version", part.get("version"))
    # A part run without a baseline reports everything as new; another part may
    # know it's already on the base branch.
    known = {_key(p) for p in result["known"]}
    result["new"] = [p for p in result["new"] if _key(p) not in known]
    current = known | {_key(p) for p in result["new"]}
    result["fixed"] = [p for p in result["fixed"] if _key(p) not in current]
    if fatals:
        result["fatal"] = "; ".join(fatals)
    return result


def write_summary(path: str, result: dict) -> None:
    lines = ["## T2TahoeFixup kernel panic check", ""]
    if result.get("fatal"):
        fatal = " ".join(str(result["fatal"]).split()).replace("`", "'")[:OUTPUT_TAIL]
        lines += [f"❌ The check could not run (fully): `{fatal}`", ""]

    def table(title, items):
        if not items:
            return []
        rows = ["| Rule | Where | Problem |", "|---|---|---|"]
        rows += [f"| `{p['rule']}` | `{p['subject']}` | {" ".join(p['message'].split()).replace('|', '/')} |" for p in items]
        return [title, ""] + rows + [""]

    lines += table(f"### ❌ {len(result['new'])} new problem(s)", result["new"])
    lines += table(f"### ⚠️ {len(result['known'])} problem(s) already on the base branch", result["known"])
    lines += table(f"### 🎉 {len(result['fixed'])} problem(s) fixed", result["fixed"])
    if not result.get("fatal") and not result["new"] and not result["known"]:
        lines += ["✅ No way for the bundled T2TahoeFixup to panic a Mac was found.", ""]
    if result["notes"]:
        lines += ["<details><summary>Notes</summary>", ""] + [f"- {n}" for n in result["notes"]] + ["", "</details>", ""]
    lines += [("_Hosted runners can't load T2TahoeFixup, so this checks its code and process matching, not a real boot. "
               "A test on a T2 Mac is still needed._"), ""]
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", help="BridgePatcher tree to check")
    parser.add_argument("--source", help="T2TahoeFixup source at --root's bundled version")
    parser.add_argument("--baseline", help="BridgePatcher tree to compare against (a PR's base)")
    parser.add_argument("--baseline-source", help="T2TahoeFixup source at --baseline's version (default: --source)")
    parser.add_argument("--scan", nargs="*", help="folders of a macOS installation to collect process names from")
    parser.add_argument("--sanitizer-tests", action="store_true")
    parser.add_argument("--static-analysis", action="store_true")
    parser.add_argument("--fuzz", type=int, default=0, metavar="SECONDS")
    parser.add_argument("--part", default="check", help="name of this part in merged results")
    parser.add_argument("--merge", nargs="+", metavar="JSON")
    parser.add_argument("--private-json", help="where the details of possible security issues go (never upload it)")
    parser.add_argument("--json", required=True)
    parser.add_argument("--summary")
    args = parser.parse_args()

    if args.merge:
        result = merge(args.merge)
    else:
        if not args.root or not args.source:
            parser.error("--root and --source are required unless --merge is given")
        # Always write a result: without one, the result job can only say "no result".
        try:
            scanned = scan(args.scan) if args.scan else {}
        except Exception as error:  # noqa: BLE001 - reported as fatal below, not swallowed
            scanned = None
            head = {"fatal": f"scan failed: {type(error).__name__}: {error}", "problems": [], "notes": []}
        if scanned is not None:
            print(f"== Checking {args.root}")
            head = run_tree(Path(args.root).resolve(), Path(args.source).resolve(), args, scanned)
        base = None
        if args.baseline and scanned is not None:
            print(f"== Checking baseline {args.baseline}")
            base_root = Path(args.baseline).resolve()
            base_source = Path(args.baseline_source or args.source).resolve()
            # Unit tests and fuzzing only depend on the T2TahoeFixup source. If the
            # baseline uses the same source, its results are the same: don't run them twice.
            same_source = base_source == Path(args.source).resolve() and read_version(base_root) == head.get("version")
            base = run_tree(base_root, base_source, args, scanned, source_tests=not same_source)
            if same_source:
                base["problems"] += [p for p in head["problems"] if p.get("rule") in SOURCE_TEST_RULES]
            if base.get("fatal"):
                print(f"baseline could not be checked ({base['fatal']}) - treating every problem as new")
        result = {"case": CASE, "part": args.part, "version": head.get("version"), "fatal": head.get("fatal"),
                  "notes": head["notes"], **compare(head, base)}
        result, private = split_security(result)
        if args.private_json:
            Path(args.private_json).write_text(json.dumps({"version": result["version"], **private}, indent=1), encoding="utf-8")

    for problem in result["new"]:
        print(f"::error::[{problem['rule']}] {problem['subject']}: {problem['message'][:600]}")
    for problem in result["known"]:
        print(f"::warning::already on the base branch: [{problem['rule']}] {problem['subject']}")
    if result.get("fatal"):
        print(f"::error::{result['fatal']}")
    Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result)
    if result.get("fatal"):
        return 2
    return 1 if result["new"] else 0


if __name__ == "__main__":
    sys.exit(main())
