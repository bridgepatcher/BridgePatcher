"""
kext_patch_diff.py: compare the closed-source kexts a pull request ships with the ones on
the base branch, and find binary patches that weaken a security check. Used by check_kexts.py.

Apple's kexts have no source to review: a pull request that patches one is a changed zip.
This disassembles both versions (binutils' objdump, never loading or running them), works
out which functions changed and looks for what vulnerable patches have in common:

  check        a compare, test or conditional jump was removed or changed
  clear        code that sets a stored field to zero was added (replay counter, "valid" flag)
  call         a call was removed (validation, lock, stack protector, free, ...)
  return       a constant return value was added
  risky call   a call to an unbounded copy or a physical/user memory function was added

The same signal matters more in some places than in others, so a signal in a function that
handles keys, authentication, signatures, user-client calls or untrusted input (SENSITIVE),
or anywhere in a kext that exists for security (SECURITY_KEXTS), is an error. Everywhere
else it's a warning. An error isn't proof of a vulnerability: it means somebody has to read
that function before it ships. The heuristics can also miss one, so a clean result isn't
proof that a patch is safe.
"""

import difflib
import re
import subprocess
import tempfile
from pathlib import Path

OBJDUMP = "/usr/bin/objdump"
OBJDUMP_TIMEOUT = 300
MAX_SINGLE = 48                  # more changed functions: disassemble the section in one go
MAX_FINDINGS = 40                # per kext and severity, the rest is summed up in one finding
MAX_INSTRUCTIONS = 8_000         # longer changes aren't aligned, only reported as changed

# (what it is, pattern) - matched against the demangled function name
SENSITIVE = (
    ("Wi-Fi keys and handshake", r"eapol|supplicant|rsn|wpa|[pg]mk|[pg]tk|replay|4way|[1-4]of4|[12]of2|cipher|ccmp|tkip|wep|install_?key|set_?key|key_?(set|install|update|alloc)|decap|decrypt|michael|\bmic\b|validate.*mic"),
    ("authentication and permissions", r"auth(?!or(?!i))|entitle|privileg|credential|passcode|password|unlock|permission|sandbox|access_?(check|control|allowed)|is_?allowed|cred(?![a-z])"),
    ("signatures and cryptography", r"sign(ed|ature|ing)|verif|validat|certificate|trust|hmac|sha(1|2|256|384|512)|aes|crypt|nonce|random|digest|secure"),
    ("interface for apps", r"user_?client|external_?method|gettargetandmethod|client_?memory|ioctl|sysctl|copy_?(in|out)|apple80211_?(ioctl|request)"),
    ("untrusted input", r"parse|bounds|overflow|sanit|recv_?mgmt|input|rx_?(frame|mgmt|action)|beacon|action_?frame|deserializ|unserializ"),
)
_SENSITIVE = tuple((label, re.compile(pattern, re.IGNORECASE)) for label, pattern in SENSITIVE)
SECURITY_KEXTS = re.compile(r"^com\.apple\.(driver\.(AppleKeyStore|AppleSSE|AppleCredentialManager)|kec\.)")
RISKY_CALLS = {"_strcpy", "_strcat", "_sprintf", "_vsprintf", "_ml_phys_write", "_ml_phys_read",
               "_pmap_protect", "_vm_protect", "_mach_vm_protect", "_copyout", "_copyin"}
# Logging can go without changing what the code decides
LOG_CALLS = re.compile(r"(^|_|:|io|os|cc|k)log(?!i[nc]|out)|^v?k?printf|hex_?dump|ktrace|kernel_debug", re.IGNORECASE)
# Unwind tables only describe the code, the kernel doesn't use them
UNWIND = {"__eh_frame", "__compact_unwind", "__unwind_info"}

BRANCH = re.compile(r"^(j(?!mp)[a-z]+|loop[a-z]*)\b")
CHECK = re.compile(r"^(cmp(?!s[bwlq] )|test|bt[lqw]? |j(?!mp)[a-z]+|cmov|set[a-z]+ )")
CLEAR = re.compile(r"^(mov[bwlq]|and[bwlq])\s+\$0x0,(?!.*%r[bs]p).*\(")
CONST_RETURN = re.compile(r"^(xor\s+%eax,%eax|mov\s+\$0x[0-9a-f]+,%eax)$")
DIRECT = re.compile(r"^(call|jmp|j[a-z]+|loop[a-z]*)(?:q)?\s+0x([0-9a-f]+)$")
LINE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")


class ToolError(Exception):
    """objdump is missing or failed - the comparison can't be trusted."""


def demangle(symbol: str) -> str:
    """Readable name of an Itanium-mangled symbol: class and method, without the parameters."""
    match = re.match(r"^_?_?_Z(?:TV|TI|TS|Th?n?\d+_)?(?:L|N?K?)", symbol)
    if not match:
        return symbol.lstrip("_") or symbol
    parts, at = [], match.end()
    while (number := re.match(r"\d+", symbol[at:])):
        start = at + number.end()
        at = start + int(number.group())
        parts.append(symbol[start:at])
    if symbol[at:at + 2] in ("C1", "C2", "D0", "D1", "D2") and parts:
        parts.append(("~" if symbol[at] == "D" else "") + parts[-1])
    return "::".join(parts) or symbol


def sensitivity(name: str, bundle_id: str) -> str | None:
    for label, pattern in _SENSITIVE:
        if pattern.search(name):
            return label
    if SECURITY_KEXTS.match(bundle_id):
        return "security kext"
    return None


# ----------------------------------------------------------------------------
# Disassembly
# ----------------------------------------------------------------------------

def _objdump(path: str, base: int, start: int, stop: int) -> list:
    """[(address, instruction)] of a raw x86_64 code file mapped at base."""
    try:
        run = subprocess.run([OBJDUMP, "-D", "-w", "--no-show-raw-insn", "-b", "binary", "-m", "i386:x86-64",
                              f"--adjust-vma={base:#x}", f"--start-address={start:#x}", f"--stop-address={stop:#x}", path],
                             capture_output=True, text=True, errors="replace", timeout=OBJDUMP_TIMEOUT, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise ToolError(f"{OBJDUMP} failed: {error}") from error
    out = []
    for line in run.stdout.splitlines():
        match = LINE.match(line)
        if match:
            text = re.sub(r"\s+", " ", match.group(2).split("#")[0].strip())
            out.append((int(match.group(1), 16), text))
    return out


def _functions(piece) -> dict:
    """{start: (end, name, section)} for the code of a Slice. Code no symbol covers is a
    function of its own, named after its address."""
    out = {}
    for section in (s for s in piece.sections if s.code and s.size):
        starts = sorted(a for a in piece.functions if section.addr <= a < section.addr + section.size)
        if not starts or starts[0] != section.addr:
            starts.insert(0, section.addr)
        for start, end in zip(starts, starts[1:] + [section.addr + section.size], strict=True):
            out[start] = (end, piece.functions.get(start, ""), section)
    return out


class Code:
    """Disassembly of the functions of one binary, on demand."""

    def __init__(self, piece, functions: dict, wanted: list, relocated: bool) -> None:
        self.piece, self.functions, self.relocated = piece, functions, relocated
        self.instructions = {}
        with tempfile.TemporaryDirectory(prefix="kext-patch-") as folder:
            for number, section in enumerate({id(functions[a][2]): functions[a][2] for a in wanted}.values()):
                path = Path(folder) / f"{number}.bin"
                path.write_bytes(piece.data[section.offset:section.offset + section.size])
                inside = sorted(a for a in wanted if functions[a][2] is section)
                if len(inside) <= MAX_SINGLE:
                    for start in inside:
                        self.instructions[start] = _objdump(str(path), section.addr, start, functions[start][0])
                    continue
                self.instructions.update((a, []) for a in inside)
                everything = _objdump(str(path), section.addr, section.addr, section.addr + section.size)
                bounds, at = inside + [section.addr + section.size], 0
                for address, text in everything:
                    while at + 1 < len(bounds) and address >= bounds[at + 1]:
                        at += 1
                    if at < len(inside) and bounds[at] <= address < functions[bounds[at]][0]:
                        self.instructions[bounds[at]].append((address, text))

    def listing(self, start: int) -> list:
        """Instructions of a function as comparable text: call targets by name, and for a
        rebuilt binary without the addresses that move with every build."""
        out = []
        end = self.functions[start][0]
        code = self.instructions[start]
        for index, (address, text) in enumerate(code):
            match = DIRECT.match(text)
            if match:
                target = int(match.group(2), 16)
                following = code[index + 1][0] if index + 1 < len(code) else end
                # External calls hold a placeholder until the kernel links the kext
                symbol = next((self.piece.relocations[a] for a in range(address + 1, following) if a in self.piece.relocations), None)
                if symbol is None and not start <= target < end:
                    symbol = self.piece.functions.get(target)
                if symbol is not None:
                    text = f"{match.group(1)} {symbol}"
                elif self.relocated:
                    text = f"{match.group(1)} (inside)"
            elif self.relocated:
                text = re.sub(r"-?0x[0-9a-f]+\(%rip\)", "(%rip)", text)
            out.append(text)
        while out and re.match(r"^(nop|data16|cs nop|xchg %ax,%ax|int3)", out[-1]):
            out.pop()      # padding
        return out


# ----------------------------------------------------------------------------
# What a change does
# ----------------------------------------------------------------------------

def _count(items: list) -> dict:
    out = {}
    for item in items:
        out[item] = out.get(item, 0) + 1
    return out


def _gone(old: list, new: list) -> list:
    """Items of old that new has fewer of, in order."""
    left, out = _count(new), []
    for item in old:
        if left.get(item, 0):
            left[item] -= 1
        else:
            out.append(item)
    return out


def _examples(items: list) -> str:
    items = list(dict.fromkeys(items))
    return ", ".join(items[:3]) + (f" (+{len(items) - 3})" if len(items) > 3 else "")


def signals(old: list, new: list) -> list:
    """What a change to a function does that vulnerable patches have in common."""
    head = next((i for i, (a, b) in enumerate(zip(old, new, strict=False)) if a != b), min(len(old), len(new)))
    tail = next((i for i, (a, b) in enumerate(zip(old[:head - 1:-1] if head else old[::-1], new[:head - 1:-1] if head else new[::-1], strict=False)) if a != b),
                min(len(old), len(new)) - head)
    left, right = old[head:len(old) - tail], new[head:len(new) - tail]
    if max(len(left), len(right)) > MAX_INSTRUCTIONS:
        return ["changed too much to compare"]
    removed, added = [], []
    for tag, a, b, c, d in difflib.SequenceMatcher(None, left, right, autojunk=False).get_opcodes():
        if tag != "equal":
            removed += left[a:b]
            added += right[c:d]
    out = []
    checks = [i for i in _gone(removed, added) if CHECK.match(i)]
    if checks:
        fewer = sum(1 for i in old if BRANCH.match(i)) - sum(1 for i in new if BRANCH.match(i))
        text = "removes or changes checks: " + _examples(checks)
        now = [i for i in _gone(added, removed) if CHECK.match(i)]
        if now:
            text += " → " + _examples(now)
        out.append(text + (f"; {fewer} conditional jump(s) fewer" if fewer > 0 else ""))
    cleared = [i for i in _gone(added, removed) if CLEAR.match(i)]
    if cleared:
        out.append("sets stored data to zero: " + _examples(cleared))

    def calls(code: list) -> list:
        return [i.split(" ", 1)[1] for i in code if i.startswith("call")]

    # Over the whole function: a call that only moved isn't gone
    lost = [demangle(c) for c in _gone(calls(old), calls(new)) if not LOG_CALLS.search(demangle(c))]
    if lost:
        out.append("no longer calls " + _examples(lost))
    risky = [demangle(c) for c in _gone(calls(new), calls(old)) if c in RISKY_CALLS]
    if risky:
        out.append("now calls " + _examples(risky))
    returns = [i for i in _gone(added, removed) if CONST_RETURN.match(i)]
    if returns and (added and any(i.startswith("ret") for i in added) or len(new) < len(old) // 2):
        out.append("returns a fixed value: " + _examples(returns))
    return out


def _change(name: str, bundle_id: str, old: list, new: list) -> dict | None:
    found = signals(old, new)
    if not found:
        return None
    area = sensitivity(name, bundle_id)
    return {"severity": "error" if area else "warning", "function": name,
            "detail": f"{name}{f' ({area})' if area else ''}: " + "; ".join(found)}


def _patched_in_place(old, new, bundle_id: str) -> list:
    """Same sections at the same addresses: only the changed bytes matter."""
    out, changed = [], {}
    functions = _functions(old)
    starts = sorted(functions)
    for before, after in zip(old.sections, new.sections, strict=True):
        if before.zerofill or before.name in UNWIND:
            continue
        a = old.data[before.offset:before.offset + before.size]
        b = new.data[after.offset:after.offset + after.size]
        if a == b:
            continue
        if before.code:
            for start in starts:
                end, name, section = functions[start]
                if section is before:
                    low, high = start - before.addr, end - before.addr
                    if a[low:high] != b[low:high]:
                        changed[start] = name
            continue
        symbols = sorted((s, n) for s, n in old.symbols.items() if before.addr <= s < before.addr + before.size)
        hit, index = [], 0
        changes = [i for i in range(len(a)) if a[i] != b[i]]
        for offset in (i for n, i in enumerate(changes) if not n or changes[n - 1] != i - 1):
            while index < len(symbols) and symbols[index][0] <= before.addr + offset:
                index += 1
            hit.append(demangle(symbols[index - 1][1]) if index else f"{before.addr + offset:#x}")
        out.append({"severity": "warning", "function": f"{before.segment},{before.name}",
                    "detail": f"changes {len(changes)} byte(s) of data in {before.segment},{before.name}, at {_examples(hit)}"})
    if changed:
        # Old function boundaries for both: a patch can't move them, only the symbol table could
        old_code = Code(old, functions, list(changed), relocated=False)
        sections = {id(s): t for s, t in zip(old.sections, new.sections, strict=True)}
        new_functions = {a: (functions[a][0], functions[a][1], sections[id(functions[a][2])]) for a in functions}
        new_code = Code(new, new_functions, list(changed), relocated=False)
        quiet = []
        for start, name in sorted(changed.items()):
            label = f"{demangle(name)} at {start:#x}" if name else f"unnamed code at {start:#x}"
            change = _change(label, bundle_id, old_code.listing(start), new_code.listing(start))
            if change:
                out.append(change)
            else:
                quiet.append(label)
        for label in quiet:
            area = sensitivity(label, bundle_id)
            out.append({"severity": "warning", "function": label,
                        "detail": f"{label}{f' ({area})' if area else ''}: changed, no known risky pattern"})
    return out


def _rebuilt(old, new, bundle_id: str) -> list:
    """Different layout: a new build, or code was added. Functions are matched by name."""
    def by_name(functions: dict) -> dict:
        out = {}
        for start in sorted(functions):
            if functions[start][1]:
                out.setdefault(functions[start][1], start)
        return out

    old_functions, new_functions = _functions(old), _functions(new)
    before, after = by_name(old_functions), by_name(new_functions)
    common = [n for n in before if n in after]
    if len(common) < max(1, len(old_functions) // 2):
        return [{"severity": "error", "function": "(all)",
                 "detail": f"a different build that can't be compared: only {len(common)} of {len(old_functions)} functions have a matching name"}]
    old_code = Code(old, old_functions, [before[n] for n in common], relocated=True)
    new_code = Code(new, new_functions, [after[n] for n in common], relocated=True)
    out, different = [], 0
    for name in common:
        a, b = old_code.listing(before[name]), new_code.listing(after[name])
        if a != b:
            different += 1
            change = _change(demangle(name), bundle_id, a, b)
            if change:
                out.append(change)
    lost, gained = [demangle(n) for n in before if n not in after], [demangle(n) for n in after if n not in before]
    text = f"a different build: {different} of {len(common)} functions differ, data can't be compared"
    if lost:
        text += f"; removes {len(lost)} function(s): {_examples(lost)}"
    if gained:
        text += f"; adds {len(gained)} function(s): {_examples(gained)}"
    out.append({"severity": "warning", "function": "(build)", "detail": text})
    return out


def compare(old, new, bundle_id: str) -> list:
    """Compare two x86_64 Slices. Returns [{severity, function, detail}]; raises ToolError."""
    out = []
    # Haswell and newer Macs load the x86_64h code instead, if there is any
    if new.haswell is not None:
        if old.haswell is None:
            out.append({"severity": "error", "function": "(x86_64h)", "detail": "adds x86_64h code, which newer Macs load instead and which can't be compared"})
        elif new.haswell.data != old.haswell.data:
            out += [dict(f, function=f"x86_64h {f['function']}", detail=f"x86_64h: {f['detail']}") for f in compare(old.haswell, new.haswell, bundle_id)]
    layout = [(s.segment, s.name, s.addr, s.size, s.code, s.zerofill) for s in old.sections]
    if layout == [(s.segment, s.name, s.addr, s.size, s.code, s.zerofill) for s in new.sections]:
        out += _patched_in_place(old, new, bundle_id)
    else:
        out += _rebuilt(old, new, bundle_id)
    risky = sorted(demangle(s) for s in (new.undefined - old.undefined) & RISKY_CALLS)
    if risky:
        out.append({"severity": "error", "function": "(imports)", "detail": "newly imports " + ", ".join(risky)})
    kept = []
    for severity in ("error", "warning"):
        group = [f for f in out if f["severity"] == severity]
        kept += group[:MAX_FINDINGS]
        if len(group) > MAX_FINDINGS:
            rest = [f["function"] for f in group[MAX_FINDINGS:]]
            kept.append({"severity": severity, "function": "(more)", "detail": f"{len(rest)} more changed function(s): {_examples(rest)}"})
    return kept
