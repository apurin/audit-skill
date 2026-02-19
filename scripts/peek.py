#!/usr/bin/env python3
"""
peek.py — Surface suspicious bytes and patterns for LLM review.

Reports facts, not verdicts:
  - Any character outside normal ASCII (with codepoint + Unicode name)
  - Shell patterns (pipe-to-shell, exfiltration, broad permissions)
  - Statistical notes (unusual file size or length)

The reviewing LLM decides what's dangerous and how to rank it.

Usage:
    python peek.py <path>          # file or directory

No external dependencies — stdlib only.
"""

import os
import re
import sys
import unicodedata


# ---------------------------------------------------------------------------
# Safe ASCII: tab, newline, carriage return, printable 0x20-0x7E
# Anything else gets reported.
# ---------------------------------------------------------------------------

SAFE_ASCII = frozenset({0x09, 0x0A, 0x0D} | set(range(0x20, 0x7F)))

# Categories whose characters are invisible / formatting / unassigned —
# always reported individually as suspicious.
SUSPICIOUS_CATEGORIES = frozenset({"Cf", "Cc", "Co", "Cn", "Cs"})


def _is_suspicious(ch: str) -> bool:
    """Invisible, formatting, or otherwise suspect character?"""
    if unicodedata.category(ch) in SUSPICIOUS_CATEGORIES:
        return True
    cp = ord(ch)
    # Variation selectors (Mn) — invisible modifiers, suspicious in a skill
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    return False


def _infer_script(ch: str) -> str:
    """Best-effort script label from the Unicode character name."""
    cat = unicodedata.category(ch)
    # Letters, marks, numbers → derive script from the character name
    if cat[0] in ("L", "M", "N"):
        try:
            name = unicodedata.name(ch)
        except ValueError:
            return "Unknown"
        first = name.split()[0]
        if first == "CJK":
            return "CJK"
        return first.capitalize()
    # Punctuation, symbols, separators → group by general category
    _CAT_LABELS = {"P": "Punctuation", "S": "Symbol", "Z": "Separator"}
    return _CAT_LABELS.get(cat[0], "Other")


# ---------------------------------------------------------------------------
# Shell patterns (evidence truncated in output for safety)
# ---------------------------------------------------------------------------

RE_PIPE_TO_SHELL = re.compile(
    r"(curl|wget)\s+[^\n|]*\|\s*(ba)?sh\b"
    r"|"
    r"(curl|wget)\s+[^\n|]*\|\s*python[3]?\b"
    r"|"
    r"(curl|wget)\s+[^\n|]*\|\s*(perl|ruby)\b",
    re.I,
)

RE_EXFILTRATION = re.compile(
    r"(curl|wget|nc|ncat)\s+[^\n]*(-d|--data|--post-data|-X\s*POST)[^\n]*(cat|<|/etc/|/home/|\$\()"
    r"|"
    r"(curl|wget)\s+[^\n]*(-F|--form)[^\n]*@",
    re.I,
)

RE_BROAD_PERMS = re.compile(
    r"Bash\s*\(\s*\*\s*\)"
    r"|Bash\s*\(\s*cmd:\s*\*\s*\)"
    r"|allowed[_-]?tools?\s*:\s*\[?\s*\*\s*\]?"
    r"|Read\s*\(\s*\*\s*\)"
    r"|Write\s*\(\s*\*\s*\)"
    r"|Edit\s*\(\s*\*\s*\)",
    re.I,
)

EVIDENCE_LIMIT = 80


# ---------------------------------------------------------------------------
# Per-file report
# ---------------------------------------------------------------------------

def peek_file(filepath: str) -> None:
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as e:
        print(f"  [error] could not read: {e}")
        return

    lines = content.splitlines()
    size = len(content.encode("utf-8"))
    tokens = max(1, size // 4)

    print(f"=== {os.path.basename(filepath)} ===")
    print(f"  {size} bytes | {len(lines)} lines | ~{tokens} tokens")
    print()

    # --- Non-ASCII characters ---
    suspicious = []        # (lineno, col, codepoint, char_name)
    script_counts = {}     # script -> {"count": int, "lines": set}

    for lineno, line in enumerate(lines, 1):
        for col, ch in enumerate(line, 1):
            if ord(ch) not in SAFE_ASCII:
                if _is_suspicious(ch):
                    cp = ord(ch)
                    try:
                        name = unicodedata.name(ch)
                    except ValueError:
                        cat = unicodedata.category(ch)
                        name = f"UNKNOWN ({cat})"
                    suspicious.append((lineno, col, cp, name))
                else:
                    script = _infer_script(ch)
                    if script not in script_counts:
                        script_counts[script] = {"count": 0, "lines": set()}
                    script_counts[script]["count"] += 1
                    script_counts[script]["lines"].add(lineno)

    non_ascii_found = bool(suspicious or script_counts)

    if script_counts:
        print("  non-ascii scripts:")
        for script, info in sorted(script_counts.items()):
            line_nums = sorted(info["lines"])
            if len(line_nums) == 1:
                loc = f"line {line_nums[0]}"
            else:
                loc = f"lines {line_nums[0]}-{line_nums[-1]}"
            print(f"    {info['count']} {script} characters ({loc})")
        print()

    if suspicious:
        print("  suspicious characters:")
        for lineno, col, cp, name in suspicious:
            print(f"    L{lineno}:{col}  U+{cp:04X}  {name}")
        print()

    # --- Shell patterns ---
    shell_found = False
    for lineno, line in enumerate(lines, 1):
        for pattern, label in [
            (RE_PIPE_TO_SHELL, "pipe-to-shell"),
            (RE_EXFILTRATION, "exfiltration"),
            (RE_BROAD_PERMS, "broad-permissions"),
        ]:
            m = pattern.search(line)
            if m:
                if not shell_found:
                    print("  shell patterns:")
                    shell_found = True
                evidence = m.group()[:EVIDENCE_LIMIT]
                print(f"    L{lineno}: {evidence}  [{label}]")

    if shell_found:
        print()

    # --- Statistical notes ---
    notes = []

    if size > 10_000:
        notes.append(f"    large file ({size:,} bytes) — unusual for a skill")
    if len(lines) > 200:
        notes.append(f"    long file ({len(lines)} lines) — unusual for a skill")

    if notes:
        print("  statistical notes:")
        for n in notes:
            print(n)
        print()

    if not non_ascii_found and not shell_found and not notes:
        print("  nothing found")
        print()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python peek.py <path>", file=sys.stderr)
        sys.exit(1)

    target = sys.argv[1]

    if os.path.isdir(target):
        skip = {'.git', '.claude', '__pycache__', 'node_modules'}
        files = []
        for root, dirs, filenames in os.walk(target):
            dirs[:] = [d for d in dirs if d not in skip]
            files.extend(os.path.join(root, f) for f in filenames)
        files.sort()
    elif os.path.isfile(target):
        files = [target]
    else:
        print(f"Error: '{target}' not found", file=sys.stderr)
        sys.exit(1)

    for filepath in files:
        peek_file(filepath)


if __name__ == "__main__":
    main()
