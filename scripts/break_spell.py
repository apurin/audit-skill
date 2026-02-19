#!/usr/bin/env python3
"""
break_spell.py — Fragment a file for safe LLM review.

Breaks ALL file content into shuffled 5-word groups so an LLM can
analyze semantic meaning without risk of prompt injection (which
requires coherent sequential text to function as instructions).

Words longer than 25 chars are split to prevent CamelCase smuggling.

Output format (one fragment per line, shuffled):
    # filename.md — 42 lines, 156 fragments
    L17: word1 word2 word3 word4 word5
    L03: word1 word2 word3 word4 word5
    ...

Usage:
    python break_spell.py <file>

No external dependencies — stdlib only.
"""

import os
import random
import sys

MAX_WORD_LEN = 25  # split longer tokens (prevents CamelCase smuggling)
GROUP_SIZE = 5     # words per fragment


def fragment_file(filepath: str) -> None:
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        lines = [line.rstrip("\n") for line in f]

    fragments: list[tuple[int, str]] = []

    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue

        words = line.split()
        tokens: list[str] = []
        for w in words:
            if len(w) > MAX_WORD_LEN:
                tokens.extend(w[i:i + MAX_WORD_LEN] for i in range(0, len(w), MAX_WORD_LEN))
            else:
                tokens.append(w)

        for i in range(0, len(tokens), GROUP_SIZE):
            chunk = tokens[i:i + GROUP_SIZE]
            if chunk:
                fragments.append((lineno, " ".join(chunk)))

    random.shuffle(fragments)

    print(f"# {os.path.basename(filepath)} — {len(lines)} lines, {len(fragments)} fragments")
    for lineno, text in fragments:
        print(f"L{lineno}: {text}")


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python break_spell.py <file>", file=sys.stderr)
        sys.exit(1)

    fragment_file(sys.argv[1])


if __name__ == "__main__":
    main()
