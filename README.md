# audit-skill

A Claude Code skill that audits other skills for security risks — invisible Unicode attacks, dangerous shell patterns, prompt injection, and more.

## Install

```bash
npx skills add https://github.com/apurin/audit-skill --skill audit-skill
```

## Requirements

- Python 3

## How it is different

Most security-scanning skills rely on regex searches for a handful of known phrases ("ignore all instructions") and a short list of suspicious Unicode codepoints. That works for yesterday's attacks but is trivially bypassed — rephrase the sentence, split it across lines, write it in another language, or use a pattern the regex doesn't know about.

This skill takes a fundamentally different approach: it uses the LLM's full reasoning ability to understand *meaning*, not just match strings — so it catches prompt injection in any language, creative rephrasing, social-engineering gambits, and novel attack patterns that no regex library can anticipate.

The hard part is doing this safely. Feeding hostile content straight into an LLM context is itself a prompt-injection vector. `break_spell.py` solves this by fragmenting every file into shuffled 5-word groups before the LLM ever sees them. The meaning of individual fragments is still recoverable by the model, but coherent injection payloads are destroyed — you can't hijack a context with a shuffled sentence. Meanwhile `peek.py` handles the byte-level work (invisible Unicode, shell patterns, statistical anomalies) that an LLM genuinely cannot do, giving the model facts to reason about rather than raw hostile bytes.

The result: LLM-grade semantic analysis with zero prompt-injection surface.

## How it works

The skill uses two Python scripts for safe analysis without directly reading potentially hostile files:

- **peek.py** — Static analysis that surfaces invisible/suspicious Unicode characters, shell exploitation patterns (pipe-to-shell, data exfiltration, broad permissions), and statistical anomalies.
- **break_spell.py** — Fragments file content into shuffled 5-word groups so the LLM can review semantics without risk of prompt injection.

The LLM combines both outputs to produce a verdict (PASS / WARN / FAIL) with detailed findings and recommendations.

## Usage

Once installed, ask Claude Code to audit a skill:

```
Audit the skill at ~/skills/some-skill
```
