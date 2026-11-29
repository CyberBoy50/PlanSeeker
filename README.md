# PlanSeeker

A security-audit version of [shadcn/improve](https://github.com/shadcn/improve)
(MIT, 12,231 stars) — an agent skill that audits any codebase and writes
implementation plans for cheaper models to execute.

PlanSeeker keeps the same **audit → plan** pipeline and the same hard rules,
but focuses the audit on **security** and ships the rule set built in:

- `audit` scans a codebase (Python / JS / TS / HTML / CSS) with 13 built-in
  security rules — hardcoded secrets, SQL injection, XSS, insecure
  deserialization, weak crypto, debug mode, `eval`/`exec`, path traversal,
  SSRF, shell injection, disabled TLS verification — each with OWASP
  category, CWE id, severity, file:line evidence and a fix.
- `plan` writes self-contained remediation plans as Markdown, with
  verification gates and STOP conditions, stamped with the git commit.
- `report` writes a client-ready security report (severity summary, OWASP/CWE
  mapping, evidence, remediation steps).
- `verify` re-scans and reports which earlier findings are fixed vs still
  present — closing the loop.

## What's new in this version

Compared with the original shadcn/improve (a general code-quality audit
skill), PlanSeeker is a **security-only** rework:

- A built-in, runnable security rule set (13 rules, OWASP Top 10 2021 +
  CWE mapped) instead of a general nine-category audit.
- Every finding carries OWASP category + CWE id + severity, not just
  impact/effort/confidence.
- Secret values are **never reproduced** in any output — redacted to
  `[REDACTED]`, type + location only.
- A `verify` command that re-scans and proves fixes, closing the loop the
  original leaves open.
- A client-ready `report` command (Markdown or JSON).
- A standalone Python CLI (stdlib only, no install step) instead of an
  agent-skill prompt pack.

## Install / run

Python 3.11+, standard library only — nothing to install.

```bash
python3 planseeker.py --help
```

Or make it executable:

```bash
chmod +x planseeker.py
./planseeker.py --help
```

## Commands

```bash
# Audit a codebase (text output by default)
python3 planseeker.py audit ./my-app

# Only credential rules, JSON output to a file
python3 planseeker.py audit ./my-app --focus secrets --format json --out audit.json

# Markdown audit report
python3 planseeker.py audit ./my-app --format md --out audit.md

# Write a remediation plan for one finding, or for all of them
python3 planseeker.py plan PS-001
python3 planseeker.py plan all --out plans/

# Client-ready security report (Markdown or JSON)
python3 planseeker.py report --format md --out security-report.md
python3 planseeker.py report --format json --out security-report.json

# Re-scan and check which findings are fixed
python3 planseeker.py verify ./my-app
```

`audit` saves a baseline to `.planseeker/last-audit.json` in the current
directory; `plan`, `report` and `verify` read it (override with
`--baseline FILE`).

### The rules

| ID | Issue | OWASP | CWE | Severity |
|----|-------|-------|-----|----------|
| PS-001 | Hardcoded secret (API key / password / token) | A07:2021 | CWE-798 | High |
| PS-002 | Hardcoded AWS access key | A07:2021 | CWE-798 | High |
| PS-003 | SQL injection via string-built query | A03:2021 | CWE-89 | High |
| PS-004 | XSS via innerHTML / document.write | A03:2021 | CWE-79 | High |
| PS-005 | Insecure deserialization (pickle.loads) | A08:2021 | CWE-502 | High |
| PS-006 | Unsafe YAML loading (yaml.load without SafeLoader) | A08:2021 | CWE-502 | High |
| PS-007 | Weak crypto (MD5, SHA-1, DES) | A02:2021 | CWE-327 | Medium |
| PS-008 | Debug mode enabled | A05:2021 | CWE-489 | Medium |
| PS-009 | Dynamic code execution (eval / exec) | A03:2021 | CWE-95 | High |
| PS-010 | Path traversal via user-controlled file path | A01:2021 | CWE-22 | High |
| PS-011 | SSRF — user-supplied URL fetched | A10:2021 | CWE-918 | High |
| PS-012 | Shell command injection (subprocess shell=True) | A03:2021 | CWE-78 | High |
| PS-013 | TLS verification disabled (verify=False) | A02:2021 | CWE-295 | Medium |

### What a plan contains

Each plan file (`plans/PS-001-....md`) is self-contained:

- Context and the rule's fix guidance
- Evidence — exact file paths, line numbers and (redacted) code excerpts
- Numbered remediation steps
- **Verification gates** — commands plus the expected output for each
- **STOP conditions** — when to stop and escalate instead of guessing
- Out-of-scope list
- Git commit stamp of the audited codebase

## Hard rules

Mirroring the original:

- **Never modifies the scanned source.** PlanSeeker only writes plan files
  (`plans/`), report files and its own baseline (`.planseeker/`).
- **Never runs tree-mutating commands** (no `rm`, no `git checkout`, ...).
- **Never reproduces secret values.** A matched credential is shown as type
  + location only; the value is replaced with `[REDACTED]` in every output
  format, including JSON.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

45 tests, all passing. They cover: every rule firing on a vulnerable sample
and not firing on clean equivalents, severity/OWASP/CWE mapping, plan file
contents (gates + STOP conditions + commit stamp), report generation (MD and
JSON), verify behaviour (fixed vs still present), and secret redaction.

## Credit

- Original concept and pipeline: **shadcn/improve** —
  https://github.com/shadcn/improve — MIT licensed.
- This tool is licensed MIT as well (see `LICENSE`); the original's
  copyright/credit is noted here in the README.

## Disclaimer

AUTHORIZED USE ONLY — only audit codebases you own or have written permission
to audit. The operator alone is responsible.

## Remaining limits

- **Pattern-based rules can false-positive** (and can miss obfuscated or
  indirect flows). Confirm every finding before remediating; the tool does
  no data-flow or taint analysis.
- **No live CVE lookup** — findings are mapped to OWASP/CWE, not checked
  against a vulnerability database, and dependencies are not scanned.
- **No LLM semantic review** — the audit is regex-based; it cannot judge
  business logic, authorisation intent, or whether a flagged pattern is
  actually reachable.
- **No dynamic testing** — the code is never executed, so runtime-only
  issues (misconfigurations, auth bypasses in live behaviour) are out of
  scope.
- **Secrets are detected by pattern only** — unusual or encoded credentials
  may be missed, and a rotated credential must still be purged from
  version-control history by the operator.
- **Verify matches on (rule, file)** — if a fix moves code to a different
  file, verify may report it as fixed + new rather than moved.
