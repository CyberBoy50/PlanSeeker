#!/usr/bin/env python3
"""PlanSeeker — a security-audit version of shadcn/improve.

Audits a codebase for security issues and writes self-contained remediation
plans that a cheaper model (or a human) can execute, then verifies the fixes.

Inspired by shadcn/improve (https://github.com/shadcn/improve, MIT):
an agent skill that audits any codebase and writes implementation plans.
PlanSeeker keeps the same audit -> plan pipeline and the same hard rules,
but focuses the audit on security and ships the rule set built in.

Hard rules (mirroring the original):
  * PlanSeeker NEVER modifies the scanned source. It only writes plan
    files (plans/) and report files, plus its own baseline state.
  * It NEVER runs tree-mutating commands (no rm, no git checkout, ...).
  * It NEVER reproduces a matched secret value in any output — secrets
    are shown as type + location only, value replaced with [REDACTED].

Usage:
  planseeker audit <path> [--focus security|secrets|all]
                          [--format text|json|md] [--out report.md]
  planseeker plan <finding-id|all> [--out plans/] [--baseline FILE]
  planseeker report [--format md|json] [--out FILE] [--baseline FILE]
  planseeker verify <path> [--baseline FILE]

Python 3.11+, standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"
TOOL_NAME = "PlanSeeker"

# File extensions that get scanned.
SCAN_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".css"}

# Directories never scanned (and never written into, other than plans/).
SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    ".planseeker", "plans", ".tox", ".mypy_cache", "dist", "build",
}

# ---------------------------------------------------------------------------
# Rule set
# ---------------------------------------------------------------------------
# Each rule: id, title, OWASP category, CWE id, severity, message, fix,
# regex patterns, optional file extensions, optional skip substrings
# (a line containing one is not flagged), and whether it matches secrets.
# ---------------------------------------------------------------------------

RULES = [
    {
        "id": "PS-001",
        "title": "Hardcoded secret (API key / password / token)",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "cwe": "CWE-798",
        "severity": "High",
        "message": "A credential appears to be hardcoded in source code.",
        "fix": "Move the credential to an environment variable or a secret "
               "manager (e.g. os.environ / os.getenv), rotate the exposed "
               "value, and remove it from version-control history.",
        "patterns": [
            r"""(?i)(api[_-]?key|apikey|secret[_-]?key|password|passwd|"""
            r"""auth[_-]?token|access[_-]?token|client[_-]?secret)"""
            r"""\s*[:=]\s*["'][^"']{4,}["']""",
        ],
        "skip_if": ["os.environ", "getenv", "getpass", "input("],
        "secret": True,
    },
    {
        "id": "PS-002",
        "title": "Hardcoded AWS access key",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "cwe": "CWE-798",
        "severity": "High",
        "message": "An AWS access key ID appears to be hardcoded in source code.",
        "fix": "Remove the key, use IAM roles / environment credentials "
               "instead, and deactivate the exposed key in the AWS console.",
        "patterns": [r"AKIA[0-9A-Z]{16}"],
        "secret": True,
    },
    {
        "id": "PS-003",
        "title": "SQL injection via string-built query",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-89",
        "severity": "High",
        "message": "A SQL query is built from user-controlled data instead of "
                   "a parameterised query.",
        "fix": "Use parameterised queries / prepared statements (e.g. "
               "cursor.execute('SELECT ... WHERE id = %s', (user_id,))) and "
               "never interpolate user input into SQL text.",
        "patterns": [
            r"""\.execute\s*\(\s*f["']""",
            r"""\.execute\s*\([^)]*\+""",
            r"""\.execute\s*\([^)]*%\s""",
            r"""(?i)(query|sql)\s*=\s*f["'].*\b(SELECT|INSERT|UPDATE|DELETE)\b""",
            r"""\.query\s*\(\s*f["']""",
            r"""\.query\s*\([^)]*`[^`]*\$\{""",
        ],
    },
    {
        "id": "PS-004",
        "title": "Cross-site scripting (XSS) via innerHTML / document.write",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-79",
        "severity": "High",
        "message": "Untrusted data may be injected into the DOM via innerHTML "
                   "or document.write.",
        "fix": "Use textContent / createElement, or a sanitiser such as "
               "DOMPurify, and never assign untrusted data to innerHTML.",
        "patterns": [
            r"""\.innerHTML\s*=""",
            r"""document\.write\s*\(""",
        ],
        "exts": [".js", ".ts", ".jsx", ".tsx", ".html"],
    },
    {
        "id": "PS-005",
        "title": "Insecure deserialization (pickle.loads)",
        "owasp": "A08:2021 - Software and Data Integrity Failures",
        "cwe": "CWE-502",
        "severity": "High",
        "message": "pickle.loads() on untrusted data can execute arbitrary code.",
        "fix": "Do not unpickle untrusted data. Use a safe format such as "
               "JSON, or sign/verify the payload (e.g. HMAC) before loading.",
        "patterns": [r"""pickle\.loads\s*\("""],
        "exts": [".py"],
    },
    {
        "id": "PS-006",
        "title": "Unsafe YAML loading (yaml.load without SafeLoader)",
        "owasp": "A08:2021 - Software and Data Integrity Failures",
        "cwe": "CWE-502",
        "severity": "High",
        "message": "yaml.load() without an explicit SafeLoader can construct "
                   "arbitrary Python objects.",
        "fix": "Use yaml.safe_load() (or yaml.load(..., Loader=yaml.SafeLoader)).",
        "patterns": [r"""yaml\.load\s*\("""],
        "skip_if": ["SafeLoader", "safe_load"],
        "exts": [".py"],
    },
    {
        "id": "PS-007",
        "title": "Weak cryptographic hash / cipher (MD5, SHA-1, DES)",
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-327",
        "severity": "Medium",
        "message": "MD5, SHA-1 and DES are broken or deprecated for security use.",
        "fix": "Use SHA-256 or better (hashlib.sha256), bcrypt/argon2 for "
               "passwords, and AES (e.g. AES-GCM) instead of DES.",
        "patterns": [
            r"""hashlib\.(md5|sha1)\s*\(""",
            r"""\bmd5\s*\(""",
            r"""\bsha1\s*\(""",
            r"""DES\.new\s*\(""",
            r"""(?i)from\s+Crypto\.Cipher\s+import\s+.*\bDES\b""",
        ],
        "exts": [".py"],
    },
    {
        "id": "PS-008",
        "title": "Debug mode enabled",
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-489",
        "severity": "Medium",
        "message": "Debug mode is enabled; it can leak stack traces, source "
                   "and an interactive debugger in production.",
        "fix": "Set DEBUG=False / debug=False in production and gate it "
               "behind an environment flag that defaults to off.",
        "patterns": [
            r"""(?i)\bDEBUG\s*=\s*True\b""",
            r"""debug\s*=\s*True""",
        ],
    },
    {
        "id": "PS-009",
        "title": "Dynamic code execution (eval / exec)",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-95",
        "severity": "High",
        "message": "eval()/exec() executes arbitrary code from a string.",
        "fix": "Remove eval()/exec(). Parse the data with a safe parser "
               "(ast.literal_eval, json.loads) or restructure the logic so "
               "no dynamic execution is needed.",
        "patterns": [
            r"""\beval\s*\(""",
            r"""\bexec\s*\(""",
        ],
    },
    {
        "id": "PS-010",
        "title": "Path traversal via user-controlled file path",
        "owasp": "A01:2021 - Broken Access Control",
        "cwe": "CWE-22",
        "severity": "High",
        "message": "A file path built from user-controlled data can escape "
                   "the intended directory (../).",
        "fix": "Resolve the path and verify it stays inside the intended "
               "base directory (Path.resolve() + is_relative_to()), or "
               "whitelist allowed file names.",
        "patterns": [
            r"""open\s*\([^)]*\+""",
            r"""(?i)os\.path\.join\s*\([^)]*(request|args|form|params|user)""",
            r"""(?i)send_file\s*\([^)]*(request|args|form|params|\+)""",
        ],
    },
    {
        "id": "PS-011",
        "title": "Server-side request forgery (SSRF) — user-supplied URL fetched",
        "owasp": "A10:2021 - Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "severity": "High",
        "message": "A URL that may be user-controlled is fetched server-side "
                   "without validation.",
        "fix": "Validate the URL against an allowlist of hosts/schemes, "
               "block private/reserved IP ranges (including after DNS "
               "resolution), and set a short timeout.",
        "patterns": [
            r"""requests\.(get|post|put|delete)\s*\([^)]*(request|user_input|\+|f["'])""",
            r"""urllib\.request\.urlopen\s*\([^)]*(request|\+|f["'])""",
            r"""\bfetch\s*\(\s*[a-zA-Z_]*url""",
        ],
    },
    {
        "id": "PS-012",
        "title": "Shell command injection (subprocess shell=True)",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-78",
        "severity": "High",
        "message": "subprocess with shell=True can execute injected shell "
                   "commands from user-controlled input.",
        "fix": "Pass the command as a list with shell=False, or use "
               "shlex.quote() on any interpolated value.",
        "patterns": [r"""shell\s*=\s*True"""],
    },
    {
        "id": "PS-013",
        "title": "TLS certificate verification disabled (verify=False)",
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-295",
        "severity": "Medium",
        "message": "Disabling TLS verification exposes requests to "
                   "man-in-the-middle attacks.",
        "fix": "Remove verify=False (default verification on). For a "
               "self-signed test service, pass the CA bundle path instead.",
        "patterns": [r"""verify\s*=\s*False"""],
    },
]

RULE_BY_ID = {r["id"]: r for r in RULES}
SECRET_RULE_IDS = {r["id"] for r in RULES if r.get("secret")}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

DEFAULT_BASELINE = Path(".planseeker") / "last-audit.json"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_commit(path: Path) -> str:
    """Return the HEAD commit of the repo containing path, or 'n/a'."""
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
    except Exception:
        return "n/a"
    commit = result.stdout.strip()
    return commit if result.returncode == 0 and commit else "n/a"


def redact_secret_value(line: str) -> str:
    """Replace quoted credential values on a line with [REDACTED].

    Only the value is hidden; the key name and location stay visible so
    the finding is still actionable.
    """
    # key = "value" / key: 'value' style assignments
    redacted = re.sub(
        r"""(?i)(api[_-]?key|apikey|secret[_-]?key|password|passwd|"""
        r"""auth[_-]?token|access[_-]?token|client[_-]?secret)\s*[:=]\s*"""
        r"""(["'])[^"']*(["'])""",
        lambda m: f"{m.group(0)[:m.group(0).find(m.group(2))]}{m.group(2)}"
                  f"[REDACTED]{m.group(3)}",
        line,
    )
    # Bare AWS-style keys: AKIA + 16 chars
    redacted = re.sub(r"AKIA[0-9A-Z]{16}", "AKIA[REDACTED]", redacted)
    return redacted


def _rule_applies(rule: dict, ext: str) -> bool:
    exts = rule.get("exts")
    return exts is None or ext in exts


def _line_skipped(rule: dict, line: str) -> bool:
    return any(token in line for token in rule.get("skip_if", []))


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def scan_path(target: Path, focus: str = "all") -> list[dict]:
    """Scan a file or directory. Returns a list of finding dicts."""
    if focus == "secrets":
        rules = [r for r in RULES if r["id"] in SECRET_RULE_IDS]
    else:  # "security" and "all" both run the full security rule set
        rules = list(RULES)

    files: list[Path] = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        for root, dirs, names in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                p = Path(root) / name
                if p.suffix.lower() in SCAN_EXTENSIONS:
                    files.append(p)
    else:
        raise FileNotFoundError(f"path not found: {target}")

    findings: list[dict] = []
    for filepath in files:
        try:
            text = filepath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = _relative_display(filepath, target)
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule in rules:
                if not _rule_applies(rule, filepath.suffix.lower()):
                    continue
                if _line_skipped(rule, line):
                    continue
                for pattern in rule["patterns"]:
                    if re.search(pattern, line):
                        evidence = line.strip()
                        if rule.get("secret"):
                            evidence = redact_secret_value(evidence)
                        findings.append({
                            "rule_id": rule["id"],
                            "title": rule["title"],
                            "severity": rule["severity"],
                            "owasp": rule["owasp"],
                            "cwe": rule["cwe"],
                            "file": rel,
                            "line": lineno,
                            "evidence": evidence,
                            "message": rule["message"],
                            "fix": rule["fix"],
                        })
                        break  # one finding per rule per line
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                 f["file"], f["line"]))
    return findings


def _relative_display(filepath: Path, target: Path) -> str:
    try:
        base = target if target.is_dir() else target.parent
        return str(filepath.relative_to(base))
    except ValueError:
        return str(filepath)


def save_baseline(findings: list[dict], target: Path, baseline_path: Path) -> None:
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "generated_at": utcnow(),
        "target": str(target),
        "commit": git_commit(target if target.is_dir() else target.parent),
        "findings": findings,
    }
    baseline_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_baseline(baseline_path: Path) -> dict:
    if not baseline_path.exists():
        raise FileNotFoundError(
            f"no baseline found at {baseline_path} — run "
            f"'planseeker audit <path>' first"
        )
    return json.loads(baseline_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Rendering: audit output
# ---------------------------------------------------------------------------

def render_audit_text(findings: list[dict], target: Path, commit: str) -> str:
    lines = [
        f"{TOOL_NAME} audit — {target} (commit {commit})",
        f"Findings: {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("No findings. Clean scan.")
        return "\n".join(lines)
    counts = severity_counts(findings)
    lines.append("By severity: " + ", ".join(
        f"{sev}={n}" for sev, n in counts.items() if n))
    lines.append("")
    for f in findings:
        lines.append(
            f"[{f['severity']}] {f['rule_id']} {f['title']} — "
            f"{f['file']}:{f['line']}")
        lines.append(f"    {f['owasp']} | {f['cwe']}")
        lines.append(f"    Evidence: {f['evidence']}")
        lines.append(f"    Fix: {f['fix']}")
    return "\n".join(lines)


def render_audit_md(findings: list[dict], target: Path, commit: str) -> str:
    lines = [
        f"# {TOOL_NAME} Audit Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Generated:** {utcnow()}",
        f"- **Git commit:** `{commit}`",
        f"- **Findings:** {len(findings)}",
        "",
    ]
    counts = severity_counts(findings)
    lines.append("## Summary by severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ("Critical", "High", "Medium", "Low"):
        if counts.get(sev):
            lines.append(f"| {sev} | {counts[sev]} |")
    lines.append("")
    if not findings:
        lines.append("No findings. Clean scan.")
        return "\n".join(lines)
    lines.append("## Findings")
    lines.append("")
    for f in findings:
        lines.append(f"### [{f['severity']}] {f['rule_id']} — {f['title']}")
        lines.append("")
        lines.append(f"- **Location:** `{f['file']}:{f['line']}`")
        lines.append(f"- **OWASP:** {f['owasp']}")
        lines.append(f"- **CWE:** {f['cwe']}")
        lines.append(f"- **Evidence:** `{f['evidence']}`")
        lines.append(f"- **Fix:** {f['fix']}")
        lines.append("")
    return "\n".join(lines)


def severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------

def plan_slug(rule: dict) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", rule["title"].lower()).strip("-")
    return f"{rule['id']}-{slug}.md"


def render_plan(rule: dict, findings: list[dict], target: str,
                commit: str) -> str:
    """One self-contained remediation plan for all findings of a rule."""
    lines = [
        f"# Remediation Plan — {rule['id']}: {rule['title']}",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| Rule | {rule['id']} |",
        f"| Severity | {rule['severity']} |",
        f"| OWASP | {rule['owasp']} |",
        f"| CWE | {rule['cwe']} |",
        f"| Target | `{target}` |",
        f"| Git commit | `{commit}` |",
        f"| Generated | {utcnow()} by {TOOL_NAME} {VERSION} |",
        f"| Findings | {len(findings)} |",
        "",
        "## Context",
        "",
        rule["message"],
        "",
        "This plan fixes every occurrence of this issue found by the audit. "
        "It is self-contained: a model or engineer with only this file and "
        "the target codebase can carry it out.",
        "",
        "## Evidence",
        "",
    ]
    for f in findings:
        lines.append(f"- `{f['file']}:{f['line']}`")
        lines.append(f"  ```")
        lines.append(f"  {f['evidence']}")
        lines.append(f"  ```")
    lines += [
        "",
        "## Remediation steps",
        "",
        "1. Open each file listed under Evidence at the exact line shown.",
        "2. Apply the fix below to every occurrence — do not fix only the "
        "first one:",
        "",
        f"   > {rule['fix']}",
        "",
        "3. Search the whole codebase for the same pattern (e.g. with "
        "`grep -rn`) and fix any occurrences the audit missed.",
        "4. If a credential was exposed, rotate it immediately and purge "
        "it from version-control history — deleting the line is not enough.",
        "5. Re-run the audit to confirm the finding is gone.",
        "",
        "## Verification gates",
        "",
        "Every gate must pass before this plan is considered done. "
        "Run them in order; if a gate fails, stop and fix the cause.",
        "",
        "| # | Command | Expected output |",
        "|---|---------|-----------------|",
        f"| 1 | `planseeker verify <target-path>` | `0 findings still present` for {rule['id']} |",
        f"| 2 | `planseeker audit <target-path> --focus all --format json` | No finding with `rule_id` `{rule['id']}` |",
        "| 3 | Run the project's own test suite (e.g. `python -m pytest` or `npm test`) | All tests pass |",
        "",
        "## STOP conditions",
        "",
        "Stop and do not continue if any of these is true:",
        "",
        "- The fix requires changing a public API, a database schema, or "
        "authentication behaviour that is not described in this plan — "
        "escalate instead of guessing.",
        "- A credential in the evidence cannot be rotated (no access to the "
        "provider console) — report it; do not ship the old value anywhere.",
        "- The verification gates fail after two attempts — stop, record the "
        "failing gate output, and escalate.",
        "- You are asked to edit files outside the Evidence list, or to "
        "modify tests to make a gate pass — that is out of scope.",
        "",
        "## Out of scope",
        "",
        "- Findings under any other rule id — each has its own plan.",
        "- Redesigning the surrounding feature or refactoring unrelated code.",
        "- Deploying, releasing, or rotating credentials in production "
        "systems (rotation is the operator's job; this plan only identifies it).",
        "- Any change to files not listed under Evidence.",
        "",
        "_Generated by PlanSeeker. Audit the code you own or have written "
        "permission to audit._",
        "",
    ]
    return "\n".join(lines)


def write_plans(rule_ids: list[str], baseline: dict, out_dir: Path) -> list[Path]:
    findings = baseline["findings"]
    target = baseline.get("target", "")
    commit = baseline.get("commit", "n/a")
    by_rule: dict[str, list[dict]] = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)
    written: list[Path] = []
    out_dir.mkdir(parents=True, exist_ok=True)
    for rid in rule_ids:
        rule = RULE_BY_ID.get(rid)
        if rule is None:
            raise ValueError(f"unknown finding id: {rid}")
        if rid not in by_rule:
            continue
        path = out_dir / plan_slug(rule)
        path.write_text(render_plan(rule, by_rule[rid], target, commit),
                        encoding="utf-8")
        written.append(path)
    return written


# ---------------------------------------------------------------------------
# Client-ready report
# ---------------------------------------------------------------------------

def render_report(baseline: dict, fmt: str) -> str:
    findings = baseline["findings"]
    counts = severity_counts(findings)
    if fmt == "json":
        return json.dumps({
            "tool": TOOL_NAME,
            "version": VERSION,
            "generated_at": utcnow(),
            "target": baseline.get("target", ""),
            "commit": baseline.get("commit", "n/a"),
            "summary": {"total": len(findings), "by_severity": counts},
            "findings": findings,
        }, indent=2)

    lines = [
        "# Security Audit Report",
        "",
        f"Prepared by {TOOL_NAME} {VERSION} on {utcnow()}.",
        "",
        f"- **Target:** `{baseline.get('target', '')}`",
        f"- **Git commit:** `{baseline.get('commit', 'n/a')}`",
        f"- **Total findings:** {len(findings)}",
        "",
        "## Executive summary",
        "",
    ]
    if not findings:
        lines.append("No security findings. The audited codebase is clean "
                     "under the PlanSeeker rule set.")
    else:
        worst = min((f["severity"] for f in findings),
                    key=lambda s: SEVERITY_ORDER.get(s, 9))
        lines.append(
            f"The audit found **{len(findings)}** issue(s), highest severity "
            f"**{worst}**. High-severity items should be remediated first; "
            f"any exposed credential must be rotated immediately.")
    lines += [
        "",
        "## Summary by severity",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ("Critical", "High", "Medium", "Low"):
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines.append("")
    if findings:
        lines.append("## Findings")
        lines.append("")
        for f in findings:
            lines.append(f"### [{f['severity']}] {f['rule_id']} — {f['title']}")
            lines.append("")
            lines.append(f"- **Location:** `{f['file']}:{f['line']}`")
            lines.append(f"- **OWASP:** {f['owasp']}")
            lines.append(f"- **CWE:** {f['cwe']}")
            lines.append(f"- **Evidence:** `{f['evidence']}`")
            lines.append(f"- **Issue:** {f['message']}")
            lines.append(f"- **Remediation:** {f['fix']}")
            lines.append("")
    lines += [
        "## Scope and limits",
        "",
        "This is a pattern-based static audit. It does not run the code, "
        "does not look up live CVEs, and cannot replace a human security "
        "review. Findings should be confirmed before remediation.",
        "",
        "_AUTHORIZED USE ONLY — only audit codebases you own or have written "
        "permission to audit. The operator alone is responsible._",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------

def verify_against(baseline: dict, target: Path, focus: str = "all") -> dict:
    old = baseline["findings"]
    new = scan_path(target, focus=focus)

    def key(f: dict) -> tuple:
        return (f["rule_id"], f["file"])

    old_keys = {key(f) for f in old}
    new_keys = {key(f) for f in new}
    still = sorted(old_keys & new_keys)
    fixed = sorted(old_keys - new_keys)
    new_found = sorted(new_keys - old_keys)
    return {
        "total_before": len(old_keys),
        "fixed": fixed,
        "still_present": still,
        "new": new_found,
        "all_fixed": not still,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="planseeker",
        description=(
            f"{TOOL_NAME} {VERSION} — security-audit version of "
            "shadcn/improve (https://github.com/shadcn/improve). "
            "Audits a codebase and writes self-contained remediation plans. "
            "It never modifies the scanned source and never reproduces "
            "secret values."
        ),
    )
    parser.add_argument("--version", action="version",
                        version=f"{TOOL_NAME} {VERSION}")
    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Scan a codebase for security issues")
    p_audit.add_argument("path", help="File or directory to audit")
    p_audit.add_argument("--focus", choices=["security", "secrets", "all"],
                         default="all",
                         help="secrets: only credential rules; "
                              "security/all: full rule set")
    p_audit.add_argument("--format", choices=["text", "json", "md"],
                         default="text")
    p_audit.add_argument("--out", help="Write the report to this file")

    p_plan = sub.add_parser("plan", help="Write remediation plan(s)")
    p_plan.add_argument("finding", help="A finding id (e.g. PS-001) or 'all'")
    p_plan.add_argument("--out", default="plans",
                        help="Directory for plan files (default: plans/)")
    p_plan.add_argument("--baseline", default=str(DEFAULT_BASELINE),
                        help="Baseline audit JSON (default: .planseeker/last-audit.json)")

    p_report = sub.add_parser("report", help="Write a client-ready security report")
    p_report.add_argument("--format", choices=["md", "json"], default="md")
    p_report.add_argument("--out", help="Write to this file (default: stdout)")
    p_report.add_argument("--baseline", default=str(DEFAULT_BASELINE),
                          help="Baseline audit JSON (default: .planseeker/last-audit.json)")

    p_verify = sub.add_parser("verify", help="Re-scan and check which findings are fixed")
    p_verify.add_argument("path", help="File or directory to re-scan")
    p_verify.add_argument("--baseline", default=str(DEFAULT_BASELINE),
                          help="Baseline audit JSON (default: .planseeker/last-audit.json)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "audit":
            target = Path(args.path)
            findings = scan_path(target, focus=args.focus)
            commit = git_commit(target if target.is_dir() else target.parent)
            save_baseline(findings, target, DEFAULT_BASELINE)
            if args.format == "json":
                text = json.dumps({
                    "tool": TOOL_NAME, "version": VERSION,
                    "generated_at": utcnow(), "target": str(target),
                    "commit": commit, "findings": findings,
                }, indent=2)
            elif args.format == "md":
                text = render_audit_md(findings, target, commit)
            else:
                text = render_audit_text(findings, target, commit)
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
                print(f"Wrote {args.out} ({len(findings)} findings)")
            else:
                print(text)
            print(f"Baseline saved to {DEFAULT_BASELINE}", file=sys.stderr)
            return 0

        if args.command == "plan":
            baseline = load_baseline(Path(args.baseline))
            if args.finding.lower() == "all":
                rule_ids = sorted({f["rule_id"] for f in baseline["findings"]})
            else:
                rule_ids = [args.finding.upper()]
            written = write_plans(rule_ids, baseline, Path(args.out))
            if not written:
                print(f"No findings for {args.finding}; no plan written.")
                return 0
            for p in written:
                print(f"Wrote {p}")
            return 0

        if args.command == "report":
            baseline = load_baseline(Path(args.baseline))
            text = render_report(baseline, args.format)
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
                print(f"Wrote {args.out}")
            else:
                print(text)
            return 0

        if args.command == "verify":
            baseline = load_baseline(Path(args.baseline))
            result = verify_against(baseline, Path(args.path))
            print(f"Baseline findings: {result['total_before']}")
            print(f"Fixed: {len(result['fixed'])}")
            for item in result["fixed"]:
                print(f"  FIXED  {item[0]} {item[1]}")
            print(f"Still present: {len(result['still_present'])}")
            for item in result["still_present"]:
                print(f"  OPEN   {item[0]} {item[1]}")
            if result["new"]:
                print(f"New findings: {len(result['new'])}")
                for item in result["new"]:
                    print(f"  NEW    {item[0]} {item[1]}")
            if result["all_fixed"]:
                print("All earlier findings are fixed.")
                return 0
            return 1

    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
