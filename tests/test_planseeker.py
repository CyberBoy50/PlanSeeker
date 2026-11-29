#!/usr/bin/env python3
"""Tests for PlanSeeker (stdlib unittest only).

Note on fixtures: test fixtures use obviously fake values. Any
real-format key (e.g. an AWS-style key) is built by concatenation in the
test code, never written as a literal.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import planseeker
from planseeker import (
    RULE_BY_ID,
    RULES,
    load_baseline,
    redact_secret_value,
    render_plan,
    render_report,
    scan_path,
    severity_counts,
    verify_against,
    write_plans,
)

FAKE_SECRET = "hunter2-fake-secret-value"


def write_sample(tmpdir: Path, name: str, content: str) -> Path:
    path = tmpdir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def scan_code(tmpdir: Path, name: str, content: str, focus: str = "all"):
    write_sample(tmpdir, name, content)
    return scan_path(tmpdir, focus=focus)


def rule_ids(findings):
    return {f["rule_id"] for f in findings}


class TestRuleFiring(unittest.TestCase):
    """Each rule fires on a vulnerable sample."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ps001_hardcoded_secret_fires(self):
        findings = scan_code(
            self.dir, "app.py", f'api_key = "{FAKE_SECRET}"\n')
        self.assertIn("PS-001", rule_ids(findings))

    def test_ps002_aws_key_fires(self):
        # Real-format key built by concatenation, never a literal.
        key = "AKIA" + "IOSFODNN7EXAMPLE"
        findings = scan_code(self.dir, "app.py", f'aws_key = "{key}"\n')
        self.assertIn("PS-002", rule_ids(findings))

    def test_ps003_sql_injection_fstring_fires(self):
        findings = scan_code(
            self.dir, "app.py",
            'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n')
        self.assertIn("PS-003", rule_ids(findings))

    def test_ps003_sql_injection_concat_fires(self):
        findings = scan_code(
            self.dir, "app.py",
            'cursor.execute("SELECT * FROM users WHERE id = " + user_id)\n')
        self.assertIn("PS-003", rule_ids(findings))

    def test_ps004_xss_innerhtml_fires(self):
        findings = scan_code(
            self.dir, "app.js", "el.innerHTML = userInput;\n")
        self.assertIn("PS-004", rule_ids(findings))

    def test_ps004_xss_document_write_fires(self):
        findings = scan_code(
            self.dir, "app.js", "document.write(userInput);\n")
        self.assertIn("PS-004", rule_ids(findings))

    def test_ps005_pickle_loads_fires(self):
        findings = scan_code(
            self.dir, "app.py", "data = pickle.loads(payload)\n")
        self.assertIn("PS-005", rule_ids(findings))

    def test_ps006_yaml_load_fires(self):
        findings = scan_code(
            self.dir, "app.py", "data = yaml.load(text)\n")
        self.assertIn("PS-006", rule_ids(findings))

    def test_ps007_md5_fires(self):
        findings = scan_code(
            self.dir, "app.py", "h = hashlib.md5(data).hexdigest()\n")
        self.assertIn("PS-007", rule_ids(findings))

    def test_ps007_sha1_fires(self):
        findings = scan_code(
            self.dir, "app.py", "h = hashlib.sha1(data).hexdigest()\n")
        self.assertIn("PS-007", rule_ids(findings))

    def test_ps008_debug_true_fires(self):
        findings = scan_code(self.dir, "app.py", "DEBUG = True\n")
        self.assertIn("PS-008", rule_ids(findings))

    def test_ps009_eval_fires(self):
        findings = scan_code(self.dir, "app.py", "result = eval(expr)\n")
        self.assertIn("PS-009", rule_ids(findings))

    def test_ps009_exec_fires(self):
        findings = scan_code(self.dir, "app.py", "exec(user_code)\n")
        self.assertIn("PS-009", rule_ids(findings))

    def test_ps010_path_traversal_fires(self):
        findings = scan_code(
            self.dir, "app.py",
            'f = open("/data/" + filename)\n')
        self.assertIn("PS-010", rule_ids(findings))

    def test_ps011_ssrf_fires(self):
        findings = scan_code(
            self.dir, "app.py",
            "r = requests.get(request.args['url'])\n")
        self.assertIn("PS-011", rule_ids(findings))

    def test_ps012_shell_true_fires(self):
        findings = scan_code(
            self.dir, "app.py",
            'subprocess.run(cmd, shell=True)\n')
        self.assertIn("PS-012", rule_ids(findings))

    def test_ps013_verify_false_fires(self):
        findings = scan_code(
            self.dir, "app.py",
            'requests.get(url, verify=False)\n')
        self.assertIn("PS-013", rule_ids(findings))


class TestCleanSamples(unittest.TestCase):
    """Rules do NOT fire on clean equivalents."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_env_var_secret_clean(self):
        findings = scan_code(
            self.dir, "app.py", 'api_key = os.environ["API_KEY"]\n')
        self.assertNotIn("PS-001", rule_ids(findings))

    def test_parameterised_query_clean(self):
        findings = scan_code(
            self.dir, "app.py",
            'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n')
        self.assertNotIn("PS-003", rule_ids(findings))

    def test_yaml_safe_load_clean(self):
        findings = scan_code(
            self.dir, "app.py", "data = yaml.safe_load(text)\n")
        self.assertNotIn("PS-006", rule_ids(findings))

    def test_sha256_clean(self):
        findings = scan_code(
            self.dir, "app.py", "h = hashlib.sha256(data).hexdigest()\n")
        self.assertNotIn("PS-007", rule_ids(findings))

    def test_debug_false_clean(self):
        findings = scan_code(self.dir, "app.py", "DEBUG = False\n")
        self.assertNotIn("PS-008", rule_ids(findings))

    def test_textcontent_clean(self):
        findings = scan_code(
            self.dir, "app.js", "el.textContent = userInput;\n")
        self.assertNotIn("PS-004", rule_ids(findings))

    def test_clean_codebase_has_no_findings(self):
        write_sample(self.dir, "app.py",
                     'import hashlib\n'
                     'api_key = os.environ["API_KEY"]\n'
                     'h = hashlib.sha256(b"x").hexdigest()\n'
                     'cursor.execute("SELECT 1", ())\n')
        self.assertEqual(scan_path(self.dir), [])


class TestFindingShape(unittest.TestCase):
    """Every finding carries file:line evidence and mappings."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_finding_has_file_line_evidence(self):
        findings = scan_code(
            self.dir, "sub/app.py",
            'x = 1\n'
            'cursor.execute(f"SELECT * FROM t WHERE id = {i}")\n')
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["file"], "sub/app.py")
        self.assertEqual(f["line"], 2)
        self.assertIn("execute", f["evidence"])
        for key in ("rule_id", "title", "severity", "owasp", "cwe",
                    "message", "fix"):
            self.assertTrue(f[key], f"missing/empty {key}")

    def test_severity_owasp_cwe_mapping_complete(self):
        for rule in RULES:
            self.assertIn(rule["severity"], ("High", "Medium", "Low", "Critical"))
            self.assertRegex(rule["owasp"], r"^A\d\d:2021")
            self.assertRegex(rule["cwe"], r"^CWE-\d+$")
            self.assertTrue(rule["message"])
            self.assertTrue(rule["fix"])
            self.assertTrue(rule["patterns"])

    def test_rule_ids_unique(self):
        ids = [r["id"] for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_severity_counts(self):
        findings = [
            {"severity": "High"}, {"severity": "High"},
            {"severity": "Medium"},
        ]
        counts = severity_counts(findings)
        self.assertEqual(counts["High"], 2)
        self.assertEqual(counts["Medium"], 1)
        self.assertEqual(counts["Low"], 0)

    def test_focus_secrets_only(self):
        write_sample(self.dir, "app.py",
                     f'api_key = "{FAKE_SECRET}"\n'
                     'eval(user_code)\n')
        findings = scan_path(self.dir, focus="secrets")
        self.assertEqual(rule_ids(findings), {"PS-001"})

    def test_focus_all_includes_everything(self):
        write_sample(self.dir, "app.py",
                     f'api_key = "{FAKE_SECRET}"\n'
                     'eval(user_code)\n')
        findings = scan_path(self.dir, focus="all")
        self.assertEqual(rule_ids(findings), {"PS-001", "PS-009"})


class TestSecretRedaction(unittest.TestCase):
    """Matched secret values never appear in output."""

    def test_redact_hides_value_keeps_key(self):
        line = f'api_key = "{FAKE_SECRET}"'
        redacted = redact_secret_value(line)
        self.assertNotIn(FAKE_SECRET, redacted)
        self.assertIn("api_key", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_redact_hides_aws_key(self):
        key = "AKIA" + "IOSFODNN7EXAMPLE"
        redacted = redact_secret_value(f'key = "{key}"')
        self.assertNotIn(key, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_finding_evidence_never_contains_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            findings = scan_code(
                d, "app.py", f'password = "{FAKE_SECRET}"\n')
            self.assertEqual(len(findings), 1)
            self.assertNotIn(FAKE_SECRET, findings[0]["evidence"])
            self.assertNotIn(FAKE_SECRET, json.dumps(findings))


class TestPlans(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.baseline = {
            "tool": "PlanSeeker",
            "target": str(self.dir),
            "commit": "abc1234deadbeef",
            "findings": [
                {
                    "rule_id": "PS-001",
                    "title": "Hardcoded secret (API key / password / token)",
                    "severity": "High",
                    "owasp": "A07:2021 - Identification and Authentication Failures",
                    "cwe": "CWE-798",
                    "file": "app.py",
                    "line": 3,
                    "evidence": 'api_key = "[REDACTED]"',
                    "message": "A credential appears to be hardcoded.",
                    "fix": "Move it to an environment variable.",
                }
            ],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_plan_contains_gates_and_stop_conditions(self):
        rule = RULE_BY_ID["PS-001"]
        text = render_plan(rule, self.baseline["findings"],
                           str(self.dir), "abc1234deadbeef")
        self.assertIn("Verification gates", text)
        self.assertIn("planseeker verify", text)
        self.assertIn("Expected output", text)
        self.assertIn("STOP conditions", text)
        self.assertIn("Out of scope", text)
        self.assertIn("abc1234deadbeef", text)  # git commit stamp
        self.assertIn("app.py:3", text)
        self.assertIn('api_key = "[REDACTED]"', text)

    def test_plan_never_contains_secret_value(self):
        rule = RULE_BY_ID["PS-001"]
        findings = [dict(self.baseline["findings"][0])]
        findings[0]["evidence"] = redact_secret_value(
            f'api_key = "{FAKE_SECRET}"')
        text = render_plan(rule, findings, str(self.dir), "abc1234")
        self.assertNotIn(FAKE_SECRET, text)

    def test_write_plans_creates_files(self):
        out = self.dir / "plans"
        written = write_plans(["PS-001"], self.baseline, out)
        self.assertEqual(len(written), 1)
        self.assertTrue(written[0].exists())
        self.assertTrue(written[0].name.startswith("PS-001-"))
        self.assertIn("Verification gates", written[0].read_text())

    def test_write_plans_unknown_id_raises(self):
        with self.assertRaises(ValueError):
            write_plans(["PS-999"], self.baseline, self.dir / "plans")


class TestReport(unittest.TestCase):
    def setUp(self):
        self.baseline = {
            "tool": "PlanSeeker",
            "target": "/tmp/demo",
            "commit": "abc1234",
            "findings": [
                {
                    "rule_id": "PS-009", "title": "Dynamic code execution",
                    "severity": "High",
                    "owasp": "A03:2021 - Injection", "cwe": "CWE-95",
                    "file": "app.py", "line": 5,
                    "evidence": "eval(user_code)",
                    "message": "eval() executes arbitrary code.",
                    "fix": "Remove eval().",
                },
                {
                    "rule_id": "PS-007", "title": "Weak crypto",
                    "severity": "Medium",
                    "owasp": "A02:2021 - Cryptographic Failures",
                    "cwe": "CWE-327",
                    "file": "app.py", "line": 9,
                    "evidence": "hashlib.md5(data)",
                    "message": "MD5 is broken.",
                    "fix": "Use SHA-256.",
                },
            ],
        }

    def test_report_md_has_summary_and_mappings(self):
        text = render_report(self.baseline, "md")
        self.assertIn("Security Audit Report", text)
        self.assertIn("| High | 1 |", text)
        self.assertIn("| Medium | 1 |", text)
        self.assertIn("CWE-95", text)
        self.assertIn("A03:2021", text)
        self.assertIn("app.py:5", text)
        self.assertIn("Remediation", text)

    def test_report_json_is_valid(self):
        text = render_report(self.baseline, "json")
        data = json.loads(text)
        self.assertEqual(data["summary"]["total"], 2)
        self.assertEqual(data["summary"]["by_severity"]["High"], 1)
        self.assertEqual(len(data["findings"]), 2)


class TestVerify(unittest.TestCase):
    def test_verify_fixed_and_still_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_sample(d, "app.py",
                         'eval(user_code)\n'
                         'x = hashlib.md5(b"a")\n')
            before = scan_path(d)
            baseline = {"findings": before}
            # Fix the eval, leave the md5.
            write_sample(d, "app.py",
                         'import ast\n'
                         'x = ast.literal_eval(user_code)\n'
                         'y = hashlib.md5(b"a")\n')
            result = verify_against(baseline, d)
            self.assertEqual(result["total_before"], 2)
            self.assertIn(("PS-009", "app.py"), result["fixed"])
            self.assertIn(("PS-007", "app.py"), result["still_present"])
            self.assertFalse(result["all_fixed"])

    def test_verify_all_fixed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_sample(d, "app.py", 'eval(user_code)\n')
            baseline = {"findings": scan_path(d)}
            write_sample(d, "app.py", 'import ast\nast.literal_eval(x)\n')
            result = verify_against(baseline, d)
            self.assertTrue(result["all_fixed"])
            self.assertEqual(result["still_present"], [])


class TestCLI(unittest.TestCase):
    def test_help_exits_zero(self):
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            [sys.executable, str(root / "planseeker.py"), "--help"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("audit", result.stdout)
        self.assertIn("plan", result.stdout)
        self.assertIn("verify", result.stdout)

    def test_audit_json_roundtrip_via_cli(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_sample(d, "app.py", 'eval(user_code)\n')
            out = d / "report.json"
            result = subprocess.run(
                [sys.executable, str(root / "planseeker.py"), "audit",
                 str(d), "--format", "json", "--out", str(out)],
                capture_output=True, text=True, timeout=30, cwd=tmp,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(out.read_text())
            self.assertEqual(len(data["findings"]), 1)
            self.assertEqual(data["findings"][0]["rule_id"], "PS-009")
            # Baseline was saved by the audit run.
            self.assertTrue((Path(tmp) / ".planseeker" / "last-audit.json").exists())

    def test_missing_path_errors(self):
        self.assertEqual(planseeker.main(["audit", "/nonexistent/path/xyz"]), 2)

    def test_load_baseline_missing_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                load_baseline(Path(tmp) / "nope.json")


if __name__ == "__main__":
    unittest.main()
