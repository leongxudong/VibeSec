import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vibesec.triage import all_triage, write_triage


class TriageRegressions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def report(self, name, payload):
        path = self.root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_clean_semgrep(self):
        self.assertEqual(all_triage([self.report("clean.json", {"version":"1", "results":[], "errors":[]})]), [])

    def test_malformed_report_is_not_clean(self):
        for payload in ({"results": "invalid"}, {"runs": {}}, {"unknown": []},
                        {"version":"1", "results":[], "errors":[{"message":"scan failed"}]}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                all_triage([self.report("bad.json", payload)])

    def test_failed_sarif_invocation(self):
        with self.assertRaises(ValueError):
            all_triage([self.report("bad.sarif", {"runs":[{"invocations":[{"executionSuccessful":False}]}]})])

    def test_rule_level_cvss(self):
        f = all_triage([self.report("a.sarif", {"runs":[{"tool":{"driver":{"name":"CodeQL","rules":[
            {"id":"test", "properties":{"security-severity":"9.1"}}]}},
            "results":[{"ruleId":"test","level":"warning","message":{"text":"example"}}]}]})])[0]
        self.assertEqual(f.severity, "critical")

    def test_distinct_rules_and_case_sensitive_paths(self):
        def item(rule, path):
            return {"check_id":rule, "path":path, "start":{"line":4},"extra":{"severity":"ERROR"}}
        findings = all_triage([self.report("a.json", {"results":[item("a","Src/a.py"), item("a","src/a.py"),
            item("b","Src/a.py"), item("a","Src/a.py")]})])
        self.assertEqual(len(findings), 3)
        self.assertEqual(sorted(f.occurrences for f in findings), [1,1,2])
        self.assertEqual(len({f.fingerprint for f in findings}), 3)

    def test_trivy_package_identity_and_secret_redaction(self):
        token = "SYNTHETIC-DO-NOT-LEAK-983726"
        def vuln(pkg):
            return {"VulnerabilityID":"CVE-2000-0001","PkgName":pkg,"Severity":"HIGH","InstalledVersion":"1"}
        p = self.report("trivy.json", {"Results":[{"Target":"deps.lock",
            "Vulnerabilities":[vuln("a"),vuln("b")],
            "Secrets":[{"RuleID":"api-key","Severity":"HIGH","StartLine":4,"Match":token,"Title":token,"Description":token}]}]})
        findings = all_triage([p])
        self.assertEqual(len(findings), 3)
        md, js = write_triage(findings, self.root / "out", 1)
        for path in (md, js):
            self.assertNotIn(token, path.read_text(encoding="utf-8"))

    def test_limit_retains_complete_json_and_policy_gate(self):
        payload = {"results":[{"check_id":f"rule{i}", "path":"a.py","start":{"line":i+1},
                    "extra":{"severity":"ERROR"}} for i in range(3)]}
        p = self.report("a.json", payload)
        out = self.root / "out"
        result = subprocess.run([sys.executable,"-m","vibesec.cli","triage",str(p),
                                 "--out",str(out),"--limit","1","--fail-on","high"], capture_output=True)
        self.assertEqual(result.returncode, 3, result.stderr.decode())
        report = json.loads((out / "vibesec-triage.json").read_text())
        self.assertEqual(report["unique_findings"], 3)
        self.assertEqual(report["displayed_findings"], 1)
        self.assertEqual(len(report["findings"]), 3)


if __name__ == "__main__":
    unittest.main()
