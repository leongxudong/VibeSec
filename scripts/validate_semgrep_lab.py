"""Run an original, isolated SAST fixture and verify detection + remediation."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def run(args, expected=0):
    result = subprocess.run(args, timeout=180, check=False)
    if result.returncode != expected:
        raise RuntimeError(f"{args[0]} returned {result.returncode}; expected {expected}")


def main():
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    output = Path("lab-evidence")
    output.mkdir(exist_ok=True)
    evidence = {
        "commit": os.getenv("GITHUB_SHA", "local"),
        "semgrep_version": subprocess.check_output(["semgrep", "--version"], text=True, timeout=60).strip(),
        "scans": {},
    }
    for stage, expected in (("before", 1), ("after", 0)):
        raw = output / f"{stage}.json"
        run(["semgrep", "scan", "--config", "lab/semgrep/rules.yml", "--metrics=off",
             "--disable-version-check", "--json", "--output", str(raw), f"lab/semgrep/{stage}"])
        scanned = json.loads(raw.read_text(encoding="utf-8"))
        if scanned.get("errors") or not any(p.endswith("app.py") for p in scanned.get("paths", {}).get("scanned", [])):
            raise RuntimeError(f"{stage}: scanner did not successfully inspect fixture")
        if len(scanned["results"]) != expected:
            raise RuntimeError(f"{stage}: expected {expected} raw findings")
        out = output / stage
        run([sys.executable, "-m", "vibesec.cli", "triage", str(raw), "--out", str(out),
             "--fail-on", "high"], 3 if expected else 0)
        report = json.loads((out / "vibesec-triage.json").read_text(encoding="utf-8"))
        if report["unique_findings"] != expected or report["severity_counts"]["high"] != expected:
            raise RuntimeError(f"{stage}: triage count mismatch")
        if expected and not report["findings"][0]["rule_id"].endswith("vibesec-lab-shell-execution"):
            raise RuntimeError("Unexpected rule ID")
        evidence["scans"][stage] = {
            "raw_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
            "unique_findings": report["unique_findings"],
            "high": report["severity_counts"]["high"],
            "gate_exit": 3 if expected else 0,
        }
    (output / "evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
