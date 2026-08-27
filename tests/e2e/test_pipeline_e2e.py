"""P6: end-to-end fixture pipeline (Discovery → … → VI results)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_pipeline_e2e.py"


def test_fixture_pipeline_reaches_correlated_results():
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"pipeline e2e failed\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    report = json.loads(proc.stdout)
    assert report["success"] is True
    cl = report["checklist"]
    assert cl["target_accepted"] is True
    assert cl["assets_discovered"] >= 2
    assert cl["assets_classified"] >= 2
    assert cl["infrastructure_discovered"] >= 1
    assert cl["http_services_probed"] >= 1
    assert cl["vulnerability_scan_planned"] is True
    assert cl["findings_correlated"] >= 1
    assert cl["final_results_returned"] is True
    assert report["failure_isolation"]["infra_masscan_failed_job_continued"] is True
    assert report["failure_isolation"]["vi_optional_plugin_failure_isolated"] is True
    assert report["scope"]["intranet_not_in_infra_scanned"] is True
    assert report["stages"]["infrastructure"]["next_stage"] == "vulnerability_intelligence"
    assert report["stages"]["vulnerability"]["object_type"] == "vulnerability_intelligence"
