"""Validation tests for the CrowdShield quorum (F2): votes are distinct GitHub submitters, not anon ids."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.crowd_intel import (  # noqa: E402
    SUBMISSION_IDENTITY_NOTICE,
    aggregate_crowd_reports_into_feed,
    build_github_issue_share_bundle,
    build_sanitized_attack_report,
)
from socrate_crypto.threat_feed import build_default_threat_feed, load_threat_feed, parse_feed_utc  # noqa: E402

TELEMETRY = {
    "total_events": 12, "allowed": 2, "dropped": 10, "malformed_lines": 0,
    "alert_level": "CRITICAL_ATTACK",
    "drop_reasons": {"ForbiddenLegacyGroup": 6, "DuplicateTlsExtension": 4},
}


class TestCrowdQuorumCountsSubmitters(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        t = Path(self._td.name)
        self.feed = t / "feed.json"
        self.feed.write_text(json.dumps(build_default_threat_feed(), indent=2) + "\n", encoding="utf-8")
        self.rdir = t / "reports"
        self.rdir.mkdir()
        # Three reports of the same attack, each with a different self-chosen anonymous id.
        for name in ("r1.json", "r2.json", "r3.json"):
            (self.rdir / name).write_text(json.dumps(build_sanitized_attack_report(TELEMETRY)), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_one_account_with_many_anon_ids_is_one_vote(self) -> None:
        prov = {"r1.json": "mallory-example", "r2.json": "Mallory-Example", "r3.json": "mallory-example"}
        res = aggregate_crowd_reports_into_feed(self.rdir, self.feed, min_quorum=2, submitter_by_file=prov)
        self.assertEqual(res["promoted_count"], 0)
        self.assertEqual(res["distinct_submitters"], 1)
        self.assertEqual(res["duplicate_reporter_files_ignored"], 2)
        self.assertEqual(res["quorum_basis"], "GITHUB_PR_SUBMITTER")

    def test_distinct_accounts_reach_quorum(self) -> None:
        prov = {"r1.json": "alice-example", "r2.json": "bob-example"}
        res = aggregate_crowd_reports_into_feed(self.rdir, self.feed, min_quorum=2, submitter_by_file=prov, write_update=True)
        self.assertEqual(res["promoted_count"], 1)
        self.assertEqual(res["unattributed_reports_ignored"], 1)  # r3.json has no provenance
        doc, summary = load_threat_feed(self.feed, require_signed=False)
        self.assertFalse(summary["signature_authenticated"])  # candidate awaits the maintainer signature
        self.assertIsNotNone(doc.get("expires_utc"))
        self.assertGreater(parse_feed_utc(doc["expires_utc"], "e"), parse_feed_utc(doc["published_utc"], "p"))
        entry = [e for e in doc["entries"] if e["id"].startswith("CS-CROWD-")][0]
        self.assertIn("2 distinct submitters", entry["title"])

    def test_reports_without_provenance_never_vote_by_default(self) -> None:
        res = aggregate_crowd_reports_into_feed(self.rdir, self.feed, min_quorum=2)
        self.assertEqual(res["promoted_count"], 0)
        self.assertEqual(res["unattributed_reports_ignored"], 3)
        self.assertEqual(res["valid_reports_scanned"], 3)

    def test_explicit_local_mode_counts_anon_ids_and_says_so(self) -> None:
        res = aggregate_crowd_reports_into_feed(self.rdir, self.feed, min_quorum=2, allow_unattributed_reports=True)
        self.assertEqual(res["promoted_count"], 1)
        self.assertEqual(res["quorum_basis"], "ANON_ID_UNATTRIBUTED_LOCAL")

    def test_invalid_provenance_rejected(self) -> None:
        for prov in ({"r1.json": "dependabot[bot]"}, {"r1.json": "-lead"}, {"../r1.json": "alice"}, {"r1.json": "a" * 40}):
            with self.subTest(prov=prov), self.assertRaises(ValueError):
                aggregate_crowd_reports_into_feed(self.rdir, self.feed, min_quorum=2, submitter_by_file=prov)

    def test_share_bundle_discloses_identity(self) -> None:
        bundle = build_github_issue_share_bundle(build_sanitized_attack_report(TELEMETRY))
        self.assertEqual(bundle["submission_identity_notice"], SUBMISSION_IDENTITY_NOTICE)
        self.assertIn("GitHub account", SUBMISSION_IDENTITY_NOTICE)


class TestMergeWorkflowProvenance(unittest.TestCase):
    def test_workflow_passes_pr_author_via_env_and_feeds_aggregator(self) -> None:
        wf = (ROOT / ".github/workflows/crowd-intel-merge.yml").read_text(encoding="utf-8")
        self.assertIn("PR_AUTHOR: ${{ github.event.pull_request.user.login }}", wf)
        # The login is never interpolated into a shell script body (only into env:).
        for line in wf.splitlines():
            if "github.event.pull_request.user.login" in line:
                self.assertRegex(line.strip(), r"^PR_AUTHOR: ")
        self.assertIn('--submitters-json "$RUNNER_TEMP/crowd_submitters.json"', wf)
        self.assertRegex(wf, re.compile(r"permissions:\s*\n\s*contents: read\s*\n\s*pull-requests: read"))


if __name__ == "__main__":
    unittest.main()
