"""Offline unit and real Git workflow tests for review-only patch production."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import patch_production as pp


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def command(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.STDOUT)


class GitFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        command(self.repo, "init", "-q")
        command(self.repo, "config", "user.name", "Fixture")
        command(self.repo, "config", "user.email", "fixture@example.invalid")
        (self.repo / "src").mkdir()
        self.source = self.repo / "src" / "lib.rs"
        self.original = b"fn limit(n: usize) -> bool { n < 10 }\n"
        self.source.write_bytes(self.original)
        command(self.repo, "add", ".")
        command(self.repo, "commit", "-qm", "base")
        self.base = command(self.repo, "rev-parse", "HEAD").decode().strip()
        self.plan = {
            "schema": 1, "base": self.base, "advisory": "INTERNAL-TEST-1",
            "kind": "source", "regression": "tests::limit",
            "edits": [{"path": "src/lib.rs", "sha256": hash_bytes(self.original),
                       "before": "n < 10", "after": "n <= 10"}],
        }
        self.bundle = self.root / "bundle"

    def produce(self, plan=None):
        pp.create_candidate(self.repo, json.dumps(plan or self.plan).encode(), self.bundle, True)

    def test_produce_then_apply_to_review_checkout(self):
        self.produce()
        self.assertEqual(self.original, self.source.read_bytes())
        self.assertEqual(b"", command(self.repo, "status", "--porcelain"))
        report, diff = pp.load_bundle(self.bundle)
        self.assertEqual("candidate_only", report["state"])
        self.assertEqual(hash_bytes(diff), report["patch_sha256"])
        self.assertIn(b"+fn limit(n: usize) -> bool { n <= 10 }", diff)
        pp.apply_candidate(self.repo, self.bundle)
        self.assertIn(b"n <= 10", self.source.read_bytes())
        self.assertEqual(b"M  src/lib.rs\n", command(self.repo, "status", "--porcelain"))
        self.assertEqual(diff, command(self.repo, "diff", "--cached", "--no-ext-diff",
                                       "--no-textconv", "--full-index", "HEAD", "--"))

    def test_rule_synthesizes_checked_fix_and_separate_regression_edit(self):
        original = b"fn sum(a: usize, b: usize) -> Option<usize> { Some(a + b) }\n// test anchor\n"
        self.source.write_bytes(original)
        command(self.repo, "add", ".")
        command(self.repo, "commit", "-qm", "arithmetic fixture")
        self.plan["base"] = command(self.repo, "rev-parse", "HEAD").decode().strip()
        self.plan["edits"] = [
            {"path": "src/lib.rs", "sha256": hash_bytes(original),
             "rule": "checked_arithmetic_option", "lhs": "a", "rhs": "b", "operation": "add"},
            {"path": "src/lib.rs", "sha256": hash_bytes(original), "before": "// test anchor",
             "after": "#[test] fn overflow() { assert_eq!(sum(usize::MAX, 1), None); }"},
        ]
        self.produce()
        _, diff = pp.load_bundle(self.bundle)
        self.assertIn(b"a.checked_add(b)", diff)
        self.assertIn(b"sum(usize::MAX, 1)", diff)
        self.assertEqual(original, self.source.read_bytes())

    def test_overlap_rejected(self):
        self.plan["edits"].append({
            "path": "src/lib.rs", "sha256": hash_bytes(self.original),
            "before": "{ n < 10 }", "after": "{ false }"
        })
        with self.assertRaises(pp.Rejected):
            self.produce()
        self.assertFalse(self.bundle.exists())

    def test_stale_base_rejected_without_bundle(self):
        self.plan["base"] = "0" * 40
        with self.assertRaises(pp.Rejected):
            self.produce()
        self.assertFalse(self.bundle.exists())
        self.assertEqual(self.original, self.source.read_bytes())

    def test_wrong_source_digest_fails_closed(self):
        self.plan["edits"][0]["sha256"] = "0" * 64
        with self.assertRaises(pp.Rejected):
            self.produce()
        self.assertFalse(self.bundle.exists())
        self.assertEqual(b"", command(self.repo, "status", "--porcelain"))
        self.assertNotIn(b"candidate", command(self.repo, "worktree", "list"))

    def test_ambiguous_anchor_is_rejected(self):
        self.plan["edits"][0]["before"] = "n"
        with self.assertRaises(pp.Rejected):
            self.produce()
        self.assertFalse(self.bundle.exists())

    def test_output_inside_repo_is_rejected(self):
        with self.assertRaises(pp.Rejected):
            pp.create_candidate(self.repo, json.dumps(self.plan).encode(),
                                self.repo / "output", True)

    def test_patch_tampering_rejected(self):
        self.produce()
        patch = self.bundle / "candidate.diff"
        patch.write_bytes(patch.read_bytes() + b"\n")
        with self.assertRaises(pp.Rejected):
            pp.apply_candidate(self.repo, self.bundle)
        self.assertEqual(self.original, self.source.read_bytes())

    def test_regression_cannot_pass_with_zero_or_ignored_tests(self):
        self.produce()
        outputs = [
            (b"running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;", False),
            (b"running 1 test\ntest result: ok. 0 passed; 0 failed; 1 ignored;", False),
            (b"running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored;", True),
        ]
        for output, passed in outputs:
            with self.subTest(passed=passed, output=output):
                def fake_run(*args, **kwargs):
                    kwargs["stdout"].write(output)
                    return subprocess.CompletedProcess(args, 0)
                with patch.object(pp.subprocess, "run", side_effect=fake_run):
                    if passed:
                        pp.run_regression(self.repo, self.bundle)
                    else:
                        with self.assertRaises(pp.Rejected):
                            pp.run_regression(self.repo, self.bundle)

    def test_dirty_review_checkout_rejected(self):
        self.produce()
        self.source.write_bytes(self.original + b"// local change\n")
        with self.assertRaises(pp.Rejected):
            pp.apply_candidate(self.repo, self.bundle)
        self.assertIn(b"local change", self.source.read_bytes())

    def test_report_path_mismatch_rejected(self):
        self.produce()
        report = self.bundle / "report.json"
        data = json.loads(report.read_text())
        data["paths"] = ["src/other.rs"]
        report.write_text(json.dumps(data))
        with self.assertRaises(pp.Rejected):
            pp.apply_candidate(self.repo, self.bundle)
        self.assertEqual(self.original, self.source.read_bytes())

    def test_symlink_target_rejected(self):
        link = self.repo / "src" / "link.rs"
        try:
            link.symlink_to("lib.rs")
        except OSError:
            self.skipTest("symlinks unavailable on this host")
        command(self.repo, "add", ".")
        command(self.repo, "commit", "-qm", "symlink")
        self.plan["base"] = command(self.repo, "rev-parse", "HEAD").decode().strip()
        self.plan["edits"][0]["path"] = "src/link.rs"
        with self.assertRaises(pp.Rejected):
            self.produce()


class PlanTests(unittest.TestCase):
    def source(self):
        return {"schema": 1, "base": "a" * 40, "advisory": "CVE-TEST",
                "kind": "source", "regression": "tests::regression",
                "edits": [{"path": "src/lib.rs", "sha256": "b" * 64,
                           "before": "old", "after": "new"}]}

    def dependency(self):
        return {"schema": 1, "base": "a" * 40, "advisory": "RUSTSEC-TEST",
                "kind": "dependency", "crate": "example-crate", "installed": "1.0.0",
                "fixed": "1.0.1", "lock_sha256": "b" * 64}

    def lock(self, version, other="2.0.0"):
        return f"""version = 4
[[package]]
name = "example-crate"
version = "{version}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{'a' * 64}"
[[package]]
name = "other"
version = "{other}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{'b' * 64}"
""".encode()

    def test_accepts_source_and_dependency(self):
        pp.validate_plan(self.source())
        pp.validate_plan(self.dependency())

    def test_synthesizes_checked_slice(self):
        rule = {"path": "src/lib.rs", "sha256": "a" * 64, "rule": "checked_slice_option",
                "slice": "buffer", "start": "start", "end": "end"}
        self.assertEqual((b"Some(&buffer[start..end])", b"buffer.get(start..end)"),
                         pp.source_snippets(rule))
        rule["start"] = "start();"
        with self.assertRaises(pp.Rejected):
            pp.source_snippets(rule)

    def test_rejects_paths_outside_review_surface(self):
        for path in ("../src/lib.rs", ".github/workflows/x.yml", "src/../lib.rs", "src//lib.rs",
                     "src/evil.rs\n", "src\\lib.rs", "/src/lib.rs", "Cargo.toml"):
            with self.subTest(path=path):
                plan = self.source()
                plan["edits"][0]["path"] = path
                with self.assertRaises(pp.Rejected):
                    pp.validate_plan(plan)

    def test_rejects_command_injection_and_duplicate_fields(self):
        plan = self.dependency()
        plan["crate"] = "--config"
        with self.assertRaises(pp.Rejected):
            pp.validate_plan(plan)
        with self.assertRaises(pp.Rejected):
            pp.parse_json(b'{"base":"first","base":"second"}')
        plan = self.source()
        plan["command"] = "arbitrary"
        with self.assertRaises(pp.Rejected):
            pp.validate_plan(plan)

    def test_rejects_duplicate_edit_and_oversize(self):
        plan = self.source()
        plan["edits"].append(copy.deepcopy(plan["edits"][0]))
        with self.assertRaises(pp.Rejected):
            pp.validate_plan(plan)
        plan = self.source()
        plan["edits"][0]["after"] = "x" * (pp.MAX_SNIPPET + 1)
        with self.assertRaises(pp.Rejected):
            pp.validate_plan(plan)
        plan = self.source()
        plan["edits"][0]["after"] = "binary\x00"
        with self.assertRaises(pp.Rejected):
            pp.validate_plan(plan)

    def test_dependency_delta_requires_exact_fix(self):
        plan = self.dependency()
        old = self.lock("1.0.0")
        pp.lock_transition(old, self.lock("1.0.1"), plan)
        for new in (self.lock("1.0.0"), self.lock("1.0.2"), self.lock("1.0.1", "2.0.1")):
            with self.assertRaises(pp.Rejected):
                pp.lock_transition(old, new, plan)

    def test_dependency_no_downgrade_or_range(self):
        for version in ("1.0.0", "0.9.0", ">=1.0.1", "1.0.1-beta"):
            plan = self.dependency()
            plan["fixed"] = version
            with self.assertRaises(pp.Rejected):
                pp.validate_plan(plan)


if __name__ == "__main__":
    unittest.main()
