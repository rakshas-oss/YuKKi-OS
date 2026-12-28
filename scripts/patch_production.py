#!/usr/bin/env python3
"""Produce bounded, review-only security patch candidates from approved plans."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import tomllib

MAX_PLAN = 64 * 1024
MAX_DIFF = 128 * 1024
MAX_FILE = 1024 * 1024
MAX_EDITS = 8
MAX_SNIPPET = 8192
MAX_LOCK = 4 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CRATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
REGRESSION = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+")
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


class Rejected(ValueError):
    """The candidate failed a production gate."""


def require(condition, message):
    if not condition:
        raise Rejected(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_bounded(path, maximum):
    with path.open("rb") as handle:
        data = handle.read(maximum + 1)
    require(len(data) <= maximum, "input exceeds byte limit")
    return data


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def parse_json(data):
    return json.loads(data, object_pairs_hook=unique_pairs)


def exact_fields(value, fields):
    require(type(value) is dict and set(value) == set(fields), "unexpected or missing fields")


def matches(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def source_path(value):
    if type(value) is not str or len(value) > 240:
        return False
    if not re.fullmatch(r"(?:src|tests)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.rs", value):
        return False
    return str(PurePosixPath(value)) == value


def source_snippets(edit):
    """Synthesize one exact Rust correction or consume a reviewed replacement."""
    require(type(edit) is dict, "edit must be an object")
    if "rule" not in edit:
        exact_fields(edit, ("path", "sha256", "before", "after"))
        before, after = edit["before"], edit["after"]
    elif edit["rule"] == "checked_arithmetic_option":
        exact_fields(edit, ("path", "sha256", "rule", "lhs", "rhs", "operation"))
        lhs, rhs, op = edit["lhs"], edit["rhs"], edit["operation"]
        require(matches(lhs, IDENTIFIER) and matches(rhs, IDENTIFIER), "invalid operands")
        operators = {"add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%"}
        require(type(op) is str and op in operators, "unsupported arithmetic operation")
        before = f"Some({lhs} {operators[op]} {rhs})"
        after = f"{lhs}.checked_{op}({rhs})"
    elif edit["rule"] == "checked_slice_option":
        exact_fields(edit, ("path", "sha256", "rule", "slice", "start", "end"))
        value, start, end = edit["slice"], edit["start"], edit["end"]
        require(all(matches(item, IDENTIFIER) for item in (value, start, end)),
                "invalid slice operands")
        before = f"Some(&{value}[{start}..{end}])"
        after = f"{value}.get({start}..{end})"
    else:
        raise Rejected("unknown source repair rule")
    require(type(before) is str and type(after) is str, "snippets must be strings")
    require(0 < len(before.encode("utf-8")) <= MAX_SNIPPET and
            len(after.encode("utf-8")) <= MAX_SNIPPET and before != after,
            "empty, oversized or unchanged source edit")
    require("\x00" not in before and "\x00" not in after, "binary edit forbidden")
    return before.encode("utf-8"), after.encode("utf-8")


def validate_plan(plan):
    require(type(plan) is dict, "plan must be an object")
    require(type(plan.get("schema")) is int and plan["schema"] == 1, "unsupported plan schema")
    require(matches(plan.get("base"), COMMIT), "expected exact Git commit ID")
    require(matches(plan.get("advisory"), ADVISORY), "invalid advisory identifier")
    if plan.get("kind") == "source":
        exact_fields(plan, ("schema", "base", "advisory", "kind", "edits", "regression"))
        require(matches(plan["regression"], REGRESSION) and len(plan["regression"]) <= 240,
                "source repair requires an exact qualified library regression test")
        edits = plan["edits"]
        require(type(edits) is list and 1 <= len(edits) <= MAX_EDITS, "invalid edit count")
        path_digests = {}
        anchors = set()
        for edit in edits:
            before, _ = source_snippets(edit)
            path = edit["path"]
            require(source_path(path), "invalid source path")
            require(matches(edit["sha256"], SHA), "invalid source digest")
            require(path_digests.setdefault(path, edit["sha256"]) == edit["sha256"],
                    "conflicting baseline digests for source file")
            require((path, before) not in anchors, "duplicate source anchor")
            anchors.add((path, before))
    elif plan.get("kind") == "dependency":
        exact_fields(plan, ("schema", "base", "advisory", "kind", "crate",
                            "installed", "fixed", "lock_sha256"))
        require(matches(plan["crate"], CRATE), "invalid crate name")
        require(matches(plan["installed"], VERSION) and matches(plan["fixed"], VERSION),
                "only exact stable semantic versions are accepted")
        require(tuple(map(int, plan["fixed"].split("."))) >
                tuple(map(int, plan["installed"].split("."))), "fixed version must advance")
        require(matches(plan["lock_sha256"], SHA), "invalid lockfile digest")
    else:
        raise Rejected("unsupported repair kind")
    return plan


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=60
    ).stdout


def ensure_base(repo, base):
    require(git(repo, "rev-parse", "HEAD").decode().strip() == base, "base revision mismatch")


def tracked_file(repo, name, maximum):
    # No symlink or submodule traversal, including directory components.
    item = repo
    for part in PurePosixPath(name).parts:
        item = item / part
        require(not item.is_symlink(), "symbolic link is not a repair target")
    index = git(repo, "ls-files", "--stage", "--", name).decode().splitlines()
    require(len(index) == 1 and index[0].split()[0] in ("100644", "100755"),
            "target must be an existing tracked regular file")
    require(item.is_file(), "target must be a regular file")
    return item, read_bounded(item, maximum)


def edit_sources(repo, edits):
    grouped = {}
    for edit in edits:
        grouped.setdefault(edit["path"], []).append(edit)
    for name, group in grouped.items():
        path, old = tracked_file(repo, name, MAX_FILE)
        require(digest(old) == group[0]["sha256"], "source digest mismatch")
        old.decode("utf-8")
        spans = []
        for edit in group:
            before, after = source_snippets(edit)
            # Count overlapping occurrences too; bytes.count() ignores overlaps.
            first = old.find(before)
            require(first >= 0 and old.find(before, first + 1) == -1,
                    "source anchor must occur exactly once")
            spans.append((first, first + len(before), after))
        end = 0
        for start, stop, _ in sorted(spans):
            require(start >= end, "source repair anchors overlap")
            end = stop
        new = old
        for start, stop, after in sorted(spans, reverse=True):
            new = new[:start] + after + new[stop:]
        require(len(new) <= MAX_FILE and b"\x00" not in new, "invalid replacement contents")
        path.write_bytes(new)


def lock_packages(raw):
    parsed = tomllib.loads(raw.decode())
    require(set(parsed) == {"version", "package"}, "unexpected lockfile structure")
    require(type(parsed["version"]) is int, "invalid Cargo.lock version")
    result = {}
    require(type(parsed["package"]) is list, "invalid lockfile package list")
    for package in parsed["package"]:
        require(type(package) is dict, "invalid lockfile package")
        key = (package["name"], package["version"], package.get("source", ""))
        require(key not in result, "duplicate lock package")
        result[key] = package
    return parsed["version"], result


def lock_transition(old, new, plan):
    old_format, previous = lock_packages(old)
    new_format, current = lock_packages(new)
    require(old_format == new_format, "lockfile format changed")
    registry = "registry+https://github.com/rust-lang/crates.io-index"
    old_key = (plan["crate"], plan["installed"], registry)
    new_key = (plan["crate"], plan["fixed"], registry)
    require(old_key in previous and new_key not in previous, "installed package not uniquely pinned")
    require(new_key in current and old_key not in current, "requested version not resolved")
    require(matches(current[new_key].get("checksum"), SHA), "replacement checksum missing")
    require(matches(previous[old_key].get("checksum"), SHA), "baseline checksum missing")
    require({k: v for k, v in previous.items() if k != old_key} ==
            {k: v for k, v in current.items() if k != new_key},
            "resolver changed additional packages; review a separate expanded repair")


def update_dependency(repo, plan, offline):
    lock, old = tracked_file(repo, "Cargo.lock", MAX_LOCK)
    require(digest(old) == plan["lock_sha256"], "lockfile digest mismatch")
    # Verify the expected old registry package before invoking the resolver.
    _, packages = lock_packages(old)
    key = (plan["crate"], plan["installed"], "registry+https://github.com/rust-lang/crates.io-index")
    require(key in packages, "installed registry version not found")
    command = ["cargo", "update", "--manifest-path", "Cargo.toml",
               "--package", f'{plan["crate"]}@{plan["installed"]}', "--precise", plan["fixed"]]
    if offline:
        command.append("--offline")
    subprocess.run(command, cwd=repo, check=True, timeout=300)
    _, new = tracked_file(repo, "Cargo.lock", MAX_LOCK)
    lock_transition(old, new, plan)


def paths_from_nul(raw):
    return set(raw.decode("utf-8").rstrip("\x00").split("\x00")) if raw else set()


def create_candidate(repo, plan_bytes, out, offline):
    require(len(plan_bytes) <= MAX_PLAN, "plan exceeds byte limit")
    plan = validate_plan(parse_json(plan_bytes))
    ensure_base(repo, plan["base"])
    require(not out.exists(), "output directory already exists")
    require(not out.is_relative_to(repo), "output must be outside the source checkout")
    with tempfile.TemporaryDirectory(prefix="yukki-patch-") as temp:
        work = Path(temp) / "candidate"
        git(repo, "worktree", "add", "--detach", "--", str(work), plan["base"])
        try:
            if plan["kind"] == "source":
                edit_sources(work, plan["edits"])
                expected = {edit["path"] for edit in plan["edits"]}
            else:
                update_dependency(work, plan, offline)
                expected = {"Cargo.lock"}
            actual = paths_from_nul(git(work, "diff", "--name-only", "-z", "HEAD", "--"))
            require(actual == expected, "changed paths differ from plan")
            require(not git(work, "ls-files", "--others", "--exclude-standard", "-z"),
                    "unexpected untracked files")
            git(work, "diff", "--check", "HEAD", "--")
            require(not git(work, "diff", "--summary", "HEAD", "--"), "file mode/type changed")
            patch = git(work, "diff", "--no-ext-diff", "--no-textconv",
                        "--full-index", "HEAD", "--")
            require(0 < len(patch) <= MAX_DIFF and b"\x00" not in patch, "invalid patch size")
            patch.decode("utf-8")
            report = {
                "schema": 1, "base": plan["base"], "advisory": plan["advisory"],
                "kind": plan["kind"], "plan_sha256": digest(plan_bytes),
                "patch_sha256": digest(patch), "paths": sorted(actual),
                "regression": plan.get("regression"),
                "state": "candidate_only",
            }
            # Publish only completely generated candidate data; no activation or signing.
            with tempfile.TemporaryDirectory(prefix=".patch-output-", dir=out.parent) as staging:
                ready = Path(staging) / "ready"
                ready.mkdir(mode=0o700)
                (ready / "candidate.diff").write_bytes(patch)
                (ready / "report.json").write_text(
                    json.dumps(report, indent=2) + "\n", encoding="utf-8")
                require(not out.exists(), "output directory already exists")
                os.rename(ready, out)
            print(f"Candidate generated: {out}")
        finally:
            git(repo, "worktree", "remove", "--force", "--", str(work))


def load_bundle(bundle):
    report = parse_json(read_bounded(bundle / "report.json", MAX_PLAN))
    exact_fields(report, ("schema", "base", "advisory", "kind", "plan_sha256",
                          "patch_sha256", "paths", "regression", "state"))
    require(type(report["schema"]) is int and report["schema"] == 1 and
            report["state"] == "candidate_only", "invalid report")
    require(matches(report["base"], COMMIT) and matches(report["advisory"], ADVISORY) and
            matches(report["plan_sha256"], SHA) and matches(report["patch_sha256"], SHA),
            "invalid report identity")
    paths = report["paths"]
    require(type(paths) is list and 1 <= len(paths) <= MAX_EDITS, "invalid report paths")
    if report["kind"] == "source":
        require(all(source_path(p) for p in paths) and
                matches(report["regression"], REGRESSION) and len(report["regression"]) <= 240,
                "invalid source candidate")
    else:
        require(report["kind"] == "dependency" and paths == ["Cargo.lock"] and
                report["regression"] is None, "invalid dependency candidate")
    require(paths == sorted(set(paths)), "noncanonical report paths")
    patch = read_bounded(bundle / "candidate.diff", MAX_DIFF)
    require(patch and digest(patch) == report["patch_sha256"], "patch digest mismatch")
    return report, patch


def apply_candidate(repo, bundle):
    report, patch = load_bundle(bundle)
    ensure_base(repo, report["base"])
    require(not git(repo, "status", "--porcelain", "-z"), "use a clean disposable checkout")
    # Check the patch's actual paths and modes before allowing git to mutate anything.
    with tempfile.TemporaryDirectory(prefix="yukki-verify-") as temp:
        file = Path(temp) / "candidate.diff"
        file.write_bytes(patch)
        require(not git(repo, "apply", "--summary", str(file)), "file mode/type change forbidden")
        stats = git(repo, "apply", "--numstat", "-z", str(file)).decode().split("\x00")
        paths = []
        for row in filter(None, stats):
            fields = row.split("\t")
            require(len(fields) == 3 and fields[0].isdigit() and fields[1].isdigit(),
                    "invalid or binary patch")
            paths.append(fields[2])
        require(sorted(paths) == report["paths"], "patch paths differ from report")
        for path in paths:
            tracked_file(repo, path, MAX_LOCK if path == "Cargo.lock" else MAX_FILE)
        git(repo, "apply", "--check", "--index", str(file))
        git(repo, "apply", "--index", str(file))
    require(paths_from_nul(git(repo, "diff", "--cached", "--name-only", "-z")) ==
            set(report["paths"]), "staged paths differ from report")
    git(repo, "diff", "--cached", "--check")
    print("Candidate applied to review checkout; not deployed or authorized.")


def run_regression(repo, bundle):
    report, _ = load_bundle(bundle)
    if report["regression"] is None:
        print("Dependency candidate: use the lockfile, audit and full test gates.")
        return
    # An exact filter running zero or ignored tests must not pass.
    command = ["cargo", "test", "--locked", "--lib", "--", "--exact", report["regression"]]
    with tempfile.TemporaryFile() as log:
        result = subprocess.run(command, cwd=repo, stdout=log, stderr=subprocess.STDOUT,
                                timeout=1800, check=False)
        log.seek(0)
        output = log.read(2 * 1024 * 1024 + 1)
    require(len(output) <= 2 * 1024 * 1024, "regression output limit exceeded")
    text = output.decode("utf-8", errors="replace")
    print(text, end="")
    require(result.returncode == 0 and "running 1 test" in text and
            re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored;", text),
            "exact regression was not executed successfully")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    produce = sub.add_parser("produce")
    produce.add_argument("--repo", type=Path, default=Path.cwd())
    produce.add_argument("--plan", type=Path, required=True)
    produce.add_argument("--out", type=Path, required=True)
    produce.add_argument("--offline", action="store_true", help="Cargo resolver must use local cache")
    for name in ("apply-review", "regression"):
        command = sub.add_parser(name)
        command.add_argument("--repo", type=Path, default=Path.cwd())
        command.add_argument("--bundle", type=Path, required=True)
    args = parser.parse_args()
    try:
        repo = args.repo.resolve(strict=True)
        require(Path(git(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve() == repo,
                "repo must be the checkout root")
        if args.action == "produce":
            create_candidate(repo, read_bounded(args.plan, MAX_PLAN), args.out.resolve(), args.offline)
        elif args.action == "apply-review":
            apply_candidate(repo, args.bundle.resolve(strict=True))
        else:
            run_regression(repo, args.bundle.resolve(strict=True))
    except (Rejected, OSError, UnicodeError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as error:
        print(f"Patch production rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
