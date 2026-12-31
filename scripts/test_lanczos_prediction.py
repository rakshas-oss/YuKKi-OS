#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Real TLS checkpoint recovery with a conservative two-snapshot forecast."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

from test_lanczos_environment import environment, observation


def trend(generation, distinct=True):
    current = environment(generation, [
        observation("node-a", 0, "rack-a"),
        observation("node-b", 6500, "rack-a"),
        observation("node-c", 2000, "rack-b"),
        observation("node-d", 2500, "rack-b"),
    ])
    previous = environment(generation - 1, [
        observation("node-a", 0, "rack-a"),
        observation("node-b", 1000, "rack-a"),
        observation("node-c", 0, "rack-b"),
        observation("node-d", 2500, "rack-b"),
    ])["snapshot"]
    previous["observed_at_unix_ms"] = current["snapshot"]["observed_at_unix_ms"] - (4000 if distinct else 0)
    current["prediction"] = {
        "horizon_seconds": 2, "trigger_pressure_bps": 8000,
        "previous_snapshot": previous,
    }
    return current


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("peer_tests", type=Path)
    parser.add_argument("worker", type=Path)
    parser.add_argument("coordinator", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.peer_tests.resolve()))
    from numerical_spmv_live_test import certificates, start_worker

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        fingerprint = certificates(root)
        primary_b = stack.enter_context(ExitStack())
        workers = []
        for node in ("node-a", "node-b", "node-c", "node-d"):
            owner = primary_b if node == "node-b" else stack
            port = start_worker(owner, str(args.worker.resolve()), root, node,
                                fingerprint, backend="cpu-fp64")
            workers.append({
                "node_id": node, "origin": f"https://localhost:{port}",
                "identity_path": str(root / "client-identity.pem"),
                "ca_path": str(root / "ca.pem"), "backend": "cpu-fp64",
                "max_rows": 3, "max_nonzeros": 5,
                "max_workspace_bytes": 2**21, "compute_weight": 1,
            })
        config = {
            "job_id": "predictive-readiness", "max_iterations": 3,
            "tolerance": 1e-10, "seed": 7, "timeout_seconds": 20,
            "max_workspace_bytes_per_node": 2**21,
            "max_total_workspace_bytes": 2**23,
            "max_coordinator_workspace_bytes": 2**20,
            "workers": workers[:2], "standby_workers": workers[2:],
        }
        path = root / "config.json"
        matrix = root / "matrix.ycsr1"
        matrix.write_bytes(
            b"YCSR1\0\0\0" + struct.pack("<2Q4Q5I5d", 3, 5, 0, 2, 4, 5,
                                        0, 1, 0, 1, 2, 3., 1., 1., 3., 1.)
        )
        state = root / "state"
        state.mkdir(mode=0o700)
        key = root / "auth.key"
        key.write_bytes(os.urandom(32))
        cmd = [args.coordinator.resolve(), matrix, path]

        def solve(extra=()):
            path.write_text(json.dumps(config))
            return json.loads(subprocess.check_output(cmd + list(extra), timeout=30))

        def reject():
            path.write_text(json.dumps(config))
            result = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
            assert result.returncode != 0 and not result.stdout.strip(), result

        config["recovery_environment"] = trend(2)
        baseline = solve(["--checkpoint", state, key])
        assert baseline.pop("failovers") == []
        readiness = baseline.pop("predictive_readiness")
        baseline_attempt = baseline.pop("attempt")
        assert readiness["prepared_assignments"] >= 1
        assert readiness["prepared_replacements_used"] == 0
        assert readiness["last_plan"]["assignments"][0]["standby_node"] == "node-d"
        assert abs(baseline["eigenvalue"] - 4.) < 1e-10

        # A valid forecast is not authority to recover an authentication failure.
        config["recovery_environment"] = trend(3)
        wrong = root / "wrong-identity.pem"
        wrong.write_bytes((root / "wrong.pem").read_bytes() + (root / "wrong.key").read_bytes())
        identity = workers[1]["identity_path"]
        workers[1]["identity_path"] = str(wrong)
        reject()
        workers[1]["identity_path"] = identity

        primary_b.close()
        refused = stack.enter_context(socket.socket())
        refused.bind(("127.0.0.1", 0))
        workers[1]["origin"] = f"https://127.0.0.1:{refused.getsockname()[1]}"

        for generation, extra in ((4, ["--resume", state, key]), (5, [])):
            config["recovery_environment"] = trend(generation)
            result = solve(extra)
            attempt = result.pop("attempt")
            readiness = result.pop("predictive_readiness")
            events = result.pop("failovers")
            assert result == baseline and attempt != baseline_attempt, result
            assert len(events) == 1 and readiness["prepared_replacements_used"] == 1
            event = events[0]
            assert event["round"] == (2 if extra else 0), event
            assert event["replacement_node"] == "node-d", event
            assert event["new_attempt"] == attempt
            assert event["environment"]["mode"] == "prediction_prepared", event
            assert not event["environment"]["chaos_used"]
            predictive = event["prediction"]
            assert predictive["generation"] == generation
            assert predictive["prepared_before_round"] == event["round"]
            assignment = predictive["assignment"]
            assert assignment["active_current_pressure_bps"] < 8000
            assert assignment["active_projected_pressure_bps"] >= 8000
            assert assignment["standby_node"] == "node-d"

        # Without two distinct samples, choose the measured best C,
        # not speculative D, and report no usable forecast.
        config["recovery_environment"] = trend(6, distinct=False)
        result = solve()
        event = result["failovers"][0]
        assert event["replacement_node"] == "node-c"
        assert event["environment"]["mode"] == "environment_ranked"
        assert "prediction" not in event
        assert result["predictive_readiness"]["usable_forecast_boundaries"] == 0
        config["recovery_environment"] = trend(7)
        config["recovery_environment"]["prediction"]["horizon_seconds"] = 61
        reject()
    print("Predictive readiness precedes failure, revalidates recovery, and preserves the eigenpair")


if __name__ == "__main__":
    main()
