#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise opt-in recovery ranking with real TLS workers and a durable solve."""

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
import time


def observation(node, pressure, domain, available=2**21):
    return {
        "node_id": node,
        "available_workspace_bytes": available,
        "queue_pressure_bps": pressure,
        "network_pressure_bps": pressure,
        "execution_pressure_bps": pressure,
        "thermal_pressure_bps": pressure,
        "power_pressure_bps": pressure,
        "recent_failure_pressure_bps": pressure,
        "failure_domain": domain,
    }


def environment(generation, observations):
    return {
        "max_age_seconds": 30,
        "snapshot": {
            "version": 1,
            "generation": generation,
            "observed_at_unix_ms": time.time_ns() // 1_000_000,
            "observations": observations,
        },
    }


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
            "job_id": "environment-recovery", "max_iterations": 3,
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

        def rejected():
            path.write_text(json.dumps(config))
            result = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
            assert result.returncode != 0 and not result.stdout.strip(), result

        baseline = solve(["--checkpoint", state, key])
        assert baseline.pop("failovers") == []
        baseline_attempt = baseline.pop("attempt")
        assert abs(baseline["eigenvalue"] - 4.) < 1e-10

        # An authenticated protocol failure is not environmental recovery.
        config["recovery_environment"] = environment(1, [
            observation("node-b", 5_000, "rack-a"),
            observation("node-c", 8_000, "rack-a"),
            observation("node-d", 500, "rack-b"),
        ])
        wrong = root / "wrong-identity.pem"
        wrong.write_bytes((root / "wrong.pem").read_bytes() + (root / "wrong.key").read_bytes())
        identity = workers[1]["identity_path"]
        workers[1]["identity_path"] = str(wrong)
        rejected()
        workers[1]["identity_path"] = identity

        primary_b.close()
        refused = stack.enter_context(socket.socket())
        refused.bind(("127.0.0.1", 0))
        workers[1]["origin"] = f"https://127.0.0.1:{refused.getsockname()[1]}"

        # Prefer the independent, cooler standby over lexicographically first C.
        # Then invert the observations and demonstrate that the same job chooses C.
        for generation, chosen, extra in (
            (2, "node-d", ["--resume", state, key]), (3, "node-c", []),
        ):
            other = "node-c" if chosen == "node-d" else "node-d"
            config["recovery_environment"] = environment(generation, [
                observation("node-b", 5_000, "rack-a"),
                observation(chosen, 500, "rack-b"),
                observation(other, 8_000, "rack-a"),
            ])
            result = solve(extra)
            attempt = result.pop("attempt")
            events = result.pop("failovers")
            assert result == baseline and attempt != baseline_attempt, result
            assert len(events) == 1, events
            event = events[0]
            assert event["round"] == (2 if extra else 0), event
            assert event["replacement_node"] == chosen, event
            assert event["new_attempt"] == attempt, event
            decision = event["environment"]
            assert decision["mode"] == "environment_ranked", decision
            assert decision["generation"] == generation, decision
            assert decision["admitted_candidates"] == decision["scored_candidates"] == 2
            assert decision["effective_weights"]["thermal"] == 36_000, decision
            assert decision["selected_pressures_bps"]["shared_failure_domain"] == 0
            assert not decision["chaos_used"]

        # Current insufficient workspace vetoes both standbys; no eigenpair.
        config["recovery_environment"] = environment(4, [
            observation("node-c", 0, "rack-b", available=0),
            observation("node-d", 0, "rack-c", available=0),
        ])
        rejected()

        # No environmental observations: retain existing canonical preference.
        config["recovery_environment"] = environment(5, [])
        result = solve()
        event = result["failovers"][0]
        assert event["replacement_node"] == "node-c"
        assert event["environment"]["mode"] == "missing_observation"
        assert not event["environment"]["chaos_used"]

        # Reject old evidence at ingestion, not treat its timestamp as current.
        config["recovery_environment"]["snapshot"]["observed_at_unix_ms"] -= 60_000
        rejected()
    print("Environment-titrated TLS checkpoint recovery, changed ranking and capacity veto passed")


if __name__ == "__main__":
    main()
