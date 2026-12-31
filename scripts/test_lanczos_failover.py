#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Recover a saved distributed solve after a pinned TLS worker stops."""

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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("peer_tests", type=Path)
    parser.add_argument("worker", type=Path)
    parser.add_argument("coordinator", type=Path)
    parser.add_argument("--backend-profiles", action="store_true",
                        help="Require explicit worker FP64 profiles (new paired worker)")
    parser.add_argument("--cuda-primary", action="store_true",
                        help="Require a real CUDA device for node-b; recover onto CPU")
    args = parser.parse_args()
    explicit = args.backend_profiles or args.cuda_primary
    sys.path.insert(0, str(args.peer_tests.resolve()))
    from numerical_spmv_live_test import certificates, start_worker

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        fingerprint = certificates(root)
        primary_b = stack.enter_context(ExitStack())
        workers = []
        for node in ("node-a", "node-b", "node-c"):
            owner = primary_b if node == "node-b" else stack
            backend = "cuda-fp64" if args.cuda_primary and node == "node-b" else "cpu-fp64"
            worker_args = (owner, str(args.worker.resolve()), root, node, fingerprint)
            port = start_worker(*worker_args, backend=backend) if explicit else start_worker(*worker_args)
            workers.append({
                "node_id": node,
                "origin": f"https://localhost:{port}",
                "identity_path": str(root / "client-identity.pem"),
                "ca_path": str(root / "ca.pem"),
                "max_rows": 3, "max_nonzeros": 5,
                "max_workspace_bytes": 2**21, "compute_weight": 1,
            })
            if explicit:
                workers[-1]["backend"] = backend
        initial = {
            "job_id": "worker-failover", "max_iterations": 3,
            "tolerance": 1e-10, "seed": 7, "timeout_seconds": 20,
            "max_workspace_bytes_per_node": 2**21,
            "max_total_workspace_bytes": 2**23,
            "max_coordinator_workspace_bytes": 2**20,
            "workers": workers[:2], "standby_workers": workers[2:],
        }
        config = root / "config.json"
        config.write_text(json.dumps(initial))
        matrix = root / "matrix.ycsr1"
        matrix.write_bytes(
            b"YCSR1\0\0\0" + struct.pack("<2Q4Q5I5d", 3, 5, 0, 2, 4, 5,
                                        0, 1, 0, 1, 2, 3., 1., 1., 3., 1.)
        )
        state = root / "state"
        state.mkdir(mode=0o700)
        key = root / "auth.key"
        key.write_bytes(os.urandom(32))
        cmd = [args.coordinator.resolve(), matrix, config]
        baseline = json.loads(subprocess.check_output(cmd + ["--checkpoint", state, key], timeout=30))
        assert baseline.pop("failovers") == []
        assert baseline["iterations"] == 3 and abs(baseline["eigenvalue"] - 4.) < 1e-10
        baseline_attempt = baseline.pop("attempt")
        assert (state / "lanczos.chk").is_file()

        # A certificate rejected by the original worker must not cause a
        # standby retry. Both clients trust the same CA, but pinning differs.
        wrong = root / "wrong-identity.pem"
        wrong.write_bytes((root / "wrong.pem").read_bytes() + (root / "wrong.key").read_bytes())
        old_identity = workers[1]["identity_path"]
        workers[1]["identity_path"] = str(wrong)
        config.write_text(json.dumps(initial))
        denied = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
        assert denied.returncode != 0 and not denied.stdout, denied
        workers[1]["identity_path"] = old_identity

        if explicit:
            # Backend mismatch is a terminal protocol error, never an excuse
            # to fall over to a healthy standby. NPU profiles are not admitted.
            original_backend = workers[1]["backend"]
            mismatch = "cpu-fp64" if original_backend == "cuda-fp64" else "cuda-fp64"
            for wrong_backend in (mismatch, "npu-fp64"):
                workers[1]["backend"] = wrong_backend
                config.write_text(json.dumps(initial))
                denied = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
                assert denied.returncode != 0 and not denied.stdout, denied
            # A resume may explicitly change an endpoint's backend profile
            # without changing the authenticated logical partition format.
            workers[1]["backend"] = original_backend
            config.write_text(json.dumps(initial))

        primary_b.close()
        # Reserve an unused IPv4 port without listening. This avoids a race
        # with another process taking the stopped worker's old port.
        refused = stack.enter_context(socket.socket())
        refused.bind(("127.0.0.1", 0))
        workers[1]["origin"] = f"https://127.0.0.1:{refused.getsockname()[1]}"
        config.write_text(json.dumps(initial))

        for extra, expected_round in ((["--resume", state, key], 2), ([], 0)):
            recovered = json.loads(subprocess.check_output(cmd + extra, timeout=30))
            events = recovered.pop("failovers")
            attempt = recovered.pop("attempt")
            assert attempt != baseline_attempt
            assert events == [{
                "round": expected_round, "partition_id": 1,
                "unavailable_node": "node-b", "replacement_node": "node-c",
                "new_attempt": attempt,
            }], events
            if args.cuda_primary:
                # Mixed FP64 backends need not have bitwise-identical summation.
                assert abs(recovered["eigenvalue"] - baseline["eigenvalue"]) < 1e-10
                assert recovered["residual_norm"] < 1e-10
                assert recovered["matrix_digest_sha256"] == baseline["matrix_digest_sha256"]
                assert recovered["iterations"] == baseline["iterations"]
            else:
                assert recovered == baseline, (recovered, baseline)

        # No standby means a fresh invocation must stop on the same refusal.
        initial["standby_workers"] = []
        config.write_text(json.dumps(initial))
        exhausted = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
        assert exhausted.returncode != 0 and not exhausted.stdout
        print("Checkpoint continuation and fresh solve recovered with a real TLS standby")


if __name__ == "__main__":
    main()
