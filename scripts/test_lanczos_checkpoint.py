#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Kill and restart a coordinator against two pinned Overhauled TLS workers."""

import argparse
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("peer_tests", type=Path)
    parser.add_argument("worker", type=Path)
    parser.add_argument("coordinator", type=Path)
    args = parser.parse_args()
    # Reuse the paired worker's certificate, process and cleanup helpers.
    sys.path.insert(0, str(args.peer_tests.resolve()))
    from numerical_spmv_live_test import certificates, start_worker

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        fingerprint = certificates(root)
        rows = 32
        workers = []
        for node in ("node-a", "node-b"):
            port = start_worker(stack, str(args.worker.resolve()), root, node, fingerprint)
            workers.append({
                "node_id": node, "origin": f"https://localhost:{port}",
                "identity_path": str(root / "client-identity.pem"),
                "ca_path": str(root / "ca.pem"), "max_rows": rows,
                "max_nonzeros": rows, "max_workspace_bytes": 2**21, "compute_weight": 1,
            })
        config = root / "config.json"
        config.write_text(json.dumps({
            "job_id": "restart", "max_iterations": rows, "tolerance": 1e-10,
            "seed": 7, "timeout_seconds": 30, "max_workspace_bytes_per_node": 2**21,
            "max_total_workspace_bytes": 2**23, "max_coordinator_workspace_bytes": 2**20,
            "workers": workers,
        }))
        matrix = root / "matrix.ycsr1"
        matrix.write_bytes(
            b"YCSR1\0\0\0" + struct.pack("<QQ", rows, rows)
            + struct.pack(f"<{rows + 1}Q", *range(rows + 1))
            + struct.pack(f"<{rows}I", *range(rows))
            + struct.pack(f"<{rows}d", *range(1, rows + 1))
        )
        state = root / "state"
        state.mkdir(mode=0o700)
        key = root / "auth.key"
        key.write_bytes(os.urandom(32))
        cmd = [args.coordinator.resolve(), matrix, config]
        baseline = json.loads(subprocess.check_output(cmd, timeout=40))
        assert baseline["iterations"] == rows and abs(baseline["eigenvalue"] - rows) < 1e-9
        assert baseline["residual_norm"] < 1e-9

        with subprocess.Popen(cmd + ["--checkpoint", state, key],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 30
                while not (state / "lanczos.chk").is_file():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError("coordinator did not publish a checkpoint")
                    time.sleep(0.001)
            finally:
                proc.kill()
                output, errors = proc.communicate(timeout=5)
            assert proc.returncode == -signal.SIGKILL and not output, (output, errors)

        resume = cmd + ["--resume", state, key]
        recovered = json.loads(subprocess.check_output(resume, timeout=40))
        assert recovered.pop("attempt") != baseline.pop("attempt")
        assert recovered == baseline, (recovered, baseline)
        key.write_bytes(os.urandom(32))
        rejected = subprocess.run(resume, timeout=40, capture_output=True, check=False)
        assert rejected.returncode != 0 and not rejected.stdout, rejected
        print(f"Coordinator restart matched the {rows}-round baseline, residual {recovered['residual_norm']}")


if __name__ == "__main__":
    main()
