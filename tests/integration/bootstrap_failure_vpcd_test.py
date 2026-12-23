#!/usr/bin/env python3
"""R042-1-2: a VM bootstrap that does not return 9000 must not start card
service. Needs a CHOUPI_ENABLE_TEST_HOOKS PC build: CHOUPI_TEST_BOOTSTRAP_ENTRY
enters the VM through another token triple so the bootstrap genuinely fails.
The emulator must then exit with an error before it connects to VPCD, so no
APDU reaches the card manager or an applet. The unchanged entry is the
control: it connects and SELECT ISD answers 9000."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

# (label, CHOUPI_TEST_BOOTSTRAP_ENTRY or None for the real entry)
CASES = (
    ("bad-method-token", "0x01007F"),
    ("absent-package", "0x3F0000"),
    ("real-entry", None),
)


def run_case(label: str, entry: str | None, started: str) -> str | None:
    memory = ROOT / f"build/bootstrap-failure-{label}.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / f"artifacts/logs/bootstrap-failure-{label}-{started}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("CHOUPI_TEST_BOOTSTRAP_ENTRY", None)
    if entry is not None:
        env["CHOUPI_TEST_BOOTSTRAP_ENTRY"] = entry
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"),
                   "-m", str(memory), "-s", "--vpcd", f"{host}:{port}",
                   "--applet-aid", vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
                   "--cap-code",
                   str(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"),
                   "--rom-mask", str(ROOT / "build/choupi-pc/flash")]
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log,
                                       stderr=log, env=env)
        try:
            try:
                connection, _ = vpcd.accept_vpcd(listener, process, 90,
                                                 log_path, label)
            except RuntimeError:
                if entry is None:
                    raise
                text = log_path.read_text(errors="replace")
                if process.returncode == 0:
                    return "emulator exited 0 after a failed bootstrap"
                if "ERROR: VM bootstrap status=" not in text:
                    return "exit without the bootstrap refusal message"
                if "refusing to start card service" not in text:
                    return "exit without refusing card service"
                return None
            with connection:
                if entry is not None:
                    connection.settimeout(30)
                    vpcd.send_message(connection, b"\x01")
                    vpcd.send_message(connection, b"\x04")
                    try:
                        atr = vpcd.receive_message(connection)
                        response = vpcd.exchange(
                            connection, bytes.fromhex("00A4040000"), label)
                    except (OSError, RuntimeError):
                        return "connected to VPCD after a failed bootstrap"
                    return (f"card service after a failed bootstrap: ATR "
                            f"{atr.hex()} SELECT {response.hex().upper()}")
                connection.settimeout(60)
                vpcd.send_message(connection, b"\x01")
                vpcd.send_message(connection, b"\x04")
                vpcd.receive_message(connection)
                response = vpcd.exchange(connection, bytes.fromhex("00A4040000"),
                                         "SELECT ISD")
                if response[-2:] != b"\x90\x00":
                    return f"real entry SELECT ISD {response.hex().upper()}"
                return None
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    started = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    failed = 0
    for label, entry in CASES:
        problem = run_case(label, entry, started)
        if problem is None:
            print(f"TEST:PASS {label}")
        else:
            failed += 1
            print(f"TEST:FAIL {label}: {problem}")
    print(f"TEST:SUMMARY pass={len(CASES) - failed} fail={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
