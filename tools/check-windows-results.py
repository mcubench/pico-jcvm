#!/usr/bin/env python3
"""Check a returned Windows campaign (run-all.ps1) or single-mode result.

Usage: tools/check-windows-results.py RESULT.zip|DIR [...]
Prints one CHECK:<PASS|FAIL> line per criterion and exits 1 on any failure.
Criteria are the closure conditions in .agent/EXT_REQUESTS.md.
"""
import csv
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
JCMATHLIB_OK = "684886E0A3763013DC98C3837E8A6B6C30CCD899257A5CD89DA6BE8E04F44EED 9000"
failures = 0


def check(ok: bool, name: str, detail: str = "") -> None:
    global failures
    failures += not ok
    print(f"CHECK:{'PASS' if ok else 'FAIL'} {name}{' ' + detail if detail else ''}")


def kv(path: pathlib.Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                if "=" in line and not line.startswith("#"))


def unpack(path: pathlib.Path, into: pathlib.Path) -> None:
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            name = member.filename.replace("\\", "/")
            relative = pathlib.PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts or ":" in name:
                raise ValueError(f"unsafe ZIP entry: {member.filename!r}")
            target = into.joinpath(*relative.parts)
            if name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)
    for inner in list(into.rglob("*.zip")):  # campaign ZIP holds per-mode ZIPs
        target = inner.with_suffix("")
        target.mkdir(exist_ok=True)
        unpack(inner, target)


def check_run(run: pathlib.Path) -> None:
    ident = kv(run / "run-identity.txt")
    mode = ident.get("mode", "?")
    tag = f"{mode}[{run.name}]"
    if ident.get("setup_exit_code"):
        check(False, f"{tag}.cap_setup", ident["setup_exit_code"])
        return
    check(ident.get("client_exit_code") == "0", f"{tag}.client_exit", ident.get("client_exit_code", "missing"))
    before = kv(run / "health-before.txt")
    boot = before.get("health_boot_count")
    errors = before.get("health_sw_error")
    expected_setup = errors == "0" or (
        errors == "14" and before.get("health_last_error_sw") == "6999"
    )
    check(expected_setup, f"{tag}.known_setup_health", f"count={errors}")
    check(boot == "1", f"{tag}.cold_start", f"boot_count={boot}")
    checks = ["health-after"]
    if mode in ("all", "delete"):
        checks.append("health-after-uninstall")
    for name in checks:
        health = kv(run / f"{name}.txt")
        check(boot is not None and health.get("health_boot_count") == boot,
              f"{tag}.{name}.no_reset",
              f"boot_count={health.get('health_boot_count', 'missing')} start={boot}")
        check(errors is not None and health.get("health_sw_error") == errors,
              f"{tag}.{name}.no_new_internal_error_sw",
              f"count={health.get('health_sw_error', 'missing')} start={errors}")
    serial = run / "serial.log"
    if serial.is_file() and serial.stat().st_size:
        faults = [l for l in serial.read_text(errors="replace").splitlines() if "FAULT" in l]
        check(not faults, f"{tag}.serial_no_fault", faults[0][:120] if faults else "")
    else:
        print(f"CHECK:INFO {tag}.serial_unavailable")
    if mode == "pqc":
        csvs = [str(p) for p in run.glob("*ALGSUPPORT*.csv")]
        rc = subprocess.run([sys.executable, str(HERE / "check-jcalgtest-pqc-support.py"), *csvs]).returncode if csvs else 1
        check(rc == 0, f"{tag}.pqc_rows_yes")
    elif mode == "pqcperf":
        lists = list(run.glob("*PQCONLY*already_measured.list"))
        count = len(lists[0].read_text().splitlines()) if len(lists) == 1 else 0
        check(count == 33, f"{tag}.pqcperf_measurements", f"count={count}")
        csvs = list(run.glob("*PQCONLY*.csv"))
        results = csvs[0].read_text(errors="replace").splitlines() if len(csvs) == 1 else []
        cases = sum(line.startswith("method name:;") for line in results)
        measured = sum(line.startswith("operation stats (ms/op):;") for line in results)
        check(cases == measured == 33, f"{tag}.pqcperf_clean", f"cases={cases} measured={measured}")
    elif mode == "jcmathlib":
        out = run / "jcmathlib-apdu.txt"
        check(out.is_file() and JCMATHLIB_OK in out.read_text(errors="replace"), f"{tag}.jcmathlib_shift")
    elif mode in ("all", "symmetric", "delete"):
        logs = "".join(p.read_text(errors="replace") for p in run.glob("ALGTEST_log_*.log"))
        check("Total test time:" in logs or "Testing complete" in logs, f"{tag}.testing_complete")
        check(not re.search(r"SW\s*=\s*(?:6f00|6999)", logs, re.I), f"{tag}.log_no_internal_error_sw")
    if mode in ("all", "delete"):
        secs = ident.get("uninstall_seconds", "")
        check(ident.get("uninstall_exit_code", "0") == "0", f"{tag}.gp_delete_exit")
        check(bool(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", secs)) and 0 < float(secs) < 10, f"{tag}.gp_delete_time", f"seconds={secs or 'missing'}")
        listing = run / "gp-list-after-uninstall.txt"
        text = listing.read_text(errors="replace") if listing.is_file() else ""
        check("ISD:" in text and "APP:" not in text and "PKG:" not in text, f"{tag}.gp_list_isd_only")


def check_reconnect(path: pathlib.Path) -> None:
    rows = []
    if path.is_file():
        with path.open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
    good = [row for row in rows if (row.get("SelectResponse") or "").endswith("9000")]
    check(len(rows) == len(good) == 3 and
          {row.get("Run") for row in good} == {"1", "2", "3"},
          "reconnect.three_cold_timings", f"rows={len(rows)} ok={len(good)}")


def main(args: list[str]) -> int:
    if not args:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        for i, arg in enumerate(args):
            root = pathlib.Path(arg)
            if root.suffix == ".zip":
                dest = pathlib.Path(tmp) / str(i)
                dest.mkdir()
                unpack(root, dest)
                root = dest
            runs = sorted({p.parent for p in root.rglob("run-identity.txt")})
            check(bool(runs), f"{arg}.has_runs", f"runs={len(runs)}")
            for run in runs:
                check_run(run)
            reconnect = set(root.rglob("reconnect.csv"))
            for summary in root.rglob("campaign-summary.txt"):
                if re.search(r"^reconnect exit_code=", summary.read_text(errors="replace"), re.M):
                    reconnect.add(summary.with_name("reconnect.csv"))
            for path in sorted(reconnect):
                check_reconnect(path)
    print(f"CHECK:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
