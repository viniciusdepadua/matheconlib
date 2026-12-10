#!/usr/bin/env python3
"""Compare main and the issue #466 patch on ONE already provisioned Linux runner.

Run in a disposable checkout with the patch applied, not in a worktree being
edited concurrently. The only files temporarily swapped are the driver and its
Python tests. No commits, pushes, remote actions, or package installations.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import time

BASE = "d47f8f32bfc5e80769a8d651b881aa18de13c0c7"
DRIVER = "scripts/check-proof-integrity.py"
TESTS = "scripts/tests/test_proof_integrity.py"
SWAP = (DRIVER, TESTS)


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def group_rss_kib(pgid):
    """Sample summed RSS of the process group; shared pages can count twice."""
    pages = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            # /proc/PID/stat fields after the last ')' start at field 3 (state).
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if int(fields[2]) == pgid:
                pages += max(0, int(fields[21]))
        except (OSError, ValueError, IndexError):
            # Processes can exit between the directory listing and the read.
            continue
    return pages * os.sysconf("SC_PAGE_SIZE") // 1024


def measure(root, out, label, command, results):
    log_path = out / f"{label}.log"
    time_path = out / f"{label}.time"
    print(f"\n== {label} ==", flush=True)
    start = time.perf_counter()
    peak_group = 0
    with log_path.open("wb") as log:
        proc = subprocess.Popen(
            ["/usr/bin/time", "-f", "%e %M", "-o", str(time_path), *command],
            cwd=root, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            while proc.poll() is None:
                peak_group = max(peak_group, group_rss_kib(proc.pid))
                time.sleep(0.1)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            raise
    elapsed = time.perf_counter() - start
    row = {"command": command, "exit_code": proc.returncode,
           "observed_wall_s": round(elapsed, 3),
           "sampled_process_group_peak_rss_kib": peak_group}
    if time_path.exists():
        # GNU time can prepend a diagnostic line when the command fails.
        values = time_path.read_text().splitlines()[-1].split()
        if len(values) == 2:
            row.update(gnu_time_wall_s=float(values[0]), gnu_time_max_rss_kib=int(values[1]))
    results[label] = row
    dump(out / "timings.json", results)
    print(json.dumps(row, sort_keys=True), flush=True)
    if proc.returncode != 0:
        print(log_path.read_text(errors="replace")[-8000:], file=sys.stderr)
        raise RuntimeError(f"{label} failed; see {log_path}")
    if "gnu_time_max_rss_kib" not in row:
        raise RuntimeError(f"GNU time did not produce measurements for {label}")
    return log_path


def check_report(path):
    raw = path.read_bytes()
    report = json.loads(raw)
    if report.get("status") != "passed" or report.get("stage") != "complete":
        raise RuntimeError(f"incomplete or failed report: {path}")
    if not report.get("sources") or report.get("elaboration_sources") != report["sources"]:
        raise RuntimeError(f"incomplete source coverage: {path}")
    return raw, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--base", default=BASE, help="revision containing main's original driver/tests")
    parser.add_argument("--out", type=Path, required=True, help="new directory OUTSIDE the checkout")
    parser.add_argument("--skip-build", action="store_true", help="only if all project modules are already built")
    parser.add_argument("--skip-cache-parity", action="store_true", help="omit additional cold/warm source-cache runs")
    parser.add_argument("--reverse", action="store_true", help="run patched then main instead of main then patched")
    args = parser.parse_args()
    if sys.platform != "linux" or not Path("/usr/bin/time").is_file():
        parser.error("Linux with GNU /usr/bin/time is required")
    root, out = args.root.resolve(), args.out.resolve()
    if out.is_relative_to(root):
        parser.error("--out must be outside the checkout")
    if Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel")).strip()).resolve() != root:
        parser.error("--root must be the root of the checkout")
    base = git(root, "rev-parse", "--verify", args.base + "^{commit}").decode().strip()
    head = git(root, "rev-parse", "HEAD").decode().strip()
    changed = set(os.fsdecode(git(root, "diff", "--name-only", "--no-renames", "-z", base, "--")).split("\0")) - {""}
    untracked = set(os.fsdecode(git(root, "ls-files", "--others", "--exclude-standard", "-z")).split("\0")) - {""}
    if changed != set(SWAP) or untracked:
        parser.error(f"expected only patched driver/tests, got changed={sorted(changed)}, untracked={sorted(untracked)}")
    original = {name: git(root, "show", f"{base}:{name}") for name in SWAP}
    patched = {name: (root / name).read_bytes() for name in SWAP}
    # Both variants keep the same HEAD, Lean source files, and build artifacts.
    versions = {"main": original, "patched": patched}
    order = ("patched", "main") if args.reverse else ("main", "patched")
    out.mkdir(parents=True, exist_ok=False)
    metadata = {
        "base": base, "checkout_head": head, "order": order, "jobs": 3,
        "source_audit_cold": "no --source-cache; OS page cache not flushed",
        "runner": {"platform": platform.platform(), "logical_cpus": os.cpu_count(),
                   "ImageOS": os.environ.get("ImageOS"), "ImageVersion": os.environ.get("ImageVersion"),
                   "memory": Path("/proc/meminfo").read_text().splitlines()[0]},
        "toolchain": (root / "lean-toolchain").read_text().strip(),
        "lean_version": subprocess.check_output(["lean", "--version"], cwd=root, text=True).strip(),
        "lake_version": subprocess.check_output(["lake", "--version"], cwd=root, text=True).strip(),
        "files_sha256": {label: {name: sha(data) for name, data in files.items()}
                         for label, files in versions.items()},
        "memory_note": "GNU time %M is max RSS of an individual process, not the sum of concurrent workers. "
                       "Group RSS is sampled every ~100ms; shared pages can count multiple times and peaks may be missed.",
    }
    dump(out / "metadata.json", metadata)
    results, reports = {}, {}
    py = sys.executable

    def select(label):
        for name, data in versions[label].items():
            (root / name).write_bytes(data)

    def audit(label, phase, cache=None):
        tag = f"{label}-{phase}"
        report_path = out / f"{tag}.json"
        command = [py, DRIVER, "--audit-only", "--jobs", "3", "--report", str(report_path)]
        if cache is not None:
            command += ["--source-cache", str(cache)]
        log = measure(root, out, tag, command, results)
        raw, report = check_report(report_path)
        reports[tag] = raw
        if cache is not None:
            n = len(report["sources"])
            hits = 0 if phase == "cache-cold" else n
            expected = f"Source audit cache: {hits} hits, {n - hits} misses."
            if expected not in log.read_text(errors="replace"):
                raise RuntimeError(f"expected cache behavior missing from {log}: {expected}")
        return report

    try:
        if not args.skip_build:
            measure(root, out, "build-once", [py, DRIVER, "--build-only"], results)
        # The primary comparison matches the merge-queue invocation, without a source cache.
        for label in order:
            select(label)
            audit(label, "uncached")
        if reports["main-uncached"] != reports["patched-uncached"]:
            raise RuntimeError("Uncached reports differ byte for byte; inspect the two JSON files")
        print("Uncached byte-for-byte equality: PASS", flush=True)
        # Run the original suite on main and the adapted suite on the patch.
        for label in order:
            select(label)
            log = measure(root, out, f"{label}-tests", [py, TESTS], results)
            text = log.read_text(errors="replace")
            match = re.search(r"Ran (\d+) tests? in", text)
            expected_tests = 28 if label == "main" else 34
            if (not match or int(match[1]) != expected_tests
                    or not re.search(r"^OK\s*$", text, re.MULTILINE)):
                raise RuntimeError(f"expected {expected_tests} tests and unqualified OK in {log}")
            results[f"{label}-tests"]["tests_ran"] = int(match[1])
            dump(out / "timings.json", results)
        if not args.skip_cache_parity:
            for label in order:
                select(label)
                cache = out / f"{label}-source-cache.json"
                audit(label, "cache-cold", cache)
                audit(label, "cache-warm", cache)
        baseline = reports["main-uncached"]
        equality = {label: {"sha256": sha(raw), "bytes": len(raw), "identical_to_main": raw == baseline}
                    for label, raw in reports.items()}
        dump(out / "report-equality.json", equality)
        if not all(row["identical_to_main"] for row in equality.values()):
            raise RuntimeError("At least one audit report differs byte for byte")
        comparisons = {}
        for phase in ("uncached", "tests", "cache-cold", "cache-warm"):
            a, b = results.get(f"main-{phase}"), results.get(f"patched-{phase}")
            if a is not None and b is not None:
                old, new = a["gnu_time_wall_s"], b["gnu_time_wall_s"]
                comparisons[phase] = {
                    "main_wall_s": old, "patched_wall_s": new,
                    "speedup": old / new if new else None,
                    "main_max_rss_kib": a["gnu_time_max_rss_kib"],
                    "patched_max_rss_kib": b["gnu_time_max_rss_kib"],
                    "main_sampled_group_peak_rss_kib": a["sampled_process_group_peak_rss_kib"],
                    "patched_sampled_group_peak_rss_kib": b["sampled_process_group_peak_rss_kib"],
                }
        dump(out / "comparison.json", comparisons)
        print("All requested reports are byte-for-byte identical.", flush=True)
        print(json.dumps(comparisons, indent=2, sort_keys=True), flush=True)
    finally:
        select("patched")
        if any((root / name).read_bytes() != data for name, data in patched.items()):
            raise RuntimeError("Failed to restore the patched driver/tests")


if __name__ == "__main__":
    main()
