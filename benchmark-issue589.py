#!/usr/bin/env python3
"""Measure the proof-integrity test suite serially and in class-level processes (issue #589).

Run on ONE already provisioned Linux checkout of the #580 branch. Each pair is a
serial run (one Python process, all classes, as CI runs the suite today) and a
parallel run (one Python process per test class, at most --workers at a time).
The order inside a pair alternates from one pair to the next.

For every run the script records wall time, time by class, the tests and subtests
that ran, exit codes, and peak memory of the whole process tree, Lean and Lake
children included. It then repeats the parallel run once with a deliberately
failing test and checks that the overall result is nonzero.

Nothing in the checkout is edited: the failing test is added in memory only.
No commits, pushes, remote actions, or package installations. Where passwordless
sudo and cgroup v2 exist (GitHub-hosted Ubuntu runners), each run is placed in a
temporary cgroup that is removed afterwards.
"""
import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import statistics
import subprocess
import sys
import threading
import time

TESTS = "scripts/tests/test_proof_integrity.py"
DRIVER = "scripts/check-proof-integrity.py"
CLASSES = ["CheckerCommandTest", "CompiledProofIntegrityTest",
           "DriverIntegrationTest", "SourceInventoryTest"]
INJECTED = "test_zz_benchmark_deliberate_failure"
SCRIPT = str(Path(__file__).resolve())


# --------------------------------------------------------------------------
# Worker: runs the unmodified test file in this process and records what ran.
# --------------------------------------------------------------------------

def worker_main(argv):
    import types
    import unittest

    parser = argparse.ArgumentParser(prog="_worker")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--inject-failure")
    parser.add_argument("classes", nargs="*")
    args = parser.parse_args(argv)

    class RecordingResult(unittest.TextTestResult):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.records, self.current, self.outside = [], None, []

        def startTest(self, test):
            self.current = {"id": test.id(), "outcome": None, "subtests": [],
                            "start": time.monotonic()}
            self.records.append(self.current)
            super().startTest(test)

        def stopTest(self, test):
            super().stopTest(test)
            record, self.current = self.current, None
            record["stop"] = time.monotonic()
            if record["outcome"] is None:
                failed = any(not sub["ok"] for sub in record["subtests"])
                record["outcome"] = "subtest-failure" if failed else "unknown"

        def _mark(self, test, outcome):
            if self.current is not None and self.current["id"] == test.id():
                self.current["outcome"] = outcome
            else:
                # setUpClass, tearDownClass and module-level errors have no test.
                self.outside.append({"where": str(test), "outcome": outcome})

        def addSuccess(self, test):
            super().addSuccess(test)
            self._mark(test, "success")

        def addFailure(self, test, err):
            super().addFailure(test, err)
            self._mark(test, "failure")

        def addError(self, test, err):
            super().addError(test, err)
            self._mark(test, "error")

        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            self._mark(test, "skipped")

        def addExpectedFailure(self, test, err):
            super().addExpectedFailure(test, err)
            self._mark(test, "expected-failure")

        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            self._mark(test, "unexpected-success")

        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if self.current is not None:
                self.current["subtests"].append({"id": subtest.id(), "ok": err is None})

    path = args.root / TESTS
    # `python3 scripts/tests/test_proof_integrity.py` has its directory first on sys.path.
    sys.path[0] = str(path.parent)
    begin = time.monotonic()
    # Compile from source as `python3 FILE` does: no bytecode file is left in the checkout.
    module = types.ModuleType("test_proof_integrity")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    if args.inject_failure:
        def deliberate_failure(self):
            self.fail("deliberate failure injected by the benchmark")
        setattr(getattr(module, args.inject_failure), INJECTED, deliberate_failure)
    runner = unittest.TextTestRunner(verbosity=2, resultclass=RecordingResult)
    # Same entry point as the test file; class names select tests as on its command line.
    program = unittest.main(module=module, argv=[str(path), *args.classes],
                            testRunner=runner, exit=False)
    result = program.result
    record = {
        "classes": args.classes, "begin": begin, "end": time.monotonic(),
        "tests": result.records, "outside_tests": result.outside,
        "tests_run": result.testsRun, "successful": result.wasSuccessful(),
    }
    args.record.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return 0 if result.wasSuccessful() else 1


# --------------------------------------------------------------------------
# Shim: move this process into the run's cgroup, then become the command.
# --------------------------------------------------------------------------

def shim_main(argv):
    cgroup, command = argv[0], argv[2:]
    sudo(["tee", cgroup + "/cgroup.procs"], data=str(os.getpid()).encode())
    os.execvp(command[0], command)


def sudo(command, data=None):
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    subprocess.run(prefix + command, input=data, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE, check=True)


# --------------------------------------------------------------------------
# Memory of the whole process tree.
# --------------------------------------------------------------------------

class Cgroups:
    """One temporary cgroup v2 per run: exact process membership and, where the
    memory controller is delegated, the kernel's own peak for the group."""

    def __init__(self):
        self.parent, self.memory, self.reason = None, False, None
        mount = None
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            left, _, right = line.partition(" - ")
            if right.split()[0] == "cgroup2":
                mount = Path(left.split()[4])
                break
        if mount is None:
            self.reason = "no cgroup v2 mount"
            return
        try:
            sudo(["true"])
            parent = mount / f"proofbench-{os.getpid()}"
            sudo(["mkdir", str(parent)])
        except (OSError, subprocess.CalledProcessError) as error:
            self.reason = f"cannot create a cgroup ({error})"
            return
        self.parent = parent
        if "memory" in (mount / "cgroup.subtree_control").read_text().split():
            try:
                sudo(["tee", str(parent / "cgroup.subtree_control")], data=b"+memory")
                self.memory = True
            except subprocess.CalledProcessError:
                pass
        if not self.memory:
            self.reason = "memory controller not available in cgroup v2 here"

    def create(self, label):
        path = self.parent / label
        sudo(["mkdir", str(path)])
        return path

    def stats(self, path):
        stats = {}
        for name in ("memory.peak", "memory.swap.peak"):
            try:
                stats[name.replace(".", "_") + "_bytes"] = int((path / name).read_text())
            except (OSError, ValueError):
                pass
        try:
            stats["memory_events"] = {key: int(value) for key, value in (
                line.split() for line in (path / "memory.events").read_text().splitlines())}
        except (OSError, ValueError):
            pass
        return stats

    def remove(self, path):
        for _ in range(50):
            try:
                sudo(["rmdir", str(path)])
                return
            except subprocess.CalledProcessError:
                time.sleep(0.1)  # Exiting processes leave the cgroup asynchronously.

    def close(self):
        if self.parent is not None:
            self.remove(self.parent)


def read_pids(path):
    try:
        return [int(pid) for pid in (path / "cgroup.procs").read_text().split()]
    except OSError:
        return []


def session_pids(sessions):
    pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            # Fields after the last ')' start at field 3 (state); session is field 6.
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if int(fields[3]) in sessions:
                pids.append(int(entry.name))
        except (OSError, ValueError, IndexError):
            continue  # The process exited between the listing and the read.
    return pids


class Sampler(threading.Thread):
    """Sum PSS and RSS over every process of the run at a fixed interval.

    PSS divides each shared page among the processes mapping it, so its sum does
    not double-count shared pages; the RSS sum does. Peaks between samples are missed.
    """

    def __init__(self, interval, list_pids, cgroup=None):
        super().__init__(daemon=True)
        self.interval, self.list_pids, self.cgroup = interval, list_pids, cgroup
        self.done = threading.Event()
        self.peak = {"pss_kib": 0, "rss_kib": 0, "processes": 0, "cgroup_current_bytes": 0}
        self.samples, self.busy = 0, 0.0

    def run(self):
        while not self.done.is_set():
            start = time.monotonic()
            pss = rss = count = 0
            for pid in self.list_pids():
                try:
                    text = Path(f"/proc/{pid}/smaps_rollup").read_text()
                except OSError:
                    continue
                values = {}
                for line in text.splitlines()[1:]:
                    key, _, rest = line.partition(":")
                    if key in ("Rss", "Pss"):
                        values[key] = int(rest.split()[0])
                if values:
                    count += 1
                    pss += values.get("Pss", 0)
                    rss += values.get("Rss", 0)
            current = 0
            if self.cgroup is not None:
                try:
                    current = int((self.cgroup / "memory.current").read_text())
                except (OSError, ValueError):
                    pass
            for key, value in (("pss_kib", pss), ("rss_kib", rss), ("processes", count),
                               ("cgroup_current_bytes", current)):
                self.peak[key] = max(self.peak[key], value)
            self.samples += 1
            self.busy += time.monotonic() - start
            self.done.wait(self.interval)

    def stop(self):
        self.done.set()
        self.join()


# --------------------------------------------------------------------------
# One run of one mode.
# --------------------------------------------------------------------------

def run_mode(ctx, label, mode, inject=None):
    out = ctx.out / label
    out.mkdir()
    cgroup = ctx.cgroups.create(label) if ctx.cgroups.parent else None
    sessions, lock = set(), threading.Lock()

    def list_pids():
        if cgroup is not None:
            return read_pids(cgroup)
        with lock:
            return session_pids(set(sessions))

    def kill_all():
        for pid in list_pids():
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    plan = [("serial", [])] if mode == "serial" else [(name, [name]) for name in ctx.order]
    timed_out = threading.Event()
    start = time.monotonic()
    deadline = start + ctx.timeout

    def launch(item):
        name, classes = item
        command = [sys.executable, SCRIPT, "_worker", "--root", str(ctx.root),
                   "--record", str(out / f"{name}.json")]
        if inject:
            command += ["--inject-failure", inject]
        command += classes
        if cgroup is not None:
            command = [sys.executable, SCRIPT, "_shim", str(cgroup), "--", *command]
        began = time.monotonic()
        with (out / f"{name}.log").open("wb") as log:
            proc = subprocess.Popen(command, cwd=ctx.root, stdout=log,
                                    stderr=subprocess.STDOUT, start_new_session=True)
        with lock:
            sessions.add(proc.pid)
        try:
            code = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out.set()
            kill_all()
            code = proc.wait()
        return {"name": name, "exit_code": code,
                "start_offset_s": round(began - start, 3),
                "wall_s": round(time.monotonic() - began, 3)}

    sampler = Sampler(ctx.interval, list_pids, cgroup if ctx.cgroups.memory else None)
    sampler.start()
    try:
        workers = 1 if mode == "serial" else ctx.workers
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            # The threads only launch and wait for independent Python processes.
            results = list(pool.map(launch, plan))
    finally:
        wall = time.monotonic() - start
        sampler.stop()
        leftovers = len(list_pids())
        kill_all()
    run = {
        "label": label, "mode": mode, "wall_s": round(wall, 3), "workers": results,
        "exit_code": 1 if any(worker["exit_code"] for worker in results) else 0,
        "timed_out": timed_out.is_set(), "processes_left_behind": leftovers,
        "sampled_peak": dict(sampler.peak), "samples": sampler.samples,
        "sampler_busy_s": round(sampler.busy, 3),
    }
    if cgroup is not None:
        run["cgroup"] = ctx.cgroups.stats(cgroup)
        ctx.cgroups.remove(cgroup)
    tests, outside, class_seconds = [], [], {}
    for worker in results:
        try:
            record = json.loads((out / f"{worker['name']}.json").read_text())
        except (OSError, ValueError):
            worker["record_missing"] = True
            continue
        tests += record["tests"]
        outside += record["outside_tests"]
        if mode == "serial":
            # A class runs from the end of the previous class to its own last test;
            # class-level setup is included, class cleanup falls into the next class.
            boundary = record["begin"]
            for test in record["tests"]:
                name = test["id"].split(".")[-2]
                class_seconds[name] = class_seconds.get(name, 0.0) + test["stop"] - boundary
                boundary = test["stop"]
        else:
            class_seconds[worker["name"]] = worker["wall_s"]  # whole Python process
    run["class_seconds"] = {name: round(value, 3) for name, value in class_seconds.items()}
    run["tests"] = {test["id"]: {"outcome": test["outcome"],
                                 "subtests": sorted(sub["id"] for sub in test["subtests"])}
                    for test in tests}
    counts = collections.Counter(test["id"] for test in tests)
    run["tests_run_more_than_once"] = sorted(name for name, n in counts.items() if n > 1)
    run["tests_run"] = len(tests)
    run["subtests_run"] = sum(len(test["subtests"]) for test in tests)
    run["errors_outside_tests"] = outside
    print(json.dumps({key: run[key] for key in (
        "label", "mode", "wall_s", "exit_code", "tests_run", "subtests_run", "class_seconds",
        "sampled_peak")}, sort_keys=True), flush=True)
    dump(out / "run.json", run)
    return run


def compare(run, reference, allow=None):
    """Problems that make a run differ from the reference inventory."""
    problems = []
    expected = dict(reference)
    if allow:
        expected[allow] = {"outcome": "failure", "subtests": []}
    got = run["tests"]
    if run["tests_run_more_than_once"]:
        problems.append(f"ran more than once: {run['tests_run_more_than_once']}")
    if missing := sorted(set(expected) - set(got)):
        problems.append(f"did not run: {missing}")
    if extra := sorted(set(got) - set(expected)):
        problems.append(f"unexpected tests: {extra}")
    for name in sorted(set(got) & set(expected)):
        if got[name]["outcome"] != expected[name]["outcome"]:
            problems.append(f"{name}: {got[name]['outcome']}, expected {expected[name]['outcome']}")
        if len(got[name]["subtests"]) != len(expected[name]["subtests"]):
            problems.append(f"{name}: {len(got[name]['subtests'])} subtests, "
                            f"expected {len(expected[name]['subtests'])}")
    if run["errors_outside_tests"]:
        problems.append(f"errors outside tests: {run['errors_outside_tests']}")
    if run["timed_out"]:
        problems.append("timed out")
    if run["processes_left_behind"]:
        problems.append(f"{run['processes_left_behind']} processes left behind")
    return problems


# --------------------------------------------------------------------------
# Reporting.
# --------------------------------------------------------------------------

def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def mib(kib):
    return f"{kib / 1024:,.0f}"


def cgroup_peak_kib(run):
    value = run.get("cgroup", {}).get("memory_peak_bytes")
    return None if value is None else value // 1024


def markdown(meta, runs, pairs, checks, failure):
    lines = ["## Serial vs class-level processes", ""]
    runner = meta["runner"]
    lines += [
        f"- Checkout: `{meta['checkout_head'][:8]}` ({'clean' if meta['checkout_clean'] else 'NOT clean'}), "
        f"toolchain `{meta['toolchain']}`, Python {meta['python']}.",
        f"- Runner: {runner['os']}, image {runner['ImageOS'] or 'n/a'} {runner['ImageVersion'] or ''}, "
        f"kernel {runner['kernel']}, {runner['cpu_model']}, {runner['logical_cpus']} logical CPUs, "
        f"{runner['memory']}.",
        f"- {len(pairs)} pairs, order alternating, after {meta['warmup_runs']} discarded serial run(s). "
        f"Parallel: one Python process per class, at most {meta['workers']} at a time, "
        f"started in the order {', '.join(meta['order'])}.",
        "",
        "| Pair | Order | Mode | Wall | " + " | ".join(CLASSES) + " | "
        + ("Peak memory, cgroup | " if meta["memory"]["cgroup_peak"] else "")
        + "Peak memory, sampled PSS | Peak processes | Tests (subtests) | Exit |",
        "| ---: | --- | --- | ---: | " + " | ".join("---:" for _ in CLASSES) + " | "
        + ("---: | " if meta["memory"]["cgroup_peak"] else "") + "---: | ---: | ---: | ---: |",
    ]
    for index, pair in enumerate(pairs, 1):
        for position, label in enumerate(pair, 1):
            run = runs[label]
            cells = [str(index), "first" if position == 1 else "second", run["mode"],
                     f"{run['wall_s']:.2f} s"]
            cells += [f"{run['class_seconds'].get(name, float('nan')):.2f} s" for name in CLASSES]
            if meta["memory"]["cgroup_peak"]:
                peak = cgroup_peak_kib(run)
                cells.append("n/a" if peak is None else mib(peak) + " MiB")
            cells += [mib(run["sampled_peak"]["pss_kib"]) + " MiB",
                      str(run["sampled_peak"]["processes"]),
                      f"{run['tests_run']} ({run['subtests_run']})", str(run["exit_code"])]
            lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "| Median | Serial | Parallel | Parallel / serial |", "| --- | ---: | ---: | ---: |"]

    def median_row(title, value, unit, fmt):
        serial = [value(runs[label]) for pair in pairs for label in pair if runs[label]["mode"] == "serial"]
        parallel = [value(runs[label]) for pair in pairs for label in pair if runs[label]["mode"] == "parallel"]
        if None in serial or None in parallel or not serial:
            return
        a, b = statistics.median(serial), statistics.median(parallel)
        lines.append(f"| {title} | {fmt(a)} {unit} | {fmt(b)} {unit} | {b / a:.2f} |")

    median_row("Wall time", lambda run: run["wall_s"], "s", lambda v: f"{v:.2f}")
    if meta["memory"]["cgroup_peak"]:
        median_row("Peak memory, cgroup", cgroup_peak_kib, "MiB", mib)
    median_row("Peak memory, sampled PSS", lambda run: run["sampled_peak"]["pss_kib"], "MiB", mib)
    median_row("Peak memory, sampled RSS sum", lambda run: run["sampled_peak"]["rss_kib"], "MiB", mib)
    lines += ["", "Checks:", ""]
    for text, passed in checks:
        lines.append(f"- {'PASS' if passed else 'FAIL'}: {text}")
    if failure is not None:
        lines.append(f"- {'PASS' if failure['passed'] else 'FAIL'}: deliberate failure in "
                     f"`{failure['class']}` during a parallel run gave overall exit code "
                     f"{failure['exit_code']} (worker exit codes: "
                     + ", ".join(f"{name} {code}" for name, code in failure["worker_exit_codes"].items())
                     + "); "
                     f"the other {failure['other_tests']} tests still ran once and passed.")
    lines += ["", "Measurement notes:", ""]
    if meta["memory"]["cgroup_peak"]:
        lines.append(
            "- Cgroup peak is the kernel's `memory.peak` for a cgroup holding every process of the "
            "run, Lean and Lake children included. It also counts page cache first touched by the "
            "run, so it is an upper bound on process memory and depends on what earlier runs left cached.")
    else:
        lines.append(f"- No cgroup peak: {meta['memory']['reason']}.")
    lines += [
        f"- Sampled PSS is the sum of proportional set sizes over the same processes every "
        f"{meta['sample_interval_s']} s; shared pages are divided, not double-counted, and peaks "
        "between samples are missed. The RSS sum counts shared pages once per process.",
        "- The OS page cache was warm for every measured run and was not otherwise controlled.",
        "- Serial class times are measured inside one process (class cleanup falls into the next "
        "class); parallel class times are whole worker processes, including Python startup.",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Main.
# --------------------------------------------------------------------------

class Context:
    pass


def text_of(command, cwd):
    return subprocess.check_output(command, cwd=cwd, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--out", type=Path, required=True, help="new directory OUTSIDE the checkout")
    parser.add_argument("--pairs", type=int, default=4, help="serial/parallel pairs (default 4)")
    parser.add_argument("--workers", type=int, default=2, help="parallel processes at a time (default 2)")
    parser.add_argument("--order", default=",".join(CLASSES),
                        help="order in which the class processes are started")
    parser.add_argument("--first", choices=("serial", "parallel"), default="serial",
                        help="mode that runs first in the first pair")
    parser.add_argument("--warmup", type=int, default=1, help="discarded serial runs before the pairs")
    parser.add_argument("--sample-interval", type=float, default=0.25)
    parser.add_argument("--timeout", type=float, default=1800, help="seconds allowed for one run")
    parser.add_argument("--expect-tests", type=int, help="fail unless this many tests run")
    parser.add_argument("--failure-class", default="SourceInventoryTest",
                        help="class that gets the deliberately failing test")
    parser.add_argument("--skip-failure-check", action="store_true")
    parser.add_argument("--skip-build", action="store_true",
                        help="only if all project modules are already built")
    parser.add_argument("--no-cgroup", action="store_true", help="sampled memory only")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required")
    root, out = args.root.resolve(), args.out.resolve()
    if out.is_relative_to(root):
        parser.error("--out must be outside the checkout")
    if Path(text_of(["git", "rev-parse", "--show-toplevel"], root)).resolve() != root:
        parser.error("--root must be the root of the checkout")
    order = args.order.split(",")
    if sorted(order) != sorted(CLASSES):
        parser.error(f"--order must list each of {CLASSES} once")
    if args.pairs < 1 or args.workers < 1 or args.warmup < 0:
        parser.error("--pairs and --workers must be positive")
    out.mkdir(parents=True, exist_ok=False)

    ctx = Context()
    ctx.root, ctx.out, ctx.order, ctx.workers = root, out, order, args.workers
    ctx.interval, ctx.timeout = args.sample_interval, args.timeout
    if args.no_cgroup:
        ctx.cgroups = Cgroups.__new__(Cgroups)
        ctx.cgroups.parent, ctx.cgroups.memory, ctx.cgroups.reason = None, False, "disabled by --no-cgroup"
    else:
        ctx.cgroups = Cgroups()

    status = text_of(["git", "status", "--porcelain"], root)
    os_release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                      if "=" in line)
    cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.machine())
    meminfo = Path("/proc/meminfo").read_text().splitlines()
    meta = {
        "checkout_head": text_of(["git", "rev-parse", "HEAD"], root),
        "checkout_clean": not status, "checkout_status": status,
        "toolchain": (root / "lean-toolchain").read_text().strip(),
        "lean_version": text_of(["lean", "--version"], root),
        "lake_version": text_of(["lake", "--version"], root),
        "python": platform.python_version(),
        "files_sha256": {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                         for name in (TESTS, DRIVER)},
        "runner": {"os": os_release.get("PRETTY_NAME", "").strip('"'), "kernel": platform.release(),
                   "ImageOS": os.environ.get("ImageOS"), "ImageVersion": os.environ.get("ImageVersion"),
                   "cpu_model": cpu, "logical_cpus": os.cpu_count(),
                   "usable_cpus": len(os.sched_getaffinity(0)),
                   "memory": " ".join(meminfo[0].split()), "swap": " ".join(
                       next(line for line in meminfo if line.startswith("SwapTotal")).split())},
        "pairs": args.pairs, "workers": args.workers, "order": order, "first": args.first,
        "warmup_runs": args.warmup, "sample_interval_s": args.sample_interval,
        "memory": {"cgroup_membership": ctx.cgroups.parent is not None,
                   "cgroup_peak": ctx.cgroups.memory, "reason": ctx.cgroups.reason},
    }
    dump(out / "metadata.json", meta)
    print(json.dumps(meta["memory"], sort_keys=True), flush=True)

    runs, pairs, checks, failure = {}, [], [], None
    ok = True
    try:
        if not args.skip_build:
            start = time.monotonic()
            with (out / "build-once.log").open("wb") as log:
                code = subprocess.run([sys.executable, DRIVER, "--build-only"], cwd=root,
                                      stdout=log, stderr=subprocess.STDOUT).returncode
            meta["build_once_s"] = round(time.monotonic() - start, 3)
            if code:
                raise RuntimeError(f"build failed with exit code {code}; see {out / 'build-once.log'}")

        reference = None

        def measured(label, mode):
            nonlocal reference, ok
            run = runs[label] = run_mode(ctx, label, mode)
            if reference is None:
                # The first run defines what must run everywhere else.
                reference = run["tests"]
                problems = compare(run, reference)
                problems += [f"{name}: {test['outcome']}" for name, test in reference.items()
                             if test["outcome"] not in ("success", "skipped", "expected-failure")]
            else:
                problems = compare(run, reference)
            if run["exit_code"]:
                problems.append(f"exit code {run['exit_code']}")
            run["problems"] = problems
            if problems:
                ok = False
                print(f"PROBLEMS in {label}: {problems}", file=sys.stderr, flush=True)
            return run

        for index in range(1, args.warmup + 1):
            measured(f"warmup-{index}-serial", "serial")
        other = {"serial": "parallel", "parallel": "serial"}
        for index in range(1, args.pairs + 1):
            first = args.first if index % 2 else other[args.first]
            labels = []
            for mode in (first, other[first]):
                label = f"pair-{index}-{mode}"
                measured(label, mode)
                labels.append(label)
            pairs.append(labels)

        if not args.skip_failure_check:
            run = runs["failure-check-parallel"] = run_mode(
                ctx, "failure-check-parallel", "parallel", inject=args.failure_class)
            injected = next((name for name in run["tests"] if name.endswith("." + INJECTED)), None)
            problems = compare(run, reference, allow=injected)
            codes = {worker["name"]: worker["exit_code"] for worker in run["workers"]}
            passed = (injected is not None and not problems and run["exit_code"] != 0
                      and run["tests"][injected]["outcome"] == "failure"
                      and codes.pop(args.failure_class) != 0 and not any(codes.values()))
            failure = {"class": args.failure_class, "passed": passed, "problems": problems,
                       "exit_code": run["exit_code"], "other_tests": len(reference),
                       "worker_exit_codes": {w["name"]: w["exit_code"] for w in run["workers"]}}
            ok = ok and passed

        measured_runs = [runs[label] for pair in pairs for label in pair]
        same = all(not run["problems"] for run in measured_runs)
        checks.append((f"each of the {len(reference)} tests ran exactly once in every run, with the "
                       f"same outcome and the same number of subtests "
                       f"({sum(len(t['subtests']) for t in reference.values())}) as the first run",
                       same))
        if args.expect_tests is not None:
            passed = len(reference) == args.expect_tests
            checks.append((f"{len(reference)} tests ran, {args.expect_tests} expected", passed))
            ok = ok and passed
        checks.append(("every measured run exited with code 0",
                       all(run["exit_code"] == 0 for run in measured_runs)))
        checks.append(("no run timed out or left processes behind",
                       all(not run["timed_out"] and not run["processes_left_behind"]
                           for run in runs.values())))
        ooms = sum(run.get("cgroup", {}).get("memory_events", {}).get("oom_kill", 0)
                   for run in runs.values())
        if ctx.cgroups.memory:
            checks.append((f"{ooms} OOM kills recorded by the run cgroups", ooms == 0))
            ok = ok and ooms == 0
        after = text_of(["git", "status", "--porcelain"], root)
        checks.append(("the checkout was not modified by the runs", after == status))
        ok = ok and after == status
    finally:
        ctx.cgroups.close()
        dump(out / "metadata.json", meta)
        dump(out / "results.json", {"metadata": meta, "pairs": pairs, "runs": runs,
                                    "checks": [{"check": text, "passed": passed} for text, passed in checks],
                                    "failure_check": failure})
    report = markdown(meta, runs, pairs, checks, failure)
    (out / "results.md").write_text(report, encoding="utf-8")
    print("\n" + report, flush=True)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(report)
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "_worker":
        sys.exit(worker_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "_shim":
        shim_main(sys.argv[2:])
    sys.exit(main())
