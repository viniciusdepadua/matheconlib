#!/usr/bin/env bash
# Run one command in a fresh cgroup with a cold page cache and record time and memory.
# usage: OUT=dir trial.sh NAME CMD...   writes $OUT/NAME.json and $OUT/NAME.log
set -uo pipefail
name=$1; shift
cg=/sys/fs/cgroup/m350-$name
sudo mkdir "$cg"
sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
(while :; do awk '/MemAvailable/{print $2}' /proc/meminfo; sleep 1; done) > "$OUT/$name.avail" & sampler=$!
echo $$ | sudo tee "$cg/cgroup.procs" >/dev/null   # children inherit the cgroup
start=$(date +%s.%N)
"$@" > "$OUT/$name.log" 2>&1
status=$?
end=$(date +%s.%N)
kill $sampler
python3 - "$name" "$status" "$start" "$end" "$cg" "$OUT" <<'PY'
import json, sys
from pathlib import Path
name, status, start, end, cg, out = sys.argv[1:]
cg, out = Path(cg), Path(out)
pairs = lambda f: dict(l.split() for l in (cg / f).read_text().splitlines())
avail = [int(x) for x in (out / f"{name}.avail").read_text().split()]
r = dict(name=name, exit=int(status), wall_s=round(float(end) - float(start), 1),
         cpu_s=round(int(pairs("cpu.stat")["usage_usec"]) / 1e6, 1),
         peak_cgroup_gib=round(int((cg / "memory.peak").read_text()) / 2**30, 2),
         min_available_gib=round(min(avail) / 2**20, 2), oom_kills=int(pairs("memory.events")["oom_kill"]))
(out / f"{name}.json").write_text(json.dumps(r) + "\n")
print(json.dumps(r))
PY
exit $status
