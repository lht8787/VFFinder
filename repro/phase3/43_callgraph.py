#!/usr/bin/env python3
"""Phase 3 - buoc 3.3: sinh call graph tinh (java-callgraph, gousiosg) cho cac jar nhi phan cua thuc nghiem.

Dau ra: <out>/CG/<ten-jar>.txt, moi dong 'M:lop1:ham1 (kieu)lop2:ham2' (caller -> callee) va 'C:...' (quan he lop).
Chi phan tich chinh jar do (loi goi sang thu vien khac van xuat hien o ve phai nhung khong co dinh nghia).
Chay lai duoc: jar nao da co file thi bo qua.

  python 43_callgraph.py --dataset repro/phase1/data/dataset_final.csv --cg-jar ~/vffinder_work/java-callgraph/target/javacg-0.1-SNAPSHOT-static.jar --out repro/phase3/data
"""
import argparse, csv, pathlib, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--cg-jar", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--java", default="java"); ap.add_argument("--timeout", type=int, default=600)
a = ap.parse_args()
out = pathlib.Path(a.out) / "CG"; out.mkdir(parents=True, exist_ok=True)
rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
jars = {pathlib.Path(r["jar_path"]).name: pathlib.Path(r["jar_path"]) for r in rows}
print(f"{len(jars)} jar nhi phan")
fail, tot_m, t0 = [], 0, time.time()
for i, (n, p) in enumerate(sorted(jars.items()), 1):
    of = out / f"{n}.txt"
    if of.exists() and of.stat().st_size > 0:
        continue
    if not p.exists():
        fail.append((n, "khong thay file")); continue
    try:
        r = subprocess.run([a.java, "-jar", a.cg_jar, str(p)], capture_output=True, text=True, timeout=a.timeout)
    except subprocess.TimeoutExpired:
        fail.append((n, "timeout")); continue
    lines = [l for l in r.stdout.splitlines() if l.startswith(("M:", "C:"))]
    if r.returncode != 0 or not lines:
        fail.append((n, f"ma {r.returncode}: {r.stderr.strip()[-120:]}")); continue
    of.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if i % 10 == 0:
        print(f"  {i}/{len(jars)}", flush=True)
sizes = {f.name: sum(1 for l in open(f, encoding="utf-8") if l.startswith("M:")) for f in out.glob("*.txt")}
print(f"\n=== TOM TAT === co call graph: {len(sizes)}/{len(jars)} | tong canh M: {sum(sizes.values())} | {time.time() - t0:.0f}s")
for n, why in fail:
    print("  LOI", n, "->", why)
