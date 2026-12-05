#!/usr/bin/env python3
"""Phase 3 - buoc 3.1: trich TOAN BO ham cua tung thu vien (sources.jar) bang parseVFContent.jar cua repo (JavaParser).

Dau vao : dataset_final.csv (cac dong in_experiment=True, cot sources_path)
Dau ra  : <out>/VFContentJson/<ten>-sources.jar.json  voi khoa  "KieuTraVe@tenHam@KieuThamSo1:KieuThamSo2:@TenLop"
          -> {description, fileName, source, miscContent}      (dinh dang goc cua repo)
Co the chay lai: jar nao da co json thi bo qua.

  python 40_extract_functions.py --dataset repro/phase1/data/dataset_final.csv --tool $VFF_ROOT/lib/parseVFContent.jar --out repro/phase3/data
"""
import argparse, csv, json, os, pathlib, shutil, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True)
ap.add_argument("--tool", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--java", default="java")
a = ap.parse_args()
out = pathlib.Path(a.out); js = out / "VFContentJson"; todo = out / "_srcjars_todo"
js.mkdir(parents=True, exist_ok=True)
rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
jars = {}
for r in rows:
    p = pathlib.Path(r["sources_path"])
    if not p.exists():
        sys.exit(f"Khong thay {p} (cve {r['cve']}). Chay tu thu muc goc repo (~/vffinder_work/VFFinder).")
    jars[p.name] = p
print(f"{len(rows)} dong VF -> {len(jars)} sources.jar khac nhau")
if todo.exists():
    shutil.rmtree(todo)
todo.mkdir()
need = [n for n in jars if not (js / f"{n}.json").exists()]
for n in need:
    os.symlink(jars[n].resolve(), todo / n)
print(f"Da co json: {len(jars) - len(need)} | can chay: {len(need)}")
if need:
    t0 = time.time()
    r = subprocess.run([a.java, "-Xmx4g", "-jar", a.tool, str(todo), str(js)], capture_output=True, text=True)
    print(r.stdout[-1500:] if r.stdout else "", r.stderr[-1500:] if r.stderr else "")
    print(f"Chay xong sau {time.time() - t0:.0f}s (ma tra ve {r.returncode})")
shutil.rmtree(todo, ignore_errors=True)
missing = [n for n in jars if not (js / f"{n}.json").exists()]
tot = 0
for n in jars:
    f = js / f"{n}.json"
    if f.exists():
        tot += len(json.load(open(f, encoding="utf-8")))
print(f"\n=== TOM TAT === jar co json: {len(jars) - len(missing)}/{len(jars)} | tong so ham: {tot}")
if missing:
    print("Thieu json:", missing)
