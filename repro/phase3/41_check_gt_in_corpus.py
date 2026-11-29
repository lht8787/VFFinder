#!/usr/bin/env python3
"""Phase 3 - buoc 3.2: KIEM TRA ham dap an (VF) co nam trong danh muc ham vua trich hay khong. Neu khong co, khong the xep hang dung.

Khop theo cap do (lop don gian, ten ham, danh sach kieu tham so da chuan hoa: bo generics/ten goi day du, '...' -> '[]'):
  exact       : lop + ten + tham so khop
  overload    : lop + ten khop, tham so khac (co the do dinh dang tham so) -> liet ke de soat
  other_class : ten ham co o lop khac cung file/jar
  none        : khong thay
Ghi <out>/gt_in_corpus.csv.

  python 41_check_gt_in_corpus.py --dataset repro/phase1/data/dataset_final.csv --json repro/phase3/data/VFContentJson --out repro/phase3/data
"""
import argparse, csv, json, pathlib, re
from collections import Counter

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--json", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--ctor", help="thu muc CtorJson (42_extract_constructors.py)")
a = ap.parse_args()


def norm_type(t):
    t = t.strip()
    while True:
        n = re.sub(r"<[^<>]*>", "", t)
        if n == t:
            break
        t = n
    t = re.sub(r"\bfinal\b", "", t).strip().replace("...", "[]")
    return t.split(".")[-1].strip()


def norm_params(s, sep):
    s = (s or "").strip().split(")")[0]               # vai dong dataset co duoi rac ')@static)'
    while True:                                           # bo generics truoc khi tach (de dau ',' trong <K,V> khong lam hong)
        n = re.sub(r"<[^<>]*>", "", s)
        if n == s:
            break
        s = n
    return [norm_type(x) for x in re.split(sep, s) if x.strip()]


rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
res, cache = [], {}
for r in rows:
    jn = pathlib.Path(r["sources_path"]).name + ".json"
    jf = pathlib.Path(a.json) / jn
    if jn not in cache:
        cache[jn] = json.load(open(jf, encoding="utf-8")) if jf.exists() else None
        cf = pathlib.Path(a.ctor or "/nonexistent") / jn
        if cache[jn] is not None and cf.exists():
            cache[jn].update(json.load(open(cf, encoding="utf-8")))
    fns = cache[jn]
    if fns is None:
        res.append((r["cve"], "no_json", "", 0)); continue
    cls = r["fqcn"].split(".")[-1]
    clsset = {cls, cls.split("$")[-1], cls.split("$")[0]}
    want = norm_params(r.get("params", ""), r"[,:]")
    exact, same_cls, other = [], [], []
    for k, v in fns.items():
        parts = k.split("@")
        if len(parts) < 4:
            continue
        m, p, c = parts[1], norm_params(parts[2], ":"), parts[3]
        if m != r["method"]:
            continue
        if c in clsset:
            (exact if p == want else same_cls).append(k)
        else:
            other.append(k)
    tier = "exact" if exact else "overload" if same_cls else "other_class" if other else "none"
    res.append((r["cve"], tier, " | ".join((exact or same_cls or other)[:3]), len(fns), want, r["fqcn"], r["method"]))
cnt = Counter(x[1] for x in res)
print("=== KET QUA === (tong:", len(res), "dong VF)")
for k in ("exact", "overload", "other_class", "none", "no_json"):
    print(f"  {k:12s}: {cnt.get(k, 0)}")
for x in res:
    if x[1] != "exact":
        print(f"  [{x[1]}] {x[0]} {x[5]}.{x[6]}({','.join(x[4])}) -> {x[2][:150]}")
with open(pathlib.Path(a.out) / "gt_in_corpus.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["cve", "tier", "matched_keys", "n_functions_in_jar", "want_params", "fqcn", "method"])
    for x in res:
        w.writerow([x[0], x[1], x[2], x[3], ",".join(x[4]) if len(x) > 4 else "", x[5] if len(x) > 5 else "", x[6] if len(x) > 6 else ""])
