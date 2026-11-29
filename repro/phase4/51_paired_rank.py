#!/usr/bin/env python3
"""Phase 4 - so sanh GHEP CAP cac phuong phap tren cung dong VF (ranks_<tag>.csv cua 50_retrieve.py).

Voi moi cap A>B (A ky vong tot hon B) tai mot theta:
  - delta MRR  = MRR(A) - MRR(B)  + CI 95% bootstrap theo CVE (resample CVE, giu nguyen cac dong cung CVE)
  - delta Top@10 + McNemar chinh xac (hai phia) tren so dong A trung / B truot va nguoc lai
  - p bootstrap hai phia cho delta MRR (ti le mau co dau trai chieu, nhan 2)
Chi dung cac dong ma CA HAI phuong phap co ket qua. Day la phan tich KHAM PHA (nhieu so sanh, khong hieu chinh) - p chi mang tinh tham khao.

  python 51_paired_rank.py --ranks repro/phase4/data/ranks_A.csv --theta 0.7 --cmp "picl>random" --cmp "sicl>random" --cmp "picl>sicl"
"""
import argparse, csv, math, random
from collections import defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("--ranks", required=True); ap.add_argument("--theta", type=float, action="append", required=True)
ap.add_argument("--cmp", action="append", required=True, help="A>B"); ap.add_argument("--boot", type=int, default=5000); ap.add_argument("--seed", type=int, default=7)
a = ap.parse_args()
R = defaultdict(dict)                       # (method, theta) -> {(cve, i): rank}
cnt = defaultdict(int)
for r in csv.DictReader(open(a.ranks, encoding="utf-8")):
    k = (r["method"], round(float(r["theta"]), 4)); cnt[(k, r["cve"])] += 1
    R[k][(r["cve"], cnt[(k, r["cve"])])] = float(r["rank"]) if r["rank"] not in ("", "None") else None
rr = lambda x: 0.0 if x is None else 1.0 / x
t10 = lambda x: 1 if (x is not None and x <= 10) else 0


def binom2(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c); p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * p)


rng = random.Random(a.seed)
for th in a.theta:
    print(f"\n=== theta={th} ===")
    print(f"{'A > B':16s} {'n':>3s} {'dMRR':>7s} {'CI95':>17s} {'p_boot':>7s} | {'dTop10':>7s} {'A+B-':>5s} {'A-B+':>5s} {'McNemar p':>9s}")
    for spec in a.cmp:
        A, B = spec.split(">")
        ra, rb = R[(A, round(th, 4))], R[(B, round(th, 4))]
        keys = sorted(set(ra) & set(rb))
        if not keys:
            print(f"{spec:16s} khong co dong chung"); continue
        by = defaultdict(list)
        for k in keys:
            by[k[0]].append(rr(ra[k]) - rr(rb[k]))
        cves = sorted(by); d0 = sum(sum(v) for v in by.values()) / len(keys)
        bs = []
        for _ in range(a.boot):
            s = [by[cves[rng.randrange(len(cves))]] for _ in cves]
            bs.append(sum(sum(v) for v in s) / max(1, sum(len(v) for v in s)))
        bs.sort(); lo, hi = bs[int(0.025 * len(bs))], bs[int(0.975 * len(bs)) - 1]
        p = min(1.0, 2 * min(sum(1 for x in bs if x <= 0), sum(1 for x in bs if x >= 0)) / len(bs))
        b = sum(1 for k in keys if t10(ra[k]) and not t10(rb[k])); c = sum(1 for k in keys if t10(rb[k]) and not t10(ra[k]))
        dt = sum(t10(ra[k]) - t10(rb[k]) for k in keys) / len(keys)
        print(f"{spec:16s} {len(keys):3d} {d0:+7.3f} [{lo:+.3f}, {hi:+.3f}] {p:7.3f} | {dt:+7.1%} {b:5d} {c:5d} {binom2(b, c):9.3f}")
