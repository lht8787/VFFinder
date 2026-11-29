#!/usr/bin/env python3
"""Giai doan 2 - so sanh GHEP CAP theo tung CVE giua cac phuong phap (bootstrap theo CVE) + trich thua tren CVE nhan rong (McNemar chinh xac).

Doc score_details_<TEN>.csv (cot: cve,src,type,gold,pred,coverage,jsi) do 13_score.py ghi, va cac file jsonl du doan (de dem 'trich thua').
Mot 'phuong phap' co the la nhieu ten noi bang dau + (vd Rand_s7+Rand_s11+Rand_s12): gia tri tung CVE = trung binh cac ten.

  python 16_paired.py --details repro/phase2/data --indep I --draft D \
     --pred SICL_k3_ms95=... --pred PICL_ae=... --pred Rand_s7=... \
     --cmp "SICL_k3_ms95>Rand_s7+Rand_s11+Rand_s12" --cmp "PICL_ae>SICL_k3_ms95"
  (A>B nghia la xem A - B; diff > 0 = A tot hon)
"""
import argparse, csv, json, math, pathlib
import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument("--details", required=True)
ap.add_argument("--indep", required=True); ap.add_argument("--draft", required=True)
ap.add_argument("--pred", action="append", default=[], help="TEN=jsonl (de dem trich thua)")
ap.add_argument("--cmp", action="append", required=True)
ap.add_argument("--boot", type=int, default=5000); ap.add_argument("--seed", type=int, default=7)
a = ap.parse_args()
D = pathlib.Path(a.details)
preds = dict(p.split("=", 1) for p in a.pred)


def load_details(name):
    f = D / f"score_details_{name}.csv"
    if not f.exists():
        raise SystemExit(f"Khong thay {f}. Chay 13_score.py voi --pred {name}=... truoc.")
    d = {}
    for r in csv.DictReader(open(f, encoding="utf-8")):
        d[(r["cve"], r["type"])] = (float(r["coverage"]), float(r["jsi"]))
    return d


def spec_values(spec):
    names = spec.split("+"); ds = [load_details(n) for n in names]
    keys = set(ds[0]).intersection(*[set(x) for x in ds[1:]])
    return {k: tuple(np.mean([x[k][i] for x in ds]) for i in (0, 1)) for k in keys}


def gold_empty():
    ge = {}
    for path in (a.indep, a.draft):
        for r in csv.DictReader(open(path, encoding="utf-8")):
            if r["cve"] in ge:
                continue
            if r["av_gold"].strip() or r["rc_gold"].strip():
                e = lambda v: v.strip().lower() in ("", "none")
                ge[r["cve"]] = (e(r["av_gold"]), e(r["rc_gold"]))
    return ge


def fp_set(name, ge):
    out = {"av": set(), "rc": set()}
    for l in open(preds[name], encoding="utf-8"):
        d = json.loads(l)
        if d["cve"] not in ge:
            continue
        if ge[d["cve"]][0] and d["av"]:
            out["av"].add(d["cve"])
        if ge[d["cve"]][1] and d["rc"]:
            out["rc"].add(d["cve"])
    return out


def mcnemar(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


rng = np.random.default_rng(a.seed)
for cmp_ in a.cmp:
    A, B = cmp_.split(">", 1)
    va, vb = spec_values(A), spec_values(B)
    keys = sorted(set(va) & set(vb))
    print(f"\n=== {A}  -  {B}   (diff > 0: {A} tot hon; ghep cap tren {len(keys)} dong (cve,loai)) ===")
    cves = sorted({k[0] for k in keys})
    hdr = f"{'':4s}{'chi so':9s}{'n':>4s} {'diff':>7s} {'CI95':>16s} {'P(diff>0)':>10s}   thang/hoa/thua"
    print(hdr)
    for t in ("av", "rc"):
        for mi, mname in ((1, "JSI"), (0, "Coverage")):
            diffs = {k[0]: va[k][mi] - vb[k][mi] for k in keys if k[1] == t}
            if not diffs:
                continue
            arr = np.array([diffs[c] for c in cves if c in diffs]); ids = [c for c in cves if c in diffs]
            bs = [np.mean([diffs[ids[i]] for i in rng.integers(0, len(ids), len(ids))]) for _ in range(a.boot)]
            lo, hi = np.percentile(bs, [2.5, 97.5])
            w, ti, l = int((arr > 1e-9).sum()), int((abs(arr) <= 1e-9).sum()), int((arr < -1e-9).sum())
            print(f"{t.upper():4s}{mname:9s}{len(arr):4d} {arr.mean():+7.3f} [{lo:+.3f},{hi:+.3f}] {np.mean(np.array(bs) > 0):10.2f}   {w}/{ti}/{l}")
    if preds and "+" not in A and "+" not in B and A in preds and B in preds:
        ge = gold_empty(); fa, fb = fp_set(A, ge), fp_set(B, ge)
        for t, lab in (("av", "AV"), ("rc", "RC")):
            n_e = sum(1 for v in ge.values() if v[0 if t == "av" else 1])
            b, c = len(fa[t] - fb[t]), len(fb[t] - fa[t])
            print(f"Trich thua {lab} (nhan rong {n_e} CVE): {A}={len(fa[t])}  {B}={len(fb[t])} | chi A thua={b}, chi B thua={c}, McNemar p={mcnemar(b, c):.3f}")
