#!/usr/bin/env python3
"""Giai doan 2 - Buoc 2.1b: PARSE LAI dau ra tho (truong 'raw') cua extract_direct.jsonl bang parser tot hon (khong goi API).
Sua loi: '**Attack Vector:** None' truoc day bi tinh la noi dung ('** None'), va dau '**' markdown lam sai do dai.

Chay: python 10b_reparse.py --in repro/phase2/data_nohint/extract_direct.jsonl --out repro/phase2/data_nohint/extract_direct_reparsed.jsonl
"""
import argparse, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from parse_util import parse_answer

ap = argparse.ArgumentParser()
ap.add_argument("--in", dest="inp", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
recs = [json.loads(l) for l in open(a.inp, encoding="utf-8")]
b = dict(av_cve=0, rc_cve=0, av_w=[], rc_w=[], star=0, bad=0, none_as_text=0)
n = dict(av_cve=0, rc_cve=0, av_w=[], rc_w=[], bad=0)
for r in recs:
    av_old, rc_old = r["av"], r["rc"]
    b["av_cve"] += bool(av_old); b["rc_cve"] += bool(rc_old)
    for x in av_old: b["av_w"].append(len(x.split())); b["star"] += "*" in x; b["none_as_text"] += x.replace("*", "").strip().lower().startswith("none")
    for x in rc_old: b["rc_w"].append(len(x.split())); b["star"] += "*" in x; b["none_as_text"] += x.replace("*", "").strip().lower().startswith("none")
    avs, rcs = [], []
    for s in r["sentences"]:
        av, rc, ok = parse_answer(s["raw"])
        s["av"], s["rc"], s["parse_ok"] = (" ; ".join(av) or None), (" ; ".join(rc) or None), ok
        avs += av; rcs += rc
        n["bad"] += (not ok)
    r["av"], r["rc"] = avs, rcs
    n["av_cve"] += bool(avs); n["rc_cve"] += bool(rcs)
    n["av_w"] += [len(x.split()) for x in avs]; n["rc_w"] += [len(x.split()) for x in rcs]
with open(a.out, "w", encoding="utf-8") as f:
    for r in recs:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
m = lambda x: sum(x) / len(x) if x else 0.0
print(f"CVE: {len(recs)} | cau: {sum(len(r['sentences']) for r in recs)}")
print(f"TRUOC: CVE co AV {b['av_cve']}, co RC {b['rc_cve']} | tu TB AV {m(b['av_w']):.1f} RC {m(b['rc_w']):.1f} | muc co dau '*': {b['star']} | muc la 'None' bi tinh la noi dung: {b['none_as_text']}")
print(f"SAU  : CVE co AV {n['av_cve']}, co RC {n['rc_cve']} | tu TB AV {m(n['av_w']):.1f} RC {m(n['rc_w']):.1f} | cau khong parse duoc: {n['bad']}")
print(f"Da ghi {a.out}")
