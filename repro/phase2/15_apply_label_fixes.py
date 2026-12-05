#!/usr/bin/env python3
"""Giai doan 2 - Buoc 2.4b: ap dung CHUAN HOA nhan (label_fixes.csv, co ly do) len cac bang nhan. Chay lai nhieu lan van an toan.

  python 15_apply_label_fixes.py --fixes repro/phase2/data/label_fixes.csv \
      --indep repro/phase2/data/label_sheet_indep.csv --draft repro/phase2/data/label_sheet_draft.csv [--dry-run]

label_fixes.csv: sheet(indep|draft),cve,field(av_gold|rc_gold),new,reason
Moi thay doi duoc ghi vao cot 'note' (va decision=edited o bang nhap) de truy vet duoc trong bao cao.
"""
import argparse, csv

ap = argparse.ArgumentParser()
ap.add_argument("--fixes", required=True)
ap.add_argument("--indep", required=True)
ap.add_argument("--draft", required=True)
ap.add_argument("--dry-run", action="store_true")
a = ap.parse_args()
fixes = list(csv.DictReader(open(a.fixes, encoding="utf-8")))
total = 0
for sheet, path in (("indep", a.indep), ("draft", a.draft)):
    with open(path, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f); cols = rd.fieldnames; rows = list(rd)
    byc = {r["cve"]: r for r in rows}
    changed = already = 0
    for fx in (x for x in fixes if x["sheet"] == sheet):
        r = byc.get(fx["cve"])
        if r is None:
            print(f"  [LOI] {sheet}: khong co {fx['cve']}"); continue
        if r[fx["field"]] == fx["new"]:
            already += 1; continue
        print(f"  {sheet:5} {fx['cve']:16} {fx['field']}: {r[fx['field']][:50]!r} -> {fx['new'][:50]!r}")
        r[fx["field"]] = fx["new"]
        if "decision" in r:
            r["decision"] = "edited"
        r["note"] = (r["note"] + " | " if r.get("note") else "") + "[chuan hoa] " + fx["reason"]
        changed += 1
    if not a.dry_run:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(rows)
    print(f"{sheet}: da sua {changed}, da co san {already}  {'(dry-run: chua ghi)' if a.dry_run else ''}")
    total += changed
print(f"Tong thay doi: {total}")
