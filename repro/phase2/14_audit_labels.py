#!/usr/bin/env python3
"""Giai doan 2 - Buoc 2.4: KIEM TRA NHAT QUAN cua nhan vang (khong sua gi, chi bao cao).

  python 14_audit_labels.py --sheet <label_sheet_indep.csv> [--sheet <label_sheet_draft.csv> ...]

AV: moi muc AV co nam NGAY SAU mot tu khoa phuong thuc (via/by/using/with/through/leveraging/involving) khong?
    (muc thu 2,3 trong danh sach danh so (1)(2)(3) co the khong co tu khoa rieng - xem cot 'ghi chu')
RC: goi y - muc RC co bat dau bang mot cum dong tu kieu 'does not.../fails to.../mishandles...' hoac
    dung sau 'due to / because of / caused by / cause of the issue is' khong?  (chi la goi y, khong phai loi)
"""
import argparse, csv, pathlib, re

ap = argparse.ArgumentParser()
ap.add_argument("--sheet", action="append", required=True)
a = ap.parse_args()
norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()
AV_KEY = re.compile(r"\b(via|by|using|through|leveraging|with|involving|exploiting)\s+(?:(?:the|a|an)\s+)?(?:\(\d\)\s+)?(?:(?:the|a|an)\s+)?$")
RC_PRE = re.compile(r"\b(due to|because of|caused by|cause of the issue is|results from)\s+(?:(?:the|a|an)\s+)?$")
RC_VERB = re.compile(r"^(does not|did not|do not|doesn't|is not|are not|fails? to|can fail|may |mishandles|ignores|uses |used |misses|"
                     r"not properly|not |incorrectly|improperly|unsafe|incomplete|insufficient|missing|lack|insecure|improper)")


def items(v):
    v = (v or "").strip()
    return [] if v.lower() in ("", "none") else [p.strip() for p in v.split("||") if p.strip()]


tot = dict(av=0, av_ok=0, av_cont=0, rc=0, rc_ok=0)
for path in a.sheet:
    rows = [r for r in csv.DictReader(open(path, encoding="utf-8")) if (r["av_gold"].strip() or r["rc_gold"].strip())]
    n = dict(av=0, av_ok=0, av_cont=0, rc=0, rc_ok=0)
    flag_av, flag_rc, empty_av = [], [], 0
    for r in rows:
        d = norm(r["description"])
        avs = items(r["av_gold"])
        if not avs:
            empty_av += 1
        got_key = False
        for it in avs:
            n["av"] += 1
            i = d.find(norm(it))
            pre = d[max(0, i - 40):i] if i >= 0 else ""
            if AV_KEY.search(pre):
                n["av_ok"] += 1; got_key = True
            elif got_key and i >= 0 and re.search(r"(\(\d\)|\bor\b|,)\s*$", pre):
                n["av_cont"] += 1               # muc tiep theo trong danh sach da co tu khoa o muc truoc
            else:
                flag_av.append((r["cve"], it[:70], pre[-28:]))
        for it in items(r["rc_gold"]):
            n["rc"] += 1
            i = d.find(norm(it)); pre = d[max(0, i - 40):i] if i >= 0 else ""
            if RC_PRE.search(pre) or RC_VERB.match(norm(it)):
                n["rc_ok"] += 1
            else:
                flag_rc.append((r["cve"], it[:70]))
    for k in n: tot[k] += n[k]
    print(f"=== {path} : {len(rows)} CVE co nhan ===")
    print(f"AV: {n['av']} muc | co tu khoa ngay truoc: {n['av_ok']} | muc tiep theo cua danh sach: {n['av_cont']} | "
          f"KHONG co tu khoa: {len(flag_av)}   (CVE co AV=None: {empty_av})")
    for c, it, pre in flag_av:
        print(f"   AV khong co tu khoa: {c}  '{it}'   <- truoc do: '...{pre}'")
    print(f"RC: {n['rc']} muc | khop mau dong tu / 'due to': {n['rc_ok']} | can xem lai: {len(flag_rc)}  (goi y)")
    for c, it in flag_rc:
        print(f"   RC xem lai: {c}  '{it}'")
    print()
