#!/usr/bin/env python3
"""Giai doan 2 - Buoc 2.3: RA SOAT 40 nhan NHAP (do mo hinh soan) -> nhan vang.

  python 12_review_drafts.py make   --data repro/phase1/data --drafts repro/phase2/data/drafts.csv --out repro/phase2/data
  python 12_review_drafts.py review --sheet repro/phase2/data/label_sheet_draft.csv
  python 12_review_drafts.py stats  --sheet repro/phase2/data/label_sheet_draft.csv

review: Enter = chap nhan nhap | e = sua | n = khong co gi (None/None) | s = bo qua | q = thoat
        Khi sua: Enter = giu nhap cua o do, 'none' = None. Nhan phai la chuoi con NGUYEN VAN cua mo ta.
Moi quyet dinh luu vao cot 'decision' (accepted/edited) de do ty le nhap duoc giu nguyen.
"""
import argparse, csv, pathlib, re, textwrap

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["make", "review", "stats"])
ap.add_argument("--data"); ap.add_argument("--drafts"); ap.add_argument("--out"); ap.add_argument("--sheet")
a = ap.parse_args()
norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()
COLS = ["cve", "description", "av_draft", "rc_draft", "draft_note", "av_gold", "rc_gold", "decision", "note"]


def bad_parts(value, description):
    d = norm(description)
    return [p.strip() for p in value.split("||") if norm(p) and norm(p) not in d]


def toks(v):
    return set(re.findall(r"\w+", norm(v))) if v and v.strip().lower() != "none" else set()


def jsi(x, y):
    X, Y = toks(x), toks(y)
    return 1.0 if not X and not Y else len(X & Y) / len(X | Y)


if a.mode == "make":
    desc = {}
    for r in csv.DictReader(open(pathlib.Path(a.data) / "dataset_final.csv", encoding="utf-8")):
        if r["in_experiment"] == "True" and r["description"].strip():
            desc.setdefault(r["cve"], " ".join(r["description"].split()))
    drafts = list(csv.DictReader(open(a.drafts, encoding="utf-8")))
    problems = []
    for d in drafts:
        if d["cve"] not in desc:
            problems.append((d["cve"], "khong co mo ta")); continue
        for tag, col in (("AV", "av_draft"), ("RC", "rc_draft")):
            if d[col].strip().lower() != "none":
                for p in bad_parts(d[col], desc[d["cve"]]):
                    problems.append((d["cve"], f"{tag}: {p!r} khong la chuoi con"))
    if problems:
        print("LOI nhan nhap:"); [print("  ", p) for p in problems]; raise SystemExit(1)
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    with open(out / "label_sheet_draft.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLS); w.writeheader()
        for d in drafts:
            w.writerow(dict(cve=d["cve"], description=desc[d["cve"]], av_draft=d["av_draft"], rc_draft=d["rc_draft"],
                            draft_note=d["draft_note"], av_gold="", rc_gold="", decision="", note=""))
    print(f"Da ghi {out/'label_sheet_draft.csv'} ({len(drafts)} dong; moi nhan nhap deu la chuoi con cua mo ta)")

elif a.mode == "review":
    with open(a.sheet, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f); rows = list(rd)
    def save():
        with open(a.sheet, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=COLS); w.writeheader(); w.writerows(rows)
    def ask(label, draft, desc):
        while True:
            v = input(f"   {label} [Enter = giu '{draft[:40]}{'...' if len(draft) > 40 else ''}' | none = None]: ").strip()
            if v == "":
                return draft
            if v.lower() == "none":
                return "None"
            bad = bad_parts(v, desc)
            if not bad:
                return v
            print("   KHONG phai chuoi con cua mo ta: " + " | ".join(repr(b) for b in bad) + "  -> go lai")
    todo = [r for r in rows if not r["decision"].strip()]
    print(f"{len(todo)}/{len(rows)} dong chua ra soat.\n")
    for k, r in enumerate(todo, 1):
        print("=" * 78)
        print(f"[{k}/{len(todo)}] {r['cve']}")
        print(textwrap.fill(r["description"], 100, initial_indent="   ", subsequent_indent="   "))
        print(f"\n   NHAP  AV: {r['av_draft']}\n   NHAP  RC: {r['rc_draft']}")
        if r["draft_note"]:
            print(f"   (luu y cua nguoi soan nhap: {r['draft_note']})")
        while True:
            c = input("   [Enter = chap nhan | e = sua | n = None/None | s = bo qua | q = thoat]: ").strip().lower()
            if c in ("", "e", "n", "s", "q"):
                break
        if c == "q": break
        if c == "s": continue
        if c == "":
            r["av_gold"], r["rc_gold"], r["decision"] = r["av_draft"], r["rc_draft"], "accepted"
        elif c == "n":
            r["av_gold"], r["rc_gold"], r["decision"] = "None", "None", "edited"
        else:
            r["av_gold"] = ask("AV", r["av_draft"], r["description"])
            r["rc_gold"] = ask("RC", r["rc_draft"], r["description"])
            same = r["av_gold"] == r["av_draft"] and r["rc_gold"] == r["rc_draft"]
            r["decision"] = "accepted" if same else "edited"
        r["note"] = input("   ghi chu (Enter de bo qua): ").strip()
        save()
    save()
    print(f"\nDa luu {a.sheet}. Da ra soat {sum(1 for r in rows if r['decision'].strip())}/{len(rows)}.")

else:
    rows = list(csv.DictReader(open(a.sheet, encoding="utf-8")))
    done = [r for r in rows if r["decision"].strip()]
    acc = sum(1 for r in done if r["decision"] == "accepted")
    print(f"Da ra soat: {len(done)}/{len(rows)} | giu nguyen nhap: {acc} | da sua: {len(done) - acc}")
    if done:
        for tag, d, g in (("AV", "av_draft", "av_gold"), ("RC", "rc_draft", "rc_gold")):
            same = sum(1 for r in done if r[d] == r[g])
            print(f"  {tag}: nhap == nhan cuoi (nguyen van): {same}/{len(done)}  | JSI trung binh nhap vs cuoi: "
                  f"{sum(jsi(r[d], r[g]) for r in done) / len(done):.3f}")
        print("Ca bi sua:", [r["cve"] for r in done if r["decision"] == "edited"])
    print("(Luu y: day la ty le dong y voi nhap do mo hinh soan, KHONG phai do dong thuan giua hai nguoi gan nhan doc lap.)")
