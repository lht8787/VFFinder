#!/usr/bin/env python3
"""Giai doan 2 - Buoc 2.5: tinh Coverage / Length / JSI (nhu Table 1 cua paper) cho cac phuong phap trich xuat.

  python 13_score.py --indep repro/phase2/data/label_sheet_indep.csv [--draft repro/phase2/data/label_sheet_draft.csv] \
      --pred Direct=repro/phase2/data/extract_direct.jsonl [--pred TEN=duong_dan ...]

Dinh nghia (ghi ro vi paper khong noi het):
  - 'thuc the' = cac TU (chu thuong, bo stop word; --stem de them Porter stemming) cua noi dung.
  - Voi moi CVE va moi loai (AV, RC): A = tap tu cua noi dung TRICH (gop cac muc), B = tap tu cua NHAN VANG.
  - Coverage = 1 neu B la tap con cua A, nguoc lai 0.   JSI = |A&B| / |A|B|.
  - Length = so tu (tach theo khoang trang) cua noi dung trich, tinh 0 neu khong trich gi.
  - Chi tinh tren CVE co nhan vang KHAC rong cho loai do. Voi CVE nhan vang rong: bao rieng ty le mo hinh cung tra rong.
  - AVG = trung binh cua AV va RC. Khoang tin cay 95% bang bootstrap (co dinh seed).
"""
import argparse, csv, json, pathlib, random, re
import nltk
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

ap = argparse.ArgumentParser()
ap.add_argument("--indep", required=True)
ap.add_argument("--draft")
ap.add_argument("--pred", action="append", required=True, help="TEN=duong_dan_jsonl (lap lai duoc)")
ap.add_argument("--stem", action="store_true")
ap.add_argument("--boot", type=int, default=1000)
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--out", default=None, help="thu muc ghi chi tiet tung CVE (mac dinh: canh file --indep)")
a = ap.parse_args()
STOP = set(stopwords.words("english")); PS = PorterStemmer()
PAPER = {"Direct (paper)": (0.47, 0.35, 0.41, 41.20, 52.45, 46.02, 0.41, 0.29, 0.35),
         "S-ICL (paper)": (0.58, 0.55, 0.56, 31.37, 35.71, 33.54, 0.56, 0.53, 0.54),
         "P-ICL (paper)": (0.60, 0.58, 0.59, 30.49, 35.57, 33.03, 0.60, 0.57, 0.58)}


def toks(items):
    ws = [w for it in items for w in re.findall(r"[a-z0-9]+", it.lower()) if w not in STOP]
    return {PS.stem(w) if a.stem else w for w in ws}


def split_items(v):
    v = (v or "").strip()
    return [] if v.lower() in ("", "none") else [p.strip() for p in v.split("||") if p.strip()]


def load_gold(path, src):
    out = {}
    for r in csv.DictReader(open(path, encoding="utf-8")):
        if (r["av_gold"].strip() or r["rc_gold"].strip()):
            out[r["cve"]] = dict(av=split_items(r["av_gold"]), rc=split_items(r["rc_gold"]), src=src)
    return out


def boot_ci(vals):
    if len(vals) < 2:
        return (float("nan"), float("nan"))
    rnd = random.Random(a.seed)
    ms = sorted(sum(rnd.choices(vals, k=len(vals))) / len(vals) for _ in range(a.boot))
    return ms[int(0.025 * a.boot)], ms[int(0.975 * a.boot) - 1]


gold = load_gold(a.indep, "indep")
if a.draft:
    for k, v in load_gold(a.draft, "draft").items():
        gold.setdefault(k, v)
print(f"Nhan vang: {len(gold)} CVE  (doc lap: {sum(1 for g in gold.values() if g['src']=='indep')}, "
      f"ra soat tu nhap: {sum(1 for g in gold.values() if g['src']=='draft')})\n")

outdir = pathlib.Path(a.out) if a.out else pathlib.Path(a.indep).parent


def evaluate(pred, subset):
    res = {}
    for f in ("av", "rc"):
        cov, jsi, ln, glen, spec = [], [], [], [], []
        for cve, g in gold.items():
            if subset and g["src"] != subset or cve not in pred:
                continue
            B, items = toks(g[f]), pred[cve][f]
            A = toks(items)
            if not B:
                spec.append(1 if not A else 0); continue
            cov.append(1 if B <= A else 0)
            jsi.append(len(A & B) / len(A | B) if (A | B) else 0.0)
            ln.append(sum(len(x.split()) for x in items))
            glen.append(sum(len(x.split()) for x in g[f]))
        res[f] = dict(n=len(cov), cov=cov, jsi=jsi, ln=ln, glen=glen, spec=spec)
    return res


def mean(x): return sum(x) / len(x) if x else float("nan")


for name_path in a.pred:
    name, path = name_path.split("=", 1)
    pred = {}
    for line in open(path, encoding="utf-8"):
        d = json.loads(line); pred[d["cve"]] = dict(av=d["av"], rc=d["rc"])
    for subset, title in ((None, "TAT CA nhan vang"), ("indep", "chi 20 nhan DOC LAP cua ban"), ("draft", "chi nhan ra soat tu nhap")):
        if not a.draft and subset == "draft":
            continue
        r = evaluate(pred, subset)
        if not r["av"]["n"] and not r["rc"]["n"]:
            continue
        print(f"=== {name} | {title} ===")
        print(f"{'':6}{'n':>4}  {'Coverage':>9} {'[CI95]':>15}  {'JSI':>6} {'[CI95]':>15}  {'Length':>7} {'GoldLen':>8}")
        for f, lab in (("av", "AV"), ("rc", "RC")):
            x = r[f]
            c1, c2 = boot_ci(x["cov"]); j1, j2 = boot_ci(x["jsi"])
            print(f"{lab:6}{x['n']:>4}  {mean(x['cov']):>9.2f} [{c1:.2f},{c2:.2f}]  {mean(x['jsi']):>6.2f} [{j1:.2f},{j2:.2f}]  "
                  f"{mean(x['ln']):>7.1f} {mean(x['glen']):>8.1f}")
        av, rc = r["av"], r["rc"]
        print(f"{'AVG':6}{'':>4}  {(mean(av['cov'])+mean(rc['cov']))/2:>9.2f} {'':>15}  {(mean(av['jsi'])+mean(rc['jsi']))/2:>6.2f} {'':>15}  "
              f"{(mean(av['ln'])+mean(rc['ln']))/2:>7.1f}")
        print(f"CVE nhan vang RONG: AV {len(av['spec'])} (mo hinh cung tra rong: {sum(av['spec'])}) | "
              f"RC {len(rc['spec'])} (mo hinh cung tra rong: {sum(rc['spec'])})\n")
    with open(outdir / f"score_details_{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["cve", "src", "type", "gold", "pred", "coverage", "jsi"])
        for cve, g in gold.items():
            if cve not in pred: continue
            for t in ("av", "rc"):
                B, A = toks(g[t]), toks(pred[cve][t])
                if B:
                    w.writerow([cve, g["src"], t, " || ".join(g[t]), " || ".join(pred[cve][t]),
                                int(B <= A), round(len(A & B) / len(A | B), 3) if A | B else 0])

print("--- Tham chieu Table 1 cua paper (Coverage AV RC AVG | Length AV RC AVG | JSI AV RC AVG) ---")
for k, v in PAPER.items():
    print(f"{k:16} " + " ".join(f"{x:.2f}" for x in v[:3]) + " | " + " ".join(f"{x:.1f}" for x in v[3:6]) + " | " + " ".join(f"{x:.2f}" for x in v[6:]))
print("Luu y: cac cot cua ban va cua paper KHONG so sanh truc tiep duoc (khac mo hinh, khac tap nhan, khac do dai nhan vang).")
