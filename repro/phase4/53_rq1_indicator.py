#!/usr/bin/env python3
"""Phase 4 - RQ1 cua bai bao: A&R (nhan tay) bao phu bao nhieu 'thuc the chi dan' (indicator entity)?

Thuc the chi dan = tu (stem) cua MO TA DAY DU khop voi kho (corpus) cua HAM DAP AN (exact: cung stem; minilm: cosine > theta).
Phan loai moi thuc the chi dan: chi AV | chi RC | ca hai | khac (khong nam trong A&R).
Them: so tu trung binh mo ta day du vs A&R, va diem trung binh cua ham dap an / ham khac (khop chinh xac, trong so TF-IDF)
khi truy van = mo ta day du vs = chi A&R (bai bao: GT giam 27.5%, ham khac giam 41.2%).
Chi dung CVE co nhan tay (gold). Doc kho ham tu 44_build_corpus.py.

  python 53_rq1_indicator.py --dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus \
     --gold-csv repro/phase2/data/label_sheet_indep.csv --gold-csv repro/phase2/data/label_sheet_draft.csv [--sim minilm --theta 0.7]
"""
import argparse, csv, json, math, pathlib, re
import numpy as np
from collections import Counter
from scipy import sparse
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--corpus", required=True)
ap.add_argument("--gold-csv", action="append", required=True)
ap.add_argument("--fields", default="name,vars,strings,comments,caller,inlined")
ap.add_argument("--sim", choices=["exact", "minilm"], default="exact"); ap.add_argument("--theta", type=float, default=0.7)
ap.add_argument("--model", default="sentence-transformers/all-MiniLM-L6-v2")
ap.add_argument("--show-other", type=int, default=0, help="in N tu chi dan pho bien nhat NGOAI A&R + vai dong vi du")
ap.add_argument("--only-nonempty", action="store_true", help="chi tinh dong co AV hoac RC khac rong")
a = ap.parse_args()
FIELDS = a.fields.split(","); ps = PorterStemmer(); _s = {}
STOP = set(ENGLISH_STOP_WORDS) | set("do new set get param return throws link code see since".split())
stem = lambda w: _s.setdefault(w, ps.stem(w))


def words(text):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text); s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [t for t in re.split(r"[^A-Za-z]+", s.lower()) if len(t) >= 2 and t not in STOP]


def simple_type(t):
    t = t.strip()
    while True:
        n = re.sub(r"<[^<>]*>", "", t)
        if n == t:
            break
        t = n
    return re.sub(r"\bfinal\b", "", t).strip().replace("...", "[]").split(".")[-1].split("$")[-1].strip()


def want_params(s):
    s = (s or "").strip().split(")")[0]
    while True:
        n = re.sub(r"<[^<>]*>", "", s)
        if n == s:
            break
        s = n
    return [simple_type(x) for x in re.split(r"[,:]", s) if x.strip()]


def items(v):
    return [x.strip() for x in re.split(r"\s*\|\|\s*", v or "") if x.strip() and x.strip().lower() != "none"]


gold = {}
for p in a.gold_csv:
    for r in csv.DictReader(open(p, encoding="utf-8")):
        if (r["av_gold"].strip() or r["rc_gold"].strip()) and r["cve"] not in gold:
            gold[r["cve"]] = (items(r["av_gold"]), items(r["rc_gold"]))
rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True" and r["cve"] in gold and (not a.only_nonempty or gold[r["cve"]][0] or gold[r["cve"]][1])]
st = lambda L: {stem(w) for t in L for w in words(t)}
model = None
if a.sim == "minilm":
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(a.model)
cache, cnt = {}, Counter(); n_ind_rows = 0; wd, wa = [], []; sc_full, sc_gold, sg_full, sg_gold = [], [], [], []
by_rows = []; oth = Counter(); info = []
for r in rows:
    jn = pathlib.Path(r["jar_path"]).name
    if jn not in cache:
        cache[jn] = [json.loads(l) for l in open(pathlib.Path(a.corpus) / f"{jn}.jsonl", encoding="utf-8")]
    fs = cache[jn]; nf = len(fs)
    wc = r["fqcn"].split(".")[-1]; clsset = {wc, wc.split("$")[-1], wc.split("$")[0]}; wp = want_params(r.get("params", ""))
    g = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset and f["ptypes"] == wp] or \
        [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset]
    if not g:
        continue
    for f in fs:
        f.setdefault("stems", {stem(w) for k in FIELDS for w in f[k]})
    gst = set().union(*[fs[i]["stems"] for i in g])
    av, rc = gold[r["cve"]]; avs, rcs = st(av), st(rc); desc = st([r["description"]])
    if a.sim == "exact":
        ind = {e for e in desc if e in gst}
    else:
        D = sorted(desc); G = sorted(gst)
        if not D or not G:
            ind = set()
        else:
            ed = model.encode(D, normalize_embeddings=True, show_progress_bar=False); eg = model.encode(G, normalize_embeddings=True, show_progress_bar=False)
            ind = {D[i] for i in np.where((ed @ eg.T).max(1) > a.theta)[0]}
    wd.append(len(desc)); wa.append(len(avs | rcs))
    oth.update(e for e in ind if e not in avs and e not in rcs)
    info.append((r["cve"], r["method"], sorted(e for e in ind if e not in avs and e not in rcs), sorted(e for e in ind if e in avs or e in rcs), av, rc))
    vend = st([r.get("group", ""), r.get("artifact", ""), ".".join(r["fqcn"].split(".")[:-1])])
    for e in ind:
        k = "av_only" if e in avs and e not in rcs else "rc_only" if e in rcs and e not in avs else "both" if e in avs and e in rcs else "other"
        cnt["other_vendor" if k == "other" and e in vend else k] += 1
    by_rows.append((len(ind), sum(1 for e in ind if e in avs or e in rcs)))
    # diem khop chinh xac (TF-IDF don gian: idf theo cac ham cung jar)
    vocab = {}; ind_, ptr = [], [0]
    for f in fs:
        ind_ += [vocab.setdefault(s, len(vocab)) for s in f["stems"]]; ptr.append(len(ind_))
    M = sparse.csr_matrix((np.ones(len(ind_)), ind_, ptr), shape=(nf, len(vocab))).tocsc()
    dfv = np.diff(M.indptr)
    def score(q):
        s = np.zeros(nf)
        for e in q:
            if e in vocab:
                c = vocab[e]; s[M.indices[M.indptr[c]:M.indptr[c + 1]]] += math.log((nf + 1) / (dfv[c] + 0.5))
        return s
    for name, q, A, B in (("full", desc, sc_full, sg_full), ("gold", avs | rcs, sc_gold, sg_gold)):
        s = score(q); mask = np.zeros(nf, bool); mask[g] = True
        (A if name == "full" else sc_gold).append(s[mask].max()); (B if name == "full" else sg_gold).append(s[~mask].mean())
tot = sum(cnt.values())
print(f"=== RQ1 (sim={a.sim}{' theta=' + str(a.theta) if a.sim == 'minilm' else ''}) | dong VF co nhan: {len(by_rows)} ===")
print(f"Thuc the chi dan tong: {tot} | trung binh {tot / max(1, len(by_rows)):.1f}/dong")
for k in ("av_only", "rc_only", "both", "other_vendor", "other"):
    print(f"  {k:8s}: {cnt[k]:4d} ({cnt[k] / max(1, tot):.1%})")
cov = cnt['av_only'] + cnt['rc_only'] + cnt['both']
print(f"  AV hoac RC bao phu: {cov / max(1, tot):.1%}   (bai bao: 90.8%, AV 44.4%, RC 46.3%)")
print(f"  ... sau khi LOAI thuc the vendor/san pham: {cov / max(1, tot - cnt['other_vendor']):.1%}")
mac = np.mean([b / a_ for a_, b in by_rows if a_]) if any(a_ for a_, _ in by_rows) else 0
print(f"  macro (trung binh theo dong): {mac:.1%}")
print(f"So tu (stem) TB: mo ta day du {np.mean(wd):.1f} -> A&R {np.mean(wa):.1f}   (bai bao: 49.4 -> 12.7)")
print(f"Diem khop chinh xac TB: ham dap an full={np.mean(sc_full):.2f} -> gold={np.mean(sc_gold):.2f} ({np.mean(sc_gold) / np.mean(sc_full) - 1:+.1%}) | ham khac full={np.mean(sg_full):.3f} -> gold={np.mean(sg_gold):.3f} ({np.mean(sg_gold) / np.mean(sg_full) - 1:+.1%})   (bai bao: -27.5% / -41.2%)")

if a.show_other:
    print(f"\nTop {a.show_other} thuc the chi dan NGOAI A&R:", oth.most_common(a.show_other))
    print("\nVi du (cve | ham | NGOAI A&R | TRONG A&R | AV nhan | RC nhan):")
    for c, m, o, i, av, rc in info[:a.show_other // 2]:
        print(f"  {c} | {m} | out={o} | in={i}\n      AV={av} | RC={rc}")
