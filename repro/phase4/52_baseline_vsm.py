#!/usr/bin/env python3
"""Phase 4 - baseline khong dung LLM, cung dong VF / cung kho ham / cung cach xep hang (pessimistic) nhu 50_retrieve.py.

  vsm       : kieu VFDetector (don gian hoa): truy van = TOAN BO mo ta (stem), kho ham = name,vars,strings,comments,calls,types;
              TF-IDF (tf=1+log, idf tinh tren cac ham CUNG jar) + cosine; KHONG class matching.
  vsm_prio  : nhu tren + danh sach uu tien theo ten lop (de tach dong gop class matching khoi truy hoi ngu nghia).
  classonly : chi danh sach uu tien (diem 0) - moc chan: neu GT trong DS uu tien thi hang = kich co DS (bao thu).
Ghi ranks_<tag>.csv cung cot voi 50_retrieve.py (theta ghi lap lai theo --theta de ghep voi ranks_A.csv bang cat).

  python 52_baseline_vsm.py --dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus --out repro/phase4/data --theta 0.3,0.7 --tag base
"""
import argparse, csv, json, math, pathlib, re
import numpy as np
from collections import Counter
from scipy import sparse
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--corpus", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--theta", default="0.3,0.7"); ap.add_argument("--tag", default="base")
ap.add_argument("--fields", default="name,vars,strings,comments,calls,types")
a = ap.parse_args()
FIELDS = a.fields.split(","); ps = PorterStemmer(); _s = {}
STOP = set(ENGLISH_STOP_WORDS) | set("do new set get param return throws link code see since".split())
stem = lambda w: _s.setdefault(w, ps.stem(w))


def words(text):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text); s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [t for t in re.split(r"[^A-Za-z]+", s.lower()) if len(t) >= 2 and t not in STOP]


def class_cands(desc):
    c = set()
    for m in re.finditer(r"\b(?:[a-z]\w*\.)+([A-Z]\w*)", desc):
        c.add(m.group(1))
    for m in re.finditer(r"\b[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+\b|\b[A-Z]{2,}[a-z]\w*", desc):
        c.add(m.group(0))
    for m in re.finditer(r"\b([A-Z]\w*)\s+class\b|\bclass\s+([A-Z]\w*)", desc):
        c.add(m.group(1) or m.group(2))
    for m in re.finditer(r"\b([A-Z]\w*)[.#][a-z]\w*\s*\(", desc):
        c.add(m.group(1))
    return c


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


def rank_of(prio, score, gset):
    best = None
    for g in gset:
        better = int(((prio > prio[g]) | ((prio == prio[g]) & (score > score[g]))).sum())
        tie = int(((prio == prio[g]) & (score == score[g])).sum()) - 1
        r = better + 1 + tie
        best = r if best is None else min(best, r)
    return best


rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
THETAS = [float(x) for x in a.theta.split(",")]; res = []; cache = {}
for r in rows:
    jn = pathlib.Path(r["jar_path"]).name
    if jn not in cache:
        fs = [json.loads(l) for l in open(pathlib.Path(a.corpus) / f"{jn}.jsonl", encoding="utf-8")]
        vocab, ind, dat, ptr = {}, [], [], [0]
        docs = []
        for f in fs:
            c = Counter(stem(w) for k in FIELDS for w in f[k]); docs.append(c)
        df = Counter(s for c in docs for s in c); nf = len(fs)
        for c in docs:
            for s_, n in c.items():
                ind.append(vocab.setdefault(s_, len(vocab))); dat.append((1 + math.log(n)) * math.log((nf + 1) / (df[s_] + 0.5)))
            ptr.append(len(ind))
        X = sparse.csr_matrix((dat, ind, ptr), shape=(nf, len(vocab)))
        norms = np.sqrt(X.multiply(X).sum(1)).A1; norms[norms == 0] = 1
        X = sparse.diags(1 / norms) @ X
        cache[jn] = (fs, vocab, X, df, nf)
    fs, vocab, X, df, nf = cache[jn]
    wc = r["fqcn"].split(".")[-1]; clsset = {wc, wc.split("$")[-1], wc.split("$")[0]}; wp = want_params(r.get("params", ""))
    exact = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset and f["ptypes"] == wp]
    loose = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset]
    gset, tier = (exact, "exact") if exact else (loose, "relaxed") if loose else ([], "none")
    cands = class_cands(r["description"])
    prio = np.array([(f["cls"] in cands) or (pathlib.Path(f["file"]).stem in cands) for f in fs], dtype=np.int8)
    q = np.zeros(len(vocab))
    for s_, n in Counter(stem(w) for w in words(r["description"])).items():
        if s_ in vocab:
            q[vocab[s_]] = (1 + math.log(n)) * math.log((nf + 1) / (df[s_] + 0.5))
    score = np.round(X @ q, 9)
    for name, p, s in (("vsm", np.zeros(nf, dtype=np.int8), score), ("vsm_prio", prio, score), ("classonly", prio, np.zeros(nf))):
        rk = rank_of(p, s, gset) if gset else None
        for th in THETAS:
            res.append((name, th, r["cve"], tier, rk, int(prio[gset].max()) if gset else 0, int(prio.sum()), float(s[gset].max()) if gset else 0.0))
out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
with open(out / f"ranks_{a.tag}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["method", "theta", "cve", "tier", "rank", "gt_in_priority", "priority_size", "gt_score"]); w.writerows(res)
print(f"{'phuong phap':10s} {'n':>3s} {'Top1':>6s} {'Top3':>6s} {'Top5':>6s} {'Top10':>6s} {'MRR':>6s}")
for name in ("vsm", "vsm_prio", "classonly"):
    rs = [x[4] for x in res if x[0] == name and x[1] == THETAS[0]]; n = len(rs)
    top = lambda k: sum(1 for x in rs if x is not None and x <= k) / n
    print(f"{name:10s} {n:3d} {top(1):6.1%} {top(3):6.1%} {top(5):6.1%} {top(10):6.1%} {sum(1 / x for x in rs if x is not None) / n:6.3f}")
