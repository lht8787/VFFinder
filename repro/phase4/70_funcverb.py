#!/usr/bin/env python3
"""Phase 4 - baseline FuncVerb THICH NGHI (Xie et al., FSE'20), chay trong env `fvn` (numpy<2 + funcverbnet).

KHONG phai ma xep hang goc cua tac gia (goi tai hien chi co du lieu va bo phan tich cau; VFFinder khong cong bo phan ghep).
Thich nghi do nhom tu ghep, cung kho ham / cung cach xep hang (pessimistic) / cung cot ranks nhu 50_retrieve.py:
  truy van : tung cau trong mo ta CVE -> funcverbnet -> dong tu chinh, nhom chuc nang, cum danh tu doi tuong
  ham      : dong tu = tu dau cua ten ham; doi tuong = cac tu con lai cua ten (funcverb) hoac ten + comment (funcverb_c)
  diem     : verb_score + obj_score  (khong dung danh sach uu tien ten lop, khong dung LLM)
    verb_score = 1.0 neu stem dong tu ham == stem dong tu truy van; 0.5 neu cung nhom chuc nang; 0 neu khong
    obj_score  = tong IDF(tu doi tuong ham trung voi doi tuong truy van) / tong IDF(tu doi tuong ham)   (IDF tinh tren cac ham CUNG jar)
He so (1.0 / 0.5 / chuan hoa) co dinh TRUOC khi xem ket qua.

  python 70_funcverb.py --dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus --out repro/phase4/data_funcverb --tag fv
"""
import argparse, csv, json, math, pathlib, re, sys
from collections import Counter
from nltk.stem import PorterStemmer

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--corpus", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--theta", default="0.7"); ap.add_argument("--tag", default="fv")
ap.add_argument("--probe", action="store_true", help="in 1 ban ghi ham + phan tich 3 CVE roi thoat")
a = ap.parse_args()
ps = PorterStemmer(); _s = {}
stem = lambda w: _s.setdefault(w, ps.stem(w))
STOP = set("a an the of to in on at by for with from and or is are be this that these those it its as can may which when if not no do does new set get param return throws link code see since via using use used".split())


def toks(x):
    out = []
    for t in ([x] if isinstance(x, str) else list(x or [])):
        t = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(t)); t = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", t)
        out += [w for w in re.split(r"[^A-Za-z]+", t.lower()) if len(w) >= 2]
    return out


from funcverbnet.nodes.funcverbnet import FuncVerbNet
from funcverbnet.classifier.sentence_classifier import FuncSentenceClassifier
from funcverbnet.data_handler.pattern_matcher import PatternMatcher
net = FuncVerbNet(); clf = FuncSentenceClassifier(); pm = PatternMatcher()
cat_of = {}                                     # stem dong tu -> tap ten nhom chuc nang
for c in net.f_categories:
    for v in c.included_verb:
        cat_of.setdefault(stem(str(v).lower()), set()).add(c.name)


NOTF = "not a function"                        # nhom cho cau khong mo ta chuc nang -> bo


def analyze(desc):
    verbs, cats, objs = set(), set(), set()
    for s in [x.strip() for x in re.split(r"(?<=[a-z0-9\)])\.\s+", desc) if len(x.strip()) > 3]:
        s = s[0].upper() + s[1:]
        try:
            cid = clf.predict(s); c = net.find_f_category_by_id(cid)
            if c is not None and cid != 0 and c.name.lower() != NOTF:
                cats.add(c.name)
        except Exception:
            pass
        try:
            t = pm.mapping_template(s)
        except Exception:
            t = None
        if isinstance(t, dict):
            if t.get("category") and str(t["category"]).lower() != NOTF:
                cats.add(t["category"])
            if t.get("core_verb"):
                verbs.add(stem(str(t["core_verb"]).lower()))
            for r in t.get("roles", []):
                if r.get("semantic") != ".predicate":
                    objs |= {stem(w) for w in toks(r.get("value", "")) if w not in STOP}
    return verbs, cats, objs


rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]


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


def rank_of(score, gset):
    best = None
    for g in gset:
        r = int((score > score[g]).sum()) + 1 + int((score == score[g]).sum()) - 1
        best = r if best is None else min(best, r)
    return best


if a.probe:
    r = rows[0]; jn = pathlib.Path(r["jar_path"]).name
    f = json.loads(open(pathlib.Path(a.corpus) / f"{jn}.jsonl", encoding="utf-8").readline())
    print("BAN GHI HAM:", {k: (v if len(str(v)) < 120 else str(v)[:120] + "...") for k, v in f.items()})
    for r in rows[:3]:
        print(r["cve"], "->", analyze(r["description"]))
    sys.exit()

THETAS = [float(x) for x in a.theta.split(",")]; res = []; cache = {}; qcache = {}
for r in rows:
    jn = pathlib.Path(r["jar_path"]).name
    if jn not in cache:
        fs = [json.loads(l) for l in open(pathlib.Path(a.corpus) / f"{jn}.jsonl", encoding="utf-8")]
        info = []
        for f in fs:
            nt = toks(f["name"]); v = stem(nt[0]) if nt else ""
            on = [stem(w) for w in nt[1:] if w not in STOP]
            oc = on + [stem(w) for w in toks(f.get("comments", [])) if w not in STOP]
            info.append((v, on, oc))
        df = Counter(w for _, on, oc in info for w in set(oc)); cache[jn] = (fs, info, df, len(fs))
    fs, info, df, nf = cache[jn]
    idf = lambda w: math.log((nf + 1) / (df.get(w, 0) + 0.5))
    if r["cve"] not in qcache:
        qcache[r["cve"]] = analyze(r["description"])
    qv, qc, qo = qcache[r["cve"]]
    wc = r["fqcn"].split(".")[-1]; clsset = {wc, wc.split("$")[-1], wc.split("$")[0]}; wp = want_params(r.get("params", ""))
    exact = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset and f["ptypes"] == wp]
    loose = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset]
    gset, tier = (exact, "exact") if exact else (loose, "relaxed") if loose else ([], "none")
    sc = {}
    for name, k in (("funcverb", 1), ("funcverb_c", 2)):
        arr = []
        for v, on, oc in info:
            objs = set(on if k == 1 else oc)
            vs = 1.0 if (v and v in qv) else 0.5 if (v and cat_of.get(v, set()) & qc) else 0.0
            tot = sum(idf(w) for w in objs)
            os_ = sum(idf(w) for w in objs & qo) / tot if tot > 0 else 0.0
            arr.append(vs + os_)
        sc[name] = arr
    import numpy as np
    for name, arr in sc.items():
        s = np.round(np.array(arr), 9)
        rk = rank_of(s, gset) if gset else None
        for th in THETAS:
            res.append((name, th, r["cve"], tier, rk, 0, 0, float(s[gset].max()) if gset else 0.0))
out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
with open(out / f"ranks_{a.tag}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["method", "theta", "cve", "tier", "rank", "gt_in_priority", "priority_size", "gt_score"]); w.writerows(res)
print(f"{'phuong phap':11s} {'n':>3s} {'Top1':>6s} {'Top3':>6s} {'Top5':>6s} {'Top10':>6s} {'MRR':>6s}")
for name in ("funcverb", "funcverb_c"):
    rs = [x[4] for x in res if x[0] == name and x[1] == THETAS[0]]; n = len(rs)
    top = lambda k: sum(1 for x in rs if x is not None and x <= k) / n
    print(f"{name:11s} {n:3d} {top(1):6.1%} {top(3):6.1%} {top(5):6.1%} {top(10):6.1%} {sum(1 / x for x in rs if x is not None) / n:6.3f}")
