#!/usr/bin/env python3
"""Phase 4 - Priority Semantic Retrieval (Algorithm 1 cua bai bao) + danh gia Top@N / MRR.

Voi moi dong VF dap an (cve, jar): xep hang MOI ham trong jar do.
  - Kho mo ta : tu A&R do extractor trich (AV + RC) -> tach camelCase, bo stopword, Porter stem -> thuc the (tu) + trong so TF-IDF
                (IDF tinh tren MO TA DAY DU cua toan bo CVE de on dinh giua cac extractor).
  - Kho ham   : hop cac truong --fields cua 44_build_corpus.py (mac dinh name,vars,strings,comments,caller,inlined), cung stem.
  - Diem ham  = tong_e  sim_max(e, ham) * w_e   chi cong khi sim_max > theta.  sim = cosine embedding tu (model cuc bo) hoac 'exact' (cung tu goc).
  - Class matching: ten lop rut tu mo ta bang regex; ham co lop khop -> danh sach uu tien (dung truoc), con lai sau.
  - Hang dap an: so ham tot hon NGHIEM NGAT + (ham bang diem) tuy --ties (mac dinh pessimistic = bao thu).
Nguon A&R:  --pred NAME=jsonl (extract_*.jsonl)  |  --full (dung ca mo ta, khong extractor)  |  --gold-csv (nhan tay, chi CVE co nhan; can tren)
Neu A&R rong: --fallback full (dung ca mo ta) hoac none (diem 0, chi con thu tu uu tien).

  python 50_retrieve.py --dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus --out repro/phase4/data \
      --pred picl=repro/phase2/data_picl/extract_pattern_ae_k2_all.jsonl --full
"""
import argparse, csv, json, math, pathlib, random, re, sys
from collections import Counter, defaultdict
import numpy as np
from scipy import sparse
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--corpus", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--pred", action="append", default=[], help="NAME=jsonl (co khoa cve, av, rc)")
ap.add_argument("--gold-csv", action="append", default=[], help="label_sheet_*.csv (cot av_gold, rc_gold) -> phuong phap 'gold'")
ap.add_argument("--full", action="store_true", help="them phuong phap 'full' = dung toan bo mo ta (khong extractor)")
ap.add_argument("--sim", choices=["minilm", "exact"], default="minilm")
ap.add_argument("--model", default="sentence-transformers/all-MiniLM-L6-v2")
ap.add_argument("--theta", default="0.5,0.6,0.7,0.8,0.9"); ap.add_argument("--main-theta", type=float, default=0.7)
ap.add_argument("--fields", default="name,vars,strings,comments,caller,inlined")
ap.add_argument("--soft-prio", action="store_true", help="bonus: tang uu tien 2 cho ham co lop khop chinh xac, tang 1 cho lop co >=2 tu va TAT CA tu cua ten lop nam trong mo ta");
ap.add_argument("--hybrid", type=float, default=0.0, help="bonus: truy van = MO TA DAY DU, thuc the thuoc A&R duoc nhan trong so (1+HYBRID)");
ap.add_argument("--no-idf", action="store_true", help="ablation RQ4-iv: bo trong so IDF (chi dung tan suat tu)");
ap.add_argument("--no-priority", action="store_true"); ap.add_argument("--fallback", choices=["full", "none"], default="full")
ap.add_argument("--mask-class", action="store_true", help="kich ban: xoa ten lop khoi truy van + tat danh sach uu tien")
ap.add_argument("--len-match", default="", help="SRC:REF -> them phuong phap SRC cat ngan bang so tu cua REF (first-n va random-n)")
ap.add_argument("--len-seeds", default="7,11,12")
ap.add_argument("--ties", choices=["pessimistic", "average", "optimistic"], default="pessimistic")
ap.add_argument("--common", action="store_true", help="chi danh gia tren CVE co mat o MOI phuong phap")
ap.add_argument("--boot", type=int, default=2000); ap.add_argument("--seed", type=int, default=7); ap.add_argument("--tag", default="run")
a = ap.parse_args()
out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
FIELDS = a.fields.split(","); THETAS = [float(x) for x in a.theta.split(",")]
ps = PorterStemmer(); _stem = {}
STOP = set(ENGLISH_STOP_WORDS) | set("do new set get param return throws link code see since".split())


def stem(w):
    if w not in _stem:
        _stem[w] = ps.stem(w)
    return _stem[w]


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


def mask_text(t, cands):
    for c in sorted(cands, key=len, reverse=True):
        t = re.sub(r"(?<![A-Za-z0-9])" + re.escape(c) + r"(?![A-Za-z0-9])", " ", t)
    return t


def simple_type(t):
    t = t.strip()
    while True:
        n = re.sub(r"<[^<>]*>", "", t)
        if n == t:
            break
        t = n
    t = re.sub(r"\bfinal\b", "", t).strip().replace("...", "[]")
    return t.split(".")[-1].split("$")[-1].strip()


def want_params(s):
    s = (s or "").strip().split(")")[0]
    while True:
        n = re.sub(r"<[^<>]*>", "", s)
        if n == s:
            break
        s = n
    return [simple_type(x) for x in re.split(r"[,:]", s) if x.strip()]


def items(v):
    if isinstance(v, str):
        v = [x for x in re.split(r"\s*(?:;|\|\|)\s*", v) if x.strip()]
    return [x for x in (v or []) if x and x.strip().lower() != "none"]


# ---------- doc lieu ----------
rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
desc = {r["cve"]: r["description"] for r in rows}
methods = {}                                   # ten -> {cve: text A&R}
for spec in a.pred:
    name, path = spec.split("=", 1)
    d = {}
    for l in open(path, encoding="utf-8"):
        j = json.loads(l); d[j["cve"]] = " . ".join(items(j.get("av")) + items(j.get("rc")))
    methods[name] = d
if a.gold_csv:
    g = {}
    for p in a.gold_csv:
        for r in csv.DictReader(open(p, encoding="utf-8")):
            if (r["av_gold"].strip() or r["rc_gold"].strip()) and r["cve"] not in g:
                g[r["cve"]] = " . ".join(items(r["av_gold"]) + items(r["rc_gold"]))
    methods["gold"] = g
if a.full:
    methods["full"] = dict(desc)
if a.len_match:
    src, ref = a.len_match.split(":")
    nref = {c: len(words(t)) for c, t in methods[ref].items()}
    for tg, sd in [("first", None)] + [("r" + x, int(x)) for x in a.len_seeds.split(",")]:
        d = {}
        for c, t in methods[src].items():
            if c not in nref:
                continue
            ws = words(t); n = 0 if nref[c] == 0 else min(nref[c], len(ws))
            if n == 0:
                d[c] = ""                      # REF rong -> giong REF: roi ve mo ta day du
            elif sd is None:
                d[c] = " ".join(ws[:n])
            else:
                idx = sorted(random.Random(f"{sd}-{c}").sample(range(len(ws)), n)); d[c] = " ".join(ws[i] for i in idx)
        methods[f"{src}L{tg}"] = d
        ln = lambda dd: sum(len(words(v)) for v in dd.values()) / max(1, len(dd))
        print(f"[len-match] {src}L{tg}: {ln(d):.1f} tu/CVE (goc {src} {ln({c: methods[src][c] for c in d}):.1f}, {ref} {ln({c: methods[ref][c] for c in d}):.1f})")
if not methods:
    sys.exit("Can it nhat mot nguon: --pred / --gold-csv / --full")
cves_ok = set(desc)
if a.common:
    for d in methods.values():
        cves_ok &= set(d)
rows = [r for r in rows if r["cve"] in cves_ok]
print(f"Dong VF: {len(rows)} | CVE: {len({r['cve'] for r in rows})} | phuong phap: {list(methods)} | sim={a.sim} fields={a.fields}")

print("Dong co ten lop goi y trong mo ta:", sum(1 for r in rows if class_cands(r["description"])), "/", len(rows))

# IDF tren mo ta day du
df = Counter()
for t in desc.values():
    df.update({stem(w) for w in words(t)})
N = len(desc); idf = lambda s: math.log((N + 1) / (df.get(s, 0) + 1)) + 1
if a.no_idf:
    idf = lambda s: 1.0

# ---------- tai kho ham ----------
corpora, surf = {}, defaultdict(Counter)
for r in rows:
    jn = pathlib.Path(r["jar_path"]).name
    if jn in corpora:
        continue
    fs = [json.loads(l) for l in open(pathlib.Path(a.corpus) / f"{jn}.jsonl", encoding="utf-8")]
    for f in fs:
        f["stems"] = {stem(w) for k in FIELDS for w in f[k]}
        for k in FIELDS:
            for w in f[k]:
                surf[stem(w)][w] += 1
    corpora[jn] = fs
for t in desc.values():
    for w in words(t):
        surf[stem(w)][w] += 1
for d in methods.values():
    for t in d.values():
        for w in words(t):
            surf[stem(w)][w] += 1
vocab = sorted(surf); vid = {s: i for i, s in enumerate(vocab)}
print(f"Kho ham: {sum(len(v) for v in corpora.values())} ham / {len(corpora)} jar | tu vung (stem): {len(vocab)}")

if a.sim == "minilm":
    cache = out / "vocab_emb.npz"
    key = a.model + "|" + str(len(vocab)) + "|" + vocab[0] + vocab[-1]
    EMB = None
    if cache.exists():
        z = np.load(cache, allow_pickle=True)
        if str(z["key"]) == key:
            EMB = z["emb"]
    if EMB is None:
        from sentence_transformers import SentenceTransformer
        m = SentenceTransformer(a.model)
        rep = [surf[s].most_common(1)[0][0] for s in vocab]          # dang goc pho bien nhat cua moi stem
        EMB = m.encode(rep, batch_size=256, normalize_embeddings=True, show_progress_bar=False).astype(np.float32)
        np.savez(cache, key=key, emb=EMB)


def sim_vec(eid):
    if a.sim == "exact":
        v = np.zeros(len(vocab), dtype=np.float32); v[eid] = 1.0; return v
    return EMB @ EMB[eid]


# ---------- xep hang ----------
def rank_of(prio, score, gset, ties):
    best = None
    for g in gset:
        better = int(((prio > prio[g]) | ((prio == prio[g]) & (score > score[g]))).sum())
        tie = int(((prio == prio[g]) & (score == score[g])).sum()) - 1
        r = better + 1 + (tie if ties == "pessimistic" else tie / 2 if ties == "average" else 0)
        best = r if best is None else min(best, r)
    return best


res = []                                       # (method, theta, cve, tier, rank)
fallbacks = Counter(); built = {}
for r in rows:
    jn = pathlib.Path(r["jar_path"]).name; fs = corpora[jn]; nf = len(fs)
    if jn not in built:
        ind, ptr = [], [0]
        for f in fs:
            ind += [vid[s] for s in f["stems"]]; ptr.append(len(ind))
        M = sparse.csr_matrix((np.ones(len(ind), dtype=np.float32), np.array(ind, dtype=np.int64), np.array(ptr, dtype=np.int64)), shape=(nf, len(vocab)))
        built[jn] = (M, np.diff(M.indptr) > 0)
    M, nz = built[jn]
    wc = r["fqcn"].split(".")[-1]; clsset = {wc, wc.split("$")[-1], wc.split("$")[0]}
    wp = want_params(r.get("params", ""))
    exact = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset and f["ptypes"] == wp]
    loose = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in clsset]
    gset, tier = (exact, "exact") if exact else (loose, "relaxed") if loose else ([], "none")
    cands = class_cands(r["description"])
    prio = np.array([(f["cls"] in cands) or (pathlib.Path(f["file"]).stem in cands) for f in fs], dtype=np.int8)
    if a.soft_prio:
        dst = {stem(w) for w in words(r["description"])}
        prio = prio * 2
        for i, f in enumerate(fs):
            if prio[i] == 0 and len(f["clsT"]) >= 2 and all(stem(w) in dst for w in f["clsT"]):
                prio[i] = 1
    if a.no_priority or a.mask_class:
        prio[:] = 0
    for mname, mdata in methods.items():
        if r["cve"] not in mdata:
            continue
        text = mdata[r["cve"]]
        if a.mask_class:
            text = mask_text(text, cands)
        if not words(text):
            fallbacks[mname] += 1
            text = (mask_text(r["description"], cands) if a.mask_class else r["description"]) if a.fallback == "full" else ""
        tf = Counter(stem(w) for w in words(text))
        if a.hybrid > 0:
            tfd = Counter(stem(w) for w in words(r["description"]))
            ents = sorted(set(tf) | set(tfd))
            W = np.array([(tfd.get(e, 0) or tf.get(e, 0)) * idf(e) * (1 + a.hybrid * (e in tf)) for e in ents], dtype=np.float32)
        else:
            ents = sorted(tf); W = np.array([tf[e] * idf(e) for e in ents], dtype=np.float32)
        B = np.zeros((len(ents), nf), dtype=np.float32)
        if M.nnz:
            starts = M.indptr[:-1][nz]
            for i, e in enumerate(ents):
                s = sim_vec(vid[e]); B[i, nz] = np.maximum.reduceat(s[M.indices], starts)
        for th in THETAS:
            score = np.round((W[:, None] * B * (B > th)).sum(0), 6) if ents else np.zeros(nf)
            rk = rank_of(prio, score, gset, a.ties) if gset else None
            res.append((mname, th, r["cve"], tier, rk, int(prio[gset].max()) if gset else 0, int((prio > 0).sum()), float(score[gset].max()) if gset else 0.0))

# ---------- bao cao ----------
with open(out / f"ranks_{a.tag}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["method", "theta", "cve", "tier", "rank", "gt_in_priority", "priority_size", "gt_score"]); w.writerows(res)
rng = random.Random(a.seed)


def metrics(rs):
    n = len(rs); top = lambda k: sum(1 for x in rs if x is not None and x <= k) / n
    return top(1), top(3), top(5), top(10), sum(1 / x for x in rs if x is not None) / n


def boot(rs, idx):
    v = []
    for _ in range(a.boot):
        s = [rs[rng.randrange(len(rs))] for _ in rs]; v.append(metrics(s)[idx])
    v.sort(); return v[int(0.025 * len(v))], v[int(0.975 * len(v)) - 1]


print(f"\n=== KET QUA === (ties={a.ties}, priority={'tat' if a.no_priority else 'bat'}, fallback={a.fallback}; A&R rong -> fallback: {dict(fallbacks)})")
print(f"{'phuong phap':10s} {'theta':>5s} {'n':>3s} {'Top1':>6s} {'Top3':>6s} {'Top5':>6s} {'Top10':>6s} {'MRR':>6s} {'trungvi':>8s}")
for mname in methods:
    for th in THETAS:
        rs = [x[4] for x in res if x[0] == mname and x[1] == th]
        if not rs:
            continue
        t = metrics(rs); med = sorted(x if x is not None else 1e9 for x in rs)[len(rs) // 2]
        star = " *" if abs(th - a.main_theta) < 1e-9 else ""
        print(f"{mname:10s} {th:5.2f} {len(rs):3d} {t[0]:6.1%} {t[1]:6.1%} {t[2]:6.1%} {t[3]:6.1%} {t[4]:6.3f} {med:8.0f}{star}")
print(f"\nCI 95% bootstrap (theta={a.main_theta}):")
for mname in methods:
    rs = [x[4] for x in res if x[0] == mname and abs(x[1] - a.main_theta) < 1e-9]
    if rs:
        lo, hi = boot(rs, 3); lo2, hi2 = boot(rs, 4)
        print(f"  {mname:10s} Top10 {metrics(rs)[3]:.1%} [{lo:.1%}, {hi:.1%}] | MRR {metrics(rs)[4]:.3f} [{lo2:.3f}, {hi2:.3f}]")
tiers = Counter((x[3]) for x in res if x[0] == next(iter(methods)) and x[1] == THETAS[0])
print("\nDap an theo muc khop:", dict(tiers))
print("Chan doan (theta chinh): GT trong DS uu tien | co DS uu tien | top10 khi GT trong/ngoai uu tien | GT diem 0")
for mname in methods:
    xs = [x for x in res if x[0] == mname and abs(x[1] - a.main_theta) < 1e-9]
    if not xs:
        continue
    ins, outs = [x for x in xs if x[5]], [x for x in xs if not x[5]]
    t10 = lambda L: f"{sum(1 for x in L if x[4] is not None and x[4] <= 10)}/{len(L)}"
    print(f"  {mname:8s} {len(ins)}/{len(xs)} | co DS: {sum(1 for x in xs if x[6] > 0)} (co trung vi {sorted(x[6] for x in xs if x[6] > 0)[len([1 for x in xs if x[6] > 0]) // 2] if any(x[6] > 0 for x in xs) else 0}) | {t10(ins)} / {t10(outs)} | {sum(1 for x in xs if x[7] == 0)}")
