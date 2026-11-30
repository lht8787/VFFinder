#!/usr/bin/env python
"""Demo terminal: nhap 1 CVE -> in mo ta, AV/RC (da cache), top-K ham nghi van va giai thich.
Dung lai cung logic xep hang voi 50_retrieve.py (theta, uu tien lop, MiniLM, IDF). Khong goi API: AV/RC doc tu file da chay san.
  python repro/demo/60_demo.py --list
  python repro/demo/60_demo.py --cve CVE-2021-XXXX --source picl
  python repro/demo/60_demo.py --cve CVE-2021-XXXX --compare
"""
import argparse, csv, json, math, pathlib, re, sys
from collections import Counter
import numpy as np
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

R = "repro/"
SRC = {"direct": R + "phase2/data_nohint/extract_direct_rp.jsonl",
       "picl": R + "phase2/data_picl/extract_pattern_ae_k2_all.jsonl"}
ap = argparse.ArgumentParser()
ap.add_argument("--cve"); ap.add_argument("--list", action="store_true")
ap.add_argument("--dataset", default=R + "phase1/data/dataset_final.csv")
ap.add_argument("--corpus", default=R + "phase3/data/corpus")
ap.add_argument("--source", default="picl", help="full | direct | picl | gold | duong-dan.jsonl")
ap.add_argument("--gold-csv", default=R + "phase2/data/label_sheet_indep.csv")
ap.add_argument("--theta", type=float, default=0.7); ap.add_argument("--topk", type=int, default=10)
ap.add_argument("--sim", choices=["minilm", "exact"], default="minilm")
ap.add_argument("--model", default="sentence-transformers/all-MiniLM-L6-v2")
ap.add_argument("--cache", default=R + "demo/word_emb.npz")
ap.add_argument("--compare", action="store_true", help="so sanh ca cau hinh tren cung CVE")
ap.add_argument("--no-color", action="store_true")
a = ap.parse_args()
C = (lambda s, c: s) if a.no_color or not sys.stdout.isatty() else (lambda s, c: f"\033[{c}m{s}\033[0m")
G, Y, B, D = (lambda s: C(s, "1;32")), (lambda s: C(s, "33")), (lambda s: C(s, "1")), (lambda s: C(s, "2"))
ps = PorterStemmer(); _st = {}
STOP = set(ENGLISH_STOP_WORDS) | set("do new set get param return throws link code see since".split())
stem = lambda w: _st.setdefault(w, ps.stem(w))


def words(t):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", t); s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [x for x in re.split(r"[^A-Za-z]+", s.lower()) if len(x) >= 2 and x not in STOP]


def class_cands(d):
    c = set()
    for m in re.finditer(r"\b(?:[a-z]\w*\.)+([A-Z]\w*)", d): c.add(m.group(1))
    for m in re.finditer(r"\b[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+\b|\b[A-Z]{2,}[a-z]\w*", d): c.add(m.group(0))
    for m in re.finditer(r"\b([A-Z]\w*)\s+class\b|\bclass\s+([A-Z]\w*)", d): c.add(m.group(1) or m.group(2))
    for m in re.finditer(r"\b([A-Z]\w*)[.#][a-z]\w*\s*\(", d): c.add(m.group(1))
    return c


def simple_type(t):
    t = t.strip()
    while True:
        n = re.sub(r"<[^<>]*>", "", t)
        if n == t: break
        t = n
    return re.sub(r"\bfinal\b", "", t).strip().replace("...", "[]").split(".")[-1].split("$")[-1].strip()


def want_params(s):
    s = (s or "").strip().split(")")[0]
    while True:
        n = re.sub(r"<[^<>]*>", "", s)
        if n == s: break
        s = n
    return [simple_type(x) for x in re.split(r"[,:]", s) if x.strip()]


def items(v):
    if isinstance(v, str): v = [x for x in re.split(r"\s*(?:;|\|\|)\s*", v) if x.strip()]
    return [x for x in (v or []) if x and x.strip().lower() != "none"]


rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
desc = {r["cve"]: r["description"] for r in rows}
if a.list:
    for c in sorted(desc):
        print(f"{c:18s} lop-goi-y: {'co ' if class_cands(desc[c]) else 'khong'} | {desc[c][:90]}")
    sys.exit()
if not a.cve or a.cve not in desc:
    sys.exit("Dung --cve <ID> (xem --list)")


def load_text(source, cve):
    if source == "full": return desc[cve], "toan bo mo ta (khong extractor)"
    if source == "gold":
        for r in csv.DictReader(open(a.gold_csv, encoding="utf-8")):
            if r["cve"] == cve and (r["av_gold"].strip() or r["rc_gold"].strip()):
                return " . ".join(items(r["av_gold"]) + items(r["rc_gold"])), "nhan vang tay"
        return "", "nhan vang tay"
    p = SRC.get(source, source)
    for l in open(p, encoding="utf-8"):
        j = json.loads(l)
        if j["cve"] == cve: return " . ".join(items(j.get("av")) + items(j.get("rc"))), f"{source} ({pathlib.Path(p).name})"
    return "", f"{source}: KHONG co CVE nay trong file"


# IDF tren mo ta day du (nhu 50_retrieve)
df = Counter()
for t in desc.values(): df.update({stem(w) for w in words(t)})
N = len(desc); idf = lambda s: math.log((N + 1) / (df.get(s, 0) + 1)) + 1

cache = {}
cp = pathlib.Path(a.cache)
if a.sim == "minilm" and cp.exists():
    z = np.load(cp, allow_pickle=True)
    cache = dict(zip(z["stems"].tolist(), z["emb"]))


def embed(stems, surf):
    need = [s for s in stems if s not in cache]
    if need:
        from sentence_transformers import SentenceTransformer
        m = SentenceTransformer(a.model)
        E = m.encode([surf[s] for s in need], batch_size=256, normalize_embeddings=True, show_progress_bar=False)
        for s, e in zip(need, E): cache[s] = e.astype(np.float32)
        cp.parent.mkdir(parents=True, exist_ok=True)
        np.savez(cp, stems=np.array(list(cache)), emb=np.array(list(cache.values())))


def surface(fs, text):
    surf = {}
    for f in fs:
        for k in ("name", "vars", "strings", "comments", "caller", "inlined"):
            for w in f[k]: surf.setdefault(stem(w), w)
    for w in words(text): surf.setdefault(stem(w), w)
    return surf


def rank_and_score(fs, stems_of, text, prio, sim, theta):
    tf = Counter(stem(w) for w in words(text)); ents = sorted(tf)
    W = np.array([tf[e] * idf(e) for e in ents], dtype=np.float32)
    nf = len(fs); Bm = np.zeros((len(ents), nf), dtype=np.float32); arg = [[None] * nf for _ in ents]
    if sim == "exact":
        for i, e in enumerate(ents):
            for j, st in enumerate(stems_of):
                if e in st: Bm[i, j] = 1.0; arg[i][j] = e
    else:
        for j, st in enumerate(stems_of):
            if not st: continue
            sl = list(st); Es = np.stack([cache[s] for s in sl])
            for i, e in enumerate(ents):
                v = Es @ cache[e]; k = int(v.argmax()); Bm[i, j] = v[k]; arg[i][j] = sl[k]
    contrib = W[:, None] * Bm * (Bm > theta)
    return ents, Bm, arg, contrib, np.round(contrib.sum(0), 6)


def rank(prio, score, g):
    return min(int(((prio > prio[x]) | ((prio == prio[x]) & (score > score[x]))).sum()) + 1
               + int(((prio == prio[x]) & (score == score[x])).sum()) - 1 for x in g)


def label(f):
    pt = f["ptypes"] if isinstance(f["ptypes"], list) else [f["ptypes"]]
    return f"{f['cls']}.{f['method']}({', '.join(pt)})"


for r in [x for x in rows if x["cve"] == a.cve]:
    jn = pathlib.Path(r["jar_path"]).name
    fs = [json.loads(l) for l in open(pathlib.Path(a.corpus) / f"{jn}.jsonl", encoding="utf-8")]
    wc = r["fqcn"].split(".")[-1]; cls = {wc, wc.split("$")[-1], wc.split("$")[0]}; wp = want_params(r.get("params", ""))
    g = [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in cls and f["ptypes"] == wp] or \
        [i for i, f in enumerate(fs) if f["method"] == r["method"] and f["cls"] in cls]
    print(B(f"\n=== {a.cve} | jar: {jn} | {len(fs)} ham trong kho ==="))
    print(r["description"]); print(D(f"Ham dich (dap an): {r['fqcn']}.{r['method']}({r.get('params','').split(')')[0]})"))
    cands = class_cands(r["description"])
    print(f"Ten lop goi y trong mo ta: {sorted(cands) or 'khong co -> khong co danh sach uu tien'}")
    stems_of = [{stem(w) for k in ("name", "vars", "strings", "comments", "caller", "inlined") for w in f[k]} for f in fs]
    prio = np.array([(f["cls"] in cands) or (pathlib.Path(f["file"]).stem in cands) for f in fs], dtype=np.int8)
    text, how = load_text(a.source, a.cve)
    if not words(text): print(Y(f"Extractor tra rong ({how}) -> dung toan bo mo ta (fallback)")); text = r["description"]
    print(B("\nNguon truy van: ") + how); print("Thuc the truy van: " + text)
    allsurf = surface(fs, text + " " + r["description"])
    if a.sim == "minilm":
        qs = {stem(w) for w in words(text)} | {stem(w) for w in words(r["description"])}
        embed(sorted(set().union(*stems_of) | qs), allsurf)

    def run(txt, use_prio, sim):
        p = prio if use_prio else np.zeros_like(prio)
        ents, Bm, arg, contrib, sc = rank_and_score(fs, stems_of, txt, p, sim, a.theta)
        return p, sc, rank(p, sc, g) if g else None, ents, arg, contrib

    p, sc, rk, ents, arg, contrib = run(text, True, a.sim)
    order = sorted(range(len(fs)), key=lambda i: (-int(p[i]), -sc[i]))[:a.topk]
    print(B(f"\nTop-{a.topk} (theta={a.theta}, uu tien lop, sim={a.sim}):"))
    for pos, i in enumerate(order, 1):
        hit = i in g; cs = contrib[:, i]; top = np.argsort(-cs)[:3]
        why = ", ".join(f"{ents[t]}~{arg[t][i]}({cs[t]:.1f})" for t in top if cs[t] > 0) or "-"
        line = f"{pos:2d}. {'[LOP]' if p[i] else '     '} {sc[i]:7.2f}  {label(fs[i])}"
        print(G(line + "   <== HAM DICH") if hit else line); print(D(f"        vi sao: {why}"))
    print(B("\nHang ham dich: ") + (G(f"{rk:g}") if rk and rk <= a.topk else Y(str(rk))) +
          f" / {len(fs)}   (hang bi quan khi dong diem)")
    if a.compare:
        print(B("\nSo sanh cau hinh tren cung CVE (hang ham dich, nho hon = tot):"))
        cfg = [("cau hinh chinh", text, True, a.sim), ("tat uu tien lop", text, False, a.sim),
               ("khop chuoi chinh xac (khong embedding)", text, True, "exact"),
               ("dung toan bo mo ta", r["description"], True, a.sim)]
        for nm, tx, up, sm in cfg:
            print(f"  {nm:42s} -> {run(tx, up, sm)[2]:g}")
