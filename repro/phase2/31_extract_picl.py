#!/usr/bin/env python3
"""Giai doan 2 - P-ICL buoc 2+3: embedding pattern (Autoencoder) -> chon demo theo cosine -> LLM -> luu ket qua.

Pattern = chuoi la sau cat tia (xuat tu 30_pattern_prep.py). Autoencoder (MLP 1 lop an, tai tao dau vao) hoc tren dac trung
n-gram (1-3) cua chuoi pattern; vector an (tanh) la embedding. Khong can torch. --embed ngram = ablation (khong autoencoder).
Chon K demo tu cac CVE KHAC (leave-one-out), loai cac cap cau 'anh em' (do giong Gemini >= --twin-sim, dung chung cho moi phuong phap),
xep do giong TANG DAN (giong nhat dat cuoi). Prompt giong S-ICL de so sanh cong bang.

  python 31_extract_picl.py --indep I --draft D --patterns repro/phase2/data_picl/pattern_seq.jsonl \
     --gemini-cache repro/phase2/data_icl/embed_cache_gemini.jsonl --out repro/phase2/data_picl --k 2 [--dry-run]
"""
import argparse, csv, hashlib, json, os, pathlib, random, re, sys
import numpy as np
import nltk

ap = argparse.ArgumentParser()
ap.add_argument("--indep", required=True); ap.add_argument("--draft", required=True)
ap.add_argument("--patterns", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--gemini-cache", required=True, help="embed_cache_gemini.jsonl tao boi 20_extract_icl.py (chi doc, de tim cap anh em)")
ap.add_argument("--embed", choices=["ae", "ngram"], default="ae")
ap.add_argument("--hidden", type=int, default=32)
ap.add_argument("--k", type=int, default=2)
ap.add_argument("--twin-sim", type=float, default=0.95)
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--limit", type=int, default=0)
ap.add_argument("--extra-from", help="jsonl co cve+description: cac CVE CHUA co nhan, chi dung de truy van (khong vao kho demo)")
ap.add_argument("--dry-run", action="store_true")
ap.add_argument("--root", default=os.environ.get("VFF_ROOT", ""))
a = ap.parse_args()
out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
tag = f"pattern_{a.embed}_k{a.k}" + ("_all" if a.extra_from else "")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from parse_util import parse_answer

INSTR = ("I want you to act like an expert in vulnerability report analysis, I will give you a description. "
         "Your task is to extract the attack vector and root cause from it. Attack vector is the method of "
         "triggering the vulnerability. If you can not find the corresponding answer, just answer None\n")
norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()


def items(v):
    v = (v or "").strip()
    return [] if v.lower() in ("", "none") else [p.strip() for p in v.split("||") if p.strip()]


def load_gold():
    gold = {}
    for path in (a.indep, a.draft):
        for r in csv.DictReader(open(path, encoding="utf-8")):
            if (r["av_gold"].strip() or r["rc_gold"].strip()) and r["cve"] not in gold:
                gold[r["cve"]] = dict(desc=r["description"], av=items(r["av_gold"]), rc=items(r["rc_gold"]))
    return gold


def build_entries(gold):
    entries = []
    for cve, g in sorted(gold.items()):
        slots = [dict(cve=cve, text=s, av=[], rc=[]) for s in nltk.sent_tokenize(g["desc"])]
        for f in ("av", "rc"):
            for it in g[f]:
                hit = next((e for e in slots if norm(it) in norm(e["text"])), None)
                if hit is not None:
                    hit[f].append(it)
        entries += slots
    return entries


def ngram_feats(seqs, vocab=None):
    grams = []
    for s in seqs:
        t = ["<s>"] + s.split() + ["</s>"]
        g = list(t) + [" ".join(t[i:i + 2]) for i in range(len(t) - 1)] + [" ".join(t[i:i + 3]) for i in range(len(t) - 2)]
        grams.append(g)
    if vocab is None:
        vocab = {g: i for i, g in enumerate(sorted({x for G in grams for x in G}))}
    X = np.zeros((len(seqs), len(vocab)))
    for r, G in enumerate(grams):
        for x in G:
            if x in vocab:
                X[r, vocab[x]] += 1
    return X / (np.linalg.norm(X, axis=1, keepdims=True) + 1e-12), vocab


def embed_patterns(seqs, seqs_extra):
    """Hoc tren KHO (seqs) nhu truoc; cau truy van them (seqs_extra) chi duoc ap dung mo hinh da hoc -> ket qua cho kho khong doi."""
    X, vocab = ngram_feats(seqs)
    Xe = ngram_feats(seqs_extra, vocab)[0] if seqs_extra else np.zeros((0, X.shape[1]))
    if a.embed == "ngram":
        return np.vstack([X, Xe]), None
    from sklearn.neural_network import MLPRegressor
    ae = MLPRegressor(hidden_layer_sizes=(a.hidden,), activation="tanh", alpha=1e-4, max_iter=3000, tol=1e-6,
                      random_state=a.seed).fit(X, X)
    f = lambda M: np.tanh(M @ ae.coefs_[0] + ae.intercepts_[0])
    mse = float(np.mean((ae.predict(X) - X) ** 2)); base = float(np.mean((X - X.mean(0)) ** 2))
    return np.vstack([f(X), f(Xe)]), (mse, base, ae.n_iter_)


def gemini_embed_missing(texts, cache, cp, key):
    todo = [t for t in dict.fromkeys(texts) if key(t) not in cache]
    if not todo:
        return
    import time
    from google import genai
    client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
    model = os.environ.get("VFF_EMBED_MODEL", "gemini-embedding-001")
    print(f"Nhung {len(todo)} cau moi bang {model} (cache se duoc bo sung)")
    for i in range(0, len(todo), 50):
        batch = todo[i:i + 50]
        for attempt in range(6):
            try:
                r = client.models.embed_content(model=model, contents=batch); break
            except Exception as e:
                if "PerDay" in str(e) or attempt == 5:
                    raise
                m = re.search(r"retry in ([\d.]+)\s*s", str(e), re.I)
                time.sleep(float(m.group(1)) + 2 if m else 3 * 2 ** attempt)
        with cp.open("a", encoding="utf-8") as f:
            for t, emb in zip(batch, r.embeddings):
                v = [round(x, 6) for x in emb.values]; cache[key(t)] = v
                f.write(json.dumps({"k": key(t), "v": v}) + "\n")
        time.sleep(1)


def twin_pairs(entries):
    cp = pathlib.Path(a.gemini_cache)
    model = os.environ.get("VFF_EMBED_MODEL", "gemini-embedding-001")
    key = lambda t: hashlib.sha256((model + "\x00" + t).encode()).hexdigest()
    cache = {}
    for l in cp.read_text(encoding="utf-8").splitlines():
        d = json.loads(l); cache[d["k"]] = d["v"]
    gemini_embed_missing([e["text"] for e in entries], cache, cp, key)
    E = np.array([cache[key(e["text"])] for e in entries])
    E = E / (np.linalg.norm(E, axis=1, keepdims=True) + 1e-12)
    S = E @ E.T
    cves = np.array([e["cve"] for e in entries])
    return (S >= a.twin_sim) & (cves[:, None] != cves[None, :])


def demo_block(e):
    js = json.dumps({"Root Cause": " ; ".join(e["rc"]) or "None", "Attack Vector": " ; ".join(e["av"]) or "None"}, ensure_ascii=False)
    return f"INPUT:{e['text']}\nOUTPUT:{js}\n\n"


def build_prompt(sentence, demos):
    return INSTR + "Here are some examples you can follow:\n" + "".join(demo_block(d) for d in demos) + f"\nINPUT:{sentence}\nOUTPUT:\n"


def main():
    gold = load_gold()
    pool = build_entries(gold)
    n_pool = len(pool)
    extra, extra_desc = [], {}
    if a.extra_from:
        for l in open(a.extra_from, encoding="utf-8"):
            d = json.loads(l)
            if d["cve"] not in gold:
                extra_desc[d["cve"]] = d["description"]
                extra += [dict(cve=d["cve"], text=x, av=[], rc=[]) for x in nltk.sent_tokenize(d["description"])]
    entries = pool + extra
    pat = {}
    for l in open(a.patterns, encoding="utf-8"):
        d = json.loads(l); pat[(d["cve"], d["text"])] = d["seq"]
    miss = [e["text"][:40] for e in entries if (e["cve"], e["text"]) not in pat]
    if miss:
        sys.exit(f"pattern_seq.jsonl khong khop {len(miss)} cau (vd {miss[:2]}). Neu dung --extra-from, chay lai 30_pattern_prep.py voi --extra-from.")
    seqs = [pat[(e["cve"], e["text"])] for e in entries]
    Z, info = embed_patterns(seqs[:n_pool], seqs[n_pool:])
    if info:
        print(f"Autoencoder: hidden={a.hidden} | MSE tai tao={info[0]:.5f} (so sanh: du doan trung binh={info[1]:.5f}) | vong lap={info[2]}")
    Zn = Z / (np.linalg.norm(Z, axis=1, keepdims=True) + 1e-12)
    S = Zn @ Zn.T
    tw = twin_pairs(entries)
    print(f"Kho demo: {n_pool} cau ({len(gold)} CVE co nhan) | cau truy van them: {len(extra)} ({len(extra_desc)} CVE) | cap anh em (>= {a.twin_sim}) bi loai: {int(tw[:, :n_pool].sum())} chieu")
    rnd = random.Random(a.seed)
    if not a.dry_run:
        os.environ.setdefault("VFF_LLM_CACHE", str(out / "llm_cache_picl.jsonl"))
        sys.path.insert(0, a.root)
        from LLMRequest.ask_GPT import query_chat_gpt
    cves = (sorted(gold)[:a.limit] if a.limit else sorted(gold)) + sorted(extra_desc)   # CVE co nhan xu ly TRUOC: giu nguyen day so ngau nhien -> ket qua cu khong doi
    results, demo_log, shown, n_empty, n_dem = [], [], 0, 0, 0
    for ci, cve in enumerate(cves, 1):
        idx = [i for i, e in enumerate(entries) if e["cve"] == cve]
        recs, avs, rcs = [], [], []
        for i in idx:
            cand = [j for j in range(n_pool) if entries[j]["cve"] != cve and not tw[i, j]]
            jit = {j: rnd.random() for j in cand}              # hoa -> pha ngau nhien co dinh seed
            ranked, seen_txt, top = sorted(cand, key=lambda j: (-round(float(S[i, j]), 6), jit[j])), set(), []
            for j in ranked:                                     # bo demo trung noi dung (cau y het cua CVE khac)
                if norm(entries[j]["text"]) in seen_txt:
                    continue
                seen_txt.add(norm(entries[j]["text"])); top.append(j)
                if len(top) == a.k:
                    break
            top = top[::-1]
            assert all(j < n_pool and entries[j]["cve"] != cve and not tw[i, j] for j in top), "ro ri"
            n_dem += len(top); n_empty += sum(1 for j in top if not entries[j]["av"] and not entries[j]["rc"])
            prompt = build_prompt(entries[i]["text"], [entries[j] for j in top])
            demo_log.append(dict(cve=cve, sentence=entries[i]["text"], pattern=seqs[i], demos=[entries[j]["cve"] for j in top],
                                 demo_patterns=[seqs[j] for j in top], sims=[round(float(S[i, j]), 3) for j in top]))
            if a.dry_run:
                if shown < 2:
                    print("=" * 70 + f"\n[PROMPT {shown + 1}] CVE {cve} | pattern: {seqs[i]}\n" + prompt); shown += 1
                continue
            raw = query_chat_gpt(prompt)
            av, rc, ok = parse_answer(raw)
            recs.append(dict(text=entries[i]["text"], raw=raw, av=" ; ".join(av) or None, rc=" ; ".join(rc) or None,
                             parse_ok=ok, demos=[entries[j]["cve"] for j in top]))
            avs += av; rcs += rc
        if not a.dry_run:
            results.append(dict(cve=cve, description=gold[cve]["desc"] if cve in gold else extra_desc[cve], sentences=recs, av=avs, rc=rcs))
            if ci % 10 == 0:
                print(f"  {ci}/{len(cves)}", flush=True)
    json.dump(demo_log, open(out / f"demo_log_{tag}.json", "w"), indent=1)
    print(f"Demo rong (None/None): {n_empty}/{n_dem} = {n_empty / max(1, n_dem):.0%}")
    if a.dry_run:
        print(f"(dry-run) ghi demo_log_{tag}.json"); return
    with open(out / f"extract_{tag}.jsonl", "w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    ns = sum(len(r["sentences"]) for r in results); bad = sum(1 for r in results for s in r["sentences"] if not s["parse_ok"])
    wc = lambda L: [len(x.split()) for r in results for x in r[L]]
    avw, rcw = wc("av"), wc("rc")
    print(f"\n=== TOM TAT ({tag}) ===\nCVE: {len(results)} | cau: {ns} | khong parse duoc: {bad}")
    print(f"CVE co AV: {sum(1 for r in results if r['av'])} | CVE co RC: {sum(1 for r in results if r['rc'])}")
    print(f"So tu TB moi muc: AV={sum(avw)/max(1,len(avw)):.1f} RC={sum(rcw)/max(1,len(rcw)):.1f}")
    print(f"Da ghi {out/('extract_' + tag + '.jsonl')}")


if __name__ == "__main__":
    main()
