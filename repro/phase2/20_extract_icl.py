#!/usr/bin/env python3
"""Giai doan 2 - Buoc 2.6: trich AV/RC bang ICL. S-ICL (chon vi du theo do giong NGU NGHIA) va doi chung RANDOM.

Kho vi du = nhan vang (indep + draft) chuyen xuong MUC CAU: moi nhan gan vao cau chua no; cau con lai = None/None.
Voi moi cau can trich, chon K vi du tu cac CVE KHAC (leave-one-out), xep do giong TANG DAN (giong nhat dat cuoi).
Prompt bam repo: instruction + 'Here are some examples you can follow:' + vi du + INPUT/OUTPUT; KHONG co dong chi dinh dinh dang.

  python 20_extract_icl.py --indep .../label_sheet_indep.csv --draft .../label_sheet_draft.csv --out repro/phase2/data_icl \
         --selection semantic --embed gemini --k 2 [--dry-run] [--limit N]
"""
import argparse, csv, hashlib, json, os, pathlib, random, re, sys, time
import numpy as np
import nltk

ap = argparse.ArgumentParser()
ap.add_argument("--indep", required=True)
ap.add_argument("--draft", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--selection", choices=["semantic", "random"], default="semantic")
ap.add_argument("--embed", choices=["gemini", "tfidf"], default="gemini")
ap.add_argument("--k", type=int, default=2)
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--limit", type=int, default=0)
ap.add_argument("--max-sim", type=float, default=1.01,
                help="bo vi du co do giong >= nguong (chong ro ri CVE anh em trung mo ta); mac dinh 1.01 = tat")
ap.add_argument("--dry-run", action="store_true", help="chi dung prompt + chon vi du, KHONG goi LLM")
ap.add_argument("--root", default=os.environ.get("VFF_ROOT", ""))
a = ap.parse_args()
out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
tag = f"{a.selection}_{a.embed if a.selection == 'semantic' else 'rand'}_k{a.k}"
if a.max_sim <= 1.0:
    tag += f"_ms{int(round(a.max_sim * 100))}"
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
    entries, unassigned = [], 0
    for cve, g in sorted(gold.items()):
        slots = [dict(cve=cve, text=s, av=[], rc=[]) for s in nltk.sent_tokenize(g["desc"])]
        for f in ("av", "rc"):
            for it in g[f]:
                hit = next((e for e in slots if norm(it) in norm(e["text"])), None)
                if hit is None:
                    unassigned += 1
                else:
                    hit[f].append(it)
        entries += slots
    return entries, unassigned


def embed_tfidf(texts):
    from sklearn.feature_extraction.text import TfidfVectorizer
    return TfidfVectorizer(lowercase=True, ngram_range=(1, 2), sublinear_tf=True).fit_transform(texts).toarray()


def embed_gemini(texts):
    from google import genai
    client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
    model = os.environ.get("VFF_EMBED_MODEL", "gemini-embedding-001")
    cp = out / "embed_cache_gemini.jsonl"
    key = lambda t: hashlib.sha256((model + "\x00" + t).encode()).hexdigest()
    cache = {}
    if cp.exists():
        for l in cp.read_text(encoding="utf-8").splitlines():
            d = json.loads(l); cache[d["k"]] = d["v"]
    todo = [t for t in dict.fromkeys(texts) if key(t) not in cache]
    for i in range(0, len(todo), 50):
        batch = todo[i:i + 50]
        for attempt in range(6):
            try:
                r = client.models.embed_content(model=model, contents=batch)
                break
            except Exception as e:
                if "PerDay" in str(e):
                    raise SystemExit("Het han muc embedding THEO NGAY; chay lai sau (cache giu tien do): " + str(e)[:150])
                if attempt == 5:
                    raise
                m = re.search(r"retry in ([\d.]+)\s*s", str(e), re.I)
                time.sleep(float(m.group(1)) + 2 if m else 3 * 2 ** attempt)
        with cp.open("a", encoding="utf-8") as f:
            for t, emb in zip(batch, r.embeddings):
                v = [round(x, 6) for x in emb.values]
                cache[key(t)] = v
                f.write(json.dumps({"k": key(t), "v": v}) + "\n")
        time.sleep(1)
    return np.array([cache[key(t)] for t in texts])


def demo_block(e):
    js = json.dumps({"Root Cause": " ; ".join(e["rc"]) or "None", "Attack Vector": " ; ".join(e["av"]) or "None"}, ensure_ascii=False)
    return f"INPUT:{e['text']}\nOUTPUT:{js}\n\n"


def build_prompt(sentence, demos):
    return INSTR + "Here are some examples you can follow:\n" + "".join(demo_block(d) for d in demos) + f"\nINPUT:{sentence}\nOUTPUT:\n"


def main():
    gold = load_gold()
    entries, unassigned = build_entries(gold)
    print(f"Nhan vang: {len(gold)} CVE | cau trong kho: {len(entries)} | cau co nhan: "
          f"{sum(1 for e in entries if e['av'] or e['rc'])} | nhan KHONG gan duoc vao cau nao: {unassigned}")
    rnd = random.Random(a.seed)
    sims = None
    if a.selection == "semantic":
        texts = [e["text"] for e in entries]
        E = embed_tfidf(texts) if a.embed == "tfidf" else embed_gemini(texts)
        E = E / (np.linalg.norm(E, axis=1, keepdims=True) + 1e-12)
        sims = E @ E.T
    if not a.dry_run:
        os.environ.setdefault("VFF_LLM_CACHE", str(out / "llm_cache_icl.jsonl"))
        sys.path.insert(0, a.root)
        from LLMRequest.ask_GPT import query_chat_gpt
    cves = sorted(gold)[:a.limit] if a.limit else sorted(gold)
    results, demo_log, shown = [], [], 0
    for ci, cve in enumerate(cves, 1):
        idx = [i for i, e in enumerate(entries) if e["cve"] == cve]
        recs, avs, rcs = [], [], []
        for i in idx:
            cand = [j for j, e in enumerate(entries) if e["cve"] != cve]
            if a.selection == "semantic":
                cand = [j for j in cand if sims[i, j] < a.max_sim]
                top = sorted(cand, key=lambda j: sims[i, j], reverse=True)[:a.k][::-1]
            else:
                top = rnd.sample(cand, a.k)
            assert all(entries[j]["cve"] != cve for j in top), "ro ri: vi du lay tu chinh CVE dang xet"
            prompt = build_prompt(entries[i]["text"], [entries[j] for j in top])
            demo_log.append(dict(cve=cve, sentence=entries[i]["text"], demos=[entries[j]["cve"] for j in top],
                                 sims=[round(float(sims[i, j]), 3) for j in top] if sims is not None else None))
            if a.dry_run:
                if shown < 2:
                    print("=" * 70 + f"\n[PROMPT {shown + 1}] CVE {cve}\n" + prompt); shown += 1
                continue
            raw = query_chat_gpt(prompt)
            av, rc, ok = parse_answer(raw)
            recs.append(dict(text=entries[i]["text"], raw=raw, av=" ; ".join(av) or None, rc=" ; ".join(rc) or None,
                             parse_ok=ok, demos=[entries[j]["cve"] for j in top]))
            avs += av; rcs += rc
        if not a.dry_run:
            results.append(dict(cve=cve, description=gold[cve]["desc"], sentences=recs, av=avs, rc=rcs))
            if ci % 10 == 0:
                print(f"  {ci}/{len(cves)}", flush=True)
    json.dump(demo_log, open(out / f"demo_log_{tag}.json", "w"), indent=1)
    if a.dry_run:
        print(f"\n(dry-run) da chon vi du cho {len(demo_log)} cau, ghi demo_log_{tag}.json"); return
    with open(out / f"extract_{tag}.jsonl", "w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    ns = sum(len(r["sentences"]) for r in results)
    bad = sum(1 for r in results for s in r["sentences"] if not s["parse_ok"])
    wc = lambda L: [len(x.split()) for r in results for x in r[L]]
    avw, rcw = wc("av"), wc("rc")
    print(f"\n=== TOM TAT ({tag}) ===\nCVE: {len(results)} | cau: {ns} | khong parse duoc: {bad}")
    print(f"CVE co AV: {sum(1 for r in results if r['av'])} | CVE co RC: {sum(1 for r in results if r['rc'])}")
    print(f"So tu TB moi muc: AV={sum(avw)/max(1,len(avw)):.1f} RC={sum(rcw)/max(1,len(rcw)):.1f}")
    print(f"Da ghi {out/('extract_' + tag + '.jsonl')}")


if __name__ == "__main__":
    main()
