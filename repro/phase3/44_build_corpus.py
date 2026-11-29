#!/usr/bin/env python3
"""Phase 3 - buoc 3.4: dung KHO HAM (function corpus) theo mo ta cua bai bao, KHONG dung duong dan cung / noiseRemoval.util cua repo.

Moi ham -> 1 dong JSON voi cac truong token (da tach camelCase/snake_case, hạ chu thuong, bo stopword/tu khoa Java):
  name     : ten ham                         cls   : ten lop don gian
  vars     : bien cuc bo + ten tham so       types : kieu (viet hoa dau) xuat hien trong than ham
  calls    : ten ham duoc goi trong than ham strings: noi dung chuoi ky tu       comments: javadoc + comment
  caller   : ten + ten tham so + kieu tham so cua toi da --max-callers ham GOI no (call graph, cung jar)
  inlined  : voi ham NGAN (< --short-lines dong ma): ten + chuoi + bien cua cac ham no GOI (callee trong jar), 1 muc
Gop: <out>/corpus/<ten-jar-nhi-phan>.jsonl . Dinh danh: (jar, key) voi key = khoa goc cua parseVFContent / CtorJson.
Khop CG<->khoa: (ten lop don gian, ten ham, kieu tham so don gian). Hai lop cung ten don gian khac package trong cung jar se trung (han che, duoc dem).

  python 44_build_corpus.py --dataset repro/phase1/data/dataset_final.csv --data repro/phase3/data
"""
import argparse, csv, json, pathlib, re
from collections import defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--data", required=True)
ap.add_argument("--max-callers", type=int, default=5); ap.add_argument("--short-lines", type=int, default=5)
a = ap.parse_args()
D = pathlib.Path(a.data); out = D / "corpus"; out.mkdir(exist_ok=True)

JAVA_KW = set("""abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally
float for goto if implements import instanceof int interface long native new package private protected public return short static
strictfp super switch synchronized this throw throws transient try void volatile while true false null var""".split())
STOP = set("a an the of to in on for and or is are be by with from at as it this that if else not no get set new param return throws link code see since".split()) | JAVA_KW
LIT = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", re.S)
IDENT = re.compile(r"[A-Za-z_]\w*")


def toks(s):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s); s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [t for t in re.split(r"[^A-Za-z]+", s.lower()) if len(t) >= 2 and t not in STOP]


def simple_type(t):
    t = t.strip()
    while True:
        n = re.sub(r"<[^<>]*>", "", t)
        if n == t:
            break
        t = n
    t = re.sub(r"\bfinal\b", "", t).strip().replace("...", "[]")
    return t.split(".")[-1].split("$")[-1].strip()


def jparams(s):                                       # 'String:int:' | 'String'  -> ['String','int']
    return tuple(simple_type(x) for x in (s or "").split(":") if x.strip())


def split_source(src):
    strings, comments, parts, last = [], [], [], 0
    for m in LIT.finditer(src):
        parts.append(src[last:m.start()]); last = m.end()
        t = m.group(0)
        if t[0] == '"':
            strings.append(t[1:-1])
        elif t.startswith(("//", "/*")):
            comments.append(t)
    parts.append(src[last:])
    return " ".join(parts), strings, comments


def param_names(code):
    head = code.split("{")[0]
    i, j = head.find("("), head.rfind(")")
    if i < 0 or j < i:
        return []
    inner = head[i + 1:j]
    while True:
        n = re.sub(r"<[^<>]*>", "", inner)
        if n == inner:
            break
        inner = n
    return [m.group(1) for p in inner.split(",") if (m := re.search(r"([A-Za-z_]\w*)\s*(?:\[\])*\s*$", p.strip()))]


def analyse(key, v):
    ret, meth, params, cls = (key.split("@") + ["", "", "", ""])[:4]
    code, strings, comments = split_source(v.get("source", ""))
    head, _, body = code.partition("{")                 # chu ky (kieu tra ve/ten/tham so) tach rieng khoi than ham
    ids = list(IDENT.finditer(body)); calls, vars_, types = [], [], []
    for m in ids:
        w = m.group(0)
        if w in JAVA_KW:
            continue
        nxt = body[m.end():m.end() + 3].lstrip()
        (calls if nxt.startswith("(") else types if w[0].isupper() else vars_).append(w)
    pn = param_names(code)
    doc = (v.get("miscContent") or "")
    doc_c = [c for c in LIT.findall(doc) if c.startswith(("//", "/*"))]
    comments = list(dict.fromkeys(comments + doc_c))     # miscContent da chua ca source -> khu trung
    n_code = len([l for l in code.splitlines() if l.strip()])
    return dict(key=key, cls=cls, method=meth, ptypes=list(jparams(params)), pnames=pn, n_code=n_code, file=v.get("fileName", ""),
                name=toks(meth), clsT=toks(cls), vars=toks(" ".join(vars_ + pn)), types=toks(" ".join(types)), calls=toks(" ".join(calls)),
                strings=toks(" ".join(strings)), comments=toks(" ".join(comments + [v.get("description", "")])))


CG_RE = re.compile(r"^M:(.+?):([^:()\s]+)\((.*?)\) \(\w\)(.+?):([^:()\s]+)\((.*)\)$")


def cg_id(cls, meth, ps):
    c = cls.split(".")[-1].split("$")[-1]
    if meth == "<clinit>":
        return None
    return (c, c if meth == "<init>" else meth, tuple(simple_type(x) for x in ps.split(",") if x.strip()))


rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
pairs = {pathlib.Path(r["sources_path"]).name: pathlib.Path(r["jar_path"]).name for r in rows}
tot = dict(fn=0, ctor=0, callers=0, short=0, inl=0, dup=0, nocg=0, ntok=0)
for sj, bj in sorted(pairs.items()):
    funcs = {}
    for fdir in ("VFContentJson", "CtorJson"):
        f = D / fdir / f"{sj}.json"
        if f.exists():
            for k, v in json.load(open(f, encoding="utf-8")).items():
                funcs[k] = analyse(k, v)
                funcs[k]["is_ctor"] = fdir == "CtorJson"
    idx = {}
    for k, fn in funcs.items():
        i = (fn["cls"], fn["method"], tuple(fn["ptypes"]))
        tot["dup"] += i in idx; idx[i] = k
    callers, callees = defaultdict(set), defaultdict(set)
    cgf = D / "CG" / f"{bj}.txt"
    if not cgf.exists():
        tot["nocg"] += 1
    else:
        for l in open(cgf, encoding="utf-8"):
            m = CG_RE.match(l.strip())
            if not m:
                continue
            u, w = idx.get(cg_id(m.group(1), m.group(2), m.group(3))), idx.get(cg_id(m.group(4), m.group(5), m.group(6)))
            if u and w and u != w:
                callers[w].add(u); callees[u].add(w)
    with open(out / f"{bj}.jsonl", "w", encoding="utf-8") as fo:
        for k, fn in funcs.items():
            cl = sorted(callers[k])[:a.max_callers]
            fn["caller"] = toks(" ".join(funcs[c]["method"] + " " + " ".join(funcs[c]["pnames"] + funcs[c]["ptypes"]) for c in cl))
            fn["n_callers"] = len(callers[k])
            short = fn["n_code"] < a.short_lines
            fn["inlined"] = []
            if short:
                for c in sorted(callees[k]):
                    g = funcs[c]; fn["inlined"] += g["name"] + g["strings"] + g["vars"]
            tot["fn"] += 1; tot["ctor"] += fn["is_ctor"]; tot["callers"] += bool(cl); tot["short"] += short; tot["inl"] += bool(fn["inlined"])
            tot["ntok"] += sum(len(fn[f]) for f in ("name", "clsT", "vars", "types", "calls", "strings", "comments", "caller", "inlined"))
            fo.write(json.dumps(dict(jar=bj, **fn), ensure_ascii=False) + "\n")
n = max(1, tot["fn"])
print(f"=== TOM TAT === jar: {len(pairs)} | ham: {tot['fn']} (constructor {tot['ctor']}) | co caller: {tot['callers'] / n:.0%} | ham ngan (<{a.short_lines} dong): {tot['short'] / n:.0%}"
      f" (co inline callee: {tot['inl']}) | token TB/ham: {tot['ntok'] / n:.1f} | khoa trung (lop don gian+ham+tham so): {tot['dup']} | jar thieu CG: {tot['nocg']}")
