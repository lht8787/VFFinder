#!/usr/bin/env python3
"""Giai doan 2 - P-ICL buoc 1: thuc the neo (VPV/VT/COMP/ATTACKER) -> cay cu phap Stanford -> cat tia -> chuoi mau (pattern).

Theo Section 4.1.2 cua paper:
  (1) thay thuc the neo bang nhan loai (VPV, VT, COMP, ATTACKER);
  (2) dung cay cu phap (Stanford CoreNLP, constituency);
  (3) cat tia: (a) nut cum (NP/VP/PP/S...) khong chua cum khac -> bo con, chi giu nut goc (neu chua neo thi giu neo);
               (b) xoa moi la tru neo va nut cum;
  (4) noi cac la con lai thanh chuoi pattern  ->  (buoc sau: Autoencoder + cosine).

LUU Y (khac paper, ghi vao bao cao): paper dung LLM de nhan dien VPV/Component; o day dung quy tac + tu dien (khong ton han muc API,
tat dinh, kiem tra duoc). File anchor_audit.csv de ban soat bang mat.

  python 30_pattern_prep.py --selftest
  python 30_pattern_prep.py --indep .../label_sheet_indep.csv --draft .../label_sheet_draft.csv --out repro/phase2/data_picl \
         --corenlp-dir /duong/dan/thu_muc_chua_jar_corenlp
"""
import argparse, csv, json, os, pathlib, re, subprocess, sys, time, urllib.parse, urllib.request
import nltk
from nltk import Tree

ANCH = {"VPV", "VT", "COMP", "ATTACKER"}
PHRASE = {"S", "SBAR", "SBARQ", "SINV", "SQ", "NP", "VP", "PP", "ADJP", "ADVP", "PRT", "WHNP", "WHPP", "WHADVP", "WHADJP",
          "UCP", "CONJP", "FRAG", "INTJ", "LST", "NAC", "NX", "PRN", "QP", "RRC", "X"}

# ------------------------------------------------------------------ thuc the neo
VT_TERMS = [
    "cross-site scripting", "cross site scripting", "cross-site request forgery", "cross site request forgery",
    "server-side request forgery", "xml external entity", "xml entity expansion", "sql injection", "command injection",
    "os command injection", "code injection", "expression language injection", "ognl injection", "ldap injection",
    "log injection", "header injection", "http response splitting", "remote code execution", "arbitrary code execution",
    "code execution", "denial of service", "directory traversal", "path traversal", "zip slip", "arbitrary file read",
    "arbitrary file write", "arbitrary file upload", "arbitrary file overwrite", "arbitrary file access", "file disclosure",
    "information disclosure", "information leak", "sensitive information exposure", "improper authentication",
    "improper authorization", "improper access control", "access control", "authentication bypass", "authorization bypass",
    "security bypass", "improper input validation", "input validation", "open redirect", "privilege escalation",
    "insecure deserialization", "unsafe deserialization", "deserialization of untrusted data", "untrusted deserialization",
    "buffer overflow", "integer overflow", "race condition", "resource exhaustion", "uncontrolled resource consumption",
    "improper certificate validation", "improper hostname verification", "hostname verification", "session fixation",
    "timing attack", "side-channel attack", "weak cryptography", "hard-coded credentials", "man-in-the-middle",
    "xss", "csrf", "ssrf", "xxe", "rce", "dos", "injection", "spoofing", "redirect", "bypass",
]
VT_TERMS.sort(key=len, reverse=True)
VT_RE = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(t).replace(r"\ ", r"[\s-]+") for t in VT_TERMS) +
                   r")(?:\s*\([A-Za-z-]{2,8}\))?(?:\s+(?:vulnerabilit(?:y|ies)|attacks?|flaws?|issues?))?(?![\w])", re.I)
VER = r"v?\d+(?:\.(?:\d+|[xX*]))+(?:[.\-_][A-Za-z0-9]+)*"
VER_RE = re.compile(r"^" + VER + r"[,.;)]*$")
CONN = {"version", "versions", "before", "prior", "to", "through", "thru", "up", "and", "or", "from", "earlier", "later",
        "including", "inclusive", "until", "before:", "<", "<=", "-", "to,"}
STOPL = {"in", "of", "the", "a", "an", "to", "for", "and", "with", "by", "via", "as", "on", "at", "from", "that", "which",
         "is", "are", "was", "were", "allows", "allow", "when", "where", "this", "these", "those", "has", "have", "be",
         "multiple", "some", "certain", "all", "any", "each", "other", "also", "using", "use", "uses"}
COMP_FILE = re.compile(r"(?<![\w/.])(?:[\w$-]+[/.])*[\w$-]+\.(?:java|jsp|js|xml|html|php|py|class|jar)\b")
COMP_CLASS = re.compile(r"(?<![\w.])(?:[a-z][\w]*\.){2,}[A-Z][\w$]*(?:\.[\w$()]+)?")
COMP_KW = re.compile(r"\b(?:the\s+)?(?:[\w$./-]+\s+){0,3}?(?:component|module|servlet|class|method|function|filter|endpoint|parser|server|"
                     r"library|handler|plugin|extension|interface|console|api|service)\b", re.I)
ATT_RE = re.compile(r"\battackers?\b", re.I)


def _tok(text):
    return [(m.group(), m.start(), m.end()) for m in re.finditer(r"\S+", text)]


def find_vpv(text):
    toks = _tok(text)
    first = next((i for i, (w, _, _) in enumerate(toks) if VER_RE.match(w)), None)
    if first is None:
        return None
    lo = first                                       # (a) mo rong trai qua tu noi "versions prior to"
    while lo - 1 >= 0 and toks[lo - 1][0].lower().strip(",") in CONN:
        lo -= 1
    if lo - 1 >= 0 and toks[lo - 1][0].endswith(","):
        pass                                          # dau phay giua ten san pham va 'versions'
    plo = lo                                          # (b) ten vendor/san pham
    def prodlike(w):
        w = w.strip(",")
        return bool(w) and w.lower() not in STOPL and w.lower() not in CONN and (
            w[0].isupper() or any(c.isdigit() for c in w) or "-" in w or "_" in w or any(c.isupper() for c in w[1:]))
    while plo - 1 >= 0 and prodlike(toks[plo - 1][0]) and not toks[plo - 1][0].endswith((".", ";")):
        if plo < lo and toks[plo - 1][0].endswith(","):   # dau phay giua cac token ten = het cum ten san pham
            break
        plo -= 1
    hi = first                                        # (c) mo rong phai qua cac phien ban noi voi nhau
    j = first + 1
    while j < len(toks):
        w = toks[j][0].lower().strip(",.;")
        if VER_RE.match(toks[j][0]) :
            hi = j
        elif w in CONN or w in {"x"}:
            pass
        else:
            break
        j += 1
    s, e = toks[plo][1], toks[hi][2]
    while e > s and text[e - 1] in ",.;)":
        e -= 1
    if plo == lo and not (lo < first):                # khong tim thay ten san pham: bo qua (tranh bat nham)
        return None
    return (s, e, "VPV")


def find_spans(text):
    spans = []
    v = find_vpv(text)
    if v:
        spans.append(v)
    for m in VT_RE.finditer(text):                    # chi lay lan xuat hien DAU (cac lan sau thuong nam trong attack vector)
        spans.append((m.start(), m.end(), "VT")); break
    for m in ATT_RE.finditer(text):
        spans.append((m.start(), m.end(), "ATTACKER"))
    # COMP: chi khi co VPV (theo paper)
    if v:
        cand = None
        m = COMP_FILE.search(text) or COMP_CLASS.search(text)
        if m:
            cand = (m.start(), m.end(), "COMP")
        else:
            pre = text[:v[0]]
            m2 = re.search(r"\b(?:in|of)\s+(?:the\s+)?([^,;]{2,60}?)\s+(?:in|of|for)\s*$", pre, re.I)
            if m2 and len(m2.group(1).split()) <= 6 and not re.search(r"\b(allow|allows|is|are)\b", m2.group(1), re.I):
                cand = (m2.start(1), m2.end(1), "COMP")
        if cand:
            spans.append(cand)
    pri = {"VPV": 0, "VT": 1, "COMP": 2, "ATTACKER": 3}
    spans.sort(key=lambda x: (pri[x[2]], x[0]))
    keep = []
    for s, e, t in spans:
        if all(e <= s2 or s >= e2 for s2, e2, _ in keep):
            keep.append((s, e, t))
    return sorted(keep)


def anchor_text(text):
    spans = find_spans(text)
    out, pos = [], 0
    for s, e, t in spans:
        out.append(text[pos:s]); out.append(t); pos = e
    out.append(text[pos:])
    ents = {t: text[s:e] for s, e, t in spans}
    return "".join(out), ents


# ------------------------------------------------------------------ cat tia cay
def _is_phrase(t):
    return isinstance(t, Tree) and t.label() in PHRASE


def prune_seq(t):
    if isinstance(t, str):
        return [t] if t in ANCH else []
    if _is_phrase(t) and not any(_is_phrase(c) for c in t if isinstance(c, Tree)):
        anchors = [w for w in t.leaves() if w in ANCH]
        return anchors if anchors else [t.label()]
    out = []
    for c in t:
        out += prune_seq(c)
    return out


def pattern_of(parse_str):
    return " ".join(prune_seq(Tree.fromstring(parse_str)))


# ------------------------------------------------------------------ CoreNLP
def parse_server(text, port):
    props = {"annotators": "tokenize,ssplit,pos,parse", "ssplit.isOneSentence": "true", "outputFormat": "json"}
    url = f"http://localhost:{port}/?properties={urllib.parse.quote(json.dumps(props))}"
    req = urllib.request.Request(url, data=text.encode("utf-8"), method="POST")
    d = json.loads(urllib.request.urlopen(req, timeout=120).read().decode("utf-8"))
    return re.sub(r"\s+", " ", d["sentences"][0]["parse"]).strip()


def start_server(cdir, port, logpath):
    jars = list(pathlib.Path(cdir).glob("*.jar"))
    if not any("models" in j.name for j in jars):
        sys.exit(f"Khong thay *models*.jar trong {cdir}. Tim bang:  find ~ -name 'stanford-corenlp-*models*.jar'")
    cmd = ["java", "-mx3g", "-cp", os.path.join(cdir, "*"), "edu.stanford.nlp.pipeline.StanfordCoreNLPServer",
           "-port", str(port), "-timeout", "60000"]
    proc = subprocess.Popen(cmd, stdout=open(logpath, "w"), stderr=subprocess.STDOUT)
    for _ in range(120):
        try:
            urllib.request.urlopen(f"http://localhost:{port}/ready", timeout=2); return proc
        except Exception:
            if proc.poll() is not None:
                sys.exit(f"CoreNLP server thoat som, xem {logpath}")
            time.sleep(2)
    proc.terminate(); sys.exit(f"CoreNLP khong san sang sau 240s, xem {logpath}")


# ------------------------------------------------------------------ du lieu (giong 20_extract_icl.py)
norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()


def load_gold(indep, draft):
    gold = {}
    for path in (indep, draft):
        for r in csv.DictReader(open(path, encoding="utf-8")):
            if (r["av_gold"].strip() or r["rc_gold"].strip()) and r["cve"] not in gold:
                gold[r["cve"]] = r["description"]
    return gold


def selftest():
    a, ents = anchor_text("Apache OpenMeetings before 3.1.2 is vulnerable to Remote Code Execution via RMI deserialization attack.")
    print("anchored:", a, ents)
    assert a == "VPV is vulnerable to VT via RMI deserialization attack.", a
    tree = ("(ROOT (S (NP (NNP VPV)) (VP (VBZ is) (ADJP (JJ vulnerable)) (PP (TO to) (NP (NNP VT))) "
            "(PP (IN via) (NP (NNP RMI) (NN deserialization) (NN attack)))) (. .)))")
    seq = pattern_of(tree)
    print("pattern :", seq)
    assert seq == "VPV ADJP VT NP", seq
    cases = {
        "Directory traversal vulnerability in the HTTP server in Mort Bay Jetty 5.1.14, 6.x before 6.1.17, and 7.x through 7.0.0.M2 allows remote attackers to access arbitrary files via directory traversal sequences in the URI.":
            ("VT in the COMP in VPV allows remote ATTACKER to access arbitrary files via directory traversal sequences",),
        "Pivotal spring-integration-zip, versions prior to 1.0.2, exposes an arbitrary file write vulnerability, that can be achieved using a specially crafted zip archive.":
            ("VPV, exposes an VT, that can be achieved",),
        "Multiple cross-site scripting (XSS) vulnerabilities in the web demos in Apache ActiveMQ before 5.8.0 allow remote attackers to inject arbitrary web script or HTML via (1) the refresh parameter to PortfolioPublishServlet.java.":
            ("Multiple VT in the web demos in VPV allow remote ATTACKER",),
    }
    for t, (must,) in cases.items():
        a, ents = anchor_text(t)
        print("-", a[:140], "|", ents)
        assert must in a, (must, a)
    print("SELFTEST OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--indep"); ap.add_argument("--draft"); ap.add_argument("--out")
    ap.add_argument("--corenlp-dir"); ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--no-start", action="store_true", help="server da chay san")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--extra-from", help="jsonl co cve+description: them cau cua CVE CHUA co nhan (chi de truy van, khong vao kho demo)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    gold = load_gold(a.indep, a.draft)
    entries = [(cve, s) for cve in sorted(gold) for s in nltk.sent_tokenize(gold[cve])]
    if a.extra_from:
        for l in open(a.extra_from, encoding="utf-8"):
            d = json.loads(l)
            if d["cve"] not in gold:
                entries += [(d["cve"], x) for x in nltk.sent_tokenize(d["description"])]
    if a.limit:
        entries = entries[:a.limit]
    proc = None if a.no_start else start_server(a.corenlp_dir, a.port, out / "corenlp_server.log")
    cache_p = out / "parse_cache.jsonl"
    cache = {}
    if cache_p.exists():
        for l in cache_p.read_text(encoding="utf-8").splitlines():
            d = json.loads(l); cache[d["k"]] = d["v"]
    rows, audit = [], []
    try:
        for i, (cve, sent) in enumerate(entries, 1):
            at, ents = anchor_text(sent)
            if at not in cache:
                cache[at] = parse_server(at, a.port)
                with cache_p.open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"k": at, "v": cache[at]}) + "\n")
            seq = pattern_of(cache[at])
            rows.append(dict(cve=cve, text=sent, anchored=at, entities=ents, parse=cache[at], seq=seq))
            audit.append([cve, sent, at, ents.get("VPV", ""), ents.get("VT", ""), ents.get("COMP", ""), ents.get("ATTACKER", ""), seq])
            if i % 20 == 0:
                print(f"  {i}/{len(entries)}", flush=True)
    finally:
        if proc:
            proc.terminate()
    with open(out / "pattern_seq.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(out / "anchor_audit.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["cve", "text", "anchored", "VPV", "VT", "COMP", "ATTACKER", "pattern"]); w.writerows(audit)
    n = len(rows)
    print(f"\n=== TOM TAT === cau: {n}")
    for k in ("VPV", "VT", "COMP", "ATTACKER"):
        print(f"  co {k:8s}: {sum(1 for r in rows if k in r['entities'])}/{n}")
    from collections import Counter
    c = Counter(r["seq"] for r in rows)
    print(f"  so pattern khac nhau: {len(c)} | pho bien nhat: {c.most_common(3)}")
    print(f"Da ghi {out/'pattern_seq.jsonl'}, {out/'anchor_audit.csv'}")


if __name__ == "__main__":
    main()
