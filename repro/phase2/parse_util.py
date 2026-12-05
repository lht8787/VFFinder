"""Parser dung chung cho dau ra LLM (Giai doan 2): chiu duoc JSON, 'Root Cause: ...' thuong, va markdown (**Root Cause:** ...).
parse_answer(text) -> (av_items, rc_items, ok); moi 'item' la mot chuoi da lam sach; gia tri kieu None/N/A bi loai."""
import json, re

NONE_RE = re.compile(r"^(none|n/?a|null|nil|not (specified|mentioned|provided|available|applicable|found|stated)|"
                     r"no (attack vector|root cause|information))\b", re.I)
KEY_RE = re.compile(r"(attack\s*vectors?|root\s*causes?|impact)\s*:\s*", re.I)   # chap nhan ca so nhieu (Root Causes:)


def find_bracket_closure(s):
    i, j = s.find("{"), s.rfind("}")
    return s[i:j + 1] if i != -1 and j != -1 and i < j else None


def clean_item(s):
    s = s.strip()
    s = re.sub(r"^[\-\u2022\u2013\u00b7]+\s*", "", s)      # gach dau dong / bullet
    s = re.sub(r"^\d+[.)]\s*", "", s)                       # danh so
    return s.strip(" \t\"'`")


def _items(v):
    vals = v if isinstance(v, list) else [v]
    out = []
    for x in vals:
        for line in str(x if x is not None else "").splitlines():
            it = clean_item(line.replace("*", ""))
            if it and not NONE_RE.match(it):
                out.append(it)
    return out


def parse_answer(text):
    t = (text or "").strip()
    if t.startswith("OUTPUT:"):
        t = t[7:].strip()
    blk = find_bracket_closure(t)
    if blk:
        try:
            d = json.loads(blk)
            low = {re.sub(r"s$", "", k.strip().lower()): v for k, v in d.items()}
            return _items(low.get("attack vector")), _items(low.get("root cause")), True
        except Exception:
            pass
    t2 = t.replace("*", "").replace("`", "")
    ms = list(KEY_RE.finditer(t2))
    if ms:
        av, rc = [], []
        for i, m in enumerate(ms):
            seg = t2[m.end(): ms[i + 1].start() if i + 1 < len(ms) else len(t2)]
            key = re.sub(r"s$", "", re.sub(r"\s+", " ", m.group(1).lower()))
            if key == "attack vector":
                av += _items(seg)
            elif key == "root cause":
                rc += _items(seg)
        return av, rc, True
    if NONE_RE.match(t2.strip()):
        return [], [], True
    return [], [], False
