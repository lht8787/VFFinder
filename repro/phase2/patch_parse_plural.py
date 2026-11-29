import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor khong duy nhat/khong thay", old[:60])
    s = s.replace(old, new)
rep('KEY_RE = re.compile(r"(attack\\s*vector|root\\s*cause|impact)\\s*:\\s*", re.I)',
    'KEY_RE = re.compile(r"(attack\\s*vectors?|root\\s*causes?|impact)\\s*:\\s*", re.I)   # chap nhan ca so nhieu (Root Causes:)')
rep('low = {k.strip().lower(): v for k, v in d.items()}',
    'low = {re.sub(r"s$", "", k.strip().lower()): v for k, v in d.items()}')
rep('key = re.sub(r"\\s+", " ", m.group(1).lower())',
    'key = re.sub(r"s$", "", re.sub(r"\\s+", " ", m.group(1).lower()))')
p.write_text(s, encoding="utf-8"); print("patched OK")
