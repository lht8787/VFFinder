import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('ap.add_argument("--out", required=True)\n', 'ap.add_argument("--out", required=True)\nap.add_argument("--ctor", help="thu muc CtorJson (42_extract_constructors.py)")\n')
rep('    s = (s or "").strip()\n', '    s = (s or "").strip().split(")")[0]               # vai dong dataset co duoi rac \')@static)\'\n')
rep('        cache[jn] = json.load(open(jf, encoding="utf-8")) if jf.exists() else None\n',
    '        cache[jn] = json.load(open(jf, encoding="utf-8")) if jf.exists() else None\n'
    '        cf = pathlib.Path(a.ctor or "/nonexistent") / jn\n'
    '        if cache[jn] is not None and cf.exists():\n'
    '            cache[jn].update(json.load(open(cf, encoding="utf-8")))\n')
p.write_text(s, encoding="utf-8"); print("patched OK")
