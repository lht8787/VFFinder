import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('ap.add_argument("--no-priority", action="store_true");',
    'ap.add_argument("--no-idf", action="store_true", help="ablation RQ4-iv: bo trong so IDF (chi dung tan suat tu)");\nap.add_argument("--no-priority", action="store_true");')
rep('N = len(desc); idf = lambda s: math.log((N + 1) / (df.get(s, 0) + 1)) + 1\n',
    'N = len(desc); idf = lambda s: math.log((N + 1) / (df.get(s, 0) + 1)) + 1\nif a.no_idf:\n    idf = lambda s: 1.0\n')
p.write_text(s, encoding="utf-8"); print("patched OK")
