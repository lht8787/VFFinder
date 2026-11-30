import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('ap.add_argument("--no-priority", action="store_true");',
    'ap.add_argument("--hybrid", type=float, default=0.0, help="bonus: truy van = MO TA DAY DU, thuc the thuoc A&R duoc nhan trong so (1+HYBRID)");\nap.add_argument("--no-priority", action="store_true");')
rep('        ents = sorted(tf); W = np.array([tf[e] * idf(e) for e in ents], dtype=np.float32)\n',
    '        if a.hybrid > 0:\n'
    '            tfd = Counter(stem(w) for w in words(r["description"]))\n'
    '            ents = sorted(set(tf) | set(tfd))\n'
    '            W = np.array([(tfd.get(e, 0) or tf.get(e, 0)) * idf(e) * (1 + a.hybrid * (e in tf)) for e in ents], dtype=np.float32)\n'
    '        else:\n'
    '            ents = sorted(tf); W = np.array([tf[e] * idf(e) for e in ents], dtype=np.float32)\n')
p.write_text(s, encoding="utf-8"); print("patched OK")
