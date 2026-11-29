import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('ap.add_argument("--no-priority", action="store_true");',
    'ap.add_argument("--soft-prio", action="store_true", help="bonus: tang uu tien 2 cho ham co lop khop chinh xac, tang 1 cho lop co >=2 tu va TAT CA tu cua ten lop nam trong mo ta");\nap.add_argument("--no-priority", action="store_true");')
rep('    prio = np.array([(f["cls"] in cands) or (pathlib.Path(f["file"]).stem in cands) for f in fs], dtype=np.int8)\n',
    '    prio = np.array([(f["cls"] in cands) or (pathlib.Path(f["file"]).stem in cands) for f in fs], dtype=np.int8)\n'
    '    if a.soft_prio:\n'
    '        dst = {stem(w) for w in words(r["description"])}\n'
    '        prio = prio * 2\n'
    '        for i, f in enumerate(fs):\n'
    '            if prio[i] == 0 and len(f["clsT"]) >= 2 and all(stem(w) in dst for w in f["clsT"]):\n'
    '                prio[i] = 1\n')
rep('int(prio.sum()), float(score[gset].max())', 'int((prio > 0).sum()), float(score[gset].max())')
p.write_text(s, encoding="utf-8"); print("patched OK")
