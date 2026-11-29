import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor khong duy nhat/khong thay", old[:50])
    s = s.replace(old, new)
rep('ap.add_argument("--limit", type=int, default=0)\n',
    'ap.add_argument("--limit", type=int, default=0)\n'
    'ap.add_argument("--max-sim", type=float, default=1.01,\n'
    '                help="bo vi du co do giong >= nguong (chong ro ri CVE anh em trung mo ta); mac dinh 1.01 = tat")\n')
rep('tag = f"{a.selection}_{a.embed if a.selection == \'semantic\' else \'rand\'}_k{a.k}"\n',
    'tag = f"{a.selection}_{a.embed if a.selection == \'semantic\' else \'rand\'}_k{a.k}"\n'
    'if a.max_sim <= 1.0:\n    tag += f"_ms{int(round(a.max_sim * 100))}"\n')
rep('            if a.selection == "semantic":\n                top = sorted(',
    '            if a.selection == "semantic":\n                cand = [j for j in cand if sims[i, j] < a.max_sim]\n                top = sorted(')
p.write_text(s, encoding="utf-8"); print("patched OK")
