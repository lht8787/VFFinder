import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('ap.add_argument("--model", default="sentence-transformers/all-MiniLM-L6-v2")\n',
    'ap.add_argument("--model", default="sentence-transformers/all-MiniLM-L6-v2")\nap.add_argument("--show-other", type=int, default=0, help="in N tu chi dan pho bien nhat NGOAI A&R + vai dong vi du")\n')
rep('by_rows = []\nfor r in rows:\n', 'by_rows = []; oth = Counter(); info = []\nfor r in rows:\n')
rep('    wd.append(len(desc)); wa.append(len(avs | rcs))\n',
    '    wd.append(len(desc)); wa.append(len(avs | rcs))\n'
    '    oth.update(e for e in ind if e not in avs and e not in rcs)\n'
    '    info.append((r["cve"], r["method"], sorted(e for e in ind if e not in avs and e not in rcs), sorted(e for e in ind if e in avs or e in rcs), av, rc))\n')
s += ('\nif a.show_other:\n'
      '    print(f"\\nTop {a.show_other} thuc the chi dan NGOAI A&R:", oth.most_common(a.show_other))\n'
      '    print("\\nVi du (cve | ham | NGOAI A&R | TRONG A&R | AV nhan | RC nhan):")\n'
      '    for c, m, o, i, av, rc in info[:a.show_other // 2]:\n'
      '        print(f"  {c} | {m} | out={o} | in={i}\\n      AV={av} | RC={rc}")\n')
p.write_text(s, encoding="utf-8"); print("patched OK")
