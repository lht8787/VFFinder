import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('            res.append((mname, th, r["cve"], tier, rk))\n',
    '            res.append((mname, th, r["cve"], tier, rk, int(prio[gset].max()) if gset else 0, int(prio.sum()), float(score[gset].max()) if gset else 0.0))\n')
rep('w.writerow(["method", "theta", "cve", "tier", "rank"])', 'w.writerow(["method", "theta", "cve", "tier", "rank", "gt_in_priority", "priority_size", "gt_score"])')
rep('print("\\nDap an theo muc khop:", dict(tiers))\n',
    'print("\\nDap an theo muc khop:", dict(tiers))\n'
    'print("Chan doan (theta chinh): GT trong DS uu tien | co DS uu tien | top10 khi GT trong/ngoai uu tien | GT diem 0")\n'
    'for mname in methods:\n'
    '    xs = [x for x in res if x[0] == mname and abs(x[1] - a.main_theta) < 1e-9]\n'
    '    if not xs:\n'
    '        continue\n'
    '    ins, outs = [x for x in xs if x[5]], [x for x in xs if not x[5]]\n'
    '    t10 = lambda L: f"{sum(1 for x in L if x[4] is not None and x[4] <= 10)}/{len(L)}"\n'
    '    print(f"  {mname:8s} {len(ins)}/{len(xs)} | co DS: {sum(1 for x in xs if x[6] > 0)} (co trung vi {sorted(x[6] for x in xs if x[6] > 0)[len([1 for x in xs if x[6] > 0]) // 2] if any(x[6] > 0 for x in xs) else 0}) | {t10(ins)} / {t10(outs)} | {sum(1 for x in xs if x[7] == 0)}")\n')
p.write_text(s, encoding="utf-8"); print("patched OK")
