import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text(encoding="utf-8")
def rep(old, new):
    global s
    assert s.count(old) == 1, ("anchor", old[:60]); s = s.replace(old, new)
rep('help="in N tu chi dan pho bien nhat NGOAI A&R + vai dong vi du")\n',
    'help="in N tu chi dan pho bien nhat NGOAI A&R + vai dong vi du")\n'
    'ap.add_argument("--only-nonempty", action="store_true", help="chi tinh dong co AV hoac RC khac rong")\n')
rep('if r["in_experiment"] == "True" and r["cve"] in gold]\n',
    'if r["in_experiment"] == "True" and r["cve"] in gold and (not a.only_nonempty or gold[r["cve"]][0] or gold[r["cve"]][1])]\n')
rep('    for e in ind:\n        cnt["av_only" if e in avs and e not in rcs else "rc_only" if e in rcs and e not in avs else "both" if e in avs and e in rcs else "other"] += 1\n',
    '    vend = st([r.get("group", ""), r.get("artifact", ""), ".".join(r["fqcn"].split(".")[:-1])])\n'
    '    for e in ind:\n'
    '        k = "av_only" if e in avs and e not in rcs else "rc_only" if e in rcs and e not in avs else "both" if e in avs and e in rcs else "other"\n'
    '        cnt["other_vendor" if k == "other" and e in vend else k] += 1\n')
rep('for k in ("av_only", "rc_only", "both", "other"):', 'for k in ("av_only", "rc_only", "both", "other_vendor", "other"):')
rep('''print(f"  AV hoac RC bao phu: {(tot - cnt['other']) / max(1, tot):.1%}   (bai bao: 90.8%, AV 44.4%, RC 46.3%)")''',
    '''cov = cnt['av_only'] + cnt['rc_only'] + cnt['both']
print(f"  AV hoac RC bao phu: {cov / max(1, tot):.1%}   (bai bao: 90.8%, AV 44.4%, RC 46.3%)")
print(f"  ... sau khi LOAI thuc the vendor/san pham: {cov / max(1, tot - cnt['other_vendor']):.1%}")''')
p.write_text(s, encoding="utf-8"); print("patched OK")
