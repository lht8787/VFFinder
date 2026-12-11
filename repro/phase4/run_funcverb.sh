#!/usr/bin/env bash
# Baseline FuncVerb THICH NGHI (khong phai ma goc cua tac gia): ghep ranks_fv.csv voi ranks co so, so sanh ghep cap.
# Chay tai thu muc goc repo, env vffinder. Khong can funcverbnet (ranks_fv.csv da duoc commit).
# Sinh lai ranks_fv.csv (~1.5 phut) trong env rieng `fvn` vi funcverbnet/fasttext can numpy<2:
#   conda create -y -n fvn python=3.10 && conda activate fvn
#   pip install "numpy<2" funcverbnet spacy nltk pandas; python -m nltk.downloader stopwords; python -m spacy download en_core_web_sm
#   python repro/phase4/70_funcverb.py --dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus --out repro/phase4/data_funcverb --tag fv
set -euo pipefail
O=repro/phase4/data_funcverb; B=repro/phase4/data_maskclass/ranks_base.csv
test -f $O/ranks_fv.csv || { echo "thieu $O/ranks_fv.csv (chay 70_funcverb.py trong env fvn)"; exit 1; }
echo "##### [1] Ghep co so (direct/picl/full/gold) + FuncVerb; chi so tren CUNG tap CVE cua direct #####"
python - <<'PY'
import csv
O="repro/phase4/data_funcverb/"; B="repro/phase4/data_maskclass/ranks_base.csv"
w=csv.writer(open(O+"ranks_merged.csv","w",newline="",encoding="utf-8")); rows=[]
for i,f in enumerate([B,O+"ranks_fv.csv"]):
    rd=csv.reader(open(f,encoding="utf-8")); h=next(rd)
    if i==0: w.writerow(h)
    for r in rd: w.writerow(r); rows.append(dict(zip(h,r)))
rk=lambda x: None if x in ("","None") else float(x)
common={r["cve"] for r in rows if r["method"]=="direct" and r["theta"]=="0.7"}
print(f"{'phuong phap':11s} {'n':>3s} {'Top1':>6s} {'Top10':>6s} {'MRR':>6s}")
for m in ("direct","picl","full","gold","funcverb","funcverb_c"):
    rs=[rk(r["rank"]) for r in rows if r["method"]==m and abs(float(r["theta"])-0.7)<1e-6 and r["cve"] in common]; n=len(rs)
    print(f"{m:11s} {n:3d} {sum(1 for x in rs if x is not None and x<=1)/n:6.1%} {sum(1 for x in rs if x is not None and x<=10)/n:6.1%} {sum(1/x for x in rs if x is not None)/n:6.3f}")
PY
echo; echo "##### [2] So sanh ghep cap (A tot hon B?) #####"
python repro/phase4/51_paired_rank.py --ranks $O/ranks_merged.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>funcverb" --cmp "direct>funcverb_c" --cmp "picl>funcverb" --cmp "picl>funcverb_c" \
  --cmp "full>funcverb_c" --cmp "funcverb_c>funcverb" 2>&1 | tee $O/paired.txt
