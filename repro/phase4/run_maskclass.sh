#!/usr/bin/env bash
# Kich ban A: mo ta CVE KHONG nhac ten lop. Chay tai thu muc goc repo.
set -euo pipefail
export PYTHONHASHSEED=0 HF_HUB_OFFLINE=1
O=repro/phase4/data_maskclass; P=repro/phase2; G=$P/data
mkdir -p $O
COMMON=(--dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus --out $O --common --theta 0.7 --boot 200
  --pred direct=$P/data_nohint/extract_direct_rp.jsonl --pred picl=$P/data_picl/extract_pattern_ae_k2_all.jsonl
  --gold-csv $G/label_sheet_indep.csv --gold-csv $G/label_sheet_draft.csv --full)
echo "##### [1] Co so (giu ten lop) #####"
python repro/phase4/50_retrieve.py "${COMMON[@]}" --tag base 2>&1 | grep -v -i warn | tee $O/log_base.txt | grep -E "^Dong|^direct|^picl|^full|^gold"
echo; echo "##### [2] Kich ban: che ten lop #####"
python repro/phase4/50_retrieve.py "${COMMON[@]}" --mask-class --tag mask 2>&1 | grep -v -i warn | tee $O/log_mask.txt | grep -E "^Dong|^direct|^picl|^full|^gold"
python - <<'PY'
import csv
O="repro/phase4/data_maskclass/"
w=csv.writer(open(O+"ranks_merged.csv","w",newline="",encoding="utf-8"))
for i,(f,pre) in enumerate([("ranks_base.csv",""),("ranks_mask.csv","mask_")]):
    rd=csv.reader(open(O+f,encoding="utf-8")); h=next(rd)
    if i==0: w.writerow(h)
    for r in rd: r[0]=pre+r[0]; w.writerow(r)
PY
echo; echo "##### [3] So sanh ghep cap (A tot hon B?) #####"
python repro/phase4/51_paired_rank.py --ranks $O/ranks_merged.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>mask_direct" --cmp "full>mask_full" --cmp "picl>mask_picl" --cmp "gold>mask_gold" \
  --cmp "mask_full>mask_picl" --cmp "mask_direct>mask_picl" 2>&1 | tee $O/paired.txt
