#!/usr/bin/env bash
# Huong D: cat query direct ve cung do dai voi P-ICL (tung CVE). Chay tai thu muc goc repo.
set -euo pipefail
export PYTHONHASHSEED=0 HF_HUB_OFFLINE=1
O=repro/phase4/data_lenmatch; P=repro/phase2; G=$P/data
mkdir -p $O
echo "##### [1] Retrieval: direct, picl va direct cat ngan bang do dai picl #####"
python repro/phase4/50_retrieve.py --dataset repro/phase1/data/dataset_final.csv --corpus repro/phase3/data/corpus --out $O \
  --common --theta 0.7 --boot 200 --tag len \
  --pred direct=$P/data_nohint/extract_direct_rp.jsonl --pred picl=$P/data_picl/extract_pattern_ae_k2_all.jsonl \
  --gold-csv $G/label_sheet_indep.csv --gold-csv $G/label_sheet_draft.csv --full --len-match direct:picl \
  2>&1 | grep -v -i warn | tee $O/log_len.txt | grep -E "^\[len-match\]|^Dong VF|^direct|^picl|^gold|^full"
echo; echo "##### [2] So sanh ghep cap #####"
python repro/phase4/51_paired_rank.py --ranks $O/ranks_len.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>directLfirst" --cmp "direct>directLr7" --cmp "direct>directLr11" --cmp "direct>directLr12" \
  --cmp "directLfirst>picl" --cmp "directLr7>picl" --cmp "directLr11>picl" --cmp "directLr12>picl" 2>&1 | tee $O/paired.txt
