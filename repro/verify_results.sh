#!/usr/bin/env bash
# Kiem chung nhanh: tinh lai cac bang chinh TU CAC FILE KET QUA DA COMMIT (khong goi API, khong can jar/corpus).
# Chay tai thu muc goc repo:  bash repro/verify_results.sh
set -euo pipefail
export PYTHONHASHSEED=0
D=repro/phase2/data; P=repro/phase2

echo "=== [1] Giai doan 2: Coverage/JSI/Length cua trich xuat AV/RC (60 CVE co nhan) ==="
python repro/phase2/13_score.py --stem --indep $D/label_sheet_indep.csv --draft $D/label_sheet_draft.csv \
  --pred Direct=$P/data_nohint/extract_direct_rp.jsonl \
  --pred SICL_k3_ms95=$P/data_icl/extract_semantic_gemini_k3_ms95_rp.jsonl \
  --pred PICL_ae=$P/data_picl/extract_pattern_ae_k2_rp.jsonl \
  --out "$(mktemp -d)" 2>&1 | grep -E "^=== .*TAT CA|^AV|^RC|^AVG" || true

echo; echo "=== [2] Tap kiem tra giu lai: P-ICL tren 27 CVE moi ==="
python repro/phase2/13_score.py --stem --indep $D/label_new.csv --boot 2000 \
  --pred PICL_new27=$P/data_picl/extract_pattern_ae_k2_all.jsonl --out "$(mktemp -d)" 2>&1 | sed -n 1,8p

echo; echo "=== [3] Giai doan 4: bang Top@N / MRR theo nguon A&R (tap chung, theta=0.7) ==="
python - <<'PY'
import csv
R=[r for r in csv.DictReader(open("repro/phase4/data/ranks_A.csv")) if abs(float(r["theta"])-0.7)<1e-9]
rk=lambda r: None if r["rank"] in ("","None") else float(r["rank"])
M=sorted({r["method"] for r in R})
print(f"{'method':8s} {'n':>3s} {'Top1':>6s} {'Top3':>6s} {'Top5':>6s} {'Top10':>6s} {'MRR':>6s}")
for m in M:
    rs=[rk(r) for r in R if r["method"]==m]; n=len(rs)
    t=lambda k:100*sum(1 for x in rs if x is not None and x<=k)/n
    print(f"{m:8s} {n:3d} {t(1):5.1f}% {t(3):5.1f}% {t(5):5.1f}% {t(10):5.1f}% {sum(1/x for x in rs if x)/n:6.3f}")
PY

echo; echo "=== [4] So sanh ghep cap (bootstrap theo CVE + McNemar) ==="
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data/ranks_A.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>full" --cmp "direct>picl" --cmp "picl>sicl" --cmp "sicl>random" --cmp "direct>gold"

echo; echo "=== [5] Do nhay theo mo hinh embedding ==="
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data/ranks_emb_all.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "bgesmall_direct>mini_direct"
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data/ranks_emb_all.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "allmpnet_direct>mini_direct" --cmp "allmpnet_full>mini_full" --cmp "allmpnet_picl>mini_picl" \
  --cmp "allmpnet_direct>allmpnet_picl" --cmp "allmpnet_direct>allmpnet_full"

echo; echo "=== [6] Mo rong len 87 CVE (nhan vang day du) ==="
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data_g87/ranks_G87.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "picl>gold" --cmp "full>gold" --cmp "picl>full"

echo; echo "=== [7] Kich ban che ten lop (62 dong, theta=0.7) ==="
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data_maskclass/ranks_merged.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>mask_direct" --cmp "full>mask_full" --cmp "picl>mask_picl" --cmp "gold>mask_gold" \
  --cmp "mask_full>mask_picl" --cmp "mask_direct>mask_picl"

echo; echo "=== [8] Huong D: cat query direct ve cung do dai voi P-ICL (62 dong, theta=0.7) ==="
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data_lenmatch/ranks_len.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>directLfirst" --cmp "direct>directLr7" --cmp "direct>directLr11" --cmp "direct>directLr12" \
  --cmp "directLfirst>picl" --cmp "directLr7>picl" --cmp "directLr11>picl" --cmp "directLr12>picl"

echo; echo "##### [9] Baseline FuncVerb thich nghi (ranks_fv.csv sinh o env fvn; xem repro/phase4/run_funcverb.sh) #####"
python repro/phase4/51_paired_rank.py --ranks repro/phase4/data_funcverb/ranks_merged.csv --theta 0.7 --boot 2000 --seed 7 \
  --cmp "direct>funcverb" --cmp "direct>funcverb_c" --cmp "picl>funcverb" --cmp "picl>funcverb_c" \
  --cmp "full>funcverb_c" --cmp "funcverb_c>funcverb" 2>&1
