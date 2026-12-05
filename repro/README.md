# Tái hiện và phân tích VFFinder (ASE'24)

Đồ án môn học: tái hiện thí nghiệm của bài báo **"Effective Vulnerable Function Identification based on CVE Description Empowered by LLMs"** (VFFinder, ASE 2024), phân tích ưu/nhược điểm của phương pháp và thử nghiệm cải tiến.

Repo là **fork** của [CGCL-codes/VFFinder](https://github.com/CGCL-codes/VFFinder). Mã gốc của tác giả nằm trong `VFFinder/` (chỉ vá nhẹ đường dẫn và thay client OpenAI bằng Gemini có cache). **Toàn bộ phần của đồ án nằm trong thư mục `repro/`.**

## 1. Bài toán và phương pháp trong một đoạn

Mỗi lỗ hổng CVE có một mô tả bằng tiếng Anh, thường không nêu hàm nào bị lỗi. VFFinder xếp hạng mọi hàm trong thư viện Java theo mức đáng nghi, để hàm lỗi thật (VF, Vulnerable Function) nằm càng cao càng tốt. Pipeline gồm: (a) LLM trích **AV** (vector tấn công) và **RC** (nguyên nhân gốc) từ mô tả, dùng Direct hoặc ICL (S-ICL, P-ICL); (b) biến AV/RC thành các thực thể từ khoá có trọng số TF-IDF; (c) dựng kho từ cho từng hàm (tên, biến, chú thích, chuỗi, hàm gọi); (d) chấm điểm bằng embedding từ với ngưỡng θ, ưu tiên các hàm thuộc lớp được nhắc trong mô tả. Đánh giá bằng **Top@N** và **MRR**.

## 2. Kết quả chính

Dữ liệu: 89 dòng (hàm lỗi) / 87 CVE / 85 file jar. Nhãn vàng AV/RC: 60 CVE ban đầu + 27 CVE bổ sung (một người gán). θ = 0,7 và λ = 1 được đặt trước; hạng bi quan khi đồng điểm.

**Độ chính xác tuyệt đối** (Direct, θ = 0,7)

| | Top@1 | Top@10 | MRR |
|---|---|---|---|
| Bài báo (77 CVE) | 27,27% | 63,64% | 0,393 |
| Tái hiện (89 dòng) | 24,7% | 59,6% | 0,356 |

**Trích xuất AV/RC** (60 CVE có nhãn; Coverage = nhãn vàng được phủ đủ, JSI = độ giống Jaccard)

| Phương pháp | AV Cov | AV JSI | RC Cov | RC JSI |
|---|---|---|---|---|
| Direct | 0,91 | 0,42 | 0,30 | 0,45 |
| S-ICL (k=3) | 0,91 | 0,78 | 0,78 | 0,73 |
| P-ICL (AE) | 0,94 | 0,76 | 0,78 | 0,70 |

Tập kiểm tra giữ lại (27 CVE mới, P-ICL): AV Cov 0,82 / JSI 0,70; RC Cov 0,43 / JSI 0,53.

**Truy hồi trên 87 CVE** (89 dòng)

| Nguồn truy vấn | Top@1 | Top@10 | MRR |
|---|---|---|---|
| full (toàn bộ mô tả) | 19,1% | 60,7% | 0,313 |
| P-ICL (AV/RC) | 18,0% | 49,4% | 0,272 |
| gold (nhãn tay) | 13,5% | 41,6% | 0,222 |

**Tái hiện được:** độ chính xác tuyệt đối gần bài báo; ICL cải thiện chất lượng trích xuất so với Direct; khớp tên lớp và embedding là hai thành phần có ích.
**Không tái hiện được:** lợi ích của AV/RC trong truy hồi (dùng toàn bộ mô tả còn tốt hơn), ưu thế của S-ICL/P-ICL so với Random-ICL, RQ1 (độ phủ thực thể chỉ báo), RQ4 (kho tương tác như ta xấp xỉ làm kết quả tệ đi).
**Chưa làm:** baseline FuncVerb, DNNLoc, CaVAE; RQ5 (cần dữ liệu hạ lưu của Wu et al.).
**Đóng góp thêm:** truy vấn lai (tích cực có điều kiện), khớp lớp mềm (âm), ablation không IDF, độ nhạy theo mô hình embedding (mpnet, bge-small: không đổi kết luận), nhãn vàng cho 27 CVE.

Báo cáo đầy đủ nằm trong tài liệu đi kèm đồ án; các số liệu ở trên đều tái tạo được bằng `bash repro/verify_results.sh`.

## 3. Cấu trúc thư mục `repro/`

| Thư mục | Nội dung |
|---|---|
| `phase0/` | Kiểm tra môi trường, vá mã gốc |
| `phase1/` | Dựng dữ liệu: đọc ground truth, tải jar từ Maven, kiểm tra mẫu, ra `data/dataset_final.csv` |
| `phase2/` | Trích xuất AV/RC (Direct, S-ICL, P-ICL, Random-ICL), parser v2, gán nhãn, chấm điểm, so sánh ghép cặp. Kết quả trích xuất nằm trong `data*/` (các file `*_rp.jsonl` là bản đã qua parser v2) |
| `phase3/` | Kho hàm: trích hàm và constructor, đồ thị gọi hàm, dựng corpus, kiểm tra đáp án trong kho (`data/gt_in_corpus.csv`) |
| `phase4/` | Truy hồi ưu tiên theo ngữ nghĩa, baseline, RQ1, so sánh ghép cặp; kết quả hạng nằm trong `data*/ranks_*.csv` |
| `demo/` | Demo terminal `60_demo.py` và output của 4 ca mẫu |
| `verify_results.sh` | Tính lại các bảng chính từ file kết quả đã commit |

## 4. Môi trường

- Ubuntu (WSL2), Python 3.10 (conda env `vffinder`), OpenJDK 1.8, Maven 3.8.
- Cài thư viện: `pip install -r repro/requirements.txt`, rồi `python -m nltk.downloader stopwords`.
- LLM: Gemini qua biến môi trường `GEMINI_API_KEY` (hoặc `GOOGLE_API_KEY`). Biến tuỳ chọn: `VFF_LLM_MODEL` (mặc định `gemini-3.5-flash-lite`), `VFF_LLM_RPM` (giới hạn yêu cầu mỗi phút, mặc định 10), `VFF_LLM_CACHE`, `VFF_ROOT` (đường dẫn `VFFinder/VFFinder`). **Không commit khoá API.**
- Đồ thị gọi hàm dùng [java-callgraph](https://github.com/gousiosg/java-callgraph) (commit `da81eeb`), cần áp bản vá lỗi invokedynamic:
  ```bash
  cd java-callgraph && git apply /đường/dẫn/VFFinder/repro/phase3/javacg_invokedynamic.patch && mvn -q install -DskipTests
  ```

## 5. Kiểm chứng nhanh (không cần API, không cần jar)

```bash
bash repro/verify_results.sh
```
Lệnh này tính lại bảng trích xuất, bảng Top@N/MRR, các so sánh ghép cặp (bootstrap theo CVE, McNemar), độ nhạy embedding và kết quả trên 87 CVE từ các file đã commit.

## 6. Chạy lại toàn bộ pipeline

Dữ liệu lớn **không** nằm trong git (`.gitignore` chặn): jar (`repro/phase1/jars/`), kho hàm và đồ thị gọi (`repro/phase3/data/*`), cache embedding (`*.npz`). Chúng tái tạo được theo thứ tự dưới đây; tham số chính xác của từng script xem `python <script> --help`.

1. **Phase 1** (dữ liệu): chạy `repro/phase1/01…07_*.py` theo số thứ tự; kết quả cuối `repro/phase1/data/dataset_final.csv`. Có bước kiểm tra mẫu thủ công (`04_spotcheck.py`).
2. **Phase 2** (trích xuất): `10_extract_direct.py`, `20_extract_icl.py` (S-ICL và Random-ICL), `30_pattern_prep.py` + `31_extract_picl.py` (P-ICL), `10b_reparse.py` (parser v2), `13_score.py`, `16_paired.py`. Gọi API tốn quota; cache nằm ở `llm_cache.jsonl` (không commit) và `repro/phase2/data_icl/embed_cache_gemini.jsonl` (đã commit).
3. **Phase 3** (kho hàm): `40_extract_functions.py` (cần `VFFinder/lib/parseVFContent.jar`), `42_extract_constructors.py`, `43_callgraph.py` (cần java-callgraph đã vá), `44_build_corpus.py`, `41_check_gt_in_corpus.py`.
4. **Phase 4** (truy hồi): `50_retrieve.py` (lần đầu tính embedding từ vựng, vài chục giây), `51_paired_rank.py`, `52_baseline_vsm.py`, `53_rq1_indicator.py`. Các `patch_*.py` là các bản vá bổ sung tính năng đã áp lên `50_retrieve.py` và `53_rq1_indicator.py` (bản commit đã gồm sẵn các bản vá).

## 7. Demo

```bash
python repro/demo/60_demo.py --list                                  # liệt kê CVE
python repro/demo/60_demo.py --cve CVE-2021-42392 --source picl --compare
```
In ra mô tả, thực thể truy vấn, top-10 hàm kèm lý do khớp, hạng của hàm lỗi, và (với `--compare`) hạng khi tắt ưu tiên lớp / khớp chuỗi cứng / dùng toàn bộ mô tả. Cần `repro/phase3/data/corpus/` (xem mục 6). Output mẫu: `repro/demo/out_*.txt`.

## 8. Giới hạn cần biết

- Mẫu nhỏ (87 CVE); 27 nhãn bổ sung chỉ do một người gán, không có độ đồng thuận.
- LLM (Gemini Flash-Lite) và embedding (MiniLM) khác bài báo (GPT-3.5, angle-llama-7b); đồ thị gọi dùng java-callgraph thay Soot; tham số hàm gọi chỉ xấp xỉ.
- Các so sánh thăm dò không hiệu chỉnh đa kiểm định, nên coi là gợi ý.
- Hai hàm đích (một trong số đó thuộc CVE-2021-42392) khớp nới lỏng (cùng tên và lớp nhưng khác chữ ký, do khác phiên bản jar): 87/89 hàm đích khớp chính xác, 2 khớp nới lỏng.

## 9. Ghi công

Phương pháp và mã gốc: tác giả VFFinder (CGCL, HUST) — xem repo gốc để biết giấy phép và cách trích dẫn bài báo. Phần `repro/` là đồ án tái hiện và mở rộng.
