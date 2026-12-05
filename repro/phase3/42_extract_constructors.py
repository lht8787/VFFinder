#!/usr/bin/env python3
"""Phase 3 - buoc 3.1b: bo sung CONSTRUCTOR (parseVFContent.jar chi trich method, bo sot constructor).

Doc cac sources.jar (cung danh sach nhu 40_*), dung javalang, ghi <out>/CtorJson/<ten>.json cung dinh dang khoa:
  "void@<TenLop>@KieuThamSo1:KieuThamSo2:@<TenLop>" -> {description, fileName, source, miscContent}
Chay lai duoc (jar nao da co thi bo qua). Tep javalang khong parse duoc (cu phap Java moi) duoc dem va bo qua.

  pip install javalang
  python 42_extract_constructors.py --dataset repro/phase1/data/dataset_final.csv --out repro/phase3/data
"""
import argparse, csv, json, pathlib, re, sys, zipfile
import javalang

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True); ap.add_argument("--out", required=True)
a = ap.parse_args()
out = pathlib.Path(a.out) / "CtorJson"; out.mkdir(parents=True, exist_ok=True)
rows = [r for r in csv.DictReader(open(a.dataset, encoding="utf-8")) if r["in_experiment"] == "True"]
jars = {pathlib.Path(r["sources_path"]).name: pathlib.Path(r["sources_path"]) for r in rows}


def tname(t):
    if t is None:
        return "void"
    s = t.name
    while getattr(t, "sub_type", None):
        t = t.sub_type; s = t.name
    return s + "[]" * len(t.dimensions or [])


def body_of(src_lines, line):
    """Lay tu dong bat dau den khi can bang ngoac nhon (don gian, bo qua chuoi/comment phuc tap)."""
    depth, started, buf = 0, False, []
    for ln in src_lines[line - 1:]:
        buf.append(ln)
        for ch in re.sub(r'"(\\.|[^"\\])*"|\'(\\.|[^\'\\])*\'', "", ln):
            if ch == "{":
                depth += 1; started = True
            elif ch == "}":
                depth -= 1
        if started and depth <= 0:
            break
    return "\n".join(buf)


tot_ctor = bad = 0
for name, p in jars.items():
    of = out / f"{name}.json"
    if of.exists():
        continue
    res = {}
    with zipfile.ZipFile(p) as z:
        for fn in z.namelist():
            if not fn.endswith(".java") or fn.endswith("package-info.java") or fn.endswith("module-info.java"):
                continue
            text = z.read(fn).decode("utf-8", "ignore")
            try:
                tree = javalang.parse.parse(text)
            except Exception:
                bad += 1; continue
            lines = text.splitlines()
            for _, node in tree.filter(javalang.tree.ConstructorDeclaration):
                if node.position is None:
                    continue
                params = "".join(tname(x.type) + ("[]" if x.varargs else "") + ":" for x in node.parameters)
                key = f"void@{node.name}@{params}@{node.name}"
                res[key] = dict(description=node.documentation or "", fileName=fn, source=body_of(lines, node.position.line), miscContent="")
    json.dump(res, open(of, "w", encoding="utf-8"), ensure_ascii=False)
    tot_ctor += len(res)
print(f"constructor moi trich: {tot_ctor} | tep java khong parse duoc (bo qua): {bad}")
