"""Replay the teaching snapshot without replacing submitted files."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from audit import classify

ROOT = Path(__file__).resolve().parent


def demonstrate():
    from audit import format_value, license_value
    samples = json.loads((ROOT/"评测/演示样例.json").read_text(encoding="utf8"))
    entry, lic, dup = (samples[k] for k in ("format", "license", "duplicate"))
    print("格式",entry["dataset_id"],entry["format_raw"],"→",format_value(entry["format_raw"],"1.1")[0])
    print("许可",lic["dataset_id"],lic["license_raw"],"→",license_value(lic["license_raw"],"1.1")[0])
    print("去重",dup["dataset_id"],"索引",dup["entry_index"],"指向",dup["duplicate_of_index"])
    print("以下为随包保存的统计，传入 --db 重新验证。")
    snapshot = json.loads((ROOT/"评测/终验结果.json").read_text(encoding="utf8"))
    print("共享关联",snapshot["retained"],"/",snapshot["association_count"],snapshot["source"])
    for tag, v in snapshot["combined_400_plus_50"].items():
        print(tag, "入口一致",v["entry_agreement"]["count"],"/ 400，五级 F1",v["macro_f1_supported"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", type=Path, help="课程数据库路径，省略时只演示样例")
    args = parser.parse_args()
    for url in ("https://zenodo.org/api/records/22038338/files/lightsetup2.txt/content",
                "https://api.sgu.se/oppnadata/petrofysik-gammastralning/ogc/features/v1"):
        print(url)
        for version in ("1.0", "1.1"):
            grade, _, code = classify(url, version)
            print(version, code, grade or "待核验")
    for path in ("login.aspx", "signin.do", "authentication", "logon"):
        if classify("https://example.org/"+path, "1.1")[2] != "U03":
            raise ValueError(path)
    for url in ("ftp://example.org/a", "sftp://example.org/b", "https://example.org/xyz123", "https://example.org/abc123"):
        if classify(url, "1.1")[0] is not None:
            raise ValueError(url)
    print("8 条合成边界测试通过，未计入真实样本。", flush=True)
    from acceptance import tests
    print(tests(), "项格式、许可及参数测试通过")
    demonstrate()
    if args.db is None:
        return
    if not args.db.is_file():
        parser.error("请提供课程数据库 geodata-teaching.db 的有效路径")
    manifest = json.loads((ROOT/"评测/输出校验.json").read_text(encoding="utf8"))
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for v in ("10", "11"):
            out = root / ("审计输出_v"+v)
            subprocess.run([sys.executable, ROOT/"audit.py", "--db", args.db.resolve(),
                            "--ruleset", "1."+v[-1], "--out", out], check=True, stdout=subprocess.DEVNULL)
            files = {p.name for p in out.glob("*.json*")}
            if files != set(manifest[v]):
                raise ValueError(f"v{v} 输出文件集合不一致")
            for name, expected_hash in manifest[v].items():
                generated = (out/name).read_bytes().replace(b"\r\n", b"\n")
                if hashlib.sha256(generated).hexdigest() != expected_hash:
                    raise ValueError(f"v{v} 结果校验失败 {name}")
                bundled = ROOT / out.name / name
                if bundled.exists() and bundled.read_bytes().replace(b"\r\n", b"\n") != generated:
                    raise ValueError(f"随附文件与复算结果不符 {name}")
            print(v, "审计输出一致", flush=True)
        result = root / "result.json"
        subprocess.run([sys.executable, ROOT/"evaluate.py", "--out10", root/"审计输出_v10",
                        "--out11", root/"审计输出_v11", "--out", result], check=True, stdout=subprocess.DEVNULL)
        if json.loads(result.read_text(encoding="utf8")) != json.loads((ROOT/"评测/评测结果.json").read_text(encoding="utf8")):
            raise ValueError("评测结果有差异")
        print("开发评测一致")
        from acceptance import check
        expected = json.loads((ROOT/"评测/终验结果.json").read_text(encoding="utf8"))
        if expected != check(args.db, root):
            raise ValueError("终验结果与原库复算不同")
        print("终验通过，抽样、五级指标、原库回溯、共享关联和去重指针全部一致。")


if __name__ == "__main__":
    main()
