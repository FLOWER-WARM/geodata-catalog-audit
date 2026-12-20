"""Compare only the 15 course URL pairs. Never follow redirects or merge on status alone."""
from probe import observe, ROOT, ThreadPoolExecutor, csv, datetime, timezone
import json
import hashlib

if __name__=="__main__":
    rows = []
    path = ROOT.parent / "审计输出_v11/url_variant_candidates.jsonl"
    for i,line in enumerate(path.read_text(encoding="utf8").splitlines(),1):
        for url in json.loads(line)["urls"]:
            rows.append(dict(sid=f"V{i:02}",url=url))
    digest = hashlib.sha256(json.dumps([r["url"] for r in rows]).encode()).hexdigest()
    if digest != "11a36e9a4f20e985abfad5285980ba850fc5507b0c07719a839ae1d212d1f087":
        raise ValueError("候选清单与原快照不符")
    import sys
    retry = "--retry" in sys.argv
    if retry:
        previous = sorted(ROOT.glob("变体响应_*.csv"))[-1]
        with previous.open(encoding="utf-8-sig") as stream:
            pending = {r["url"] for r in csv.DictReader(stream) if not r["status"]}
        rows = [r for r in rows if r["url"] in pending]
    dest = ROOT / datetime.now(timezone.utc).strftime(("变体重试_" if retry else "变体响应_")+"%Y%m%d_%H%M%S.csv")
    with dest.open("x", newline="", encoding="utf-8-sig") as stream, ThreadPoolExecutor(3) as pool:
        for i,row in enumerate(pool.map(lambda r: observe(r,variant=True, timeout=20 if retry else 12),rows)):
            if not i:
                writer=csv.DictWriter(stream,row.keys())
                writer.writeheader()
            writer.writerow(row)
            stream.flush()
