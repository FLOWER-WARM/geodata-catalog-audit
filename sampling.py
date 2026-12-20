"""Deterministic selection using raw fields only; never reads the predictions."""
import csv
import hashlib
import json
import random
import sqlite3
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "评测" / "标注表"


def url_digest(value):
    """Compare source URLs locally without distributing the raw sample URLs."""
    return hashlib.sha256(value.strip().encode("utf8")).hexdigest()


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def select(db):
    used = read(SAMPLES/"entry_gold.csv") + read(SAMPLES/"holdout.csv")
    ids = {r["dataset_id"] for r in used}
    urls = {r["url"].strip() for r in used}
    rng = random.Random(20261219)
    buckets = defaultdict(list)
    empty = []
    with sqlite3.connect(db.resolve().as_uri()+"?mode=ro", uri=True) as conn:
        for key, source, raw in conn.execute("SELECT id,source_adapter,distributions FROM datasets ORDER BY id"):
            entries = json.loads(raw or "[]")
            if not entries:
                empty.append((key, source))
            for index, item in enumerate(entries):
                url = url_digest(item["url"])
                if key not in ids and url not in urls:
                    buckets[source].append((key, index, url))
    for group in buckets.values():
        rng.shuffle(group)
    selected = []
    while len(selected) < 220:
        if not any(buckets.values()):
            raise ValueError("候选不足")
        for source in sorted(buckets):
            group = buckets[source]
            while group:
                key, index, url = group.pop()
                if key in ids or url in urls:
                    continue
                ids.add(key)
                urls.add(url)
                selected.append(dict(sid=f"S{len(selected)+1:03}", dataset_id=key,
                                     entry_index=index, url=url, source=source))
                break
            if len(selected) == 220:
                break
    blank = [dict(sid=f"N{i:02}", dataset_id=k, source=s, gold_grade="无入口",
                  note="原库分发列表为空") for i,(k,s) in enumerate(rng.sample(empty,50),1)]
    return selected, blank
