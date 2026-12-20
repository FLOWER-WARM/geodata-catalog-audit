"""Compute evaluation metrics for ruleset 1.0 / 1.1 from frozen samples."""
import argparse
from sampling import url_digest
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

GRADES = ("可直接下载", "需交互", "需认证", "链接畸形")
# 样本分层与总体对应；「待核验」与「认证与其他」两层同出自 v1.0 的待核验总体（27,328 + U07 1）
STRATUM_POP = {"可直接下载": 17880, "需交互": 33630, "链接畸形": 21, "待核验": 27329, "认证与其他": 27329}
POOLED_STRATA = {"可直接下载": "可直接下载", "需交互": "需交互", "链接畸形": "链接畸形",
                 "待核验": "待核验", "认证与其他": "待核验"}


def read_jsonl(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def prf(pairs, classes=GRADES):
    rows = {}
    for cls in classes:
        tp = sum(g == cls and p == cls for g, p in pairs)
        pred = sum(p == cls for _, p in pairs)
        gold = sum(g == cls for g, _ in pairs)
        p = tp / pred if pred else 0.0
        r = tp / gold if gold else 0.0
        f = 2 * p * r / (p + r) if p + r else 0.0
        rows[cls] = {
            "support": gold, "predicted": pred, "tp": tp,
            "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4),
        }
    supported = [c for c in classes if rows[c]["support"] > 0]
    macro = sum(rows[c]["f1"] for c in supported) / len(supported) if supported else 0.0
    return rows, round(macro, 4)


def weighted_accuracy(rows, field):
    by_stratum = defaultdict(lambda: [0, 0])
    for row in rows:
        pred = row[field] if field != "baseline" else row["baseline"]
        pred = pred or "待核验"
        key = POOLED_STRATA[row["stratum"]]
        by_stratum[key][0] += int(pred == row["gold_grade"])
        by_stratum[key][1] += 1
    total = sum(STRATUM_POP[k] * (a / b) for k, (a, b) in by_stratum.items())
    return round(total / sum(STRATUM_POP[k] for k in by_stratum), 4), {
        k: {"correct": a, "n": b} for k, (a, b) in sorted(by_stratum.items())
    }


def join_predictions(path, versions, kind):
    rows = read_csv(path)
    seen = set()
    for row in rows:
        key = row["dataset_id"]
        if kind != "license":
            key = (key, int(row["entry_index"]))
        if key in seen:
            raise ValueError(f"重复样本 {key}")
        seen.add(key)
        for tag, records in versions.items():
            item = records[key]
            raw = "url" if kind == "entry" else kind + "_raw"
            actual = item["url_raw" if kind == "entry" else raw]
            if kind == "entry":
                actual = url_digest(actual or "")
            if row[raw] != (actual or ""):
                raise ValueError(f"样本原始字段不匹配 {key} {raw}")
            if kind == "entry":
                row[tag+"_grade"] = item["grade"] or ""
                row[tag+"_rule"] = item["url_rule"]
                if tag == "v10":
                    row["baseline"] = item["baseline_grade"]
            else:
                for suffix in ("name", "state"):
                    row[tag+"_"+suffix] = item[kind+"_"+suffix]
    return rows


def holdout_scores(rows, dev):
    for key in ("dataset_id", "url"):
        if {r[key] for r in rows} & {r[key] for r in dev}:
            raise ValueError("补充样本与开发样本重叠")
    result = {"n": len(rows), "support": dict(Counter(r["gold_grade"] for r in rows))}
    for name, field in (("baseline","baseline"), ("v1.0","v10_grade"), ("v1.1","v11_grade")):
        errors = [{"id": r["sid"], "expected": r["gold_grade"], "actual": r[field] or "待核验"}
                  for r in rows if (r[field] or "待核验") != r["gold_grade"]]
        result[name] = {"correct": len(rows)-len(errors), "errors": errors}
    return result


def evaluate_entries(rows, summary10, summary11):
    result = {}
    for name, field in (("v1.0", "v10_grade"), ("v1.1", "v11_grade"), ("baseline", "baseline")):
        pairs = [(r["gold_grade"], (r[field] if field != "baseline" else r["baseline"]) or "待核验") for r in rows]
        per_class, macro = prf(pairs)
        graded = [(g, p) for g, p in pairs if p != "待核验"]
        graded_acc = round(sum(g == p for g, p in graded) / len(graded), 4) if graded else 0.0
        w_acc, strata = weighted_accuracy(rows, field)
        result[name] = {
            "accuracy": round(sum(g == p for g, p in pairs) / len(pairs), 4),
            "graded_accuracy": graded_acc,
            "graded_coverage_sample": round(len(graded) / len(pairs), 4),
            "abstentions_sample": sum(p == "待核验" for _, p in pairs),
            "weighted_accuracy": w_acc,
            "macro_f1": macro,
            "per_class": per_class,
            "strata": strata,
        }
    for name, key in (("v1.0", "summary10"), ("v1.1", "summary11")):
        grades = summary10["static_grades"] if name == "v1.0" else summary11["static_grades"]
        entries = summary10["counts"]["entries"]
        graded = entries - grades.get("待核验", 0)
        result[name]["population_grades"] = grades
        result[name]["population_coverage"] = round(graded / entries, 4)
    result["sample_size"] = len(rows)
    result["gold_support"] = dict(Counter(r["gold_grade"] for r in rows))
    result["errors"] = {
        "v1.0": [
            {"sid": r["sid"], "url": r["url"], "gold": r["gold_grade"], "pred": r["v10_grade"] or "待核验",
             "rule": r["v10_rule"], "note": r["note"]}
            for r in rows if (r["v10_grade"] or "待核验") != r["gold_grade"]
        ],
        "v1.1": [
            {"sid": r["sid"], "url": r["url"], "gold": r["gold_grade"], "pred": r["v11_grade"] or "待核验",
             "rule": r["v11_rule"], "note": r["note"]}
            for r in rows if (r["v11_grade"] or "待核验") != r["gold_grade"]
        ],
    }
    return result


def evaluate_format(rows, summary10, summary11):
    result = {"sample_size": len(rows)}
    for name, name_field, state_field in (
        ("v1.0", "v10_name", "v10_state"), ("v1.1", "v11_name", "v11_state"),
    ):
        mapped = [r for r in rows if r[state_field] == "mapped"]
        correct = [r for r in mapped if (r[name_field] or "") == r["gold_format"]]
        wrong = [r for r in mapped if (r[name_field] or "") != r["gold_format"]]
        result[name] = {
            "mapped_in_sample": len(mapped),
            "correct": len(correct),
            "wrong": len(wrong),
            "precision": round(len(correct) / len(mapped), 4) if mapped else 0.0,
            "wrong_ids": [r["fid"] for r in wrong],
        }
    for name, summary in (("v1.0", summary10), ("v1.1", summary11)):
        non_missing = summary["counts"]["entries"] - summary["format_states"].get("null", 0) - summary["format_states"].get("empty", 0)
        mapped = summary["format_states"].get("mapped", 0)
        review = summary["format_states"].get("review", 0)
        result[name]["population"] = {
            "non_missing": non_missing, "mapped": mapped, "review": review,
            "mapping_rate": round(mapped / non_missing, 4),
        }
    result["unmapped_gold"] = [r["fid"] for r in rows if not r["gold_format"]]
    return result


def evaluate_license(rows, summary10, summary11):
    result = {"sample_size": len(rows)}
    for name, name_field, state_field in (
        ("v1.0", "v10_name", "v10_state"), ("v1.1", "v11_name", "v11_state"),
    ):
        wrong = []
        mapped = 0
        mapped_correct = 0
        for r in rows:
            if r["gold_state"] == "mapped":
                mapped += 1
                ok = r[state_field] == "mapped" and (r[name_field] or "") == r["gold_license"]
                mapped_correct += ok
            else:
                ok = r[state_field] == r["gold_state"] and (r[name_field] or "") == r["gold_license"]
            if not ok:
                wrong.append({"lid": r["lid"], "gold": r["gold_license"] or r["gold_state"],
                              "pred": r[name_field] or r[state_field]})
        result[name] = {
            "correct": len(rows) - len(wrong), "wrong": len(wrong),
            "accuracy": round((len(rows) - len(wrong)) / len(rows), 4),
            "mapped_gold": mapped, "mapped_correct": mapped_correct,
            "mapped_recall": round(mapped_correct / mapped, 4) if mapped else 0.0,
            "wrong_items": wrong,
        }
    for name, summary in (("v1.0", summary10), ("v1.1", summary11)):
        states = summary["license_states"]
        non_empty = sum(v for k, v in states.items() if k != "undeclared")
        result[name]["population"] = {
            "non_empty": non_empty, "mapped": states.get("mapped", 0),
            "zero_support_note": "other_restrictions" if name == "v1.1" else None,
            "states": states,
        }
        result[name]["population"]["recognized"] = non_empty - states.get("review", 0)
        result[name]["population"]["recognized_rate"] = round(
            (non_empty - states.get("review", 0)) / non_empty, 4
        )
    return result


def evaluate_transitions(entries10, entries11):
    transitions = Counter()
    rule_changes = Counter()
    for key, old in entries10.items():
        new = entries11[key]
        if (old["grade"], old["url_rule"]) != (new["grade"], new["url_rule"]):
            transitions[f"{old['grade'] or '待核验'} -> {new['grade'] or '待核验'}"] += 1
            rule_changes[new["url_rule"]] += 1
    return {"transitions": dict(transitions.most_common()), "new_rules": dict(rule_changes.most_common())}


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out10", type=Path, default=root / "审计输出_v10")
    parser.add_argument("--out11", type=Path, default=root / "审计输出_v11")
    parser.add_argument("--samples", type=Path, default=root / "评测" / "标注表")
    parser.add_argument("--out", type=Path, default=root / "评测" / "评测结果.json")
    args = parser.parse_args()

    summary10 = json.loads((args.out10 / "summary.json").read_text(encoding="utf-8"))
    summary11 = json.loads((args.out11 / "summary.json").read_text(encoding="utf-8"))
    entries10 = {(e["dataset_id"], e["entry_index"]): e for e in read_jsonl(args.out10 / "entries.jsonl")}
    entries11 = {(e["dataset_id"], e["entry_index"]): e for e in read_jsonl(args.out11 / "entries.jsonl")}

    if summary10["sha256"] != summary11["sha256"] or (summary10["ruleset"],summary11["ruleset"]) != ("1.0","1.1"):
        raise ValueError("快照或版本不匹配")
    versions = {"v10": entries10, "v11": entries11}
    datasets = {tag: {x["dataset_id"]: x for x in read_jsonl(folder / "datasets.jsonl")}
                for tag, folder in (("v10",args.out10),("v11",args.out11))}
    dev = join_predictions(args.samples / "entry_gold.csv", versions, "entry")
    extra = join_predictions(args.samples / "holdout.csv", versions, "entry")
    payload = {
        "holdout": holdout_scores(extra, dev),
        "summary_v10": summary10,
        "summary_v11": summary11,
        "entries": evaluate_entries(dev, summary10, summary11),
        "format": evaluate_format(join_predictions(args.samples / "format_gold.csv", versions, "format"), summary10, summary11),
        "license": evaluate_license(join_predictions(args.samples / "license_gold.csv", datasets, "license"), summary10, summary11),
        "transitions_v10_v11": evaluate_transitions(entries10, entries11),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    compact = {
        "entries": {k: {kk: vv for kk, vv in v.items() if kk not in ("per_class", "strata", "errors")}
                    for k, v in payload["entries"].items() if isinstance(v, dict)},
        "format": payload["format"], "license": payload["license"],
        "transitions": payload["transitions_v10_v11"],
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
