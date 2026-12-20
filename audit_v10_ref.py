"""Reproduce the static audit from the course SQLite snapshot."""
import argparse
import hashlib
import ipaddress
import json
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

RULESET = "1.0"
PLACEHOLDERS = {"license", "n/a", "unknown", "none", "null"}
FORMATS = {
    "netcdf": ("nc", "netcdf", "application/x-netcdf", "application/netcdf"),
    "tiff": ("tiff", "tif", "image/tiff"),
    "geotiff": ("geotiff", "geo-tiff", "image/geotiff"),
    "xml": ("xml", "application/xml", "text/xml"),
    "csv": ("csv", "text/csv"),
    "json": ("json", "application/json"),
    "geojson": ("geojson", "application/geo+json"),
    "zip": ("zip", "application/zip", "application/x-zip-compressed"),
    "pdf": ("pdf", "application/pdf"),
    "kml": ("kml", "application/vnd.google-earth.kml+xml"),
    "kmz": ("kmz", "application/vnd.google-earth.kmz"),
    "hdf5": ("hdf5", "h5", "application/x-hdf5"),
    "hdf4": ("hdf4",),
    "grib": ("grib", "grb", "application/x-grib"),
    "shapefile": ("shapefile", "shp"),
    "geopackage": ("geopackage", "gpkg", "application/geopackage+sqlite3"),
    "jpeg": ("jpg", "jpeg", "image/jpeg"),
    "png": ("png", "image/png"),
    "gzip": ("gz", "gzip", "application/gzip"),
    "text": ("txt", "text/plain"),
}
ALIASES = {alias: name for name, values in FORMATS.items() for alias in values}
CC = ("by", "by-sa", "by-nd", "by-nc", "by-nc-sa", "by-nc-nd")
DIRECT_EXT = set(ALIASES) | {"asc", "tar", "tif", "nc4"}

def missing(value):
    if value is None:
        return "null"
    if isinstance(value, str):
        if value == "":
            return "empty"
        if not value.strip():
            return "blank"
    return None

def format_value(raw):
    state = missing(raw)
    if state:
        return None, state, None, "F01"
    if not isinstance(raw, str):
        return None, "review", None, "F04"
    main, separator, qualifiers = raw.strip().lower().partition(";")
    qualifiers = qualifiers.strip() if separator else None
    name = ALIASES.get(main.strip())
    # Preserve qualifiers separately, including unknown ones.
    if name == "tiff" and re.search(r"(?:^|;)\s*application\s*=\s*geotiff\s*(?:;|$)", qualifiers or ""):
        return "geotiff", "mapped", qualifiers, "F03"
    return name, "mapped" if name else "review", qualifiers, "F02" if name else "F04"

def license_value(raw):
    if missing(raw):
        return None, "undeclared", "L01"
    if not isinstance(raw, str):
        return None, "review", "L05"
    value = " ".join(raw.strip().lower().split())
    if value in PLACEHOLDERS:
        return None, "placeholder", "L02"
    variants = "|".join(CC)
    match = re.fullmatch(rf"cc[- ]({variants})[- ](4\.0)", value)
    if match:
        return f"CC-{match[1].upper()}-{match[2]}", "mapped", "L03"
    names = {
        "attribution": "BY", "attribution-sharealike": "BY-SA",
        "attribution-noderivatives": "BY-ND", "attribution-noncommercial": "BY-NC",
        "attribution-noncommercial-sharealike": "BY-NC-SA",
        "attribution-noncommercial-noderivatives": "BY-NC-ND",
    }
    for name, code in names.items():
        if value in {f"creative commons {name} 4.0 international", f"creative commons {name} 4.0"}:
            return f"CC-{code}-4.0", "mapped", "L03"
    match = re.fullmatch(rf"https?://(?:www\.)?creativecommons\.org/licenses/({variants})/4\.0/?", value)
    if match:
        return f"CC-{match[1].upper()}-4.0", "mapped", "L04"
    if value in {"cc0-1.0", "https://creativecommons.org/publicdomain/zero/1.0/"}:
        return "CC0-1.0", "mapped", "L04"
    if value in {"unrestricted", "unrestricted use", "无限制使用"}:
        return None, "explicit_unrestricted", "L06"
    return None, "review", "L05"

def size_value(raw):
    if missing(raw):
        return None, missing(raw), "S01"
    if type(raw) is int and raw >= 0:
        return raw, "zero_review" if raw == 0 else "reported", "S02" if raw == 0 else "S03"
    return None, "review", "S04"

def classify(raw):
    if missing(raw):
        return "无入口", None, "U01"
    if not isinstance(raw, str):
        return "链接畸形", None, "U02"
    value = raw.strip()
    if value.startswith(("\\", "//")) or re.search(r"\s|\\|[\x00-\x1f\x7f]|%(?![0-9a-fA-F]{2})", value):
        return "链接畸形", None, "U02"
    try:
        url = urlsplit(value)
        host = url.hostname
        _ = url.port
    except ValueError:
        return "链接畸形", None, "U02"
    if url.scheme not in {"http", "https"}:
        if url.scheme and host:
            return None, None, "U07"
        return "链接畸形", None, "U02"
    if not host or url.username is not None or re.search(r"https?://", url.path, re.I):
        return "链接畸形", None, "U02"
    try:
        local = not ipaddress.ip_address(host).is_global
    except ValueError:
        local = "." not in host or host.endswith((".localhost", ".local", ".internal"))
    if local:
        return "链接畸形", None, "U08"
    if not re.fullmatch(r"[\w.:-]+", host) or host.startswith(".") or ".." in host:
        return "链接畸形", None, "U02"
    # Only trim outer whitespace in the output. Preserve port, query, fragment and path.
    if re.search(r"/(?:login|signin|sign-in|authenticate)(?:/|$)", url.path, re.I):
        return "需认证", value, "U03"
    ext = url.path.rsplit("/", 1)[-1].rpartition(".")[2].lower()
    if ext in DIRECT_EXT:
        return "可直接下载", value, "U04"
    if re.search(r"/(?:dataset[s]?|catalog|landing|search|record[s]?|portal)(?:/|$)", url.path, re.I):
        return "需交互", value, "U05"
    return None, value, "U06"

def write_jsonl(output, name, rows):
    with (output / name).open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")

def audit(db, output):
    if not db.is_file():
        raise FileNotFoundError(db)
    output.mkdir(parents=True, exist_ok=False)
    counts = Counter()
    grades = Counter()
    baseline = Counter()
    licenses = Counter()
    formats = Counter()
    dataset_rows, entries, exceptions = [], [], []
    urls = defaultdict(list)
    raw_urls = defaultdict(Counter)
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        sql = "SELECT id, source_adapter, distributions, license, accessibility FROM datasets ORDER BY id"
        for row in conn.execute(sql):
            dataset_id = row["id"]
            counts["datasets"] += 1
            raw_list = row["distributions"]
            try:
                items = json.loads(raw_list) if not missing(raw_list) else []
                if not isinstance(items, list):
                    raise ValueError("expected JSON array")
            except ValueError:
                items = None
                exceptions.append({"dataset_id": dataset_id, "raw": raw_list, "rule": "D02"})
                counts["invalid_lists"] += 1
            name, state, rule = license_value(row["license"])
            licenses[state] += 1
            conflict = row["accessibility"] == "可达" and items == []
            counts["accessible"] += row["accessibility"] == "可达"
            counts["accessible_empty_list"] += conflict
            counts["datasets_with_entries"] += bool(items)
            counts["empty_lists"] += items == []
            counts["populated_lists_without_url"] += bool(items) and all(
                isinstance(item, dict) and missing(item.get("url")) for item in items
            )
            counts["with_url_undeclared_license"] += state == "undeclared" and any(
                isinstance(item, dict) and isinstance(item.get("url"), str)
                and bool(item["url"].strip()) for item in (items or [])
            )
            dataset_rows.append({
                "dataset_id": dataset_id, "source_adapter": row["source_adapter"],
                "accessibility_raw": row["accessibility"],
                "entry_count": len(items) if items is not None else None,
                "grade": "无入口" if items == [] else None,
                "flag": "字段间待核查不一致" if conflict else None,
                "license_raw": row["license"], "license_name": name,
                "license_state": state, "rule": rule,
            })
            for index, item in enumerate(items or []):
                counts["entries"] += 1
                if not isinstance(item, dict):
                    exceptions.append({"dataset_id": dataset_id, "entry_index": index, "raw": item, "rule": "D03"})
                    item = {}
                    grade, url, url_rule = None, None, "D03"
                else:
                    grade, url, url_rule = classify(item.get("url"))
                raw_format = item.get("format")
                raw_size = item.get("size_bytes")
                fmt, fmt_state, parameters, fmt_rule = format_value(raw_format)
                size, size_state, size_rule = size_value(raw_size)
                formats[fmt_state] += 1
                counts["size_null"] += raw_size is None
                counts["size_zero"] += type(raw_size) is int and raw_size == 0
                grades[grade or "待核验"] += 1
                raw_url = item.get("url")
                if isinstance(raw_url, str) and raw_url.strip():
                    raw_urls[raw_url][dataset_id] += 1
                weak_grade = "无入口" if missing(raw_url) else "链接畸形"
                if isinstance(raw_url, str) and raw_url.startswith(("http://", "https://")):
                    weak_grade = "可直接下载"
                baseline[weak_grade] += 1
                entry = {
                    "dataset_id": dataset_id, "entry_index": index, "url_raw": raw_url,
                    "_payload": item,
                    "url_clean": url, "grade": grade, "verification": "待核验",
                    "baseline_grade": weak_grade, "url_rule": url_rule,
                    "format_raw": raw_format, "format_name": fmt,
                    "format_state": fmt_state, "format_parameters": parameters, "format_rule": fmt_rule,
                    "size_raw": raw_size, "size_bytes": size, "size_state": size_state, "size_rule": size_rule,
                    "duplicate_of_index": None, "same_dataset_review": False, "shared_url": False,
                }
                entries.append(entry)
                if url:
                    urls[url].append(entry)
    for group in raw_urls.values():
        total = sum(group.values())
        if total > 1:
            counts["raw_repeated_urls"] += 1
            counts["raw_repeated_url_entries"] += total
        if len(group) > 1:
            counts["raw_shared_urls"] += 1
            counts["raw_shared_url_entries"] += total
        counts["raw_same_dataset_groups"] += sum(n > 1 for n in group.values())
    for group in urls.values():
        by_dataset = defaultdict(list)
        for entry in group:
            by_dataset[entry["dataset_id"]].append(entry)
        shared = len(by_dataset) > 1
        if shared:
            counts["shared_url_groups"] += 1
            counts["shared_url_entries"] += len(group)
        for local in by_dataset.values():
            seen = {}
            for entry in local:
                entry["shared_url"] = shared
                entry["same_dataset_review"] = len(local) > 1
                # Compare original payload, including any extra keys.
                raw_key = json.dumps(entry["_payload"], sort_keys=True, ensure_ascii=False)
                if raw_key in seen:
                    entry["duplicate_of_index"] = seen[raw_key]
                    counts["confirmed_redundant_entries"] += 1
                else:
                    seen[raw_key] = entry["entry_index"]
    variant_groups = defaultdict(set)
    for url in urls:
        parts = urlsplit(url)
        variant_groups[(parts.netloc, parts.path.rstrip("/"), parts.query, parts.fragment)].add(url)
    candidates = (
        {"urls": sorted(variants), "state": "待核验"}
        for variants in variant_groups.values() if len(variants) > 1
    )
    for entry in entries:
        entry.pop("_payload")
    write_jsonl(output, "datasets.jsonl", dataset_rows)
    write_jsonl(output, "entries.jsonl", entries)
    write_jsonl(output, "entries_deduplicated.jsonl", (row for row in entries if row["duplicate_of_index"] is None))
    write_jsonl(output, "exceptions.jsonl", exceptions)
    write_jsonl(output, "url_variant_candidates.jsonl", candidates)
    summary = {
        "ruleset": RULESET, "sha256": hashlib.sha256(db.read_bytes()).hexdigest(),
        "counts": counts, "format_states": formats, "license_states": licenses,
        "static_grades": grades, "baseline_grades": baseline,
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    summary = audit(args.db, args.out)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()

