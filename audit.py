"""Static audit of the geodata teaching snapshot (ruleset 1.0 / 1.1)."""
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

DEFAULT_RULESET = "1.1"

# ---- 1.0 词表（保留原状，供逐字节复现） ----
PLACEHOLDERS_V10 = {"license", "n/a", "unknown", "none", "null"}
FORMATS_V10 = {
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

# ---- 1.1 扩充词表：按原值频次补 35 个规范格式 ----
FORMATS_V11_ADD = {
    "xlsx": ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "xls": ("xls", "application/vnd.ms-excel"),
    "ods": ("ods", "application/vnd.oasis.opendocument.spreadsheet"),
    "parquet": ("parquet",),
    "dbf": ("dbf", "application/x-dbase"),
    "7z": ("7z", "application/x-7z-compressed"),
    "vrt": ("vrt",),
    "html": ("html", "htm", "text/html", "application/xhtml+xml"),
    "aux": ("aux",),
    "jp2": ("jp2", "image/jp2"),
    "docx": ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    "pptx": ("pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
    "ipynb": ("ipynb",),
    "tfw": ("tfw",),
    "laz": ("laz",),
    "las": ("las",),
    "tsv": ("tsv", "text/tab-separated-values"),
    "mp4": ("mp4", "video/mp4"),
    "lpk": ("lpk",),
    "gif": ("gif", "image/gif"),
    "adf": ("adf",),
    "stg": ("stg",),
    "img": ("img",),
    "md": ("md", "markdown", "text/markdown"),
    "cpg": ("cpg",),
    "shx": ("shx",),
    "prj": ("prj",),
    "mpk": ("mpk",),
    "asc": ("asc",),
    "dat": ("dat",),
    "ovr": ("ovr",),
    "py": ("py", "python"),
    "hdr": ("hdr",),
    "bil": ("bil",),
    "jfif": ("jfif",),
    "px": ("px",),
}
FORMATS_V11 = {**FORMATS_V10, **FORMATS_V11_ADD}

PLACEHOLDERS_V11 = PLACEHOLDERS_V10 | {"notspecified", "not specified", "unspecified"}
CC_SHA = ("by", "by-sa", "by-nd", "by-nc", "by-nc-sa", "by-nc-nd")
CC_NAMES = {
    "attribution": "BY", "attribution-sharealike": "BY-SA",
    "attribution-noderivatives": "BY-ND", "attribution-noncommercial": "BY-NC",
    "attribution-noncommercial-sharealike": "BY-NC-SA",
    "attribution-noncommercial-noderivatives": "BY-NC-ND",
}
SPDX = {
    "mit-license": "MIT", "mit": "MIT",
    "apache2.0": "Apache-2.0", "apache-2.0": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause", "bsd-2-clause": "BSD-2-Clause",
    "gpl-3.0": "GPL-3.0-only", "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gpl-2.0": "GPL-2.0-only", "gpl-2.0-only": "GPL-2.0-only",
    "cern-ohl-s-2.0": "CERN-OHL-S-2.0",
}
EXTRA_DIRECT = {"nc4", "tif", "asc", "tar"}


def alias_map(formats):
    return {alias: name for name, values in formats.items() for alias in values}


ALIASES_V10 = alias_map(FORMATS_V10)
ALIASES_V11 = alias_map(FORMATS_V11)
DIRECT_EXT_V10 = set(ALIASES_V10) | {"asc", "tar", "tif", "nc4"}
# 1.1 拆分：扩展名比较只用无斜杠的词条，MIME 写法不参与
DIRECT_EXT_V11 = ({a for a in ALIASES_V11 if "/" not in a} - {"html", "htm"}) | EXTRA_DIRECT


def missing(value):
    if value is None:
        return "null"
    if isinstance(value, str):
        if value == "":
            return "empty"
        if not value.strip():
            return "blank"
    return None


def format_value(raw, ruleset="1.0"):
    aliases = ALIASES_V10 if ruleset == "1.0" else ALIASES_V11
    state = missing(raw)
    if state:
        return None, state, None, "F01"
    if not isinstance(raw, str):
        return None, "review", None, "F04"
    main, separator, qualifiers = raw.strip().lower().partition(";")
    qualifiers = qualifiers.strip() if separator else None
    name = aliases.get(main.strip())
    if name == "tiff" and re.search(r"(?:^|;)\s*application\s*=\s*geotiff\s*(?:;|$)", qualifiers or ""):
        return "geotiff", "mapped", qualifiers, "F03"
    return name, "mapped" if name else "review", qualifiers, "F02" if name else "F04"


def license_value(raw, ruleset="1.0"):
    placeholders = PLACEHOLDERS_V10 if ruleset == "1.0" else PLACEHOLDERS_V11
    if missing(raw):
        return None, "undeclared", "L01"
    if not isinstance(raw, str):
        return None, "review", "L05"
    value = " ".join(raw.strip().lower().split())
    if value in placeholders:
        return None, "placeholder", "L02"
    variants = "|".join(CC_SHA)
    if ruleset == "1.0":
        match = re.fullmatch(rf"cc[- ]({variants})[- ](4\.0)", value)
        if match:
            return f"CC-{match[1].upper()}-{match[2]}", "mapped", "L03"
        for name, code in CC_NAMES.items():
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

    # 1.1：短标识（允许 1.0–4.0 版本与前缀说明）
    match = re.fullmatch(rf"cc[- ]({variants})[- ](1\.0|2\.0|2\.5|3\.0|4\.0)(?::.*)?", value)
    if match:
        return f"CC-{match[1].upper()}-{match[2]}", "mapped", "L03"
    match = re.search(rf"creative commons ({variants}) (1\.0|2\.0|2\.5|3\.0|4\.0)", value)
    if match:
        code = CC_NAMES.get(match[1], match[1].upper())
        return f"CC-{code}-{match[2]}", "mapped", "L03"
    for name, code in CC_NAMES.items():
        if value in {f"creative commons {name} 4.0 international", f"creative commons {name} 4.0"}:
            return f"CC-{code}-4.0", "mapped", "L03"
    # 1.1：许可页 URL，补 /legalcode 与已知版本
    match = re.search(rf"creativecommons\.org/licenses/({variants})/(1\.0|2\.0|2\.5|3\.0|4\.0)(?:/legalcode)?/?", value)
    if match:
        return f"CC-{match[1].upper()}-{match[2]}", "mapped", "L04"
    # 1.1：CC0 短写、URL 与声明句
    if value in {"cc0-1.0", "cc-zero", "cc0"} or re.search(
        r"creativecommons\.org/publicdomain/zero/1\.0", value
    ):
        return "CC0-1.0", "mapped", "L04"
    if ("creative commons zero" in value or "cc0-1.0" in value) and (
        "marked with" in value or "public domain dedication" in value or "public domain" in value
    ):
        return "CC0-1.0", "mapped", "L07"
    if value in SPDX:
        return SPDX[value], "mapped", "L08"
    if value == "otherrestrictions":
        return "OTHER-RESTRICTIONS", "other_restrictions", "L09"
    if value in {"unrestricted", "unrestricted use", "无限制使用"}:
        return None, "explicit_unrestricted", "L06"
    return None, "review", "L05"


def size_value(raw, ruleset="1.0"):
    if missing(raw):
        return None, missing(raw), "S01"
    if type(raw) is int and raw >= 0:
        return raw, "zero_review" if raw == 0 else "reported", "S02" if raw == 0 else "S03"
    return None, "review", "S04"


def classify(raw, ruleset="1.0"):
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
    path = url.path
    path_l = path.lower()
    query_l = url.query.lower()
    host_l = host.lower()
    if ruleset == "1.0":
        if re.search(r"/(?:login|signin|sign-in|authenticate)(?:/|$)", url.path, re.I):
            return "需认证", value, "U03"
        ext = url.path.rsplit("/", 1)[-1].rpartition(".")[2].lower()
        if ext in DIRECT_EXT_V10:
            return "可直接下载", value, "U04"
        if re.search(r"/(?:dataset[s]?|catalog|landing|search|record[s]?|portal)(?:/|$)", url.path, re.I):
            return "需交互", value, "U05"
        return None, value, "U06"

    # 1.1：U03 登录与认证路径，允许 .aspx / .do 后缀与 authentication 段
    if re.search(r"/(?:login|logon|signin|sign-in|authenticate|authentication)(?:[/.]|$)", path_l):
        return "需认证", value, "U03"
    last_ext = path_l.rsplit("/", 1)[-1].rpartition(".")[2]
    # U09：对象解析与下载端点
    if host_l == "cn.dataone.org" and "/resolve/" in path_l:
        return "可直接下载", value, "U09"
    if (host_l.endswith("sciencebase.usgs.gov")
            and re.search(r"/manager/item/[^/]+/file/[^/]+", path_l)):
        return "可直接下载", value, "U09"
    if "/datastore/dump/" in path_l:
        return "可直接下载", value, "U09"
    if re.search(r"/(?:download\.ashx|odp/download)$", path_l):
        return "可直接下载", value, "U09"
    if "/catalog/file/get/" in path_l:
        return "可直接下载", value, "U09"
    if re.search(r"/api/records/[^/]+/files/.+/content$", path_l) or path_l.endswith("/files-archive"):
        return "可直接下载", value, "U09"
    if "data.gouv.fr" in host_l and "/api/1/datasets/r/" in path_l:
        return "可直接下载", value, "U09"
    if re.search(r"/geoportal/(?:thumbnail|csw)$", path_l) and (path_l.endswith("/thumbnail") or "getxml" in query_l):
        return "可直接下载", value, "U09"
    if last_ext in DIRECT_EXT_V11:
        return "可直接下载", value, "U04"
    if re.search(r"/(?:dataset[s]?|catalog|landing|search|record[s]?|portal)(?:/|$)", url.path, re.I):
        return "需交互", value, "U05"
    # U10：OGC 服务、DOI 落地页、文献页与门户页面
    if (re.search(r"/(?:wms|wfs|wcs|wmts|ows)(?:$|[/.?])", path_l)
            or re.search(r"(?:^|&)(?:service=(?:wms|wfs|wcs|wmts)|request=(?:getcapabilities|getmap|getfeature|getlegendgraphic))", query_l)
            or host_l in {"doi.org", "dx.doi.org"}
            or re.search(r"/(?:geoserver|mapserver|mapbender|arcgis|rest/services|services/|geoportal/)", path_l)
            or last_ext in {"html", "htm", "php", "aspx", "jsp"}
            or re.search(r"/(?:node|wiki|pubs|publication|preprints?|themes|view|abstract|article|chapter|resource)(?:[./]|$)", path_l)
            or path_l in {"", "/"}
            or path_l.endswith(("/download", "/map", "/search", "/catalog", "/portal"))):
        return "需交互", value, "U10"
    return None, value, "U06"


def write_jsonl(output, name, rows):
    with (output / name).open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")


def audit(db, output, ruleset=DEFAULT_RULESET):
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
            name, state, rule = license_value(row["license"], ruleset)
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
                    grade, url, url_rule = classify(item.get("url"), ruleset)
                raw_format = item.get("format")
                raw_size = item.get("size_bytes")
                fmt, fmt_state, parameters, fmt_rule = format_value(raw_format, ruleset)
                size, size_state, size_rule = size_value(raw_size, ruleset)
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
        "ruleset": ruleset, "sha256": hashlib.sha256(db.read_bytes()).hexdigest(),
        "counts": counts, "format_states": formats, "license_states": licenses,
        "static_grades": grades, "baseline_grades": baseline,
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--ruleset", choices=("1.0", "1.1"), default=DEFAULT_RULESET)
    args = parser.parse_args()
    summary = audit(args.db, args.out, args.ruleset)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
