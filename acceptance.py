"""Offline checks for the frozen course snapshot. Run with --db PATH to check source rows."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit, parse_qsl
from math import sqrt
from sampling import select, read, SAMPLES, ROOT
from evaluate import read_jsonl, join_predictions, prf, GRADES
from audit import format_value, license_value


def require(condition, message):
    if not condition:
        raise ValueError(message)


def interval(k,n):
    if not n:
        return {"count": k, "n": n, "rate": None, "wilson95": None}
    p = k/n
    z = 1.95996398454
    mid = p + z*z/(2*n)
    margin = z*sqrt(p*(1-p)/n + z*z/(4*n*n))
    return {"count": k, "n": n, "rate": round(p,6),
            "wilson95": [round((mid+t*margin)/(1+z*z/n),6) for t in (-1,1)]}


def query_flag(url):
    names = {k.lower() for k,v in parse_qsl(urlsplit(url).query) if v.strip()}
    if names & {"access_token","authkey"}:
        return "认证参数待复核"
    if "key" in names:
        return "通用键待复核"
    return ""


def tests():
    formats = {"NC":"netcdf","netcdf":"netcdf","application/json":"json",
               "tiff; application=geotiff; profile=cloud-optimized":"geotiff",
               "PDF":"pdf","abcxyz":None,"XLSX":"xlsx","image/tiff":"tiff",
               "text/csv":"csv","csv; charset=UTF-8":"csv"}
    licenses = {"cc-by-4.0":"CC-BY-4.0","cc-zero":"CC0-1.0","CC0-1.0":"CC0-1.0",
                "https://creativecommons.org/licenses/by/4.0/legalcode":"CC-BY-4.0",
                "MIT":"MIT","Apache-2.0":"Apache-2.0","otherRestrictions":"OTHER-RESTRICTIONS",
                "license":None,"MIT OR GPL":None,"CC-BY-9.9":None}
    for values, fn in [(formats,format_value),(licenses,license_value)]:
        for value, expected in values.items():
            require(fn(value,"1.1")[0] == expected, value)
    for q, flag in [("access_token=x","认证参数待复核"),("AUTHKEY=x","认证参数待复核"),
                    ("key=7844","通用键待复核"),("keyword=test",""),("authkey=","")]:
        require(query_flag("https://example.org/?"+q)==flag,q)
    return len(formats)+len(licenses)+5


def associations(rows):
    groups = defaultdict(set)
    for item in rows:
        if item["url_raw"]:
            groups[item["url_raw"]].add(item["dataset_id"])
    return {(url,k) for url,keys in groups.items() if len(keys)>1 for k in keys}


def key(x):
    return x["dataset_id"],int(x["entry_index"])


def integrity(db, entries, datasets, kept):
    selected, empty = select(db)
    actual = read(SAMPLES/"supplement.csv")
    require(len(actual)==len(selected) and all(
        all(str(v)==b[k] for k,v in a.items()) for a,b in zip(selected,actual)), "新增样本不匹配")
    require(read(SAMPLES/"empty.csv")==empty, "无入口样本不匹配")
    with sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True) as conn:
        source = {k:json.loads(v or "[]") for k,v in conn.execute("SELECT id,distributions FROM datasets")}
    require(set(source)==set(datasets), "数据集不匹配")
    expected = {(k,i) for k,items in source.items() for i in range(len(items))}
    require(set(entries)==expected,"条目键不完整")
    duplicates = 0
    for (k,i),r in entries.items():
        item = source[k][i]
        require((item.get("url"),item.get("format"),item.get("size_bytes")) ==
                (r["url_raw"],r["format_raw"],r["size_raw"]),f"回溯失败 {k} {i}")
        ref = r["duplicate_of_index"]
        if ref is not None:
            require(0 <= ref < i and (k,ref) in kept and source[k][ref]==item,"去重指针错误")
            duplicates += 1
    require({k for k,v in source.items() if not v} ==
            {k for k,v in datasets.items() if v["grade"]=="无入口"}, "无入口识别异常")
    return dict(traceable=len(entries), original=len(expected), duplicate_matches=duplicates,
                empty_verified=sum(not v for v in source.values()))


def score(rows, blank, datasets):
    result = {}
    for name,field in [("baseline","baseline"),("v1.0","v10_grade"),("v1.1","v11_grade")]:
        pairs = [(r["gold_grade"],r[field] or "待核验") for r in rows]
        n = len(pairs)
        for r in blank:
            d = datasets["v10" if name!="v1.1" else "v11"][r["dataset_id"]]
            prediction = ("无入口" if d["entry_count"]==0 else "待核验") if name=="baseline" else d["grade"]
            pairs.append((r["gold_grade"], prediction or "待核验"))
        detail,macro = prf(pairs, GRADES + (("无入口",) if blank else ()))
        result[name] = {"entry_agreement":interval(sum(g==p for g,p in pairs[:n]),n),
                        "macro_f1_supported":macro,"classes":detail,
                        "errors":[r["sid"] for r,(g,p) in zip(rows+blank,pairs) if g!=p]}
    return result


def check(db=None, root=ROOT):
    versions, datasets = {}, {}
    for tag in ("v10","v11"):
        folder = root/("审计输出_"+tag)
        versions[tag] = {key(r):r for r in read_jsonl(folder/"entries.jsonl")}
        datasets[tag] = {r["dataset_id"]:r for r in read_jsonl(folder/"datasets.jsonl")}
        require(len(versions[tag])==78860 and len(datasets[tag])==20000,"快照规模异常")
    entries = versions["v11"]
    kept = list(read_jsonl(root/"审计输出_v11/entries_deduplicated.jsonl"))
    retained = {key(r) for r in kept}
    require(len(kept)==len(retained) and retained=={k for k,x in entries.items() if x["duplicate_of_index"] is None}
            and all(entries[key(x)]==x for x in kept),"去重视图有差异")
    before = associations(entries.values())
    after = associations(kept)
    require(before==after,"共享关联发生变化")
    result = dict(association_count=len(before), retained=len(before & after), kept=len(kept),
                  boundary_tests=tests())
    if db:
        result["source"] = integrity(db,entries,datasets["v11"],retained)
    dev,h,s = [join_predictions(SAMPLES/f,versions,"entry")
               for f in ("entry_gold.csv","holdout.csv","supplement.csv")]
    blank = read(SAMPLES/"empty.csv")
    require([len(x) for x in (dev,h,s,blank)]==[150,30,220,50],"样本数量异常")
    for col in ("dataset_id","url"):
        values = {r[col].strip() for r in h+s}
        require(len(values)==250 and not values.intersection(r[col].strip() for r in dev),"样本组交叉")
    result["combined_400_plus_50"] = score(dev+h+s, blank,datasets)
    result["additional_250"] = score(h+s,[],datasets)
    result["source_balanced_220"] = score(s,[],datasets)
    for kind, data in (("format",versions),("license",datasets)):
        rows = join_predictions(SAMPLES/(kind+"_gold.csv"),data,kind)
        for tag in versions:
            mapped = [r for r in rows if r[tag+"_state"]=="mapped"]
            result[kind+"_"+tag+"_precision"] = interval(sum(r[tag+"_name"]==r["gold_"+kind]
                and r.get("gold_state","mapped")=="mapped" for r in mapped),len(mapped))
    result["query_review"] = [dict(dataset_id=k,entry_index=i,signal=flag)
        for (k,i),r in entries.items() if (flag:=query_flag(r["url_raw"]))]
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--db",type=Path)
    parser.add_argument("--out",type=Path)
    args = parser.parse_args()
    result = check(args.db)
    if args.out:
        args.out.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf8")
    for name in ("combined_400_plus_50","additional_250"):
        for method, info in result[name].items():
            print(name,method,info["entry_agreement"],"macro F1",info["macro_f1_supported"])
    print("共享关联",result["retained"],"/",result["association_count"],"参数复核",len(result["query_review"]))
    if args.db:
        print(result["source"])
