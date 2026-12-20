"""Record a dated HEAD snapshot. No credentials, cookies, redirects or file downloads."""
import csv
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urljoin
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.error import HTTPError
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parent / "评测"
HOSTS = {"cn.dataone.org", "zenodo.org", "nasagddp.blob.core.windows.net",
         "sciencebase.usgs.gov", "prd-tnm.s3.amazonaws.com", "thor-f5.er.usgs.gov",
         "clidata.met.ie", "www.data.gouv.fr", "www.gbif.org"}


class StopRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def observe(row, variant=False, timeout=12):
    url = row["url"]
    parts = urlsplit(url)
    if variant and (parts.scheme not in ("http","https") or parts.netloc not in ('data.bev.gv.at', 'gis.epa.ie', 'link.springer.com', 'rconnect.usgs.gov', 'services.sandre.eaufrance.fr', 'streamstats.usgs.gov', 'wissensdatenbank.kalkalpen.at', 'wms.geo.admin.ch', 'www.mrlc.gov', 'www.ourcoastourfuture.org')):
        raise ValueError("未知候选")
    if not variant and (parts.scheme != "https" or parts.netloc not in HOSTS or parts.query or parts.fragment):
        raise ValueError("仅允许清单内的公开 HTTPS 地址")
    row.update(utc=datetime.now(timezone.utc).isoformat(), status="", content_type="",
               redirect="", result="", detail="")
    try:
        try:
            response = build_opener(StopRedirect).open(Request(url, method="HEAD"), timeout=timeout)
        except HTTPError as error:
            response = error
        with response:
            code = response.code
            target = response.headers.get("Location")
            row.update(status=code, content_type=response.headers.get("Content-Type",""),
                       redirect=urljoin(url,target).split("?")[0].split("#")[0] if target else "")
            row["result"] = ("响应成功" if 200 <= code < 300 else "重定向" if 300 <= code < 400
                             else "认证提示" if code == 401 else "访问受限" if code == 403
                             else "限流" if code == 429 else "不支持HEAD" if code == 405
                             else "网关超时" if code == 504 else "其他HTTP状态")
            row["detail"] = str(response.reason)
    except (OSError, ValueError) as error:
        row["detail"] = str(error)[:150]
        row["result"] = "超时" if "timed out" in str(error).lower() else "连接异常"
    return row


if __name__ == "__main__":
    with (ROOT/"访问清单.csv").open(encoding="utf-8-sig") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 50 or len({r["url"] for r in rows}) != 50:
        raise ValueError("需要 50 条不重复入口")
    dest = ROOT / datetime.now(timezone.utc).strftime("访问快照_%Y%m%d_%H%M%S.csv")
    with dest.open("x", newline="", encoding="utf-8-sig") as stream, ThreadPoolExecutor(3) as pool:
        for i, row in enumerate(pool.map(observe, rows)):
            if not i:
                writer = csv.DictWriter(stream, row.keys())
                writer.writeheader()
            writer.writerow(row)
            stream.flush()
    print(dest)
