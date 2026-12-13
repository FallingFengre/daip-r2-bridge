#!/usr/bin/env python3
"""Scheduled snapshot sync script."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import html
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener, urlopen

BASE_URL = "https://www.daip.jcs.mil/daip/mobile/"
CA_BUNDLE = Path(__file__).resolve().parent / "dod-root-ca-6.pem"
REQUEST_SIZE = 30

DEFAULT_ICAO_CODES = (
    "AGGG AYPM DGAC EGGX FAJO FIMM KZAK LPPO MDCS MKJK MMFO MMFR MTEG "
    "MUFH NFFF NTTT NZZC NZZO RCAA RCSP RJJJ RKRR RPHI SCIZ SCTZ SMPM "
    "SOOO TNCF TTZP VCCF VECF VHHK VOMF VVGL VVHM VVHN VVTS VYYF WAAF "
    "WIIF WMFC WSJC YBBB YMMM ZBPE ZGZU ZHWH ZJSA ZLHW ZPKM ZSHA ZWUQ "
    "ZYSH"
)


def _is_relevant_or_cancel(text: str) -> bool:
    u = (text or "").upper()
    if "NOTAMC" in u:
        return True
    return (
        ("A TEMPORARY" in u and "-" in u)
        or "AEROSPACE" in u
        or "AER0SPACE" in u
        or all(w in u for w in ("CHINA", "AERIAL", "DNG ZONE"))
        or all(w in u for w in ("CHINA", "ROCKET", "LAUNCH"))
    )


def _dates(raw: str, display: str) -> Tuple[Optional[str], Optional[str]]:
    start = re.search(r"\bB\)\s*(\d{10})", raw)
    end = re.search(r"\bC\)\s*(\d{10}|PERM)", raw)
    tokens = (start[1], end[1]) if (start and end) else ()
    if not tokens:
        span = re.search(r"\b(\d{10})\s*-\s*(\d{10}|PERM)\b", raw)
        tokens = span.groups() if span else ()

    def fmt(vals: Tuple[str, ...], f: str):
        try:
            return tuple(v if v == "PERM" else datetime.strptime(v, f).strftime("%m/%d/%Y %H%M") for v in vals)
        except ValueError:
            return None

    if tokens:
        res = fmt(tokens, "%y%m%d%H%M")
        if res:
            return res[0], res[1]
    span = re.search(
        r"(\d{2} [A-Z]{3} \d{2}:\d{2} \d{4})\s+UNTIL\s+(\d{2} [A-Z]{3} \d{2}:\d{2} \d{4}|PERM)",
        display,
    )
    if span:
        res = fmt(span.groups(), "%d %b %H:%M %Y")
        if res:
            return res[0], res[1]
    return None, None


def _opener_with_retries(opener, req: Request, timeout: int, retries: int = 2) -> bytes:
    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.read()
        except HTTPError as exc:
            last_exc = exc
            if exc.code in (502, 503, 504) and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        except URLError as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    assert last_exc is not None
    raise last_exc


def fetch_daip_notices(locations: List[str]) -> List[Dict[str, Any]]:
    payload = dict.fromkeys(
        "poa pod alternates route runwayLength runwayWidth airportType notamId acode artcc "
        "tfrsOnly orgLoc lat1 lat2 lng1 lng2 latdir longdir includeRegulatoryNotices briefing "
        "scheduleDate sendTime active sunday monday tuesday wednesday thursday friday saturday".split(),
        "",
    )
    payload.update(type="LOCATION", radius="10", sort="Criticality")
    notices: List[Dict[str, Any]] = []

    ssl_ctx = ssl.create_default_context(cafile=str(CA_BUNDLE))
    jar = CookieJar()
    opener = build_opener(HTTPSHandler(context=ssl_ctx), HTTPCookieProcessor(jar))

    common_headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Referer": BASE_URL + "index",
        "X-Requested-With": "XMLHttpRequest",
        "Accept": "application/json, text/javascript, */*; q=0.01",
    }

    # Establish DAIP session cookies
    idx_req = Request(BASE_URL + "index", headers={"User-Agent": common_headers["User-Agent"]})
    _opener_with_retries(opener, idx_req, timeout=25, retries=2)

    for i in range(0, len(locations), REQUEST_SIZE):
        batch = locations[i : i + REQUEST_SIZE]
        payload["locs"] = " ".join(batch)
        raw_body = json.dumps(payload).encode("utf-8")
        q_headers = dict(common_headers)
        q_headers["Content-Type"] = "application/json; charset=UTF-8"
        q_req = Request(BASE_URL + "query", data=raw_body, headers=q_headers, method="POST")
        resp_bytes = _opener_with_retries(opener, q_req, timeout=45, retries=2)
        body = json.loads(resp_bytes.decode("utf-8", errors="replace"))
        if not isinstance(body, dict) or body.get("error") or not isinstance(body.get("group"), list):
            raise RuntimeError(f"DAIP returned invalid payload: {str(body)[:240]}")

        for group in body.get("group") or []:
            fir = group.get("name") or "N/A"
            for section in group.get("notams") or []:
                for item in section.get("list") or []:
                    display = html.unescape(item.get("text") or "")
                    raw = html.unescape(item.get("rawtext") or "").strip() or display
                    if not _is_relevant_or_cancel(raw):
                        continue
                    num_m = re.search(r"\b([A-Z]\d{4}/\d{2})\s+NOTAM", raw)
                    number = num_m[1] if num_m else item.get("idshow") or item.get("id") or "N/A"
                    start_d, end_d = _dates(raw, display)
                    notices.append(
                        {
                            "Number": str(number),
                            "fir": str(fir),
                            "Message": raw,
                            "startDate": start_d,
                            "endDate": end_d,
                            "transactionID": str(item.get("key") or item.get("xid") or f"{fir}:{number}"),
                        }
                    )
    return notices


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def upload_to_r2(endpoint: str, bucket: str, access_key: str, secret_key: str, object_key: str, data: bytes) -> None:
    key = object_key.lstrip("/")
    encoded_key = "/".join(quote(seg, safe="-_.~") for seg in key.split("/"))
    canonical_uri = f"/{bucket.strip('/')}/{encoded_key}"
    url = f"{endpoint.rstrip('/')}{canonical_uri}"
    host = urlparse(endpoint).netloc

    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(data).hexdigest()

    headers = {
        "content-type": "application/json; charset=utf-8",
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    signed_keys = sorted(headers.keys())
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = "\n".join(["PUT", canonical_uri, "", canonical_headers, signed_headers, payload_hash])
    credential_scope = f"{date_stamp}/auto/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, "auto")
    k_service = _sign(k_region, "s3")
    sig_key = _sign(k_service, "aws4_request")
    signature = hmac.new(sig_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    req_headers = {k: v for k, v in headers.items() if k != "host"}
    req_headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    req_headers["User-Agent"] = "notam-vault-daip-bridge/2.0"

    req = Request(url, data=data, headers=req_headers, method="PUT")
    with urlopen(req, timeout=30) as resp:
        if resp.status not in (200, 201, 204):
            raise RuntimeError(f"R2 upload failed with HTTP {resp.status}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch DAIP NOTAMs and upload snapshot to Cloudflare R2")
    parser.add_argument("--dry-run", action="store_true", help="Only fetch DAIP and print count without uploading to R2")
    args = parser.parse_args()

    t0 = time.perf_counter()
    raw_codes = os.environ.get("DAIP_ICAO_CODES", DEFAULT_ICAO_CODES)
    locations = sorted(set(raw_codes.upper().replace(",", " ").split()))

    notices = fetch_daip_notices(locations)
    doc = {
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fir_count": len(locations),
        "notice_count": len(notices),
        "notices": notices,
    }
    raw_bytes = json.dumps(doc, ensure_ascii=False).encode("utf-8")

    if args.dry_run:
        print(f"[DRY RUN] Fetched {len(notices)} DAIP notices across {len(locations)} FIRs ({len(raw_bytes)} bytes) in {time.perf_counter() - t0:.2f}s")
        return

    account_id = os.environ["R2_ACCOUNT_ID"].strip()
    bucket = os.environ["R2_BUCKET"].strip()
    access_key = os.environ["R2_ACCESS_KEY_ID"].strip()
    secret_key = os.environ["R2_SECRET_ACCESS_KEY"].strip()
    object_key = os.environ.get("R2_OBJECT_KEY", "daip/latest.json").strip()
    endpoint = os.environ.get("R2_ENDPOINT_URL", f"https://{account_id}.r2.cloudflarestorage.com").strip()

    upload_to_r2(endpoint, bucket, access_key, secret_key, object_key, raw_bytes)
    print(
        f"Uploaded {len(notices)} DAIP notices ({len(raw_bytes)} bytes) to r2://{bucket}/{object_key} "
        f"in {time.perf_counter() - t0:.2f}s"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
