#!/usr/bin/env python3
"""Regression tests for the Stolen Key Bill Check. Synthetic data only.
Run: pip install playwright && playwright install chromium && python3 tests.py"""
import base64, datetime as dt, hashlib, json, pathlib, sys
from playwright.sync_api import sync_playwright

PAGE = pathlib.Path(__file__).with_name("index.html").resolve()
def T(m): return (dt.datetime(2026, 10, 21) + dt.timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")
def csv(rows, head="timestamp,count"): return head + "\n" + "\n".join(f"{T(m)},{c}" for m, c in rows)
def js(results, more=False):
    return json.dumps({"object": "page", "has_more": more, "data": [{"start_time": 1792540800, "results": results}]})
def key(k, n): return {"api_key_id": k, "num_model_requests": n}
ONE = csv([(0, 1)])
SURGE = csv([(m, 5 if m < 20 else 300) for m in range(60)])
WIDE = "timestamp,status,path\n" + T(0) + ',200,"/v1/x?a=1,2"'
KEYS = "timestamp,count,api_key_id\n" + T(0) + ",1,key_a\n" + T(0) + ",5,key_b"

# name, provider text, own text, settings, expected fragment of the result or error
CASES = [
    ("long surge is mentioned", SURGE, SURGE, {}, "are not flagged"),
    ("usual count flags the surge", SURGE, SURGE, {"usual": "5"}, "1 flagged window"),
    ("shift between minutes is mentioned", csv([(0, 100), (1, 0)]), csv([(0, 0), (1, 100)]), {}, "differ on their own"),
    ("two keys in JSON stop", js([key("key_a", 100), key("key_b", 100)]), ONE, {}, "2 different API key IDs"),
    ("two keys in CSV stop", KEYS, ONE, {}, "2 different API key IDs"),
    ("key filter on CSV", KEYS, ONE, {"keyId": "key_a"}, "Totals are equal"),
    ("unfetched page stops", js([key(None, 1)], True), ONE, {}, "has_more"),
    ("thousands comma stops", "timestamp,count\n" + T(0) + ",1,200", ONE, {}, "columns"),
    ("wide log counts one per row", ONE, WIDE, {}, "Totals are equal"),
    ("ordinary log columns are fine", ONE, "Timestamp,request_path,total_tokens,account\n" + T(0) + ",/v1,900,a", {}, "Totals are equal"),
    ("unknown count column stops", ONE, "timestamp,calls\n" + T(0) + ",7", {}, "no count column"),
    ("headerless extra column stops", ONE, T(0) + ",200,/v1", {}, "more than two columns"),
    ("majority surge limit is stated", SURGE, SURGE, {}, "will not be flagged"),
    ("page without has_more stops", json.dumps({"data": [{"start_time": 1792540800, "results": [key(None, 1)]}]}), ONE, {}, "has_more field"),
    ("repeated page stops", "[" + js([key(None, 5)], True) + "," + js([key(None, 5)]) + "]", ONE, {}, "appears twice"),
    ("input tokens alone stop", js([{"input_tokens": 100}]), ONE, {"unit": "tokens"}, "no tokens field"),
    ("camelCase count column is read", csv([(0, 25)]), csv([(0, 25)], "timestamp,requestCount"), {}, "Totals are equal"),
    ("unattributed JSON rows stop", js([key("key_a", 5), key(None, 999)]), ONE, {}, "have no key ID"),
    ("unattributed CSV rows stop", "timestamp,count,api_key_id\n" + T(0) + ",1,key_a\n" + T(0) + ",5,", ONE, {}, "have no key ID"),
    ("missing count stops", "timestamp\n" + T(0), ONE, {}, "no count"),
    ("slow drip is named outside the flags", csv([(m, 2 if m < 40 else 1) for m in range(0, 120, 1)]), csv([(m, 1) for m in range(120)]), {}, "other 40 is in windows that are not flagged"),
    ("fraction stops", csv([(0, 1.5)]), ONE, {}, "whole number"),
    ("wrong usage type stops", js([{"images": 4}]), ONE, {"unit": "tokens"}, "no tokens field"),
    ("tolerance is capped", csv([(0, 10000)]), ONE, {"pctTol": "100"}, "9,999"),
    ("key-like string stops", ONE, ONE, {"bLog": "glpat-abcdefghij1234567890"}, "looks like a key"),
]

html = PAGE.read_text()
script = html[html.index("<script>") + 8:html.index("</script>")]
digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
failed = [] if f"'sha256-{digest}'" in html else ["script hash in the security policy is out of date"]
with sync_playwright() as p:
    browser = p.chromium.launch(); page = browser.new_page(); errors = []; network = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: network.append(r.url) if r.url.startswith("http") else None)
    def text(): return page.inner_text("#err") or page.inner_text("#headline")
    for name, prov, own, settings, want in CASES:
        page.goto(PAGE.as_uri()); page.fill("#prov", prov); page.fill("#own", own); page.select_option("#width", "1")
        for k, v in settings.items():
            if k == "unit": page.select_option("#unit", v); page.select_option("#ownUnit", v)
            else: page.fill("#" + k, v)
        page.click("#run"); page.wait_for_timeout(250)
        if want not in text(): failed.append(f"{name}: {text()[:200]}")
    for sample, want, rows in [("spike", "24,002", 2), ("loop", "differ by 0", 1), ("clean", "Totals are equal", 0)]:
        page.goto(PAGE.as_uri()); page.click(f"[data-sample={sample}]"); page.wait_for_timeout(500)
        if want not in text() or page.locator("#wins tr").count() != rows: failed.append(f"sample {sample}: {text()[:200]}")
    page.goto(PAGE.as_uri())
    page.set_input_files("#provFile", files=[{"name": "p.csv", "mimeType": "text/csv", "buffer": b"\xef\xbb\xbf" + ONE.replace("\n", "\r\n").encode()}])
    page.fill("#own", ONE); page.wait_for_timeout(200); page.click("#run"); page.wait_for_timeout(300)
    want = hashlib.sha256(b"\xef\xbb\xbf" + ONE.replace("\n", "\r\n").encode()).hexdigest()
    if want not in page.inner_text("#sheet"): failed.append("original file fingerprint")
    page.goto(PAGE.as_uri())
    big = "timestamp,count\n" + "\n".join(f"{1790000000 + 60 * i},1" for i in range(150000))
    page.evaluate("t => { prov.value = t; own.value = t }", big); page.select_option("#width", "1")
    page.click("#run"); page.wait_for_selector("#sheet:not(:empty)", timeout=90000)
    if "Totals are equal" not in text(): failed.append("150,000 rows: " + text()[:200])
    page.goto(PAGE.as_uri()); page.fill("#prov", KEYS); page.fill("#own", ONE); page.fill("#keyId", "key_a"); page.select_option("#width", "1")
    page.click("#run"); page.wait_for_timeout(300)
    if "key ID ending ey_a" not in page.inner_text("#sheet"): failed.append("sheet does not record the key filter")
    page.goto(PAGE.as_uri()); page.fill("#prov", csv([(0, 100), (1, 0)])); page.fill("#own", csv([(0, 0), (1, 100)])); page.select_option("#width", "1")
    page.click("#run"); page.wait_for_timeout(300)
    if "clock-offset allowance\n" not in page.inner_text("#sheet") or "provider 100 | own 0" not in page.inner_text("#sheet"): failed.append("shifted windows not listed")
    browser.close()
if errors: failed.append(f"page errors: {errors[:2]}")
if network: failed.append(f"network calls: {network[:2]}")
print("FAIL:\n" + "\n".join(failed) if failed else f"PASS: {len(CASES) + 7} checks, no page errors, no network calls")
sys.exit(1 if failed else 0)
