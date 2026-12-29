"""Website Health Auditor. Requires network egress protection against SSRF."""
import io
import os
import re
import sys
import time
import socket
import shutil
import logging
import ipaddress
import subprocess
import csv
import traceback
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone
from urllib.parse import urlparse, urldefrag

import pandas as pd
import plotly.express as px
import streamlit as st
from playwright.sync_api import sync_playwright

st.set_page_config(page_title="Website Health Auditor", page_icon="🔍", layout="wide")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("WebsiteAudit")
Path("screenshots").mkdir(exist_ok=True)

CHECKS = [
    ("Availability", "HTTP Status Healthy", "200-399"),
    ("Security & SEO", "HTTPS Protocol Active", "HTTPS"),
    ("Performance", "Total Load Time", "< 3 seconds"),
    ("Performance", "Server TTFB", "< 800 ms"),
    ("Performance", "Page Weight", "< 5 MB"),
    ("Layout & UI", "Header / Nav Visible", "Visible"),
    ("Layout & UI", "Footer Visible", "Visible"),
    ("Layout & UI", "All Images Loaded", "0 broken"),
    ("Layout & UI", "Mobile Responsive", "No overflow"),
    ("Navigation", "Sampled Links Healthy", "0 broken"),
    ("Stability", "Zero JS Console Errors", "0 errors"),
    ("Stability", "Zero Failed Network Requests", "0 failures"),
    ("Security & SEO", "Page Title Present", "Present"),
    ("Security & SEO", "Viewport Meta Tag", "Present"),
    ("Availability", "Page Content Present", "Non-empty"),
]
RESULT_COLUMNS = ["Timestamp", "Target URL", "Category", "Check", "Expected", "Actual", "Status", "Details", "Screenshot"]
ERROR_COLUMNS = ["Error Type", "Detail", "Traceback"]


def normalize_url(raw):
    value = raw.strip()
    if value and "://" not in value:
        value = "https://" + value
    return urldefrag(value).url


def public_url(url):
    try:
        p = urlparse(url)
        if p.scheme != "https" or not p.hostname or p.port not in (None, 443) or p.username or p.password or p.fragment:
            return False, "Use a public HTTPS URL on port 443 without credentials or fragments."
        if len(url) > 2048 or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", p.hostname) or "." not in p.hostname:
            return False, "Enter a valid public domain name, not an IP address."
        labels = p.hostname.split(".")
        if p.hostname.endswith(".") or ".." in p.hostname or any(not x or x.startswith("-") or x.endswith("-") for x in labels):
            return False, "Invalid hostname."
        addrs = socket.getaddrinfo(p.hostname, 443, type=socket.SOCK_STREAM)
        if not addrs or any(not ipaddress.ip_address(a[4][0]).is_global for a in addrs):
            return False, "Private or reserved destinations are blocked."
        return True, "OK"
    except Exception as exc:
        return False, "URL validation failed: " + str(exc)


def fonts_ready():
    if not os.path.isfile("/etc/fonts/fonts.conf") or not shutil.which("fc-match"):
        raise RuntimeError("Fontconfig missing. Keep fontconfig and fontconfig-config in packages.txt.")
    os.environ["FONTCONFIG_FILE"] = "/etc/fonts/fonts.conf"
    os.environ["FONTCONFIG_PATH"] = "/etc/fonts"
    result = subprocess.run(["fc-match", "sans-serif"], capture_output=True, text=True, timeout=10)
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("Fontconfig verification failed: " + result.stderr[-400:])
    return result.stdout.strip()


@st.cache_resource(show_spinner="Preparing browser...")
def install_browser():
    result = subprocess.run([sys.executable, "-m", "playwright", "install", "--only-shell", "chromium"], capture_output=True, text=True, timeout=240)
    if result.returncode:
        raise RuntimeError("Chromium installation failed: " + result.stderr[-1200:])
    return True


def screenshot(page):
    try:
        if page is not None and not page.is_closed():
            path = "screenshots/" + uuid4().hex + ".png"
            page.screenshot(path=path, timeout=2500)
            return path
    except Exception:
        pass
    return "N/A"


def excel_safe(value):
    if value is None:
        return ""
    if isinstance(value, str):
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)
        if len(value) > 32767:
            value = value[:32740] + " [TRUNCATED: Excel cell limit]"
        if value.lstrip().startswith(("=", "+", "-", "@")):
            value = "'" + value
    return value


def excel_report(summary, results, errors):
    """Export every check, its status, details, and all logged errors."""
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    out = io.BytesIO()
    checks = pd.DataFrame(CHECKS, columns=["Category", "Check", "Expected"])
    checks = checks.merge(results[["Category", "Check", "Actual", "Status", "Details", "Screenshot"]], on=["Category", "Check"], how="left", validate="one_to_one")
    checks.insert(0, "Check #", range(1, len(checks) + 1))
    checks = checks.fillna("Not executed")
    # Excel cells are limited to 32,767 characters. Split long tracebacks
    # into numbered columns to retain the complete traceback.
    excel_errors = errors.copy()
    if "Traceback" in excel_errors.columns:
        traces = excel_errors.pop("Traceback").fillna("").astype(str)
        chunk_size = 30000
        max_chunks = max(1, max((len(t) + chunk_size - 1) // chunk_size for t in traces) if len(traces) else 1)
        for i in range(max_chunks):
            excel_errors[f"Traceback Part {i + 1}"] = traces.map(lambda t, i=i: t[i * chunk_size:(i + 1) * chunk_size])
    sheets = [
        ("Summary", summary),
        ("All 15 Checks", checks),
        ("Detailed Audit Results", results),
        ("Errors", excel_errors),
    ]
    with pd.ExcelWriter(out, engine="openpyxl") as writer:
        for name, df in sheets:
            clean = df.copy()
            for col in clean.columns:
                clean[col] = clean[col].map(excel_safe)
            clean.to_excel(writer, sheet_name=name, index=False)
            ws = writer.sheets[name]
            ws.freeze_panes = "A2"
            ws.auto_filter.ref = ws.dimensions
            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="17365D")
            for col_idx, col in enumerate(clean.columns, 1):
                values = [len(str(col))] + [len(str(v).split("\n")[0]) for v in clean[col].head(150)]
                ws.column_dimensions[get_column_letter(col_idx)].width = min(65, max(15, max(values) + 2))
            for row in ws.iter_rows(min_row=2):
                for cell in row:
                    cell.alignment = Alignment(vertical="top", wrap_text=True)
                for cell in row:
                    if cell.value == "Pass":
                        cell.fill = PatternFill("solid", fgColor="D8F3DC")
                    elif cell.value == "Fail":
                        cell.fill = PatternFill("solid", fgColor="FADBD8")
                    elif cell.value == "Not assessed":
                        cell.fill = PatternFill("solid", fgColor="E5E7EB")
    return out.getvalue()


def txt_report(summary, results, errors):
    """CSV-style quoting avoids pandas' display truncation; includes every row and field."""
    output = io.StringIO(newline="")
    def section(title, df):
        output.write("\n" + "=" * 78 + "\n" + title + "\n" + "=" * 78 + "\n")
        writer = csv.writer(output, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
        writer.writerow(df.columns.tolist())
        for row in df.itertuples(index=False, name=None):
            writer.writerow(["" if pd.isna(v) else str(v) for v in row])
    output.write("WEBSITE HEALTH AUDIT REPORT\n")
    section("SUMMARY", summary)
    section("ALL 15 CHECKS - COMPLETE RESULTS", results)
    section("ALL ERRORS", errors)
    output.write("\nNOTE: Screenshot paths refer to files on the audit server, not embedded images.\n")
    return output.getvalue()


def audit(url):
    rows, errors, completed = [], [], set()
    page = context = browser = None
    js, http_errors = [], []
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    host = urlparse(url).hostname

    def record(cat, name, expected, actual, passed=None, details=""):
        if (cat, name) in completed:
            return
        completed.add((cat, name))
        status = "Not assessed" if passed is None else ("Pass" if passed else "Fail")
        rows.append({"Timestamp": stamp, "Target URL": url, "Category": cat, "Check": name,
                     "Expected": expected, "Actual": str(actual), "Status": status,
                     "Details": str(details), "Screenshot": screenshot(page) if passed is False else "N/A"})

    def checked(cat, name, expected, fn):
        try:
            passed, actual, detail = fn()
            record(cat, name, expected, actual, passed, detail)
        except Exception as exc:
            errors.append({"Error Type": "Check error", "Detail": name + ": " + str(exc), "Traceback": traceback.format_exc()})
            record(cat, name, expected, "Unavailable", None, str(exc))

    try:
        fonts_ready()
        install_browser()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            context = browser.new_context(viewport={"width": 1280, "height": 720}, service_workers="block", accept_downloads=False)
            page = context.new_page()
            page.set_default_timeout(7000)
            page.on("pageerror", lambda e: js.append(str(e)))
            page.on("console", lambda m: js.append(m.text) if m.type == "error" else None)
            page.on("response", lambda r: http_errors.append(f"{r.status}: {r.url}") if r.status >= 400 else None)

            def guard(route):
                req = route.request
                rp = urlparse(req.url)
                if rp.scheme == "https" and rp.hostname == host and rp.port in (None, 443) and req.method == "GET":
                    route.continue_()
                else:
                    route.abort()
            context.route("**/*", guard)
            started = time.monotonic()
            response = page.goto(url, wait_until="domcontentloaded", timeout=25000)
            elapsed = round(time.monotonic() - started, 2)
            final = urlparse(page.url)
            if final.scheme != "https" or final.hostname != host:
                raise RuntimeError("Navigation left the authorized HTTPS host.")
            code = response.status if response else 0
            record("Availability", "HTTP Status Healthy", "200-399", code, 200 <= code < 400)
            record("Security & SEO", "HTTPS Protocol Active", "HTTPS", page.url, True)
            record("Performance", "Total Load Time", "< 3 seconds", f"{elapsed}s", elapsed < 3, "DOM readiness, not full load")
            nav = page.evaluate("""() => {let n=performance.getEntriesByType('navigation')[0];return n?{ttfb:n.responseStart-n.requestStart,bytes:n.transferSize}:null} """)
            ttfb = round(nav["ttfb"]) if nav and nav["ttfb"] > 0 else None
            weight = round(nav["bytes"] / 1048576, 2) if nav and nav["bytes"] > 0 else None
            record("Performance", "Server TTFB", "< 800 ms", ttfb if ttfb is not None else "Unavailable", ttfb < 800 if ttfb is not None else None)
            record("Performance", "Page Weight", "< 5 MB", weight if weight is not None else "Unavailable", weight < 5 if weight is not None else None, "Navigation transfer only; MB")
            checked("Layout & UI", "Header / Nav Visible", "Visible", lambda: (page.locator("header,nav,[role=banner]").first.is_visible(), "Checked", "Header/navigation"))
            checked("Layout & UI", "Footer Visible", "Visible", lambda: (page.locator("footer,[role=contentinfo]").first.is_visible(), "Checked", "Footer"))
            broken = page.evaluate("""() => [...document.images].filter(i=>!i.complete||i.naturalWidth===0).map(i=>i.src)""")
            record("Layout & UI", "All Images Loaded", "0 broken", len(broken), not broken)
            errors.extend({"Error Type": "Broken image", "Detail": x, "Traceback": "N/A (observed issue, not a Python exception)"} for x in broken)
            page.set_viewport_size({"width": 375, "height": 812})
            overflow = page.evaluate("() => document.documentElement.scrollWidth > innerWidth")
            record("Layout & UI", "Mobile Responsive", "No overflow", overflow, not overflow, "Horizontal overflow check")
            page.set_viewport_size({"width": 1280, "height": 720})
            links = page.evaluate("""() => [...document.querySelectorAll('a[href]')].map(a=>a.href).filter(x=>/^https?:/.test(x)).slice(0,10)""")
            record("Navigation", "Sampled Links Healthy", "0 broken", len(links), None, "Links counted but not tested in public mode")
            record("Stability", "Zero JS Console Errors", "0 errors", len(js), not js)
            record("Stability", "Zero Failed Network Requests", "0 failures", len(http_errors), not http_errors, "Observed HTTP 4xx/5xx responses; blocked requests excluded")
            errors.extend({"Error Type": "JS console", "Detail": x, "Traceback": "N/A (browser console error, not a Python exception)"} for x in js)
            errors.extend({"Error Type": "HTTP error", "Detail": x, "Traceback": "N/A (HTTP response error, not a Python exception)"} for x in http_errors)
            title = page.title().strip()
            record("Security & SEO", "Page Title Present", "Present", title or "Empty", bool(title))
            viewport = page.locator("meta[name='viewport']").count() > 0
            record("Security & SEO", "Viewport Meta Tag", "Present", viewport, viewport)
            body = page.locator("body").inner_text().strip()
            record("Availability", "Page Content Present", "Non-empty", len(body), bool(body))
    except Exception as exc:
        logger.exception("Audit interrupted")
        errors.append({"Error Type": "Audit interrupted", "Detail": str(exc), "Traceback": traceback.format_exc()})
    finally:
        page = None
        if context:
            try:
                context.close()
            except Exception:
                pass
        if browser:
            try:
                browser.close()
            except Exception:
                pass

    for cat, name, expected in CHECKS:
        if (cat, name) not in completed:
            record(cat, name, expected, "Not executed", None, "Audit interrupted")
    # Ensure the exported results follow the fixed checklist order.
    positions = {(cat, name): i for i, (cat, name, _) in enumerate(CHECKS)}
    rows.sort(key=lambda row: positions[(row["Category"], row["Check"])])
    results = pd.DataFrame(rows, columns=RESULT_COLUMNS)
    errdf = pd.DataFrame(errors, columns=ERROR_COLUMNS)
    passed = int((results.Status == "Pass").sum())
    failed = int((results.Status == "Fail").sum())
    unknown = int((results.Status == "Not assessed").sum())
    assessed = passed + failed
    score = f"{round(passed / assessed * 100)}%" if assessed else "N/A"
    summary = pd.DataFrame({"Parameter": ["Target", "Timestamp (UTC)", "Health Score", "Passed", "Failed", "Not assessed", "Assessed Checks", "Total Checks", "Scoring Method"],
                            "Value": [url, stamp, score, passed, failed, unknown, assessed, len(results), "Passed / (Passed + Failed); unassessed excluded"]})
    report = txt_report(summary, results, errdf)
    return summary, results, errdf, report


st.title("🔍 Website Health Audit")
st.write("Enter a public HTTPS website address to check its availability, performance, layout and basic SEO signals.")
st.warning("Use only websites you own or have permission to test. Network-level SSRF protection is required before public deployment.")

with st.form("audit_form"):
    url = st.text_input("Website URL", placeholder="example.com or https://example.com/#about").strip()
    authorized = st.checkbox("I own or am authorized to audit this website")
    submitted = st.form_submit_button("Run Website Audit", type="primary")

if submitted:
    if not authorized:
        st.error("Please confirm authorization.")
        st.stop()
    normalized = normalize_url(url)
    if normalized != url:
        st.info("Using normalized URL: " + normalized)
    url = normalized
    ok, message = public_url(url)
    if not ok:
        st.error(message)
        st.stop()
    now = time.monotonic()
    if now - st.session_state.get("last_audit", -100000) < 60:
        st.error("This session has reached its audit interval limit.")
        st.stop()
    st.session_state.last_audit = now
    with st.spinner("Running audit..."):
        summary, results, errors, report = audit(url)
    vals = dict(zip(summary.Parameter, summary.Value))
    if int(vals["Not assessed"]) > 0:
        st.warning(f"Partial audit: {vals['Not assessed']} checks not assessed. Health Score uses assessed checks only.")
    cols = st.columns(4)
    for col, key in zip(cols, ("Health Score", "Passed", "Failed", "Not assessed")):
        col.metric(key, vals[key])
    st.subheader("Detailed Audit Results (all 15 checks)")
    st.dataframe(results, width="stretch", hide_index=True)
    fig = px.pie(results, names="Status", color="Status", hole=.35, title="Audit Results", color_discrete_map={"Pass": "#2ECC71", "Fail": "#E74C3C", "Not assessed": "#95A5A6"})
    fig.update_traces(textinfo="percent+label")
    st.plotly_chart(fig, width="stretch")
    st.subheader("Errors")
    st.dataframe(errors, width="stretch", hide_index=True)
    for path in results.Screenshot:
        if path != "N/A" and os.path.isfile(path):
            st.image(path, caption="Failure screenshot")
    st.subheader("Download Complete Audit Reports")
    st.download_button("Download Excel (all checks)", excel_report(summary, results, errors), "website_audit.xlsx", mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    st.download_button("Download TXT (all checks)", report, "website_audit.txt", mime="text/plain")
