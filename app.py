"""Website Health Auditor. Deploy behind network egress controls blocking internal and metadata IPs."""
import csv
import io
import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urldefrag, urlparse
from uuid import uuid4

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
LOG_COLUMNS = ["Timestamp", "Level", "Event", "Details", "Traceback"]


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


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
            return False, "Enter a valid public domain name."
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
        raise RuntimeError("Fontconfig verification failed: " + result.stderr)


@st.cache_resource(show_spinner="Preparing browser...")
def install_browser():
    result = subprocess.run([sys.executable, "-m", "playwright", "install", "--only-shell", "chromium"], capture_output=True, text=True, timeout=240)
    if result.returncode:
        raise RuntimeError("Chromium installation failed: " + result.stderr)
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


def safe_cell(value):
    value = "" if value is None else str(value)
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)
    if value.lstrip().startswith(("=", "+", "-", "@")):
        value = "'" + value
    return value


def split_long_fields(df, limit=30000):
    """Keep full text across multiple Excel columns instead of truncating a cell."""
    columns = {}
    for name in df.columns:
        values = [safe_cell(v) for v in df[name]]
        max_parts = max([1] + [(len(v) + limit - 1) // limit for v in values])
        for index in range(max_parts):
            label = name if max_parts == 1 else f"{name} Part {index + 1}"
            columns[label] = [v[index * limit:(index + 1) * limit] for v in values]
    return pd.DataFrame(columns, index=df.index)


def excel_report(summary, results, errors, logs):
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    out = io.BytesIO()
    sheets = [
        ("Summary", summary),
        ("All 15 Checks", results),
        ("Errors", errors),
        ("Execution Log", logs),
    ]
    with pd.ExcelWriter(out, engine="openpyxl") as writer:
        for title, frame in sheets:
            clean = split_long_fields(frame)
            clean.to_excel(writer, sheet_name=title, index=False)
            ws = writer.sheets[title]
            ws.freeze_panes = "A2"
            ws.auto_filter.ref = ws.dimensions
            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="17365D")
            for col_idx, name in enumerate(clean.columns, 1):
                ws.column_dimensions[get_column_letter(col_idx)].width = min(65, max(16, len(name) + 3))
            for row in ws.iter_rows(min_row=2):
                for cell in row:
                    cell.alignment = Alignment(vertical="top", wrap_text=True)
                    if cell.value == "Pass":
                        cell.fill = PatternFill("solid", fgColor="D8F3DC")
                    elif cell.value in ("Fail", "ERROR"):
                        cell.fill = PatternFill("solid", fgColor="FADBD8")
                    elif cell.value == "Not assessed":
                        cell.fill = PatternFill("solid", fgColor="E5E7EB")
    return out.getvalue()


def txt_report(summary, results, errors, logs):
    out = io.StringIO(newline="")
    out.write("WEBSITE HEALTH AUDIT - COMPLETE CAPTURED REPORT\n")
    for heading, frame in [("SUMMARY", summary), ("ALL 15 CHECKS", results), ("ERRORS AND TRACEBACKS", errors), ("FULL EXECUTION LOG", logs)]:
        out.write("\n" + "=" * 75 + "\n" + heading + "\n" + "=" * 75 + "\n")
        writer = csv.writer(out, delimiter="\t", lineterminator="\n")
        writer.writerow(frame.columns)
        for row in frame.itertuples(index=False, name=None):
            writer.writerow(["" if v is None else str(v) for v in row])
    out.write("\nScreenshot references are server-side paths, not embedded image files.\n")
    return out.getvalue()


def audit(url):
    rows, log_rows, error_rows, completed = [], [], [], set()
    page = context = browser = None
    js, http_errors = [], []
    stamp = timestamp()
    host = urlparse(url).hostname

    def event(level, name, details="", tb=""):
        log_rows.append({"Timestamp": timestamp(), "Level": level, "Event": name, "Details": str(details), "Traceback": tb})

    def issue(kind, details, tb=""):
        error_rows.append({"Timestamp": timestamp(), "Error Type": kind, "Detail": str(details), "Traceback": tb})
        event("ERROR", kind, details, tb)

    def record(cat, name, expected, actual, passed=None, details=""):
        if (cat, name) in completed:
            return
        completed.add((cat, name))
        status = "Not assessed" if passed is None else ("Pass" if passed else "Fail")
        rows.append({"Timestamp": timestamp(), "Target URL": url, "Category": cat, "Check": name, "Expected": expected,
                     "Actual": str(actual), "Status": status, "Details": str(details),
                     "Screenshot": screenshot(page) if passed is False else "N/A"})
        event("INFO" if status == "Pass" else "WARNING", "Check: " + name, f"Category={cat}; Expected={expected}; Actual={actual}; Status={status}; Details={details}")

    def checked(cat, name, expected, fn):
        try:
            passed, actual, details = fn()
            record(cat, name, expected, actual, passed, details)
        except Exception as exc:
            issue("Check exception", name + ": " + str(exc), traceback.format_exc())
            record(cat, name, expected, "Unavailable", None, str(exc))

    event("INFO", "Audit started", url)
    try:
        event("INFO", "Checking Fontconfig")
        fonts_ready()
        event("INFO", "Preparing Chromium")
        install_browser()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            context = browser.new_context(viewport={"width": 1280, "height": 720}, service_workers="block", accept_downloads=False)
            page = context.new_page()
            page.set_default_timeout(7000)

            def on_js_error(error):
                text = str(error)
                js.append(text)
                issue("Page JavaScript exception", text)

            def on_console(message):
                if message.type == "error":
                    js.append(message.text)
                    issue("Browser console error", message.text)

            def on_response(response):
                if response.status >= 400:
                    text = f"HTTP {response.status}: {response.url}"
                    http_errors.append(text)
                    issue("HTTP response error", text)

            def on_request_failed(request):
                # Browser-level failure details, including blocked requests.
                failure = request.failure
                issue("Failed browser request", f"{request.method} {request.url}; failure={failure}")

            page.on("pageerror", on_js_error)
            page.on("console", on_console)
            page.on("response", on_response)
            page.on("requestfailed", on_request_failed)

            def guard(route):
                req = route.request
                rp = urlparse(req.url)
                if rp.scheme == "https" and rp.hostname == host and rp.port in (None, 443) and req.method == "GET":
                    route.continue_()
                else:
                    route.abort()
            context.route("**/*", guard)
            event("INFO", "Navigation started", url)
            started = time.monotonic()
            response = page.goto(url, wait_until="domcontentloaded", timeout=25000)
            elapsed = round(time.monotonic() - started, 2)
            event("INFO", "DOM ready", f"{elapsed} seconds; URL={page.url}")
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
            for src in broken:
                issue("Broken image", src)
            page.set_viewport_size({"width": 375, "height": 812})
            overflow = page.evaluate("() => document.documentElement.scrollWidth > innerWidth")
            record("Layout & UI", "Mobile Responsive", "No overflow", overflow, not overflow, "Horizontal overflow check")
            page.set_viewport_size({"width": 1280, "height": 720})
            links = page.evaluate("""() => [...document.querySelectorAll('a[href]')].map(a=>a.href).filter(x=>/^https?:/.test(x)).slice(0,10)""")
            record("Navigation", "Sampled Links Healthy", "0 broken", len(links), None, "Links counted but not tested in public mode")
            record("Stability", "Zero JS Console Errors", "0 errors", len(js), not js)
            record("Stability", "Zero Failed Network Requests", "0 failures", len(http_errors), not http_errors, "HTTP 4xx/5xx responses observed; see error log for request failures")
            title = page.title().strip()
            record("Security & SEO", "Page Title Present", "Present", title or "Empty", bool(title))
            viewport = page.locator("meta[name='viewport']").count() > 0
            record("Security & SEO", "Viewport Meta Tag", "Present", viewport, viewport)
            body = page.locator("body").inner_text().strip()
            record("Availability", "Page Content Present", "Non-empty", len(body), bool(body))
    except Exception as exc:
        logger.exception("Audit interrupted")
        issue("Audit interrupted", str(exc), traceback.format_exc())
    finally:
        page = None
        if context:
            try:
                context.close()
            except Exception as exc:
                issue("Browser context cleanup", str(exc), traceback.format_exc())
        if browser:
            try:
                browser.close()
            except Exception as exc:
                issue("Browser cleanup", str(exc), traceback.format_exc())

    for cat, name, expected in CHECKS:
        if (cat, name) not in completed:
            record(cat, name, expected, "Not executed", None, "Audit interrupted before this check")
    positions = {(cat, name): i for i, (cat, name, _) in enumerate(CHECKS)}
    rows.sort(key=lambda row: positions[(row["Category"], row["Check"])])
    results = pd.DataFrame(rows, columns=RESULT_COLUMNS)
    passed = int((results.Status == "Pass").sum())
    failed = int((results.Status == "Fail").sum())
    unknown = int((results.Status == "Not assessed").sum())
    assessed = passed + failed
    score = f"{round(passed / assessed * 100)}%" if assessed else "N/A"
    summary = pd.DataFrame({"Parameter": ["Target", "Timestamp (UTC)", "Health Score", "Passed", "Failed", "Not assessed", "Assessed Checks", "Total Checks", "Captured Log Events", "Recorded Errors", "Scoring Method"],
                            "Value": [url, stamp, score, passed, failed, unknown, assessed, len(results), len(log_rows) + 1, len(error_rows), "Passed / (Passed + Failed); unassessed excluded"]})
    event("INFO", "Audit finished", f"Passed={passed}; Failed={failed}; Not assessed={unknown}; Score={score}")
    errors = pd.DataFrame(error_rows, columns=["Timestamp", "Error Type", "Detail", "Traceback"])
    logs = pd.DataFrame(log_rows, columns=LOG_COLUMNS)
    return summary, results, errors, logs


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
        summary, results, errors, logs = audit(url)
    vals = dict(zip(summary.Parameter, summary.Value))
    if int(vals["Not assessed"]) > 0:
        st.warning(f"Partial audit: {vals['Not assessed']} checks not assessed. Health Score uses assessed checks only.")
    for col, key in zip(st.columns(4), ("Health Score", "Passed", "Failed", "Not assessed")):
        col.metric(key, vals[key])
    st.subheader("All 15 Audit Checks")
    st.dataframe(results, width="stretch", hide_index=True)
    fig = px.pie(results, names="Status", color="Status", hole=.35, title="Audit Results", color_discrete_map={"Pass": "#2ECC71", "Fail": "#E74C3C", "Not assessed": "#95A5A6"})
    fig.update_traces(textinfo="percent+label")
    st.plotly_chart(fig, width="stretch")
    st.subheader("Errors and Tracebacks")
    st.dataframe(errors, width="stretch", hide_index=True)
    st.subheader("Captured Execution Log")
    st.dataframe(logs, width="stretch", hide_index=True)
    for path in results.Screenshot:
        if path != "N/A" and os.path.isfile(path):
            st.image(path, caption="Failure screenshot")
    st.subheader("Download Complete Reports")
    st.download_button("Download Excel", excel_report(summary, results, errors, logs), "website_audit.xlsx", mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    st.download_button("Download TXT", txt_report(summary, results, errors, logs), "website_audit.txt", mime="text/plain")
