import io
import os
import sys
import re
import time
import hmac
import socket
import logging
import ipaddress
import subprocess
import shutil
from pathlib import Path
from uuid import uuid4
from datetime import datetime
from urllib.parse import urlparse

# Fontconfig must be configured before Chromium is launched.
os.environ.setdefault("FONTCONFIG_PATH", "/etc/fonts")
os.environ.setdefault("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")

import pandas as pd
import plotly.express as px
import streamlit as st
from playwright.sync_api import sync_playwright

st.set_page_config(page_title="Web Application Health Auditor", page_icon="🔍", layout="wide")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("WebsiteAudit")
SCREENSHOT_DIR = Path("screenshots")
SCREENSHOT_DIR.mkdir(exist_ok=True)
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

@st.cache_resource(show_spinner="Installing Chromium headless shell...")
def install_chromium():
    try:
        result = subprocess.run(
            [sys.executable, "-m", "playwright", "install", "--only-shell", "chromium"],
            capture_output=True, text=True, timeout=240,
        )
        return result.returncode == 0, (result.stderr[-3000:] if result.returncode else "Chromium ready")
    except Exception as exc:
        return False, str(exc)

def get_secret(key, default=None):
    try:
        return st.secrets.get(key, default)
    except Exception:
        return os.environ.get(key, default)

def check_access():
    expected = get_secret("AUDITOR_MASTER_PASSWORD")
    if not expected:
        st.error("Configure AUDITOR_MASTER_PASSWORD in Streamlit Secrets.")
        st.stop()
    if st.session_state.get("authenticated"):
        with st.sidebar:
            st.success("Authenticated")
            if st.button("Log out"):
                st.session_state["authenticated"] = False
                st.rerun()
        return
    attempts = st.session_state.get("failed_attempts", 0)
    if attempts >= 5:
        st.error("Too many failed attempts in this session.")
        st.stop()
    st.title("🔒 Restricted Website Auditor")
    with st.form("access"):
        entered = st.text_input("Master password", type="password")
        if st.form_submit_button("Unlock"):
            if hmac.compare_digest(entered, str(expected)):
                st.session_state["authenticated"] = True
                st.session_state["failed_attempts"] = 0
                st.rerun()
            st.session_state["failed_attempts"] = attempts + 1
            st.error("Invalid password")
    st.stop()

def origin(url):
    p = urlparse(url)
    return (p.scheme.lower(), (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80))

def validate_url(url):
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False, "Enter an HTTP/HTTPS URL with a hostname."
        if p.username or p.password or p.port not in (None, 80, 443):
            return False, "Embedded credentials and nonstandard ports are blocked."
        allowed = get_secret("AUDITOR_ALLOWED_HOSTS", [])
        if isinstance(allowed, str):
            allowed = [s.strip() for s in allowed.split(",")]
        if p.hostname.lower() not in {str(s).lower().strip() for s in allowed}:
            return False, "Host is not in AUDITOR_ALLOWED_HOSTS."
        addresses = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80), type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
            return False, "Non-public or unresolved destination blocked."
        return True, "OK"
    except Exception as exc:
        return False, f"URL validation failed: {exc}"

def screenshot(page):
    try:
        if page is None or page.is_closed():
            return "N/A"
        path = SCREENSHOT_DIR / f"failure_{uuid4().hex[:12]}.png"
        page.screenshot(path=str(path), full_page=False, timeout=4000, animations="disabled")
        return str(path)
    except Exception as exc:
        logger.warning("Screenshot skipped: %s", exc)
        return "N/A"

def create_browser(playwright):
    browser = playwright.chromium.launch(
        headless=True, timeout=60000,
        args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
    )
    logger.info("Chromium launched")
    return browser

def create_page(browser, target):
    context = browser.new_context(
        viewport={"width": 1280, "height": 720}, device_scale_factor=1,
        service_workers="block", reduced_motion="reduce",
    )
    page = context.new_page()
    page.set_default_timeout(8000)
    page.set_default_navigation_timeout(30000)
    page.on("crash", lambda _: logger.error("Chromium renderer crashed"))
    # Restrict requests to the authorized origin. Network-level egress controls
    # are still required for public deployment and DNS rebinding protection.
    allowed = origin(target)
    def route_request(route):
        try:
            requested = route.request.url
            p = urlparse(requested)
            if p.scheme in ("data", "blob"):
                route.continue_()
            elif p.scheme in ("http", "https") and origin(requested) == allowed:
                route.continue_()
            else:
                route.abort()
        except Exception:
            try:
                route.abort()
            except Exception:
                pass
    context.route("**/*", route_request)
    return context, page

def diagnostic(url):
    try:
        with sync_playwright() as p:
            browser = create_browser(p)
            try:
                context, page = create_page(browser, url)
                try:
                    response = page.goto(url, wait_until="commit", timeout=30000)
                    ready = page.evaluate("() => document.readyState")
                    return {"Success": True, "HTTP status": response.status if response else 0, "Ready state": ready}
                finally:
                    context.close()
            finally:
                browser.close()
    except Exception as exc:
        logger.exception("Diagnostic failed")
        return {"Success": False, "Error": str(exc)[-2500:]}

def clean_excel_value(value):
    if not isinstance(value, str):
        return value
    value = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", value)
    # Prevent Excel formula injection from untrusted website content.
    if value.lstrip().startswith(("=", "+", "-", "@")):
        value = "'" + value
    return value[:32767]

def excel_safe(df):
    cleaned = df.copy()
    for column in cleaned.columns:
        cleaned[column] = cleaned[column].map(clean_excel_value)
    return cleaned

def run_audit(url, username="", password="", progress=None):
    planned = list(CHECKS)
    has_login = bool(username and password)
    if has_login:
        planned.insert(2, ("Availability", "Authentication Flow", "Login verified"))
    results, errors, logs, done = [], [], [], set()
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    js_errors, network_errors = [], []
    load_time, ttfb, weight = None, None, None
    page = context = browser = None

    def add_error(kind, detail):
        errors.append({"Error Type": kind, "Detail": str(detail)})

    def record(cat, check, expected, actual, passed, detail, capture=True):
        key = (cat, check)
        if key in done:
            return
        done.add(key)
        status = "Pass" if passed else "Fail"
        path = screenshot(page) if (not passed and capture) else "N/A"
        results.append({"Timestamp": stamp, "Target URL": url, "Category": cat, "Check": check,
                        "Expected Threshold": expected, "Actual Value": str(actual), "Status": status,
                        "Details": str(detail), "Screenshot Path": path})
        logs.append(f"[{datetime.now().strftime('%H:%M:%S')}] {status}: {check}: {detail}")
        if progress:
            progress(f"{'✅' if passed else '❌'} {len(done)}/{len(planned)} {check}: {status}")

    def check(cat, name, expected, fn):
        try:
            passed, actual, detail = fn()
            record(cat, name, expected, actual, bool(passed), detail)
        except Exception as exc:
            add_error("Check Error", f"{name}: {exc}")
            record(cat, name, expected, "Execution error", False, str(exc))

    try:
        with sync_playwright() as p:
            browser = create_browser(p)
            context, page = create_page(browser, url)
            page.on("pageerror", lambda err: js_errors.append(str(err)))
            page.on("console", lambda msg: js_errors.append(msg.text) if msg.type == "error" else None)
            page.on("response", lambda res: network_errors.append(f"HTTP {res.status}: {res.url}") if res.status >= 400 else None)
            start = time.monotonic()
            response = page.goto(url, wait_until="commit", timeout=30000)
            # No unsupported timeout parameter on evaluate.
            state = page.evaluate("() => document.readyState")
            logger.info("Navigation committed; document state=%s", state)
            # DOM checks should not run on an incomplete document.
            try:
                page.wait_for_load_state("domcontentloaded", timeout=8000)
            except Exception as exc:
                logger.warning("DOM readiness unavailable: %s", exc)
                if page.is_closed():
                    raise
            load_time = round(time.monotonic() - start, 2)
            http = response.status if response else 0
            record("Availability", "HTTP Status Healthy", "200-399", http, 200 <= http < 400, f"HTTP {http}")
            record("Security & SEO", "HTTPS Protocol Active", "HTTPS", page.url,
                   page.url.startswith("https://"), "Final navigation URL")

            if has_login:
                def login():
                    user = page.locator("input[type='email'],input[name*='user'],input[name*='login'],input[type='text']").first
                    pw = page.locator("input[type='password']").first
                    if not user.count() or not pw.count():
                        return False, "Not found", "Login inputs missing"
                    before = page.url
                    user.fill(username)
                    pw.fill(password)
                    pw.press("Enter")
                    page.wait_for_timeout(1000)
                    possible = page.url != before or page.locator("input[type='password']").count() == 0
                    return possible, page.url, "Heuristic only; verify authenticated session in the target app"
                check("Availability", "Authentication Flow", "Login verified", login)

            try:
                metrics = page.evaluate("""() => {
                    const n = performance.getEntriesByType('navigation')[0];
                    const r = performance.getEntriesByType('resource');
                    return {ttfb:n ? Math.round(n.responseStart-n.requestStart):0,
                            bytes:(n ? n.transferSize:0)+r.reduce((a,x)=>a+(x.transferSize||0),0)};
                }""")
                ttfb = max(0, metrics["ttfb"])
                weight = round(metrics["bytes"] / (1024 * 1024), 2)
            except Exception as exc:
                add_error("Performance", str(exc))
            check("Performance", "Total Load Time", "< 3 seconds", lambda: (load_time < 3, f"{load_time}s", "Navigation and DOM-ready time"))
            check("Performance", "Server TTFB", "< 800 ms", lambda: (ttfb is not None and 0 < ttfb < 800, ttfb if ttfb is not None else "N/A", "Navigation Timing API"))
            check("Performance", "Page Weight", "< 5 MB", lambda: (weight is not None and weight < 5, weight if weight is not None else "N/A", "Approximate transfer size"))

            def visible(selector):
                el = page.locator(selector).first
                v = bool(el.count()) and el.is_visible()
                return v, v, "Visibility checked"
            check("Layout & UI", "Header / Nav Visible", "Visible", lambda: visible("header,nav,[role='banner']"))
            check("Layout & UI", "Footer Visible", "Visible", lambda: visible("footer,[role='contentinfo']"))
            def images():
                broken = page.evaluate("""() => Array.from(document.images).filter(i=>!i.complete||i.naturalWidth===0).map(i=>i.currentSrc||i.src)""")
                for item in broken:
                    add_error("Broken Image", item)
                return len(broken) == 0, len(broken), f"{len(broken)} broken images"
            check("Layout & UI", "All Images Loaded", "0 broken", images)
            def mobile():
                original = page.viewport_size
                try:
                    page.set_viewport_size({"width": 375, "height": 812})
                    overflow = page.evaluate("() => document.documentElement.scrollWidth > innerWidth")
                    return not overflow, overflow, "Horizontal overflow at 375px"
                finally:
                    page.set_viewport_size(original or {"width": 1280, "height": 720})
            check("Layout & UI", "Mobile Responsive", "No overflow", mobile)
            def links():
                urls = page.evaluate("""() => Array.from(document.querySelectorAll('a[href]')).map(a=>a.href).filter(u=>u.startsWith('http')).slice(0,10)""")
                failed, checked = [], 0
                for link in dict.fromkeys(urls):
                    if origin(link) != origin(url):
                        continue
                    ok, _ = validate_url(link)
                    if not ok:
                        continue
                    checked += 1
                    try:
                        resp = context.request.get(link, timeout=5000, max_redirects=0)
                        if resp.status >= 400:
                            failed.append(f"HTTP {resp.status}: {link}")
                    except Exception as exc:
                        failed.append(f"{link}: {exc}")
                for item in failed:
                    add_error("Broken Link", item)
                return len(failed) == 0, f"{len(failed)}/{checked}", "Sampled same-origin links"
            check("Navigation", "Sampled Links Healthy", "0 broken", links)
            for item in js_errors:
                add_error("JS Console Error", item)
            record("Stability", "Zero JS Console Errors", "0 errors", len(js_errors), not js_errors, "Captured JS errors")
            for item in network_errors:
                add_error("Failed Network Request", item)
            record("Stability", "Zero Failed Network Requests", "0 failures", len(network_errors), not network_errors, "HTTP >= 400 responses")
            check("Security & SEO", "Page Title Present", "Present", lambda: (bool(page.title().strip()), page.title().strip() or "Empty", "Title checked"))
            check("Security & SEO", "Viewport Meta Tag", "Present", lambda: (page.locator("meta[name='viewport']").count() > 0, "Checked", "Viewport tag checked"))
            def content():
                text = page.locator("body").inner_text(timeout=8000).strip()
                return bool(text), f"{len(text)} characters", "Visible body text"
            check("Availability", "Page Content Present", "Non-empty", content)
    except Exception as exc:
        logger.exception("Critical audit failure")
        add_error("Critical Crash", str(exc))
        logs.append(f"Critical failure: {exc}")
    finally:
        # Do not attempt screenshots of a dead browser for missing checks.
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
    for cat, name, expected in planned:
        if (cat, name) not in done:
            record(cat, name, expected, "Not executed", False, "Not assessed because Chromium closed unexpectedly", capture=False)

    df = pd.DataFrame(results)
    de = pd.DataFrame(errors, columns=["Error Type", "Detail"])
    if de.empty:
        de = pd.DataFrame([{"Error Type": "None", "Detail": "No granular errors"}])
    passed = int((df["Status"] == "Pass").sum())
    total = len(df)
    interrupted = any(x["Actual Value"] == "Not executed" for x in results)
    score = "N/A (incomplete)" if interrupted else (f"{round(passed / total * 100)}%" if total else "N/A")
    summary = {
        "Audit Timestamp": stamp, "Target URL": url, "Login Tested": "Yes" if has_login else "No",
        "Overall Health Score (%)": score, "Total Checks Run": total,
        "Checks Passed": passed, "Checks Failed": total - passed,
        "Total Load Time (s)": load_time if load_time is not None else "N/A",
        "Server TTFB (ms)": ttfb if ttfb is not None else "N/A",
        "Page Weight (MB)": weight if weight is not None else "N/A",
        "JS Console Errors": len(js_errors), "Failed Network Requests": len(network_errors),
        "Broken Images": sum(x["Error Type"] == "Broken Image" for x in errors),
        "Broken Links": sum(x["Error Type"] == "Broken Link" for x in errors),
    }
    ds = pd.DataFrame({"Parameter": list(summary), "Value": list(summary.values())})
    report = "\n\n".join(["WEB APPLICATION HEALTH AUDIT", ds.to_string(index=False),
                           "DETAILED CHECKS\n" + df.to_string(index=False),
                           "ERRORS\n" + de.to_string(index=False),
                           "LOGS\n" + "\n".join(logs)])
    return ds, df, de, report

check_access()
ready, detail = install_chromium()
if not ready:
    st.error("Chromium installation failed")
    st.code(detail)
    st.stop()

st.title("🔍 Automated Web Application Health Auditor")
st.caption("Availability • Performance • Layout • Navigation • Stability • SEO")
st.info("Audit only sites you own or are authorized to test.")
with st.form("audit_form"):
    a, b, c = st.columns(3)
    url = a.text_input("Target URL", "https://amitdhaulan.github.io/GoogleBusiness/").strip()
    username = b.text_input("Username / Email (optional)")
    password = c.text_input("Password (optional)", type="password")
    submitted = st.form_submit_button("Run Complete Health Audit", type="primary")

with st.expander("Browser diagnostics"):
    st.write({
        "Fontconfig file exists": os.path.isfile("/etc/fonts/fonts.conf"),
        "fc-match available": bool(shutil.which("fc-match")),
        "FONTCONFIG_FILE": os.environ.get("FONTCONFIG_FILE"),
    })
    if shutil.which("fc-match"):
        try:
            fontcheck = subprocess.run(["fc-match", "sans-serif"], capture_output=True, text=True, timeout=5)
            st.code((fontcheck.stdout or fontcheck.stderr)[:1000])
        except Exception as exc:
            st.warning(f"Fontconfig diagnostic: {exc}")
    if st.button("Test Target Navigation"):
        ok, reason = validate_url(url)
        st.json(diagnostic(url)) if ok else st.error(reason)

if submitted:
    if bool(username) != bool(password):
        st.error("Enter both login fields or leave both empty.")
        st.stop()
    ok, reason = validate_url(url)
    if not ok:
        st.error(reason)
        st.stop()
    with st.status("Running audit...", expanded=True) as status:
        ds, df, de, report = run_audit(url, username, password, progress=lambda msg: st.write(msg))
        failed = int((df["Status"] == "Fail").sum())
        status.update(label=f"Audit finished: {len(df)-failed} passed, {failed} failed", state="complete", expanded=False)
    vals = dict(zip(ds["Parameter"], ds["Value"]))
    if "N/A (incomplete)" in str(vals["Overall Health Score (%)"]):
        st.error("Browser terminated before the audit finished. Incomplete checks are not evidence of website failure. See diagnostics and Cloud logs.")
    k = st.columns(4)
    for col, label, value in zip(k, ["Health Score", "Checks", "Passed", "Failed"],
                                 [vals["Overall Health Score (%)"], vals["Total Checks Run"], vals["Checks Passed"], vals["Checks Failed"]]):
        col.metric(label, value)
    left, right = st.columns(2)
    with left:
        st.plotly_chart(px.pie(df, names="Status", title="Pass vs Fail"), width="stretch")
    with right:
        counts = df.groupby(["Category", "Status"]).size().reset_index(name="Count")
        st.plotly_chart(px.bar(counts, x="Category", y="Count", color="Status", barmode="group", title="By Category"), width="stretch")
    st.subheader("Detailed Audit Results")
    st.dataframe(df, width="stretch", hide_index=True)
    st.subheader("Error Details")
    st.dataframe(de, width="stretch", hide_index=True)
    screenshots = df[(df["Status"] == "Fail") & (df["Screenshot Path"] != "N/A")]
    if not screenshots.empty:
        st.subheader("Failure Screenshots")
        cols = st.columns(2)
        for idx, (_, row) in enumerate(screenshots.iterrows()):
            if os.path.exists(row["Screenshot Path"]):
                with cols[idx % 2]:
                    st.image(row["Screenshot Path"], caption=row["Check"])
    st.subheader("Download Reports")
    excel = io.BytesIO()
    try:
        with pd.ExcelWriter(excel, engine="openpyxl") as writer:
            excel_safe(ds).to_excel(writer, sheet_name="Summary", index=False)
            excel_safe(df).to_excel(writer, sheet_name="Audit Results", index=False)
            excel_safe(de).to_excel(writer, sheet_name="Errors", index=False)
        st.download_button("Download Excel Report", excel.getvalue(), file_name="website_audit.xlsx",
                           mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    except Exception as exc:
        st.error(f"Excel export failed: {exc}")
    st.download_button("Download TXT Report", report, file_name="website_audit.txt", mime="text/plain")
