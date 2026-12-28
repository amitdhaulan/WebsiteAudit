"""WebsiteAudit: customer-facing, verified-domain auditing.
Requires streamlit, playwright, pandas, plotly, openpyxl, dnspython.
A network egress firewall blocking internal/metadata IPs is also required for production.
"""
import io
import os
import re
import hmac
import time
import socket
import shutil
import hashlib
import logging
import ipaddress
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

import dns.resolver
import pandas as pd
import plotly.express as px
import streamlit as st
from playwright.sync_api import sync_playwright

st.set_page_config(page_title="WebsiteAudit", page_icon="🔍", layout="wide")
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

def setting(name, default=None):
    try:
        return st.secrets.get(name, default)
    except Exception:
        return os.environ.get(name, default)

def check_public_url(url):
    try:
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return False, "Enter a public HTTPS URL without credentials."
        if parsed.port not in (None, 443) or len(url) > 2048:
            return False, "Only HTTPS on port 443 is supported."
        if parsed.fragment:
            return False, "Remove the URL fragment."
        host = parsed.hostname
        if not re.fullmatch(r"(?=.{1,253}$)[a-zA-Z0-9.-]+", host) or "." not in host:
            return False, "Enter a valid public domain name (not an IP address)."
        if host.endswith(".") or ".." in host or any(not x or x.startswith("-") or x.endswith("-") for x in host.split(".")):
            return False, "Invalid hostname."
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(x[4][0]).is_global for x in addresses):
            return False, "Private, internal or unresolved destinations are blocked."
        return True, "OK"
    except Exception as exc:
        return False, f"URL validation failed: {exc}"

def host_of(url):
    return (urlparse(url).hostname or "").lower()

def domain_token(host):
    secret = setting("AUDITOR_VERIFICATION_SECRET")
    if not secret or len(str(secret)) < 32:
        raise RuntimeError("Configure a private AUDITOR_VERIFICATION_SECRET of at least 32 characters.")
    digest = hmac.new(str(secret).encode(), host.encode(), hashlib.sha256).hexdigest()
    return "websiteaudit-verification=" + digest

def verify_domain(host):
    expected = domain_token(host)
    try:
        records = dns.resolver.resolve("_websiteaudit." + host, "TXT", lifetime=6)
        return any(hmac.compare_digest(b"".join(r.strings).decode("utf-8", "replace").strip(), expected) for r in records)
    except (dns.exception.DNSException, UnicodeError):
        return False

def font_check():
    conf = "/etc/fonts/fonts.conf"
    if not os.path.isfile(conf) or not shutil.which("fc-match"):
        raise RuntimeError("Fontconfig missing. Add fontconfig and fontconfig-config to packages.txt and rebuild.")
    os.environ["FONTCONFIG_FILE"] = conf
    os.environ["FONTCONFIG_PATH"] = "/etc/fonts"
    result = subprocess.run(["fc-match", "sans-serif"], capture_output=True, text=True, timeout=10)
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("Fontconfig validation failed: " + result.stderr[-500:])
    return result.stdout.strip()

@st.cache_resource(show_spinner="Installing Chromium...")
def browser_install():
    result = subprocess.run([sys.executable, "-m", "playwright", "install", "--only-shell", "chromium"], capture_output=True, text=True, timeout=240)
    if result.returncode:
        raise RuntimeError("Chromium installation failed: " + result.stderr[-1500:])
    return True

def shot(page):
    try:
        if page is not None and not page.is_closed():
            path = "screenshots/" + uuid4().hex + ".png"
            page.screenshot(path=path, timeout=2500)
            return path
    except Exception:
        pass
    return "N/A"

def excel_value(value):
    if isinstance(value, str):
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)[:32760]
        if value.lstrip().startswith(("=", "+", "-", "@")):
            value = "'" + value
    return value

def make_excel(summary, results, errors):
    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        for name, frame in (("Summary", summary), ("Audit Results", results), ("Errors", errors)):
            safe = frame.copy()
            for col in safe.columns:
                safe[col] = safe[col].map(excel_value)
            safe.to_excel(writer, sheet_name=name, index=False)
    return output.getvalue()

def run_audit(url):
    rows, errors, completed = [], [], set()
    page = context = browser = None
    js_errors, network_errors = [], []
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    target_host = host_of(url)

    def record(cat, name, expected, actual, passed=None, details=""):
        if (cat, name) in completed:
            return
        completed.add((cat, name))
        status = "Not assessed" if passed is None else ("Pass" if passed else "Fail")
        rows.append({"Timestamp": stamp, "Target URL": url, "Category": cat, "Check": name,
                     "Expected": expected, "Actual": str(actual), "Status": status,
                     "Details": str(details), "Screenshot": shot(page) if passed is False else "N/A"})

    def safe_check(cat, name, expected, fn):
        try:
            passed, actual, detail = fn()
            record(cat, name, expected, actual, passed, detail)
        except Exception as exc:
            errors.append({"Error Type": "Check error", "Detail": name + ": " + str(exc)[:600]})
            record(cat, name, expected, "Unavailable", None, str(exc)[:250])

    try:
        font_check()
        browser_install()
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            context = browser.new_context(viewport={"width": 1280, "height": 720}, service_workers="block", accept_downloads=False)
            page = context.new_page()
            page.set_default_timeout(7000)
            page.on("pageerror", lambda e: js_errors.append(str(e)))
            page.on("console", lambda m: js_errors.append(m.text) if m.type == "error" else None)
            page.on("response", lambda r: network_errors.append(f"{r.status}: {r.url}") if r.status >= 400 else None)
            # Allow only the verified HTTPS hostname; reject external assets and cross-domain navigation.
            # A network firewall is still required to prevent DNS rebinding and redirects to internal IPs.
            def guard(route):
                req = route.request
                p = urlparse(req.url)
                if p.scheme == "https" and p.hostname == target_host and p.port in (None, 443) and req.method == "GET":
                    route.continue_()
                else:
                    route.abort()
            context.route("**/*", guard)
            t0 = time.monotonic()
            response = page.goto(url, wait_until="domcontentloaded", timeout=25000)
            duration = round(time.monotonic() - t0, 2)
            final_url = page.url
            if host_of(final_url) != target_host or urlparse(final_url).scheme != "https":
                raise RuntimeError("Navigation left the verified HTTPS domain.")
            status = response.status if response else 0
            record("Availability", "HTTP Status Healthy", "200-399", status, 200 <= status < 400)
            record("Security & SEO", "HTTPS Protocol Active", "HTTPS", final_url, True)
            record("Performance", "Total Load Time", "< 3 seconds", f"{duration}s", duration < 3, "DOM readiness time")
            timing = page.evaluate("""() => {let n=performance.getEntriesByType('navigation')[0];return n?{ttfb:n.responseStart-n.requestStart,bytes:n.transferSize}:null;}""")
            ttfb = round(timing["ttfb"]) if timing and timing["ttfb"] > 0 else None
            weight = round(timing["bytes"] / 1048576, 2) if timing and timing["bytes"] > 0 else None
            record("Performance", "Server TTFB", "< 800 ms", ttfb if ttfb is not None else "Unavailable", ttfb < 800 if ttfb is not None else None)
            record("Performance", "Page Weight", "< 5 MB", weight if weight is not None else "Unavailable", weight < 5 if weight is not None else None, "Navigation transfer size only")
            safe_check("Layout & UI", "Header / Nav Visible", "Visible", lambda: (page.locator("header,nav,[role=banner]").first.is_visible(), "Checked", "Header or navigation"))
            safe_check("Layout & UI", "Footer Visible", "Visible", lambda: (page.locator("footer,[role=contentinfo]").first.is_visible(), "Checked", "Footer"))
            broken = page.evaluate("""() => [...document.images].filter(i=>!i.complete||i.naturalWidth===0).map(i=>i.src)""")
            record("Layout & UI", "All Images Loaded", "0 broken", len(broken), len(broken) == 0)
            errors.extend({"Error Type": "Broken image", "Detail": x} for x in broken)
            page.set_viewport_size({"width": 375, "height": 812})
            overflow = page.evaluate("() => document.documentElement.scrollWidth > innerWidth")
            record("Layout & UI", "Mobile Responsive", "No overflow", overflow, not overflow, "Horizontal overflow check")
            page.set_viewport_size({"width": 1280, "height": 720})
            # Avoid extra server-side requests; inspect links syntactically only.
            links = page.evaluate("""() => [...document.querySelectorAll('a[href]')].map(a=>a.href).filter(x=>/^https?:/.test(x)).slice(0,10)""")
            record("Navigation", "Sampled Links Healthy", "0 broken", len(links), None, "Link availability not tested in restricted public mode")
            record("Stability", "Zero JS Console Errors", "0 errors", len(js_errors), not js_errors)
            record("Stability", "Zero Failed Network Requests", "0 failures", len(network_errors), not network_errors, "HTTP errors observed; blocked external requests excluded")
            errors.extend({"Error Type": "JavaScript", "Detail": x} for x in js_errors)
            errors.extend({"Error Type": "HTTP response", "Detail": x} for x in network_errors)
            title = page.title().strip()
            record("Security & SEO", "Page Title Present", "Present", title or "Empty", bool(title))
            viewport = page.locator("meta[name=viewport]").count() > 0
            record("Security & SEO", "Viewport Meta Tag", "Present", viewport, viewport)
            body = page.locator("body").inner_text().strip()
            record("Availability", "Page Content Present", "Non-empty", len(body), bool(body))
    except Exception as exc:
        logger.exception("Audit interrupted")
        errors.append({"Error Type": "Audit interrupted", "Detail": str(exc)[:3000]})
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
    results = pd.DataFrame(rows)
    errors_df = pd.DataFrame(errors, columns=["Error Type", "Detail"])
    passed = int((results.Status == "Pass").sum())
    failed = int((results.Status == "Fail").sum())
    unknown = int((results.Status == "Not assessed").sum())
    score = "N/A (partial audit)" if unknown else f"{round(100 * passed / len(results))}%"
    summary = pd.DataFrame({"Parameter": ["Target", "Timestamp", "Health Score", "Passed", "Failed", "Not assessed"],
                            "Value": [url, stamp, score, passed, failed, unknown]})
    report = "\n\n".join([summary.to_string(index=False), results.to_string(index=False), errors_df.to_string(index=False)])
    return summary, results, errors_df, report

st.title("🔍 Website Health Auditor")
st.caption("Customer service | Domain ownership verification required | Authorized testing only")
st.info("You can audit different public HTTPS domains after proving ownership through a DNS TXT record.")

with st.sidebar.expander("Administrator diagnostics"):
    admin_password = st.text_input("Administrator password", type="password", key="admin_password")
    actual_admin = setting("AUDITOR_ADMIN_PASSWORD")
    if actual_admin and hmac.compare_digest(admin_password, str(actual_admin)):
        st.success("Administrator access")
        if st.button("Check browser fonts"):
            try:
                st.code(font_check())
            except Exception as exc:
                st.error(str(exc))
    elif admin_password:
        st.error("Incorrect administrator password")

with st.form("customer_form"):
    target = st.text_input("Website URL", placeholder="https://your-domain.com/").strip()
    authorized = st.checkbox("I own or am authorized to test this website")
    verify = st.form_submit_button("Verify domain / Run audit", type="primary")

if verify:
    if not authorized:
        st.error("Confirm that you are authorized to test this website.")
        st.stop()
    ok, reason = check_public_url(target)
    if not ok:
        st.error(reason)
        st.stop()
    host = host_of(target)
    try:
        token = domain_token(host)
    except Exception as exc:
        st.error(str(exc))
        st.stop()
    if not verify_domain(host):
        st.warning("Domain verification required before auditing.")
        st.write("Add this DNS TXT record to the domain you control:")
        st.code("Host: _websiteaudit." + host + "\nType: TXT\nValue: " + token)
        st.caption("Once the TXT record is visible in public DNS, submit the same URL again.")
        st.stop()
    # A session limit is a usability safeguard, not an effective global abuse-control system.
    now = time.monotonic()
    previous = st.session_state.get("last_audit", 0)
    if now - previous < 60:
        st.error("This session has already run an audit recently. Please try again later.")
        st.stop()
    st.session_state.last_audit = now
    with st.spinner("Auditing verified website..."):
        summary, results, errors, report = run_audit(target)
    values = dict(zip(summary.Parameter, summary.Value))
    if "partial" in str(values["Health Score"]):
        st.warning("Some checks could not be assessed. See the error details.")
    cols = st.columns(4)
    for col, key in zip(cols, ("Health Score", "Passed", "Failed", "Not assessed")):
        col.metric(key, values[key])
    st.subheader("Audit Results")
    st.dataframe(results, width="stretch", hide_index=True)
    chart = px.pie(results, names="Status", color="Status", hole=0.35,
                   color_discrete_map={"Pass": "#2ECC71", "Fail": "#E74C3C", "Not assessed": "#95A5A6"},
                   title="Pass / Fail / Not assessed")
    chart.update_traces(textinfo="percent+label")
    st.plotly_chart(chart, width="stretch")
    st.subheader("Errors")
    st.dataframe(errors, width="stretch", hide_index=True)
    for path in results.Screenshot:
        if path != "N/A" and os.path.isfile(path):
            st.image(path, caption="Failure screenshot")
    st.download_button("Download Excel", make_excel(summary, results, errors), "website_audit.xlsx",
                       mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    st.download_button("Download TXT", report, "website_audit.txt", mime="text/plain")
