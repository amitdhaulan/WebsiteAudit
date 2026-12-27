import sys
import subprocess
import streamlit as st
import pandas as pd
import plotly.express as px
from playwright.sync_api import sync_playwright
import os
import io
import time
import hmac
import ipaddress
import socket
import subprocess
from urllib.parse import urlparse
from datetime import datetime

st.set_page_config(page_title="Web App Health Auditor", layout="wide")

# Ensure Playwright Chromium is installed on Streamlit Cloud Linux containers
@st.cache_resource
def install_playwright_browser():
    subprocess.run(
        [sys.executable, "-m", "playwright", "install", "chromium"],
        check=True
    )

install_playwright_browser()
os.makedirs("screenshots", exist_ok=True)

# --- 1. CLOUD ACCESS GATE (st.secrets + Brute-Force Protection) ---
def get_secret_password():
    try:
        if "AUDITOR_MASTER_PASSWORD" in st.secrets:
            return st.secrets["AUDITOR_MASTER_PASSWORD"]
    except Exception:
        pass
    return os.environ.get("AUDITOR_MASTER_PASSWORD")

def check_access():
    expected_pw = get_secret_password()
    if not expected_pw:
        st.error("🔒 Service Locked: Add `AUDITOR_MASTER_PASSWORD` to `.streamlit/secrets.toml` (local) or Streamlit App Secrets (cloud).")
        st.stop()

    if st.session_state.get("authenticated"):
        with st.sidebar:
            st.success("Authenticated Session")
            if st.button("Log Out"):
                st.session_state["authenticated"] = False
                st.rerun()
        return True

    attempts = st.session_state.get("failed_attempts", 0)
    if attempts >= 5:
        st.error("🚫 Too many failed login attempts. Access locked for this session.")
        st.stop()

    st.title("🔒 Restricted Web Health Auditor")
    st.caption("Authorized personnel only. Enter your master access password to continue.")
    with st.form("cloud_auth_gate"):
        entered_pw = st.text_input("Master Access Password", type="password")
        if st.form_submit_button("Unlock Service"):
            if hmac.compare_digest(entered_pw, expected_pw):
                st.session_state["authenticated"] = True
                st.session_state["failed_attempts"] = 0
                st.rerun()
            else:
                st.session_state["failed_attempts"] = attempts + 1
                st.error(f"Invalid password ({5 - st.session_state['failed_attempts']} attempts remaining).")
    st.stop()

# --- 2. SSRF & CLOUD METADATA PROTECTION ---
def is_safe_public_url(target_url):
    try:
        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False, "URL must start with http:// or https://"
        ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local or ip.is_multicast:
            return False, "Scanning internal, private, or cloud metadata IP addresses is blocked."
        return True, "OK"
    except Exception as e:
        return False, f"Invalid or unreachable hostname: {e}"

check_access()

# --- 3. AUDIT ENGINE ---
def take_screenshot(page, path):
    try:
        if page is None or page.is_closed():
            return "N/A"

        page.screenshot(
            path=path,
            full_page=False,
            timeout=10000
        )

        return path

    except Exception as e:
        print(f"Screenshot failed: {e}")
        return "N/A"

def run_full_audit(url, username, password, progress_callback=None):
    results = []
    logs = []
    error_records = []
    audit_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    has_login = bool(username and password)
    total_planned = 14 if has_login else 13
    current_step = 0

    def update_progress(msg):
        if progress_callback:
            progress_callback(msg)

    def log(msg):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        logs.append(f"[{ts}] {msg}")

    def record(category, check, threshold, actual_value, passed, details, page=None, fail_prefix="fail"):
        nonlocal current_step
        current_step += 1
        status = "Pass" if passed else "Fail"
        icon = "✅" if passed else "❌"
        img_path = take_screenshot(page, fail_prefix) if (not passed and page) else "N/A"
        log(f"[{status.upper()}] {category} | {check} | Actual: {actual_value} (Expected: {threshold}) | {details}")
        update_progress(f"{icon} **Check {current_step}/{total_planned}:** `{category}` — {check} (**{status}**: {actual_value})")
        results.append({
            "Timestamp": audit_timestamp,
            "Target URL": url,
            "Category": category,
            "Check": check,
            "Expected Threshold": threshold,
            "Actual Value": actual_value,
            "Status": status,
            "Details": details,
            "Screenshot Path": img_path
        })

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        context = browser.new_context(viewport={"width": 1366, "height": 768})
        page = context.new_page()

        console_errors = []
        failed_requests = []

        page.on("pageerror", lambda err: console_errors.append(str(err)))
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("response", lambda res: failed_requests.append(f"HTTP {res.status} -> {res.url}") if res.status >= 400 else None)

        load_time = 0.0
        ttfb_ms = 0
        mb_size = 0.0

        try:
            update_progress(f"🌐 Loading target URL: **{url}**...")
            log(f"Starting full audit on {url}")
            start_time = time.time()
            response = page.goto(url, wait_until="networkidle", timeout=35000)
            load_time = round(time.time() - start_time, 2)

            # 1. AVAILABILITY & SECURITY
            http_status = response.status if response else 0
            record("Availability", "HTTP Status Healthy", "200 - 399", str(http_status), 200 <= http_status < 400, f"Server returned HTTP {http_status}", page, "http_fail")
            record("Security & SEO", "HTTPS Protocol Active", "Starts with https://", page.url.split("://")[0], page.url.startswith("https://"), f"Resolved URL: {page.url}", page, "https_fail")

            # Optional Login Flow
            if has_login:
                update_progress("🔐 Testing login credentials...")
                log("Attempting automated login...")
                before_url = page.url
                user_input = page.locator("input[type='email'], input[type='text'], input[name*='user'], input[name*='login']").first
                pass_input = page.locator("input[type='password']").first
                if user_input.count() > 0 and pass_input.count() > 0:
                    user_input.fill(username)
                    pass_input.fill(password)
                    pass_input.press("Enter")
                    page.wait_for_timeout(3000)
                    page.wait_for_load_state("networkidle")
                    login_ok = (page.url != before_url) or (page.locator("input[type='password']").count() == 0)
                    record("Availability", "Authentication Flow", "Redirect or form hidden", page.url, login_ok, "Login succeeded" if login_ok else "Still on login page after submit", page, "login_fail")
                else:
                    record("Availability", "Authentication Flow", "Login inputs present", "Not found", False, "Could not locate username/password inputs", page, "login_missing")
            else:
                log("Login credentials not provided; skipping authentication check.")

            # 2. PERFORMANCE METRICS
            perf_metrics = page.evaluate("""() => {
                const nav = performance.getEntriesByType('navigation')[0];
                const resources = performance.getEntriesByType('resource');
                const bytes = resources.reduce((acc, r) => acc + (r.transferSize || 0), 0);
                return {
                    ttfb: nav ? Math.round(nav.responseStart - nav.requestStart) : 0,
                    bytes: bytes
                };
            }""")
            ttfb_ms = perf_metrics["ttfb"]
            mb_size = round(perf_metrics["bytes"] / (1024 * 1024), 2)

            record("Performance", "Total Load Time", "< 3.0s", f"{load_time}s", load_time < 3.0, f"Page loaded in {load_time} seconds", page, "slow_load")
            record("Performance", "Server TTFB", "< 800ms", f"{ttfb_ms}ms", ttfb_ms < 800, f"First byte received in {ttfb_ms} ms", page, "slow_ttfb")
            record("Performance", "Page Weight", "< 5.0 MB", f"{mb_size} MB", mb_size < 5.0, f"Total transferred size: {mb_size} MB", page, "heavy_page")

            # 3. LAYOUT & UI INTEGRITY
            header = page.locator("header, nav, [role='banner']").first
            header_ok = header.count() > 0 and header.is_visible()
            record("Layout & UI", "Header / Nav Visible", "Visible = True", str(header_ok), header_ok, "Header/Nav rendered" if header_ok else "Missing or hidden header", page, "header_fail")

            footer = page.locator("footer, [role='contentinfo']").first
            footer_ok = footer.count() > 0 and footer.is_visible()
            record("Layout & UI", "Footer Visible", "Visible = True", str(footer_ok), footer_ok, "Footer rendered" if footer_ok else "Missing or hidden footer", page, "footer_fail")

            broken_imgs = page.evaluate("""() => {
                return Array.from(document.querySelectorAll('img'))
                    .filter(img => !img.complete || img.naturalWidth === 0)
                    .map(img => img.src || 'inline-img');
            }""")
            for img_src in broken_imgs:
                error_records.append({"Error Type": "Broken Image", "Detail": img_src})
            record("Layout & UI", "All Images Loaded", "0 broken images", f"{len(broken_imgs)} broken", len(broken_imgs) == 0, f"{len(broken_imgs)} broken images detected", page, "broken_img")

            # Mobile Responsiveness Check
            page.set_viewport_size({"width": 375, "height": 812})
            page.wait_for_timeout(500)
            has_horizontal_scroll = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
            record("Layout & UI", "Mobile Responsive (No Overflow)", "No horizontal scroll", f"Overflow={has_horizontal_scroll}", not has_horizontal_scroll, "Fits 375px mobile width" if not has_horizontal_scroll else "Horizontal overflow detected on mobile", page, "mobile_overflow")
            page.set_viewport_size({"width": 1366, "height": 768})

            # 4. NAVIGATION & LINKS (Sample first 10 unique links)
            update_progress("🔗 Scanning page links for 404/500 errors...")
            hrefs = page.evaluate("""() => {
                return Array.from(document.querySelectorAll('a[href]'))
                    .map(a => a.href)
                    .filter(h => h.startsWith('http'))
                    .slice(0, 10);
            }""")
            dead_links = []
            for link in set(hrefs):
                safe_link, _ = is_safe_public_url(link)
                if not safe_link:
                    continue
                try:
                    res = context.request.get(link, timeout=5000)
                    if res.status >= 400:
                        msg = f"HTTP {res.status} -> {link}"
                        dead_links.append(msg)
                        error_records.append({"Error Type": "Broken Link", "Detail": msg})
                except Exception as link_err:
                    msg = f"Timeout/Error -> {link} ({str(link_err)})"
                    dead_links.append(msg)
                    error_records.append({"Error Type": "Broken Link", "Detail": msg})
            record("Navigation", "Sampled Links Healthy", "0 dead links", f"{len(dead_links)}/{len(set(hrefs))} failed", len(dead_links) == 0, f"{len(dead_links)} broken links out of {len(set(hrefs))} checked", page, "broken_links")

            # 5. STABILITY (Console & Network Errors)
            for err in console_errors:
                error_records.append({"Error Type": "JS Console Error", "Detail": err})
            record("Stability", "Zero JS Console Errors", "0 errors", f"{len(console_errors)} errors", len(console_errors) == 0, f"{len(console_errors)} JS errors" if console_errors else "Clean console", page, "js_error")

            for req_err in failed_requests:
                error_records.append({"Error Type": "Failed Network Request", "Detail": req_err})
            record("Stability", "Zero Failed API/Asset Requests", "0 failed requests", f"{len(failed_requests)} failed", len(failed_requests) == 0, f"{len(failed_requests)} failed requests" if failed_requests else "All assets 200 OK", page, "net_error")

            # 6. SEO & METADATA
            title = page.title().strip()
            has_viewport = page.locator("meta[name='viewport']").count() > 0
            record("Security & SEO", "Page Title Present", "Non-empty <title>", title if title else "Empty", len(title) > 0, f"Title: '{title}'" if title else "Missing <title> tag", page, "seo_title")
            record("Security & SEO", "Mobile Viewport Meta Tag", "Present = True", str(has_viewport), has_viewport, "Viewport meta tag present" if has_viewport else "Missing viewport meta tag", page, "seo_viewport")

        except Exception as e:
            error_records.append({"Error Type": "Critical Crash", "Detail": str(e)})
            record("Availability", "Critical Execution", "No exceptions", "Exception", False, str(e), page, "crash")
        finally:
            browser.close()

    df_results = pd.DataFrame(results)
    df_errors = pd.DataFrame(error_records) if error_records else pd.DataFrame([{"Error Type": "None", "Detail": "No granular errors recorded."}])

    total_checks = len(df_results)
    passed_checks = len(df_results[df_results["Status"] == "Pass"])
    failed_checks = len(df_results[df_results["Status"] == "Fail"])
    score = round((passed_checks / total_checks) * 100) if total_checks > 0 else 0

    summary_data = {
        "Parameter": [
            "Audit Timestamp", "Target URL", "Login Tested",
            "Overall Health Score (%)", "Total Checks Run", "Checks Passed", "Checks Failed",
            "Total Load Time (s)", "Server TTFB (ms)", "Total Page Weight (MB)",
            "Total JS Console Errors", "Total Failed Network Requests", "Total Broken Images", "Total Dead Links"
        ],
        "Value": [
            audit_timestamp, url, "Yes" if has_login else "No",
            f"{score}%", total_checks, passed_checks, failed_checks,
            load_time, ttfb_ms, mb_size,
            len(console_errors), len(failed_requests),
            len(df_errors[df_errors["Error Type"] == "Broken Image"]),
            len(df_errors[df_errors["Error Type"] == "Broken Link"])
        ]
    }
    df_summary = pd.DataFrame(summary_data)

    txt_sections = [
        "====================================================================",
        "               WEB APPLICATION HEALTH AUDIT REPORT                  ",
        "====================================================================",
        df_summary.to_string(index=False),
        "\n====================================================================",
        "                     DETAILED CHECK PARAMETERS                      ",
        "====================================================================",
        df_results[["Category", "Check", "Status", "Actual Value", "Expected Threshold", "Details", "Screenshot Path"]].to_string(index=False),
        "\n====================================================================",
        "                  GRANULAR ERROR & FAILURE TRACES                   ",
        "====================================================================",
        df_errors.to_string(index=False),
        "\n====================================================================",
        "                     STEP-BY-STEP EXECUTION LOGS                    ",
        "====================================================================",
        "\n".join(logs)
    ]
    full_txt_report = "\n".join(txt_sections)

    return df_summary, df_results, df_errors, full_txt_report

# --- STREAMLIT DASHBOARD ---
st.title("Automated Web Application Health Auditor")

with st.form("audit_form"):
    col1, col2, col3 = st.columns(3)
    target_url = col1.text_input("Target URL", "https://example.com")
    username = col2.text_input("Username / Email (Optional)")
    password = col3.text_input("Password (Optional)", type="password")
    submitted = st.form_submit_button("Run Complete Health Audit")

if submitted and target_url:
    is_valid, reason = is_safe_public_url(target_url)
    if not is_valid:
        st.error(f"Blocked URL: {reason}")
        st.stop()

    planned_count = 14 if (username and password) else 13
    with st.status(f"Running {planned_count} automated checks across 6 categories...", expanded=True) as status_box:
        df_summary, df_results, df_errors, full_txt_report = run_full_audit(
            target_url,
            username,
            password,
            progress_callback=lambda msg: st.markdown(msg)
        )
        passed_count = len(df_results[df_results["Status"] == "Pass"])
        failed_count = len(df_results[df_results["Status"] == "Fail"])
        status_box.update(
            label=f"Audit Complete — {passed_count} Passed (✅), {failed_count} Failed (❌) out of {len(df_results)} checks!",
            state="complete",
            expanded=False
        )

    # Top KPI Metrics
    score_val = df_summary.loc[df_summary["Parameter"] == "Overall Health Score (%)", "Value"].values[0]
    total_val = df_summary.loc[df_summary["Parameter"] == "Total Checks Run", "Value"].values[0]
    pass_val = df_summary.loc[df_summary["Parameter"] == "Checks Passed", "Value"].values[0]
    fail_val = df_summary.loc[df_summary["Parameter"] == "Checks Failed", "Value"].values[0]

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Overall Health Score", score_val)
    kpi2.metric("Total Checks Run", total_val)
    kpi3.metric("Passed", pass_val)
    kpi4.metric("Failed", fail_val)

    # Graphical Charts
    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        fig_pie = px.pie(df_results, names="Status", title="Overall Pass vs. Fail Ratio", color="Status",
                         color_discrete_map={"Pass": "#2ecc71", "Fail": "#e74c3c"})
        st.plotly_chart(fig_pie, use_container_width=True)

    with chart_col2:
        fig_bar = px.histogram(df_results, x="Category", color="Status", barmode="group",
                               title="Results Breakdown by Category",
                               color_discrete_map={"Pass": "#2ecc71", "Fail": "#e74c3c"})
        st.plotly_chart(fig_bar, use_container_width=True)

    # Detailed Tables
    st.subheader("Detailed Audit Parameters")
    st.dataframe(df_results, use_container_width=True)

    st.subheader("Granular Error Traces")
    st.dataframe(df_errors, use_container_width=True)

    # Failure Screenshots Gallery
    failed_df = df_results[df_results["Status"] == "Fail"]
    if not failed_df.empty:
        st.subheader("Screenshots of Failed Checks")
        cols = st.columns(2)
        for idx, (_, row) in enumerate(failed_df.iterrows()):
            if row["Screenshot Path"] != "N/A" and os.path.exists(row["Screenshot Path"]):
                with cols[idx % 2]:
                    st.image(row["Screenshot Path"], caption=f"[{row['Category']}] {row['Check']} — {row['Details']}")

    # Export Multi-Sheet Excel & Complete TXT
    st.subheader("Export Complete Reports")
    excel_buffer = io.BytesIO()
    with pd.ExcelWriter(excel_buffer, engine="openpyxl") as writer:
        df_summary.to_excel(writer, sheet_name="Summary_KPIs", index=False)
        df_results.to_excel(writer, sheet_name="Audit_Results", index=False)
        df_errors.to_excel(writer, sheet_name="Error_Details", index=False)

    dl1, dl2 = st.columns(2)
    dl1.download_button(
        label="Download Complete Excel Report (.xlsx)",
        data=excel_buffer.getvalue(),
        file_name=f"web_health_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    dl2.download_button(
        label="Download Complete Audit Log (.txt)",
        data=full_txt_report,
        file_name=f"web_health_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
        mime="text/plain"
    )