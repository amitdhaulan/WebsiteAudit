import io
import os
import sys
import time
import hmac
import socket
import ipaddress
import logging
import subprocess

from pathlib import Path
from uuid import uuid4
from datetime import datetime
from urllib.parse import urlparse

import streamlit as st
import pandas as pd
import plotly.express as px

from playwright.sync_api import (
    sync_playwright,
    TimeoutError as PlaywrightTimeoutError,
)

# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Web Application Health Auditor",
    page_icon="🔍",
    layout="wide",
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("WebsiteAudit")

SCREENSHOT_DIR = Path("screenshots")
SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)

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


# ============================================================
# CHROMIUM INSTALLATION
# ============================================================

@st.cache_resource(show_spinner="Preparing Chromium...")
def install_chromium():
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "playwright",
                "install",
                "--only-shell",
                "chromium",
            ],
            capture_output=True,
            text=True,
            timeout=240,
        )

        if result.returncode != 0:
            return False, result.stderr

        return True, "Chromium ready."

    except Exception as exc:
        logger.exception("Chromium installation failed")
        return False, str(exc)


# ============================================================
# AUTHENTICATION
# ============================================================

def get_master_password():
    try:
        return str(st.secrets["AUDITOR_MASTER_PASSWORD"])
    except Exception:
        return os.environ.get("AUDITOR_MASTER_PASSWORD")


def check_access():
    expected = get_master_password()

    if not expected:
        st.error(
            "Configure AUDITOR_MASTER_PASSWORD "
            "in Streamlit Secrets."
        )
        st.stop()

    if st.session_state.get("authenticated", False):
        with st.sidebar:
            st.success("Authenticated Session")

            if st.button("Log Out"):
                st.session_state["authenticated"] = False
                st.rerun()

        return

    attempts = st.session_state.get("failed_attempts", 0)

    if attempts >= 5:
        st.error("Too many failed login attempts.")
        st.stop()

    st.title("🔒 Restricted Website Auditor")

    with st.form("login_form"):
        entered = st.text_input(
            "Master Password",
            type="password",
        )

        submitted = st.form_submit_button("Unlock Service")

        if submitted:
            if hmac.compare_digest(entered, expected):
                st.session_state["authenticated"] = True
                st.session_state["failed_attempts"] = 0
                st.rerun()

            st.session_state["failed_attempts"] = attempts + 1
            st.error("Invalid password.")

    st.stop()


# ============================================================
# URL VALIDATION
# ============================================================

def get_origin(url):
    parsed = urlparse(url)

    port = parsed.port

    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    return (
        parsed.scheme.lower(),
        (parsed.hostname or "").lower(),
        port,
    )


def is_safe_url(url):
    try:
        parsed = urlparse(url.strip())

        if parsed.scheme not in ("http", "https"):
            return False, "Only HTTP/HTTPS URLs are supported."

        if not parsed.hostname:
            return False, "Invalid hostname."

        if parsed.username or parsed.password:
            return False, "Embedded URL credentials are blocked."

        if parsed.port not in (None, 80, 443):
            return False, "Nonstandard ports are blocked."

        try:
            allowed_hosts = st.secrets.get(
                "AUDITOR_ALLOWED_HOSTS",
                [],
            )
        except Exception:
            allowed_hosts = []

        if isinstance(allowed_hosts, str):
            allowed_hosts = [allowed_hosts]

        allowed_hosts = {
            str(host).strip().lower()
            for host in allowed_hosts
        }

        if parsed.hostname.lower() not in allowed_hosts:
            return False, (
                "Host is not listed in AUDITOR_ALLOWED_HOSTS."
            )

        addresses = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (
                443 if parsed.scheme == "https" else 80
            ),
            type=socket.SOCK_STREAM,
        )

        if not addresses:
            return False, "DNS resolution failed."

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False, "Non-public IP address blocked."

        return True, "OK"

    except Exception as exc:
        return False, str(exc)


# ============================================================
# SCREENSHOTS
# ============================================================

def take_screenshot(page):
    if page is None:
        return "N/A"

    try:
        if page.is_closed():
            return "N/A"

        path = SCREENSHOT_DIR / (
            f"failure_{uuid4().hex[:12]}.png"
        )

        page.screenshot(
            path=str(path),
            full_page=False,
            timeout=4000,
            animations="disabled",
        )

        return str(path)

    except Exception as exc:
        logger.warning("Screenshot unavailable: %s", exc)
        return "N/A"


# ============================================================
# BROWSER SETUP
# ============================================================

def create_browser(playwright):
    browser = playwright.chromium.launch(
        headless=True,
        timeout=60000,
        args=[
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ],
    )

    logger.info("Chromium launched successfully")

    browser.on(
        "disconnected",
        lambda _: logger.warning(
            "DIAGNOSTIC: Browser disconnected"
        ),
    )

    return browser


def create_page(browser, target_url):
    context = browser.new_context(
        viewport={"width": 1280, "height": 720},
        device_scale_factor=1,
        service_workers="block",
        reduced_motion="reduce",
    )

    page = context.new_page()

    page.set_default_timeout(8000)
    page.set_default_navigation_timeout(30000)

    page.on(
        "crash",
        lambda _: logger.error(
            "DIAGNOSTIC: Page renderer crashed"
        ),
    )

    page.on(
        "close",
        lambda _: logger.warning(
            "DIAGNOSTIC: Page closed"
        ),
    )

    allowed_origin = get_origin(target_url)

    def restrict_requests(route):
        try:
            request_url = route.request.url
            parsed = urlparse(request_url)

            if parsed.scheme in ("data", "blob"):
                route.continue_()
                return

            if parsed.scheme not in ("http", "https"):
                route.abort()
                return

            if get_origin(request_url) != allowed_origin:
                route.abort()
                return

            route.continue_()

        except Exception as exc:
            logger.warning("Request routing error: %s", exc)

            try:
                route.abort()
            except Exception:
                pass

    context.route("**/*", restrict_requests)

    return context, page


# ============================================================
# NAVIGATION DIAGNOSTICS
# ============================================================

def test_navigation(url):
    try:
        with sync_playwright() as playwright:
            browser = create_browser(playwright)

            try:
                context, page = create_page(browser, url)

                try:
                    response = page.goto(
                        url,
                        wait_until="commit",
                        timeout=30000,
                    )

                    logger.info(
                        "Navigation committed: %s",
                        url,
                    )

                    # FIX: page.evaluate() does not accept timeout.
                    ready_state = page.evaluate(
                        "() => document.readyState"
                    )

                    return {
                        "Success": True,
                        "HTTP Status": (
                            response.status if response else 0
                        ),
                        "URL": page.url,
                        "Document State": ready_state,
                        "Page Closed": page.is_closed(),
                    }

                finally:
                    context.close()

            finally:
                browser.close()

    except Exception as exc:
        logger.exception("Navigation diagnostic failed")

        return {
            "Success": False,
            "Error": str(exc),
        }


# ============================================================
# AUDIT ENGINE
# ============================================================

def run_full_audit(
    url,
    username="",
    password="",
    progress_callback=None,
):
    results = []
    errors = []
    logs = []

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    has_login = bool(username and password)

    planned = list(CHECKS)

    if has_login:
        planned.insert(
            2,
            (
                "Availability",
                "Authentication Flow",
                "Login verified",
            ),
        )

    completed = set()

    console_errors = []
    network_errors = []

    load_time = None
    ttfb = None
    page_weight = None

    browser = None
    context = None
    page = None

    def log(message):
        logs.append(
            f"[{datetime.now().strftime('%H:%M:%S')}] "
            f"{message}"
        )

    def add_error(error_type, detail):
        errors.append({
            "Error Type": error_type,
            "Detail": str(detail),
        })

    def update(message):
        if progress_callback:
            try:
                progress_callback(message)
            except Exception:
                logger.exception("Progress callback failed")

    def record(
        category,
        check,
        threshold,
        actual,
        passed,
        details,
    ):
        key = (category, check)

        if key in completed:
            return

        completed.add(key)

        status = "Pass" if passed else "Fail"

        screenshot = "N/A"

        if not passed:
            screenshot = take_screenshot(page)

        results.append({
            "Timestamp": timestamp,
            "Target URL": url,
            "Category": category,
            "Check": check,
            "Expected Threshold": threshold,
            "Actual Value": str(actual),
            "Status": status,
            "Details": str(details),
            "Screenshot Path": screenshot,
        })

        log(f"{status}: {check}: {details}")

        update(
            f"{'✅' if passed else '❌'} "
            f"{len(completed)}/{len(planned)} "
            f"{check}: {status}"
        )

    def run_check(category, check, threshold, function):
        try:
            passed, actual, details = function()

            record(
                category,
                check,
                threshold,
                actual,
                bool(passed),
                details,
            )

        except Exception as exc:
            add_error(
                "Check Error",
                f"{check}: {exc}",
            )

            record(
                category,
                check,
                threshold,
                "Execution Error",
                False,
                str(exc),
            )

    def fail_remaining(reason):
        for category, check, threshold in planned:
            if (category, check) not in completed:
                record(
                    category,
                    check,
                    threshold,
                    "Not executed",
                    False,
                    reason,
                )

    try:
        with sync_playwright() as playwright:
            browser = create_browser(playwright)

            context, page = create_page(browser, url)

            page.on(
                "pageerror",
                lambda error: console_errors.append(
                    str(error)
                ),
            )

            def capture_console(message):
                if message.type == "error":
                    console_errors.append(message.text)

            page.on("console", capture_console)

            def capture_response(response):
                if response.status >= 400:
                    network_errors.append(
                        f"HTTP {response.status}: {response.url}"
                    )

            page.on("response", capture_response)

            # =============================================
            # NAVIGATION
            # =============================================

            update("Loading target website...")

            start = time.monotonic()

            response = page.goto(
                url,
                wait_until="commit",
                timeout=30000,
            )

            logger.info("Navigation committed: %s", url)

            if page.is_closed():
                raise RuntimeError(
                    "Page closed immediately after navigation."
                )

            # FIXED: Removed unsupported timeout argument.
            ready_state = page.evaluate(
                "() => document.readyState"
            )

            logger.info(
                "Document ready state: %s",
                ready_state,
            )

            load_time = round(
                time.monotonic() - start,
                2,
            )

            # =============================================
            # HTTP STATUS
            # =============================================

            status = response.status if response else 0

            record(
                "Availability",
                "HTTP Status Healthy",
                "200-399",
                status,
                200 <= status < 400,
                f"HTTP status: {status}",
            )

            # =============================================
            # HTTPS
            # =============================================

            record(
                "Security & SEO",
                "HTTPS Protocol Active",
                "HTTPS",
                page.url,
                page.url.startswith("https://"),
                f"Resolved URL: {page.url}",
            )

            # =============================================
            # OPTIONAL LOGIN
            # =============================================

            if has_login:

                def check_login():
                    before_url = page.url

                    user_field = page.locator(
                        "input[type='email'], "
                        "input[type='text'], "
                        "input[name*='user'], "
                        "input[name*='login']"
                    ).first

                    password_field = page.locator(
                        "input[type='password']"
                    ).first

                    if (
                        user_field.count() == 0
                        or password_field.count() == 0
                    ):
                        return (
                            False,
                            "Form missing",
                            "Login inputs not found.",
                        )

                    user_field.fill(username)
                    password_field.fill(password)
                    password_field.press("Enter")

                    page.wait_for_timeout(1000)

                    changed = page.url != before_url

                    hidden = (
                        page.locator(
                            "input[type='password']"
                        ).count() == 0
                    )

                    possible_success = changed or hidden

                    return (
                        possible_success,
                        page.url,
                        (
                            "Possible login success; verify with "
                            "an application-specific indicator."
                            if possible_success
                            else "Login not verified."
                        ),
                    )

                run_check(
                    "Availability",
                    "Authentication Flow",
                    "Login verified",
                    check_login,
                )

            # =============================================
            # PERFORMANCE
            # =============================================

            metrics_available = False

            try:
                metrics = page.evaluate(
                    """() => {
                        const nav =
                            performance.getEntriesByType(
                                'navigation'
                            )[0];

                        const resources =
                            performance.getEntriesByType(
                                'resource'
                            );

                        const bytes = resources.reduce(
                            (sum, resource) =>
                                sum + (resource.transferSize || 0),
                            0
                        );

                        return {
                            ttfb: nav
                                ? Math.round(
                                    nav.responseStart -
                                    nav.requestStart
                                )
                                : 0,

                            bytes: bytes +
                                (nav ? nav.transferSize || 0 : 0)
                        };
                    }"""
                )

                ttfb = max(0, metrics["ttfb"])

                page_weight = round(
                    metrics["bytes"] / (1024 * 1024),
                    2,
                )

                metrics_available = True

            except Exception as exc:
                add_error("Performance Error", str(exc))

            run_check(
                "Performance",
                "Total Load Time",
                "< 3 seconds",
                lambda: (
                    load_time is not None
                    and load_time < 3,
                    f"{load_time}s",
                    "Time to navigation commit and readiness check.",
                ),
            )

            run_check(
                "Performance",
                "Server TTFB",
                "< 800 ms",
                lambda: (
                    metrics_available
                    and 0 < ttfb < 800,
                    ttfb if metrics_available else "Unavailable",
                    "Navigation Timing API TTFB.",
                ),
            )

            run_check(
                "Performance",
                "Page Weight",
                "< 5 MB",
                lambda: (
                    metrics_available
                    and page_weight < 5,
                    page_weight
                    if metrics_available else "Unavailable",
                    "Approximate reported transfer size.",
                ),
            )

            # =============================================
            # HEADER
            # =============================================

            def check_header():
                header = page.locator(
                    "header, nav, [role='banner']"
                ).first

                visible = (
                    header.count() > 0
                    and header.is_visible()
                )

                return (
                    visible,
                    visible,
                    "Header/navigation visibility checked.",
                )

            run_check(
                "Layout & UI",
                "Header / Nav Visible",
                "Visible",
                check_header,
            )

            # =============================================
            # FOOTER
            # =============================================

            def check_footer():
                footer = page.locator(
                    "footer, [role='contentinfo']"
                ).first

                visible = (
                    footer.count() > 0
                    and footer.is_visible()
                )

                return (
                    visible,
                    visible,
                    "Footer visibility checked.",
                )

            run_check(
                "Layout & UI",
                "Footer Visible",
                "Visible",
                check_footer,
            )

            # =============================================
            # IMAGES
            # =============================================

            def check_images():
                broken = page.evaluate(
                    """() => Array.from(
                        document.querySelectorAll('img')
                    )
                    .filter(img =>
                        !img.complete ||
                        img.naturalWidth === 0
                    )
                    .map(img =>
                        img.currentSrc || img.src || 'unknown'
                    )"""
                )

                for image in broken:
                    add_error("Broken Image", image)

                return (
                    len(broken) == 0,
                    len(broken),
                    f"{len(broken)} broken images.",
                )

            run_check(
                "Layout & UI",
                "All Images Loaded",
                "0 broken",
                check_images,
            )

            # =============================================
            # MOBILE RESPONSIVENESS
            # =============================================

            def check_mobile():
                original = page.viewport_size

                try:
                    page.set_viewport_size({
                        "width": 375,
                        "height": 812,
                    })

                    overflow = page.evaluate(
                        """() =>
                            document.documentElement.scrollWidth >
                            window.innerWidth
                        """
                    )

                    return (
                        not overflow,
                        overflow,
                        "Mobile horizontal overflow checked.",
                    )

                finally:
                    page.set_viewport_size(
                        original or {
                            "width": 1280,
                            "height": 720,
                        }
                    )

            run_check(
                "Layout & UI",
                "Mobile Responsive",
                "No overflow",
                check_mobile,
            )

            # =============================================
            # LINKS
            # =============================================

            def check_links():
                links = page.evaluate(
                    """() => Array.from(
                        document.querySelectorAll('a[href]')
                    )
                    .map(a => a.href)
                    .filter(h =>
                        h.startsWith('http://') ||
                        h.startsWith('https://')
                    )
                    .slice(0, 10)"""
                )

                unique_links = list(dict.fromkeys(links))

                broken = []
                checked = 0

                for link in unique_links:
                    if get_origin(link) != get_origin(url):
                        continue

                    valid, _ = is_safe_url(link)

                    if not valid:
                        continue

                    checked += 1

                    try:
                        result = context.request.get(
                            link,
                            timeout=5000,
                            max_redirects=0,
                        )

                        if result.status >= 400:
                            broken.append(
                                f"HTTP {result.status}: {link}"
                            )

                    except Exception as exc:
                        broken.append(f"{link}: {exc}")

                for link in broken:
                    add_error("Broken Link", link)

                return (
                    len(broken) == 0,
                    f"{len(broken)}/{checked}",
                    f"{checked} same-origin links checked.",
                )

            run_check(
                "Navigation",
                "Sampled Links Healthy",
                "0 broken",
                check_links,
            )

            # =============================================
            # STABILITY
            # =============================================

            for error in console_errors:
                add_error("JS Console Error", error)

            record(
                "Stability",
                "Zero JS Console Errors",
                "0 errors",
                len(console_errors),
                len(console_errors) == 0,
                f"{len(console_errors)} JS errors.",
            )

            for error in network_errors:
                add_error("Failed Network Request", error)

            record(
                "Stability",
                "Zero Failed Network Requests",
                "0 failures",
                len(network_errors),
                len(network_errors) == 0,
                f"{len(network_errors)} HTTP error responses.",
            )

            # =============================================
            # SEO
            # =============================================

            def check_title():
                title = page.title().strip()

                return (
                    bool(title),
                    title or "Empty",
                    "Page title checked.",
                )

            run_check(
                "Security & SEO",
                "Page Title Present",
                "Present",
                check_title,
            )

            def check_viewport():
                exists = (
                    page.locator(
                        "meta[name='viewport']"
                    ).count() > 0
                )

                return (
                    exists,
                    exists,
                    "Viewport metadata checked.",
                )

            run_check(
                "Security & SEO",
                "Viewport Meta Tag",
                "Present",
                check_viewport,
            )

            # =============================================
            # PAGE CONTENT
            # =============================================

            def check_content():
                body = page.locator(
                    "body"
                ).inner_text(timeout=8000).strip()

                return (
                    bool(body),
                    f"{len(body)} characters",
                    "Visible body content checked.",
                )

            run_check(
                "Availability",
                "Page Content Present",
                "Non-empty",
                check_content,
            )

            log("Audit checks completed.")

    except Exception as exc:
        logger.exception("Critical audit failure")

        add_error("Critical Crash", str(exc))
        log(f"Critical failure: {exc}")

    finally:
        # Prevent screenshot attempts after browser closure.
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

    fail_remaining("Check could not be completed.")

    # =====================================================
    # REPORT GENERATION
    # =====================================================

    df_results = pd.DataFrame(results)

    df_errors = pd.DataFrame(
        errors,
        columns=["Error Type", "Detail"],
    )

    if df_errors.empty:
        df_errors = pd.DataFrame([
            {
                "Error Type": "None",
                "Detail": "No errors recorded.",
            }
        ])

    total = len(df_results)

    passed = int(
        (df_results["Status"] == "Pass").sum()
    )

    failed = int(
        (df_results["Status"] == "Fail").sum()
    )

    score = round(
        passed / total * 100
    ) if total else 0

    def error_count(error_type):
        return sum(
            item["Error Type"] == error_type
            for item in errors
        )

    summary = {
        "Parameter": [
            "Audit Timestamp",
            "Target URL",
            "Login Tested",
            "Overall Health Score (%)",
            "Total Checks Run",
            "Checks Passed",
            "Checks Failed",
            "Total Load Time (s)",
            "Server TTFB (ms)",
            "Page Weight (MB)",
            "JS Console Errors",
            "Failed Network Requests",
            "Broken Images",
            "Broken Links",
        ],
        "Value": [
            timestamp,
            url,
            "Yes" if has_login else "No",
            f"{score}%",
            total,
            passed,
            failed,
            load_time if load_time is not None else "N/A",
            ttfb if ttfb is not None else "N/A",
            page_weight if page_weight is not None else "N/A",
            len(console_errors),
            len(network_errors),
            error_count("Broken Image"),
            error_count("Broken Link"),
        ],
    }

    df_summary = pd.DataFrame(summary)

    report = "\n".join([
        "=" * 65,
        "WEB APPLICATION HEALTH AUDIT REPORT",
        "=" * 65,
        df_summary.to_string(index=False),
        "",
        "=" * 65,
        "DETAILED AUDIT RESULTS",
        "=" * 65,
        df_results.to_string(index=False),
        "",
        "=" * 65,
        "ERROR DETAILS",
        "=" * 65,
        df_errors.to_string(index=False),
        "",
        "=" * 65,
        "EXECUTION LOGS",
        "=" * 65,
        "\n".join(logs),
    ])

    return df_summary, df_results, df_errors, report


# ============================================================
# STREAMLIT DASHBOARD
# ============================================================

check_access()

ready, message = install_chromium()

if not ready:
    st.error("Chromium installation failed.")
    st.code(message)
    st.stop()

st.title("🔍 Automated Web Application Health Auditor")

st.caption(
    "Availability | Performance | Security | "
    "UI | Navigation | Stability | SEO"
)

st.info(
    "Only audit websites you own or are authorized to test."
)

# ============================================================
# AUDIT FORM
# ============================================================

with st.form("audit_form"):
    col1, col2, col3 = st.columns(3)

    target_url = col1.text_input(
        "Target URL",
        "https://amitdhaulan.github.io/GoogleBusiness/",
    )

    username = col2.text_input(
        "Username / Email (Optional)"
    )

    password = col3.text_input(
        "Password (Optional)",
        type="password",
    )

    submitted = st.form_submit_button(
        "🚀 Run Complete Health Audit",
        type="primary",
    )

# ============================================================
# BROWSER DIAGNOSTICS
# ============================================================

with st.expander("🔧 Browser Diagnostics"):
    if st.button("Test Target Navigation"):
        diagnostic_url = target_url.strip()

        valid, reason = is_safe_url(diagnostic_url)

        if not valid:
            st.error(reason)
        else:
            result = test_navigation(diagnostic_url)
            st.json(result)

# ============================================================
# RUN AUDIT
# ============================================================

if submitted:
    target_url = target_url.strip()

    if bool(username) != bool(password):
        st.error(
            "Provide both username and password, "
            "or leave both empty."
        )
        st.stop()

    valid, reason = is_safe_url(target_url)

    if not valid:
        st.error(f"Blocked URL: {reason}")
        st.stop()

    total_planned = len(CHECKS) + (
        1 if username and password else 0
    )

    with st.status(
        f"Running {total_planned} checks...",
        expanded=True,
    ) as status:
        (
            df_summary,
            df_results,
            df_errors,
            full_report,
        ) = run_full_audit(
            target_url,
            username,
            password,
            progress_callback=lambda msg: st.write(msg),
        )

        passed_count = int(
            (df_results["Status"] == "Pass").sum()
        )

        failed_count = int(
            (df_results["Status"] == "Fail").sum()
        )

        status.update(
            label=(
                f"Audit Finished: "
                f"{passed_count} Passed, "
                f"{failed_count} Failed"
            ),
            state="complete",
            expanded=False,
        )

    def summary_value(name):
        return df_summary.loc[
            df_summary["Parameter"] == name,
            "Value",
        ].iloc[0]

    # =====================================================
    # KPI METRICS
    # =====================================================

    st.divider()

    k1, k2, k3, k4 = st.columns(4)

    k1.metric(
        "Health Score",
        summary_value("Overall Health Score (%)"),
    )

    k2.metric(
        "Total Checks",
        summary_value("Total Checks Run"),
    )

    k3.metric(
        "Passed",
        summary_value("Checks Passed"),
    )

    k4.metric(
        "Failed",
        summary_value("Checks Failed"),
    )

    # =====================================================
    # CHARTS
    # =====================================================

    st.subheader("📊 Audit Analytics")

    chart1, chart2 = st.columns(2)

    with chart1:
        fig_pie = px.pie(
            df_results,
            names="Status",
            title="Pass vs Fail",
            color="Status",
            color_discrete_map={
                "Pass": "#2ecc71",
                "Fail": "#e74c3c",
            },
        )

        st.plotly_chart(
            fig_pie,
            width="stretch",
        )

    with chart2:
        category_counts = (
            df_results.groupby(
                ["Category", "Status"]
            )
            .size()
            .reset_index(name="Count")
        )

        fig_bar = px.bar(
            category_counts,
            x="Category",
            y="Count",
            color="Status",
            barmode="group",
            title="Results by Category",
            color_discrete_map={
                "Pass": "#2ecc71",
                "Fail": "#e74c3c",
            },
        )

        st.plotly_chart(
            fig_bar,
            width="stretch",
        )

    # =====================================================
    # TABLES
    # =====================================================

    st.subheader("📋 Detailed Audit Results")

    st.dataframe(
        df_results,
        width="stretch",
        hide_index=True,
    )

    st.subheader("⚠️ Error Details")

    st.dataframe(
        df_errors,
        width="stretch",
        hide_index=True,
    )

    # =====================================================
    # SCREENSHOTS
    # =====================================================

    failed_rows = df_results[
        df_results["Status"] == "Fail"
    ]

    screenshot_rows = failed_rows[
        failed_rows["Screenshot Path"] != "N/A"
    ]

    if not failed_rows.empty:
        st.subheader("📸 Failure Screenshots")

        if screenshot_rows.empty:
            st.info("No screenshots available.")

        else:
            columns = st.columns(2)

            for index, (_, row) in enumerate(
                screenshot_rows.iterrows()
            ):
                path = row["Screenshot Path"]

                if os.path.exists(path):
                    with columns[index % 2]:
                        st.image(
                            path,
                            caption=(
                                f"{row['Category']} | "
                                f"{row['Check']}"
                            ),
                        )

    # =====================================================
    # EXPORT REPORTS
    # =====================================================

    st.divider()
    st.subheader("📥 Download Reports")

    excel_buffer = io.BytesIO()

    with pd.ExcelWriter(
        excel_buffer,
        engine="openpyxl",
    ) as writer:
        df_summary.to_excel(
            writer,
            sheet_name="Summary",
            index=False,
        )

        df_results.to_excel(
            writer,
            sheet_name="Audit Results",
            index=False,
        )

        df_errors.to_excel(
            writer,
            sheet_name="Errors",
            index=False,
        )

    export_time = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    dl1, dl2 = st.columns(2)

    with dl1:
        st.download_button(
            "📊 Download Excel Report",
            data=excel_buffer.getvalue(),
            file_name=f"website_audit_{export_time}.xlsx",
            mime=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            ),
        )

    with dl2:
        st.download_button(
            "📄 Download TXT Report",
            data=full_report,
            file_name=f"website_audit_{export_time}.txt",
            mime="text/plain",
        )

    st.success("Audit execution finished.")