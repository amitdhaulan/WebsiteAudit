import os
import sys
import io
import time
import hmac
import socket
import ipaddress
import subprocess
import logging
from pathlib import Path
from uuid import uuid4
from urllib.parse import urlparse
from datetime import datetime

import streamlit as st
import pandas as pd
import plotly.express as px

from playwright.sync_api import (
    sync_playwright,
    Error as PlaywrightError,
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
logger = logging.getLogger("website_auditor")

SCREENSHOT_DIR = Path("screenshots")
SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)

STANDARD_CHECKS = [
    ("Availability", "HTTP Status Healthy", "200 - 399"),
    ("Security & SEO", "HTTPS Protocol Active", "HTTPS"),
    ("Performance", "Total Load Time", "< 3.0s"),
    ("Performance", "Server TTFB", "< 800ms"),
    ("Performance", "Page Weight", "< 5.0 MB"),
    ("Layout & UI", "Header / Nav Visible", "Visible"),
    ("Layout & UI", "Footer Visible", "Visible"),
    ("Layout & UI", "All Images Loaded", "0 broken images"),
    ("Layout & UI", "Mobile Responsive (No Overflow)", "No overflow"),
    ("Navigation", "Sampled Links Healthy", "0 dead links"),
    ("Stability", "Zero JS Console Errors", "0 errors"),
    ("Stability", "Zero Failed API/Asset Requests", "0 failures"),
    ("Security & SEO", "Page Title Present", "Non-empty title"),
    ("Security & SEO", "Mobile Viewport Meta Tag", "Present"),
    ("Availability", "Page Content Present", "Non-empty body"),
]

# ============================================================
# PLAYWRIGHT INSTALLATION
# ============================================================

@st.cache_resource(show_spinner="Checking Chromium installation...")
def install_playwright_browser():
    """
    Install Chromium if required.

    Streamlit Cloud should also have the necessary Linux
    browser dependencies installed through deployment configuration.
    """
    try:
        subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        return True, "Chromium installation verified."

    except Exception as exc:
        logger.exception("Chromium installation failed")
        return False, str(exc)


browser_ready, browser_message = install_playwright_browser()

if not browser_ready:
    st.error("Playwright Chromium installation failed.")
    st.code(browser_message)
    st.stop()


# ============================================================
# AUTHENTICATION
# ============================================================

def get_secret_password():
    try:
        if "AUDITOR_MASTER_PASSWORD" in st.secrets:
            return str(st.secrets["AUDITOR_MASTER_PASSWORD"])
    except Exception:
        pass

    return os.environ.get("AUDITOR_MASTER_PASSWORD")


def check_access():
    expected_password = get_secret_password()

    if not expected_password:
        st.error(
            "Service locked. Configure AUDITOR_MASTER_PASSWORD "
            "in Streamlit Secrets or an environment variable."
        )
        st.stop()

    if st.session_state.get("authenticated", False):
        with st.sidebar:
            st.success("Authenticated Session")

            if st.button("Log Out"):
                st.session_state["authenticated"] = False
                st.rerun()

        return True

    attempts = st.session_state.get("failed_attempts", 0)

    if attempts >= 5:
        st.error("Too many failed login attempts in this session.")
        st.stop()

    st.title("🔒 Restricted Web Health Auditor")
    st.caption("Authorized personnel only.")

    with st.form("authentication_form"):
        entered_password = st.text_input(
            "Master Access Password",
            type="password",
        )

        submitted = st.form_submit_button("Unlock Service")

        if submitted:
            if hmac.compare_digest(
                entered_password,
                expected_password,
            ):
                st.session_state["authenticated"] = True
                st.session_state["failed_attempts"] = 0
                st.rerun()

            else:
                attempts += 1
                st.session_state["failed_attempts"] = attempts
                st.error(
                    f"Invalid password. "
                    f"{max(0, 5 - attempts)} attempts remaining."
                )

    st.stop()


# ============================================================
# URL VALIDATION
# ============================================================

def is_safe_public_url(target_url):
    """
    Reject invalid URLs and hosts resolving to non-public IPs.

    Note:
    This is a preliminary check, not a complete SSRF defense.
    Public deployments should additionally enforce network-level
    restrictions and an allowlist of authorized destinations.
    """
    try:
        parsed = urlparse(target_url.strip())

        if parsed.scheme not in ("http", "https"):
            return False, "Only HTTP and HTTPS URLs are supported."

        if not parsed.hostname:
            return False, "Hostname is missing."

        if parsed.username or parsed.password:
            return False, "Credentials embedded in URLs are not allowed."

        if parsed.port not in (None, 80, 443):
            return False, "Only standard HTTP/HTTPS ports are allowed."

        hostname = parsed.hostname

        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (
                443 if parsed.scheme == "https" else 80
            ),
            type=socket.SOCK_STREAM,
        )

        if not addresses:
            return False, "Hostname could not be resolved."

        for address in addresses:
            ip_string = address[4][0]
            ip = ipaddress.ip_address(ip_string)

            if not ip.is_global:
                return (
                    False,
                    "Private, local, reserved, or non-public "
                    "network addresses are blocked.",
                )

        return True, "OK"

    except Exception as exc:
        return False, f"URL validation failed: {exc}"


# ============================================================
# SCREENSHOT HANDLING
# ============================================================

def take_screenshot(page, prefix="failure"):
    """
    Capture a screenshot without interrupting the audit.

    Returns:
        Screenshot path, or N/A when unavailable.
    """
    if page is None:
        return "N/A"

    try:
        if page.is_closed():
            return "N/A"

        filename = f"{prefix}_{uuid4().hex[:12]}.png"
        screenshot_path = SCREENSHOT_DIR / filename

        page.screenshot(
            path=str(screenshot_path),
            full_page=False,
            timeout=10000,
            animations="disabled",
        )

        return str(screenshot_path)

    except Exception as exc:
        logger.warning("Screenshot unavailable: %s", exc)
        return "N/A"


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
    logs = []
    error_records = []

    audit_timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    has_login = bool(username and password)

    planned_checks = list(STANDARD_CHECKS)

    if has_login:
        planned_checks.insert(
            2,
            (
                "Availability",
                "Authentication Flow",
                "Login verified",
            ),
        )

    total_planned = len(planned_checks)
    current_step = 0

    console_errors = []
    failed_requests = []

    load_time = 0.0
    ttfb_ms = 0
    mb_size = 0.0

    completed_checks = set()

    def update_progress(message):
        if progress_callback:
            try:
                progress_callback(message)
            except Exception as exc:
                logger.warning("Progress callback failed: %s", exc)

    def log(message):
        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        logs.append(f"[{timestamp}] {message}")

    def add_error(error_type, detail):
        error_records.append({
            "Error Type": error_type,
            "Detail": str(detail),
        })

    def record(
        category,
        check,
        threshold,
        actual_value,
        passed,
        details,
        page=None,
        fail_prefix="failure",
    ):
        nonlocal current_step

        key = (category, check)

        if key in completed_checks:
            return

        completed_checks.add(key)
        current_step += 1

        status = "Pass" if passed else "Fail"
        icon = "✅" if passed else "❌"

        screenshot_path = "N/A"

        if not passed:
            screenshot_path = take_screenshot(
                page,
                fail_prefix,
            )

        results.append({
            "Timestamp": audit_timestamp,
            "Target URL": url,
            "Category": category,
            "Check": check,
            "Expected Threshold": threshold,
            "Actual Value": str(actual_value),
            "Status": status,
            "Details": str(details),
            "Screenshot Path": screenshot_path,
        })

        log(
            f"[{status.upper()}] {category} | {check} | "
            f"Actual: {actual_value} | Expected: {threshold} | "
            f"{details}"
        )

        update_progress(
            f"{icon} Check {current_step}/{total_planned}: "
            f"{category} | {check} | {status}"
        )

    def safe_check(
        category,
        check,
        threshold,
        function,
        page=None,
        prefix="failure",
    ):
        """
        Run an individual check.

        function must return:
            passed, actual_value, details
        """
        try:
            passed, actual, details = function()

            record(
                category,
                check,
                threshold,
                actual,
                bool(passed),
                details,
                page,
                prefix,
            )

        except Exception as exc:
            add_error(
                "Check Execution Error",
                f"{check}: {exc}",
            )

            record(
                category,
                check,
                threshold,
                "Execution Error",
                False,
                str(exc),
                page,
                prefix,
            )

    def safe_page_url(page):
        try:
            return page.url if page and not page.is_closed() else ""
        except Exception:
            return ""

    def fail_remaining(reason):
        """
        Ensure missing checks are reported as failures
        rather than silently omitted.
        """
        for category, check, threshold in planned_checks:
            if (category, check) not in completed_checks:
                record(
                    category,
                    check,
                    threshold,
                    "Not executed",
                    False,
                    reason,
                    None,
                    "not_executed",
                )

    browser = None
    context = None
    page = None

    try:
        with sync_playwright() as playwright:

            browser = playwright.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                ],
            )

            context = browser.new_context(
                viewport={
                    "width": 1366,
                    "height": 768,
                },
                ignore_https_errors=False,
                accept_downloads=False,
                service_workers="block",
            )

            page = context.new_page()

            page.set_default_timeout(10000)
            page.set_default_navigation_timeout(35000)

            # Restrict navigation to the audited origin.
            # This also blocks unrelated third-party resources.
            # Some sites may require additional authorized origins.
            parsed_target = urlparse(url)
            allowed_origin = (
                parsed_target.scheme,
                parsed_target.hostname,
                parsed_target.port,
            )

            def restrict_request(route):
                try:
                    request_url = route.request.url
                    parsed = urlparse(request_url)

                    if parsed.scheme in ("data", "blob"):
                        route.continue_()
                        return

                    request_origin = (
                        parsed.scheme,
                        parsed.hostname,
                        parsed.port,
                    )

                    if request_origin != allowed_origin:
                        route.abort()
                        return

                    safe, _ = is_safe_public_url(request_url)

                    if not safe:
                        route.abort()
                        return

                    route.continue_()

                except Exception:
                    try:
                        route.abort()
                    except Exception:
                        pass

            context.route("**/*", restrict_request)

            # ------------------------------------------------
            # EVENT LISTENERS
            # ------------------------------------------------

            page.on(
                "pageerror",
                lambda error: console_errors.append(str(error)),
            )

            def capture_console(message):
                if message.type == "error":
                    console_errors.append(message.text)

            page.on("console", capture_console)

            def capture_response(response):
                if response.status >= 400:
                    failed_requests.append(
                        f"HTTP {response.status}: {response.url}"
                    )

            page.on("response", capture_response)

            # ------------------------------------------------
            # INITIAL NAVIGATION
            # ------------------------------------------------

            update_progress(f"Loading target URL: {url}")
            log(f"Starting website audit: {url}")

            start_time = time.monotonic()

            response = page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=35000,
            )

            try:
                page.wait_for_load_state(
                    "networkidle",
                    timeout=10000,
                )
            except PlaywrightTimeoutError:
                log(
                    "Network idle timeout. Continuing with "
                    "the loaded document."
                )

            load_time = round(
                time.monotonic() - start_time,
                2,
            )

            # ------------------------------------------------
            # 1. AVAILABILITY
            # ------------------------------------------------

            http_status = response.status if response else 0

            record(
                "Availability",
                "HTTP Status Healthy",
                "200 - 399",
                http_status,
                200 <= http_status < 400,
                f"HTTP response status: {http_status}",
                page,
                "http_status",
            )

            # ------------------------------------------------
            # 2. HTTPS
            # ------------------------------------------------

            resolved_url = safe_page_url(page)

            record(
                "Security & SEO",
                "HTTPS Protocol Active",
                "HTTPS",
                resolved_url,
                resolved_url.startswith("https://"),
                f"Resolved URL: {resolved_url}",
                page,
                "https",
            )

            # ------------------------------------------------
            # 3. OPTIONAL LOGIN
            # ------------------------------------------------

            if has_login:

                def check_login():
                    before_url = page.url

                    user_input = page.locator(
                        "input[type='email'], "
                        "input[type='text'], "
                        "input[name*='user'], "
                        "input[name*='login']"
                    ).first

                    password_input = page.locator(
                        "input[type='password']"
                    ).first

                    if (
                        user_input.count() == 0
                        or password_input.count() == 0
                    ):
                        return (
                            False,
                            "Login form missing",
                            "Username or password field not found.",
                        )

                    user_input.fill(username)
                    password_input.fill(password)

                    password_input.press("Enter")

                    try:
                        page.wait_for_load_state(
                            "domcontentloaded",
                            timeout=10000,
                        )
                    except PlaywrightTimeoutError:
                        pass

                    page.wait_for_timeout(2000)

                    after_url = page.url

                    password_hidden = (
                        page.locator(
                            "input[type='password']"
                        ).count() == 0
                    )

                    changed_url = after_url != before_url

                    # This is only a heuristic.
                    # A real authentication check needs an
                    # application-specific success indicator.
                    login_ok = changed_url or password_hidden

                    return (
                        login_ok,
                        after_url,
                        (
                            "Possible login success based on "
                            "navigation or form disappearance."
                            if login_ok
                            else "Login could not be verified."
                        ),
                    )

                safe_check(
                    "Availability",
                    "Authentication Flow",
                    "Login verified",
                    check_login,
                    page,
                    "login",
                )

            # ------------------------------------------------
            # 4. PERFORMANCE
            # ------------------------------------------------

            try:
                performance = page.evaluate(
                    """() => {
                        const nav =
                            performance.getEntriesByType(
                                'navigation'
                            )[0];

                        const resources =
                            performance.getEntriesByType(
                                'resource'
                            );

                        const resourceBytes = resources.reduce(
                            (total, resource) =>
                                total + (resource.transferSize || 0),
                            0
                        );

                        return {
                            ttfb: nav
                                ? Math.max(
                                    0,
                                    Math.round(
                                        nav.responseStart -
                                        nav.requestStart
                                    )
                                )
                                : 0,

                            bytes: resourceBytes +
                                (nav ? (nav.transferSize || 0) : 0)
                        };
                    }"""
                )

                ttfb_ms = performance["ttfb"]
                mb_size = round(
                    performance["bytes"] / (1024 * 1024),
                    2,
                )

            except Exception as exc:
                add_error("Performance Error", str(exc))
                performance = None

            safe_check(
                "Performance",
                "Total Load Time",
                "< 3.0s",
                lambda: (
                    load_time < 3.0,
                    f"{load_time}s",
                    f"Navigation and initial loading took {load_time}s.",
                ),
                page,
                "load_time",
            )

            safe_check(
                "Performance",
                "Server TTFB",
                "< 800ms",
                lambda: (
                    performance is not None
                    and 0 < ttfb_ms < 800,
                    f"{ttfb_ms}ms" if performance else "Unavailable",
                    "Navigation Timing API TTFB measurement.",
                ),
                page,
                "ttfb",
            )

            safe_check(
                "Performance",
                "Page Weight",
                "< 5.0 MB",
                lambda: (
                    performance is not None
                    and mb_size < 5.0,
                    f"{mb_size} MB" if performance else "Unavailable",
                    "Approximate reported transfer size. "
                    "Cross-origin and cached resource sizes "
                    "may be incomplete.",
                ),
                page,
                "page_weight",
            )

            # ------------------------------------------------
            # 5. HEADER
            # ------------------------------------------------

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

            safe_check(
                "Layout & UI",
                "Header / Nav Visible",
                "Visible",
                check_header,
                page,
                "header",
            )

            # ------------------------------------------------
            # 6. FOOTER
            # ------------------------------------------------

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

            safe_check(
                "Layout & UI",
                "Footer Visible",
                "Visible",
                check_footer,
                page,
                "footer",
            )

            # ------------------------------------------------
            # 7. BROKEN IMAGES
            # ------------------------------------------------

            def check_images():
                broken_images = page.evaluate(
                    """() => {
                        return Array.from(
                            document.querySelectorAll('img')
                        )
                        .filter(img =>
                            !img.complete ||
                            img.naturalWidth === 0
                        )
                        .map(img =>
                            img.currentSrc ||
                            img.src ||
                            'unknown-image'
                        );
                    }"""
                )

                for image_url in broken_images:
                    add_error(
                        "Broken Image",
                        image_url,
                    )

                count = len(broken_images)

                return (
                    count == 0,
                    f"{count} broken",
                    f"{count} broken images detected.",
                )

            safe_check(
                "Layout & UI",
                "All Images Loaded",
                "0 broken images",
                check_images,
                page,
                "images",
            )

            # ------------------------------------------------
            # 8. MOBILE RESPONSIVENESS
            # ------------------------------------------------

            def check_mobile():
                original_viewport = page.viewport_size

                try:
                    page.set_viewport_size({
                        "width": 375,
                        "height": 812,
                    })

                    page.wait_for_timeout(500)

                    overflow = page.evaluate(
                        """() =>
                            document.documentElement.scrollWidth >
                            window.innerWidth
                        """
                    )

                    return (
                        not overflow,
                        f"Overflow={overflow}",
                        (
                            "No horizontal overflow detected."
                            if not overflow
                            else "Horizontal overflow detected."
                        ),
                    )

                finally:
                    page.set_viewport_size(
                        original_viewport or {
                            "width": 1366,
                            "height": 768,
                        }
                    )

            safe_check(
                "Layout & UI",
                "Mobile Responsive (No Overflow)",
                "No overflow",
                check_mobile,
                page,
                "mobile",
            )

            # ------------------------------------------------
            # 9. BROKEN LINKS
            # ------------------------------------------------

            def check_links():
                hrefs = page.evaluate(
                    """() => {
                        return Array.from(
                            document.querySelectorAll('a[href]')
                        )
                        .map(a => a.href)
                        .filter(h =>
                            h.startsWith('http://') ||
                            h.startsWith('https://')
                        )
                        .slice(0, 10);
                    }"""
                )

                unique_links = list(dict.fromkeys(hrefs))
                dead_links = []
                checked_count = 0

                for link in unique_links:
                    parsed = urlparse(link)

                    # Only check links on the authorized origin.
                    link_origin = (
                        parsed.scheme,
                        parsed.hostname,
                        parsed.port,
                    )

                    if link_origin != allowed_origin:
                        continue

                    safe, _ = is_safe_public_url(link)

                    if not safe:
                        continue

                    checked_count += 1

                    try:
                        link_response = context.request.get(
                            link,
                            timeout=5000,
                            max_redirects=0,
                        )

                        if link_response.status >= 400:
                            dead_links.append(
                                f"HTTP {link_response.status}: {link}"
                            )

                    except Exception as exc:
                        dead_links.append(
                            f"{link}: {exc}"
                        )

                for dead_link in dead_links:
                    add_error(
                        "Broken Link",
                        dead_link,
                    )

                count = len(dead_links)

                return (
                    count == 0,
                    f"{count}/{checked_count} failed",
                    f"Checked {checked_count} same-origin links.",
                )

            safe_check(
                "Navigation",
                "Sampled Links Healthy",
                "0 dead links",
                check_links,
                page,
                "links",
            )

            # ------------------------------------------------
            # 10. JAVASCRIPT ERRORS
            # ------------------------------------------------

            for error in console_errors:
                add_error(
                    "JS Console Error",
                    error,
                )

            record(
                "Stability",
                "Zero JS Console Errors",
                "0 errors",
                f"{len(console_errors)} errors",
                len(console_errors) == 0,
                f"{len(console_errors)} JavaScript errors detected.",
                page,
                "javascript",
            )

            # ------------------------------------------------
            # 11. NETWORK ERRORS
            # ------------------------------------------------

            for request_error in failed_requests:
                add_error(
                    "Failed Network Request",
                    request_error,
                )

            record(
                "Stability",
                "Zero Failed API/Asset Requests",
                "0 failures",
                f"{len(failed_requests)} failures",
                len(failed_requests) == 0,
                f"{len(failed_requests)} HTTP error responses detected.",
                page,
                "network",
            )

            # ------------------------------------------------
            # 12. SEO TITLE
            # ------------------------------------------------

            def check_title():
                title = page.title().strip()

                return (
                    bool(title),
                    title if title else "Empty",
                    (
                        f"Page title: {title}"
                        if title
                        else "Page title is missing."
                    ),
                )

            safe_check(
                "Security & SEO",
                "Page Title Present",
                "Non-empty title",
                check_title,
                page,
                "title",
            )

            # ------------------------------------------------
            # 13. VIEWPORT META TAG
            # ------------------------------------------------

            def check_viewport():
                exists = (
                    page.locator(
                        "meta[name='viewport']"
                    ).count() > 0
                )

                return (
                    exists,
                    exists,
                    "Mobile viewport metadata checked.",
                )

            safe_check(
                "Security & SEO",
                "Mobile Viewport Meta Tag",
                "Present",
                check_viewport,
                page,
                "viewport",
            )

            # ------------------------------------------------
            # 14. PAGE CONTENT
            # ------------------------------------------------

            def check_content():
                body_text = page.locator(
                    "body"
                ).inner_text(timeout=10000).strip()

                has_content = bool(body_text)

                return (
                    has_content,
                    f"{len(body_text)} characters",
                    (
                        "Visible body text detected."
                        if has_content
                        else "No visible body text detected."
                    ),
                )

            safe_check(
                "Availability",
                "Page Content Present",
                "Non-empty body",
                check_content,
                page,
                "content",
            )

            log("Audit checks completed.")

    except Exception as exc:
        logger.exception("Critical audit failure")

        add_error(
            "Critical Crash",
            str(exc),
        )

        log(f"Critical execution failure: {exc}")

        fail_remaining(
            f"Audit interrupted: {exc}"
        )

    finally:
        if context is not None:
            try:
                context.close()
            except Exception:
                pass

        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass

    # ========================================================
    # COMPLETE MISSING RESULTS
    # ========================================================

    fail_remaining(
        "Check was not executed."
    )

    # ========================================================
    # DATAFRAMES
    # ========================================================

    df_results = pd.DataFrame(results)

    df_errors = pd.DataFrame(
        error_records,
        columns=["Error Type", "Detail"],
    )

    if df_errors.empty:
        df_errors = pd.DataFrame([
            {
                "Error Type": "None",
                "Detail": "No granular errors recorded.",
            }
        ])

    total_checks = len(df_results)

    passed_checks = int(
        (df_results["Status"] == "Pass").sum()
    )

    failed_checks = int(
        (df_results["Status"] == "Fail").sum()
    )

    score = (
        round((passed_checks / total_checks) * 100)
        if total_checks
        else 0
    )

    broken_image_count = sum(
        record["Error Type"] == "Broken Image"
        for record in error_records
    )

    broken_link_count = sum(
        record["Error Type"] == "Broken Link"
        for record in error_records
    )

    # ========================================================
    # SUMMARY REPORT
    # ========================================================

    summary_data = {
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
            "Total Page Weight (MB)",
            "Total JS Console Errors",
            "Total Failed Network Requests",
            "Total Broken Images",
            "Total Dead Links",
        ],
        "Value": [
            audit_timestamp,
            url,
            "Yes" if has_login else "No",
            f"{score}%",
            total_checks,
            passed_checks,
            failed_checks,
            load_time,
            ttfb_ms,
            mb_size,
            len(console_errors),
            len(failed_requests),
            broken_image_count,
            broken_link_count,
        ],
    }

    df_summary = pd.DataFrame(summary_data)

    # ========================================================
    # TEXT REPORT
    # ========================================================

    txt_sections = [
        "=" * 70,
        "WEB APPLICATION HEALTH AUDIT REPORT",
        "=" * 70,
        df_summary.to_string(index=False),
        "",
        "=" * 70,
        "DETAILED AUDIT RESULTS",
        "=" * 70,
        df_results.to_string(index=False),
        "",
        "=" * 70,
        "ERROR DETAILS",
        "=" * 70,
        df_errors.to_string(index=False),
        "",
        "=" * 70,
        "EXECUTION LOGS",
        "=" * 70,
        "\n".join(logs),
    ]

    full_txt_report = "\n".join(txt_sections)

    return (
        df_summary,
        df_results,
        df_errors,
        full_txt_report,
    )


# ============================================================
# STREAMLIT ACCESS CONTROL
# ============================================================

check_access()


# ============================================================
# DASHBOARD
# ============================================================

st.title("🔍 Automated Web Application Health Auditor")

st.caption(
    "Availability, performance, security, responsiveness, "
    "navigation, stability, and SEO checks."
)

st.info(
    "Audit only websites that you own or are explicitly "
    "authorized to test."
)

with st.form("audit_form"):

    col1, col2, col3 = st.columns(3)

    target_url = col1.text_input(
        "Target URL",
        value="https://example.com",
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
# EXECUTE AUDIT
# ============================================================

if submitted:

    target_url = target_url.strip()

    if not target_url:
        st.error("Please enter a website URL.")
        st.stop()

    if bool(username) != bool(password):
        st.error(
            "Provide both username and password, "
            "or leave both fields empty."
        )
        st.stop()

    valid, reason = is_safe_public_url(target_url)

    if not valid:
        st.error(f"Blocked URL: {reason}")
        st.stop()

    planned_count = (
        len(STANDARD_CHECKS) + 1
        if username and password
        else len(STANDARD_CHECKS)
    )

    with st.status(
        f"Running {planned_count} automated checks...",
        expanded=True,
    ) as status_box:

        (
            df_summary,
            df_results,
            df_errors,
            full_txt_report,
        ) = run_full_audit(
            target_url,
            username,
            password,
            progress_callback=lambda message: st.write(message),
        )

        passed_count = int(
            (df_results["Status"] == "Pass").sum()
        )

        failed_count = int(
            (df_results["Status"] == "Fail").sum()
        )

        status_box.update(
            label=(
                f"Audit Complete: "
                f"{passed_count} Passed, "
                f"{failed_count} Failed"
            ),
            state="complete",
            expanded=False,
        )

    # ========================================================
    # KPI METRICS
    # ========================================================

    def get_summary_value(parameter):
        matching = df_summary.loc[
            df_summary["Parameter"] == parameter,
            "Value",
        ]

        return (
            matching.iloc[0]
            if not matching.empty
            else "N/A"
        )

    score_value = get_summary_value(
        "Overall Health Score (%)"
    )

    total_value = get_summary_value(
        "Total Checks Run"
    )

    pass_value = get_summary_value(
        "Checks Passed"
    )

    fail_value = get_summary_value(
        "Checks Failed"
    )

    st.divider()

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)

    kpi1.metric(
        "Overall Health Score",
        score_value,
    )

    kpi2.metric(
        "Total Checks",
        total_value,
    )

    kpi3.metric(
        "Passed",
        pass_value,
    )

    kpi4.metric(
        "Failed",
        fail_value,
    )

    # ========================================================
    # CHARTS
    # ========================================================

    st.subheader("📊 Audit Analytics")

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:

        fig_pie = px.pie(
            df_results,
            names="Status",
            title="Pass vs Fail Ratio",
            color="Status",
            color_discrete_map={
                "Pass": "#2ecc71",
                "Fail": "#e74c3c",
            },
        )

        st.plotly_chart(
            fig_pie,
            use_container_width=True,
        )

    with chart_col2:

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
            use_container_width=True,
        )

    # ========================================================
    # DETAILED RESULTS
    # ========================================================

    st.subheader("📋 Detailed Audit Parameters")

    st.dataframe(
        df_results,
        use_container_width=True,
        hide_index=True,
    )

    # ========================================================
    # ERRORS
    # ========================================================

    st.subheader("⚠️ Granular Error Traces")

    st.dataframe(
        df_errors,
        use_container_width=True,
        hide_index=True,
    )

    # ========================================================
    # FAILURE SCREENSHOTS
    # ========================================================

    failed_df = df_results[
        df_results["Status"] == "Fail"
    ]

    if not failed_df.empty:

        st.subheader("📸 Screenshots of Failed Checks")

        screenshot_rows = failed_df[
            failed_df["Screenshot Path"] != "N/A"
        ]

        if screenshot_rows.empty:
            st.info(
                "No screenshots available. "
                "The browser or page may have been unavailable."
            )

        else:
            columns = st.columns(2)

            for index, (_, row) in enumerate(
                screenshot_rows.iterrows()
            ):

                screenshot_path = row["Screenshot Path"]

                if os.path.exists(screenshot_path):

                    with columns[index % 2]:

                        st.image(
                            screenshot_path,
                            caption=(
                                f"[{row['Category']}] "
                                f"{row['Check']}"
                            ),
                        )

    # ========================================================
    # EXPORT REPORTS
    # ========================================================

    st.divider()

    st.subheader("📥 Export Complete Reports")

    excel_buffer = io.BytesIO()

    with pd.ExcelWriter(
        excel_buffer,
        engine="openpyxl",
    ) as writer:

        df_summary.to_excel(
            writer,
            sheet_name="Summary_KPIs",
            index=False,
        )

        df_results.to_excel(
            writer,
            sheet_name="Audit_Results",
            index=False,
        )

        df_errors.to_excel(
            writer,
            sheet_name="Error_Details",
            index=False,
        )

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    download_col1, download_col2 = st.columns(2)

    with download_col1:

        st.download_button(
            label="📊 Download Excel Report",
            data=excel_buffer.getvalue(),
            file_name=f"web_health_audit_{timestamp}.xlsx",
            mime=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            ),
        )

    with download_col2:

        st.download_button(
            label="📄 Download TXT Report",
            data=full_txt_report,
            file_name=f"web_health_logs_{timestamp}.txt",
            mime="text/plain",
        )

    st.success("Website health audit completed.")