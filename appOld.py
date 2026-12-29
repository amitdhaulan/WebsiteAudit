"""Website Health Auditor customer UI.

Security requirement:
Deploy only behind a network egress policy that blocks
internal, private, reserved, and cloud metadata IP addresses.
"""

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
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone
from urllib.parse import urlparse, urldefrag

import pandas as pd
import plotly.express as px
import streamlit as st
from playwright.sync_api import sync_playwright


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Website Health Auditor",
    page_icon="🔍",
    layout="wide"
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("WebsiteAudit")

Path("screenshots").mkdir(exist_ok=True)


# ============================================================
# AUDIT CHECKS
# ============================================================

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
# URL VALIDATION
# ============================================================

def normalize_url(raw):
    """Normalize customer URL input."""
    value = raw.strip()

    if not value:
        return value

    if "://" not in value:
        value = "https://" + value

    return urldefrag(value).url


def public_url(url):
    """Validate that the audit target is a public HTTPS domain."""
    try:
        p = urlparse(url)

        if (
            p.scheme != "https"
            or not p.hostname
            or p.port not in (None, 443)
            or p.username
            or p.password
            or p.fragment
        ):
            return (
                False,
                "Use a public HTTPS URL on port 443, "
                "without credentials or fragments."
            )

        if (
            len(url) > 2048
            or not re.fullmatch(
                r"[a-zA-Z0-9.-]{1,253}",
                p.hostname
            )
            or "." not in p.hostname
        ):
            return (
                False,
                "Enter a valid domain name, not an IP address."
            )

        labels = p.hostname.split(".")

        if (
            p.hostname.endswith(".")
            or ".." in p.hostname
            or any(
                not label
                or label[0] == "-"
                or label[-1] == "-"
                for label in labels
            )
        ):
            return False, "Invalid hostname."

        addrs = socket.getaddrinfo(
            p.hostname,
            443,
            type=socket.SOCK_STREAM
        )

        if not addrs or any(
            not ipaddress.ip_address(a[4][0]).is_global
            for a in addrs
        ):
            return (
                False,
                "Private or reserved destinations are blocked."
            )

        return True, "OK"

    except Exception as exc:
        return False, "URL validation failed: " + str(exc)


# ============================================================
# FONTCONFIG VERIFICATION
# ============================================================

def fonts_ready():
    if (
        not os.path.isfile("/etc/fonts/fonts.conf")
        or not shutil.which("fc-match")
    ):
        raise RuntimeError(
            "Fontconfig missing. Keep fontconfig and "
            "fontconfig-config in packages.txt."
        )

    os.environ["FONTCONFIG_FILE"] = "/etc/fonts/fonts.conf"
    os.environ["FONTCONFIG_PATH"] = "/etc/fonts"

    result = subprocess.run(
        ["fc-match", "sans-serif"],
        capture_output=True,
        text=True,
        timeout=10
    )

    if result.returncode or not result.stdout.strip():
        raise RuntimeError(
            "Fontconfig verification failed: "
            + result.stderr[-400:]
        )

    return result.stdout.strip()


# ============================================================
# PLAYWRIGHT BROWSER INSTALLATION
# ============================================================

@st.cache_resource(show_spinner="Preparing browser...")
def install_browser():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "playwright",
            "install",
            "--only-shell",
            "chromium"
        ],
        capture_output=True,
        text=True,
        timeout=240
    )

    if result.returncode:
        raise RuntimeError(
            "Chromium installation failed: "
            + result.stderr[-1200:]
        )

    return True


# ============================================================
# SCREENSHOT
# ============================================================

def screenshot(page):
    try:
        if page is not None and not page.is_closed():
            path = "screenshots/" + uuid4().hex + ".png"

            page.screenshot(
                path=path,
                timeout=2500
            )

            return path

    except Exception:
        pass

    return "N/A"


# ============================================================
# EXCEL SAFETY
# ============================================================

def excel_safe(value):
    if isinstance(value, str):
        value = re.sub(
            r"[\x00-\x08\x0b\x0c\x0e-\x1f]",
            "",
            value
        )[:32760]

        if value.lstrip().startswith(("=", "+", "-", "@")):
            value = "'" + value

    return value


# ============================================================
# EXCEL REPORT
# ============================================================

def excel_report(summary, results, errors):
    output = io.BytesIO()

    with pd.ExcelWriter(
        output,
        engine="openpyxl"
    ) as writer:

        sheets = [
            ("Summary", summary),
            ("Audit Results", results),
            ("Errors", errors)
        ]

        for name, df in sheets:
            clean = df.copy()

            for col in clean.columns:
                clean[col] = clean[col].map(excel_safe)

            clean.to_excel(
                writer,
                sheet_name=name,
                index=False
            )

    return output.getvalue()


# ============================================================
# HEALTH SCORE CALCULATION
# ============================================================

def calculate_health_score(results):
    """
    Calculate the health score using assessed checks only.

    Pass = contributes to score
    Fail = reduces score
    Not assessed = excluded

    Returns:
        score, passed, failed, unknown, assessed
    """

    passed = int((results["Status"] == "Pass").sum())
    failed = int((results["Status"] == "Fail").sum())

    unknown = int(
        (results["Status"] == "Not assessed").sum()
    )

    assessed = passed + failed

    if assessed > 0:
        health_score = round(
            (passed / assessed) * 100
        )

        score = f"{health_score}%"

    else:
        score = "N/A"

    return score, passed, failed, unknown, assessed


# ============================================================
# WEBSITE AUDIT ENGINE
# ============================================================

def audit(url):

    rows = []
    errors = []
    completed = set()

    page = None
    context = None
    browser = None

    js = []
    http_errors = []

    stamp = datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")

    host = urlparse(url).hostname

    # --------------------------------------------------------
    # RECORD AUDIT RESULT
    # --------------------------------------------------------

    def record(
        cat,
        name,
        expected,
        actual,
        passed=None,
        details=""
    ):

        if (cat, name) in completed:
            return

        completed.add((cat, name))

        if passed is None:
            status = "Not assessed"
        elif passed:
            status = "Pass"
        else:
            status = "Fail"

        rows.append({
            "Timestamp": stamp,
            "Target URL": url,
            "Category": cat,
            "Check": name,
            "Expected": expected,
            "Actual": str(actual),
            "Status": status,
            "Details": str(details),
            "Screenshot": (
                screenshot(page)
                if passed is False
                else "N/A"
            )
        })

    # --------------------------------------------------------
    # SAFE CHECK EXECUTION
    # --------------------------------------------------------

    def checked(cat, name, expected, fn):
        try:
            passed, actual, detail = fn()

            record(
                cat,
                name,
                expected,
                actual,
                passed,
                detail
            )

        except Exception as exc:
            errors.append({
                "Error Type": "Check error",
                "Detail": name + ": " + str(exc)[:600]
            })

            record(
                cat,
                name,
                expected,
                "Unavailable",
                None,
                str(exc)[:250]
            )

    # --------------------------------------------------------
    # START AUDIT
    # --------------------------------------------------------

    try:

        fonts_ready()
        install_browser()

        with sync_playwright() as p:

            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu"
                ]
            )

            context = browser.new_context(
                viewport={
                    "width": 1280,
                    "height": 720
                },
                service_workers="block",
                accept_downloads=False
            )

            page = context.new_page()

            page.set_default_timeout(7000)

            # ------------------------------------------------
            # ERROR LISTENERS
            # ------------------------------------------------

            page.on(
                "pageerror",
                lambda e: js.append(str(e))
            )

            page.on(
                "console",
                lambda m: js.append(m.text)
                if m.type == "error"
                else None
            )

            page.on(
                "response",
                lambda r: http_errors.append(
                    f"{r.status}: {r.url}"
                )
                if r.status >= 400
                else None
            )

            # ------------------------------------------------
            # REQUEST SECURITY GUARD
            # ------------------------------------------------

            def guard(route):

                req = route.request
                rp = urlparse(req.url)

                if (
                    rp.scheme == "https"
                    and rp.hostname == host
                    and rp.port in (None, 443)
                    and req.method == "GET"
                ):
                    route.continue_()

                else:
                    route.abort()

            context.route("**/*", guard)

            # ------------------------------------------------
            # PAGE NAVIGATION
            # ------------------------------------------------

            started = time.monotonic()

            response = page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=25000
            )

            elapsed = round(
                time.monotonic() - started,
                2
            )

            final = urlparse(page.url)

            if (
                final.scheme != "https"
                or final.hostname != host
            ):
                raise RuntimeError(
                    "Navigation left the authorized HTTPS host."
                )

            code = response.status if response else 0

            # ------------------------------------------------
            # AVAILABILITY
            # ------------------------------------------------

            record(
                "Availability",
                "HTTP Status Healthy",
                "200-399",
                code,
                200 <= code < 400
            )

            record(
                "Security & SEO",
                "HTTPS Protocol Active",
                "HTTPS",
                page.url,
                True
            )

            # ------------------------------------------------
            # PERFORMANCE
            # ------------------------------------------------

            record(
                "Performance",
                "Total Load Time",
                "< 3 seconds",
                f"{elapsed}s",
                elapsed < 3,
                "DOM readiness, not full load"
            )

            nav = page.evaluate(
                """() => {
                    let n = performance.getEntriesByType(
                        'navigation'
                    )[0];

                    return n ? {
                        ttfb: n.responseStart - n.requestStart,
                        bytes: n.transferSize
                    } : null;
                }"""
            )

            ttfb = (
                round(nav["ttfb"])
                if nav and nav["ttfb"] > 0
                else None
            )

            weight = (
                round(
                    nav["bytes"] / 1048576,
                    2
                )
                if nav and nav["bytes"] > 0
                else None
            )

            record(
                "Performance",
                "Server TTFB",
                "< 800 ms",
                ttfb if ttfb is not None else "Unavailable",
                (
                    ttfb < 800
                    if ttfb is not None
                    else None
                )
            )

            record(
                "Performance",
                "Page Weight",
                "< 5 MB",
                weight if weight is not None else "Unavailable",
                (
                    weight < 5
                    if weight is not None
                    else None
                ),
                "Navigation transfer only"
            )

            # ------------------------------------------------
            # LAYOUT AND UI
            # ------------------------------------------------

            checked(
                "Layout & UI",
                "Header / Nav Visible",
                "Visible",
                lambda: (
                    page.locator(
                        "header,nav,[role=banner]"
                    ).first.is_visible(),
                    "Checked",
                    "Header/navigation"
                )
            )

            checked(
                "Layout & UI",
                "Footer Visible",
                "Visible",
                lambda: (
                    page.locator(
                        "footer,[role=contentinfo]"
                    ).first.is_visible(),
                    "Checked",
                    "Footer"
                )
            )

            # ------------------------------------------------
            # IMAGE CHECK
            # ------------------------------------------------

            broken = page.evaluate(
                """() => [...document.images]
                    .filter(
                        i => !i.complete || i.naturalWidth === 0
                    )
                    .map(i => i.src)
                """
            )

            record(
                "Layout & UI",
                "All Images Loaded",
                "0 broken",
                len(broken),
                not broken
            )

            errors.extend(
                {
                    "Error Type": "Broken image",
                    "Detail": x
                }
                for x in broken
            )

            # ------------------------------------------------
            # MOBILE RESPONSIVENESS
            # ------------------------------------------------

            page.set_viewport_size({
                "width": 375,
                "height": 812
            })

            overflow = page.evaluate(
                "() => document.documentElement.scrollWidth > innerWidth"
            )

            record(
                "Layout & UI",
                "Mobile Responsive",
                "No overflow",
                overflow,
                not overflow,
                "Horizontal overflow check"
            )

            page.set_viewport_size({
                "width": 1280,
                "height": 720
            })

            # ------------------------------------------------
            # NAVIGATION LINKS
            # ------------------------------------------------

            links = page.evaluate(
                """() => [...document.querySelectorAll('a[href]')]
                    .map(a => a.href)
                    .filter(x => /^https?:/.test(x))
                    .slice(0, 10)
                """
            )

            record(
                "Navigation",
                "Sampled Links Healthy",
                "0 broken",
                len(links),
                None,
                "Link availability not tested in public mode"
            )

            # ------------------------------------------------
            # STABILITY
            # ------------------------------------------------

            record(
                "Stability",
                "Zero JS Console Errors",
                "0 errors",
                len(js),
                not js
            )

            record(
                "Stability",
                "Zero Failed Network Requests",
                "0 failures",
                len(http_errors),
                not http_errors,
                "HTTP errors observed; blocked resources excluded"
            )

            errors.extend(
                {
                    "Error Type": "JS console",
                    "Detail": x
                }
                for x in js
            )

            errors.extend(
                {
                    "Error Type": "HTTP error",
                    "Detail": x
                }
                for x in http_errors
            )

            # ------------------------------------------------
            # SEO
            # ------------------------------------------------

            title = page.title().strip()

            record(
                "Security & SEO",
                "Page Title Present",
                "Present",
                title or "Empty",
                bool(title)
            )

            viewport = (
                page.locator(
                    "meta[name='viewport']"
                ).count() > 0
            )

            record(
                "Security & SEO",
                "Viewport Meta Tag",
                "Present",
                viewport,
                viewport
            )

            # ------------------------------------------------
            # CONTENT
            # ------------------------------------------------

            body = page.locator(
                "body"
            ).inner_text().strip()

            record(
                "Availability",
                "Page Content Present",
                "Non-empty",
                len(body),
                bool(body)
            )

    except Exception as exc:

        logger.exception("Audit interrupted")

        errors.append({
            "Error Type": "Audit interrupted",
            "Detail": str(exc)[:2500]
        })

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

    # --------------------------------------------------------
    # RECORD UNEXECUTED CHECKS
    # --------------------------------------------------------

    for cat, name, expected in CHECKS:

        if (cat, name) not in completed:

            record(
                cat,
                name,
                expected,
                "Not executed",
                None,
                "Audit interrupted"
            )

    # --------------------------------------------------------
    # DATAFRAMES
    # --------------------------------------------------------

    results = pd.DataFrame(rows)

    errdf = pd.DataFrame(
        errors,
        columns=[
            "Error Type",
            "Detail"
        ]
    )

    # --------------------------------------------------------
    # FIXED HEALTH SCORE
    # --------------------------------------------------------

    (
        score,
        passed,
        failed,
        unknown,
        assessed
    ) = calculate_health_score(results)

    summary = pd.DataFrame({
        "Parameter": [
            "Target",
            "Timestamp",
            "Health Score",
            "Passed",
            "Failed",
            "Not assessed",
            "Assessed Checks",
            "Total Checks"
        ],
        "Value": [
            url,
            stamp,
            score,
            passed,
            failed,
            unknown,
            assessed,
            len(results)
        ]
    })

    report = "\n\n".join([
        summary.to_string(index=False),
        results.to_string(index=False),
        errdf.to_string(index=False)
    ])

    return summary, results, errdf, report


# ============================================================
# STREAMLIT USER INTERFACE
# ============================================================

st.title("🔍 Website Health Audit")

st.write(
    "Enter a public HTTPS website address to check its "
    "availability, performance, layout and basic SEO signals."
)

st.warning(
    "Use only websites you own or have permission to test. "
    "This build requires network-level SSRF protection "
    "before public deployment."
)


# ============================================================
# AUDIT FORM
# ============================================================

with st.form("audit_form"):

    url = st.text_input(
        "Website URL",
        placeholder="example.com or https://example.com/#about"
    ).strip()

    authorized = st.checkbox(
        "I own or am authorized to audit this website"
    )

    submitted = st.form_submit_button(
        "Run Website Audit",
        type="primary"
    )


# ============================================================
# RUN AUDIT
# ============================================================

if submitted:

    if not authorized:
        st.error(
            "Please confirm authorization."
        )
        st.stop()

    normalized = normalize_url(url)

    if normalized != url:
        st.info(
            "Using normalized URL: " + normalized
        )

    url = normalized

    ok, message = public_url(url)

    if not ok:
        st.error(message)
        st.stop()

    # --------------------------------------------------------
    # RATE LIMIT
    # --------------------------------------------------------

    now = time.monotonic()

    if (
        now - st.session_state.get(
            "last_audit",
            -100000
        ) < 60
    ):
        st.error(
            "This session has reached its audit interval limit."
        )
        st.stop()

    st.session_state.last_audit = now

    # --------------------------------------------------------
    # EXECUTE AUDIT
    # --------------------------------------------------------

    with st.spinner("Running audit..."):

        summary, results, errors, report = audit(url)

    vals = dict(
        zip(
            summary["Parameter"],
            summary["Value"]
        )
    )

    # --------------------------------------------------------
    # PARTIAL AUDIT WARNING
    # --------------------------------------------------------

    if int(vals["Not assessed"]) > 0:

        st.warning(
            f"Partial audit: {vals['Not assessed']} checks "
            "could not be assessed. "
            "The Health Score is calculated using "
            "completed checks only."
        )

    # --------------------------------------------------------
    # HEALTH SCORE METRICS
    # --------------------------------------------------------

    cols = st.columns(4)

    metric_keys = [
        "Health Score",
        "Passed",
        "Failed",
        "Not assessed"
    ]

    for col, key in zip(cols, metric_keys):

        with col:
            st.metric(
                label=key,
                value=vals[key]
            )

    # --------------------------------------------------------
    # AUDIT RESULTS TABLE
    # --------------------------------------------------------

    st.subheader("Detailed Audit Results")

    st.dataframe(
        results,
        width="stretch",
        hide_index=True
    )

    # --------------------------------------------------------
    # PASS / FAIL CHART
    # --------------------------------------------------------

    fig = px.pie(
        results,
        names="Status",
        color="Status",
        hole=0.35,
        title="Audit Results",
        color_discrete_map={
            "Pass": "#2ECC71",
            "Fail": "#E74C3C",
            "Not assessed": "#95A5A6"
        }
    )

    fig.update_traces(
        textinfo="percent+label"
    )

    st.plotly_chart(
        fig,
        width="stretch"
    )

    # --------------------------------------------------------
    # ERRORS
    # --------------------------------------------------------

    st.subheader("Errors")

    st.dataframe(
        errors,
        width="stretch",
        hide_index=True
    )

    # --------------------------------------------------------
    # FAILURE SCREENSHOTS
    # --------------------------------------------------------

    for path in results["Screenshot"]:

        if (
            path != "N/A"
            and os.path.isfile(path)
        ):
            st.image(
                path,
                caption="Failure screenshot"
            )

    # --------------------------------------------------------
    # DOWNLOAD REPORTS
    # --------------------------------------------------------

    st.subheader("Download Audit Reports")

    excel_data = excel_report(
        summary,
        results,
        errors
    )

    st.download_button(
        label="Download Excel",
        data=excel_data,
        file_name="website_audit.xlsx",
        mime=(
            "application/vnd.openxmlformats-officedocument."
            "spreadsheetml.sheet"
        )
    )

    st.download_button(
        label="Download TXT",
        data=report,
        file_name="website_audit.txt",
        mime="text/plain"
    )
