import io
import os
import re
import hmac
import time
import socket
import shutil
import logging
import ipaddress
import subprocess
import sys
from datetime import datetime
from urllib.parse import urlparse
from pathlib import Path
from uuid import uuid4

import pandas as pd
import streamlit as st
import plotly.express as px
from playwright.sync_api import sync_playwright

st.set_page_config(page_title='WebsiteAudit', page_icon='🔍', layout='wide')
logging.basicConfig(level=logging.INFO)
log = logging.getLogger('WebsiteAudit')
Path('screenshots').mkdir(exist_ok=True)
CHECKS = [
 ('Availability','HTTP Status Healthy','200-399'),
 ('Security & SEO','HTTPS Protocol Active','HTTPS'),
 ('Performance','Total Load Time','< 3 seconds'),
 ('Performance','Server TTFB','< 800 ms'),
 ('Performance','Page Weight','< 5 MB'),
 ('Layout & UI','Header / Nav Visible','Visible'),
 ('Layout & UI','Footer Visible','Visible'),
 ('Layout & UI','All Images Loaded','0 broken'),
 ('Layout & UI','Mobile Responsive','No overflow'),
 ('Navigation','Sampled Links Healthy','0 broken'),
 ('Stability','Zero JS Console Errors','0 errors'),
 ('Stability','Zero Failed Network Requests','0 failures'),
 ('Security & SEO','Page Title Present','Present'),
 ('Security & SEO','Viewport Meta Tag','Present'),
 ('Availability','Page Content Present','Non-empty'),
]

def secret(name, default=None):
    try:
        return st.secrets.get(name, default)
    except Exception:
        return os.environ.get(name, default)

def access():
    expected = secret('AUDITOR_MASTER_PASSWORD')
    if not expected:
        st.error('Set AUDITOR_MASTER_PASSWORD in Streamlit Secrets.')
        st.stop()
    if st.session_state.get('authorized'):
        if st.sidebar.button('Log out'):
            st.session_state.authorized = False
            st.rerun()
        return
    st.title('WebsiteAudit Login')
    with st.form('login'):
        entered = st.text_input('Master password', type='password')
        if st.form_submit_button('Unlock'):
            if hmac.compare_digest(entered, str(expected)):
                st.session_state.authorized = True
                st.rerun()
            st.error('Incorrect password')
    st.stop()

def origin(url):
    p = urlparse(url)
    return p.scheme.lower(), (p.hostname or '').lower(), p.port or (443 if p.scheme == 'https' else 80)

def validate(url):
    try:
        p = urlparse(url)
        allowed = secret('AUDITOR_ALLOWED_HOSTS', [])
        if isinstance(allowed, str):
            allowed = [x.strip() for x in allowed.split(',')]
        if p.scheme not in ('https', 'http') or not p.hostname or p.username or p.password or p.port not in (None, 80, 443):
            return False, 'Invalid URL or blocked port.'
        if p.hostname.lower() not in {str(x).strip().lower() for x in allowed}:
            return False, 'Host not in AUDITOR_ALLOWED_HOSTS.'
        addresses = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == 'https' else 80), type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
            return False, 'Non-public destination blocked.'
        return True, 'OK'
    except Exception as exc:
        return False, str(exc)

def configure_fontconfig():
    config = '/etc/fonts/fonts.conf'
    if not os.path.isfile(config):
        raise RuntimeError('Missing /etc/fonts/fonts.conf. Add fontconfig and fontconfig-config to packages.txt, then rebuild Streamlit Cloud.')
    os.environ['FONTCONFIG_FILE'] = config
    os.environ['FONTCONFIG_PATH'] = '/etc/fonts'
    binary = shutil.which('fc-match')
    if not binary:
        raise RuntimeError('fc-match missing. Add fontconfig to packages.txt.')
    result = subprocess.run([binary, 'sans-serif'], capture_output=True, text=True, timeout=10)
    if result.returncode or not result.stdout.strip():
        raise RuntimeError('Fontconfig failed: ' + result.stderr[-1000:])
    log.info('Fontconfig verified: %s', result.stdout.strip())
    return result.stdout.strip()

@st.cache_resource(show_spinner='Installing Chromium...')
def install_browser():
    result = subprocess.run([sys.executable, '-m', 'playwright', 'install', '--only-shell', 'chromium'], capture_output=True, text=True, timeout=240)
    if result.returncode:
        raise RuntimeError(result.stderr[-2000:])
    return True

def screenshot(page):
    try:
        if page and not page.is_closed():
            path = 'screenshots/' + uuid4().hex + '.png'
            page.screenshot(path=path, timeout=3000)
            return path
    except Exception as exc:
        log.warning('Screenshot unavailable: %s', exc)
    return 'N/A'

def clean_cell(value):
    if not isinstance(value, str):
        return value
    value = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', value)[:32760]
    if value.lstrip().startswith(('=', '+', '-', '@')):
        value = "'" + value
    return value

def export_excel(*frames):
    out = io.BytesIO()
    with pd.ExcelWriter(out, engine='openpyxl') as writer:
        for name, frame in zip(('Summary', 'Audit Results', 'Errors'), frames):
            cleaned = frame.copy()
            for col in cleaned.columns:
                cleaned[col] = cleaned[col].map(clean_cell)
            cleaned.to_excel(writer, sheet_name=name, index=False)
    return out.getvalue()

def audit(url, username='', password=''):
    planned = list(CHECKS)
    if username and password:
        planned.append(('Availability', 'Authentication Flow', 'Verified login'))
    rows, errors, completed = [], [], set()
    page = context = browser = None
    js_errors, network_errors = [], []
    started = datetime.now().isoformat(timespec='seconds')
    def record(category, name, expected, actual, passed=None, details=''):
        key = (category, name)
        if key in completed:
            return
        completed.add(key)
        status = 'Not assessed' if passed is None else ('Pass' if passed else 'Fail')
        rows.append({'Timestamp': started, 'Target URL': url, 'Category': category, 'Check': name,
                     'Expected': expected, 'Actual': str(actual), 'Status': status,
                     'Details': str(details), 'Screenshot': screenshot(page) if passed is False else 'N/A'})
    def check(cat, name, expected, fn):
        try:
            passed, actual, detail = fn()
            record(cat, name, expected, actual, passed, detail)
        except Exception as exc:
            errors.append({'Error Type': 'Check error', 'Detail': name + ': ' + str(exc)[:1500]})
            record(cat, name, expected, 'Error', None, str(exc)[:300])
    try:
        configure_fontconfig()
        install_browser()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'])
            context = browser.new_context(viewport={'width': 1280, 'height': 720}, service_workers='block')
            page = context.new_page()
            page.set_default_timeout(8000)
            page.on('pageerror', lambda err: js_errors.append(str(err)))
            page.on('console', lambda msg: js_errors.append(msg.text) if msg.type == 'error' else None)
            page.on('response', lambda res: network_errors.append(str(res.status) + ': ' + res.url) if res.status >= 400 else None)
            allowed = origin(url)
            def route_request(route):
                purl = route.request.url
                if urlparse(purl).scheme in ('data', 'blob') or (urlparse(purl).scheme in ('http', 'https') and origin(purl) == allowed):
                    route.continue_()
                else:
                    route.abort()
            context.route('**/*', route_request)
            t0 = time.monotonic()
            response = page.goto(url, wait_until='domcontentloaded', timeout=30000)
            elapsed = round(time.monotonic() - t0, 2)
            status = response.status if response else 0
            record('Availability', 'HTTP Status Healthy', '200-399', status, 200 <= status < 400)
            record('Security & SEO', 'HTTPS Protocol Active', 'HTTPS', page.url, page.url.startswith('https://'))
            if username and password:
                def login_check():
                    user = page.locator("input[type='email'],input[name*='user'],input[type='text']").first
                    pw = page.locator("input[type='password']").first
                    if not user.count() or not pw.count():
                        return None, 'Form not found', 'Login selectors not present'
                    user.fill(username)
                    pw.fill(password)
                    pw.press('Enter')
                    return None, 'Submitted', 'Authentication success requires site-specific verification'
                check('Availability', 'Authentication Flow', 'Verified login', login_check)
            record('Performance', 'Total Load Time', '< 3 seconds', str(elapsed) + 's', elapsed < 3, 'DOM content loaded (not full page load)')
            timing = page.evaluate('''() => {const n=performance.getEntriesByType('navigation')[0]; return n ? {ttfb:n.responseStart-n.requestStart,bytes:n.transferSize} : null}''')
            ttfb = round(timing['ttfb']) if timing and timing['ttfb'] > 0 else None
            weight = round(timing['bytes'] / 1048576, 2) if timing and timing['bytes'] > 0 else None
            record('Performance', 'Server TTFB', '< 800 ms', ttfb if ttfb is not None else 'Unavailable', ttfb < 800 if ttfb is not None else None)
            record('Performance', 'Page Weight', '< 5 MB', weight if weight is not None else 'Unavailable', weight < 5 if weight is not None else None, 'Navigation transfer size only; not full page weight')
            check('Layout & UI', 'Header / Nav Visible', 'Visible', lambda: (page.locator('header,nav,[role=banner]').first.is_visible(), 'Checked', 'Header/nav visibility'))
            check('Layout & UI', 'Footer Visible', 'Visible', lambda: (page.locator('footer,[role=contentinfo]').first.is_visible(), 'Checked', 'Footer visibility'))
            broken = page.evaluate('''() => [...document.images].filter(i => !i.complete || i.naturalWidth===0).map(i=>i.src)''')
            record('Layout & UI', 'All Images Loaded', '0 broken', len(broken), not broken)
            for item in broken:
                errors.append({'Error Type': 'Broken image', 'Detail': item})
            page.set_viewport_size({'width': 375, 'height': 812})
            overflow = page.evaluate('''() => document.documentElement.scrollWidth > innerWidth''')
            record('Layout & UI', 'Mobile Responsive', 'No overflow', overflow, not overflow, 'Horizontal overflow check only')
            page.set_viewport_size({'width': 1280, 'height': 720})
            links = page.evaluate('''() => [...document.querySelectorAll('a[href]')].map(a=>a.href).filter(h=>/^https?:/.test(h)).slice(0,10)''')
            failures, tested = [], 0
            for link in dict.fromkeys(links):
                if origin(link) != allowed:
                    continue
                tested += 1
                try:
                    r = context.request.get(link, timeout=5000, max_redirects=0)
                    if r.status >= 400:
                        failures.append(str(r.status) + ' ' + link)
                except Exception as exc:
                    failures.append(link + ': ' + str(exc))
            record('Navigation', 'Sampled Links Healthy', '0 broken', f'{len(failures)}/{tested}', not failures if tested else None, 'Same-origin links sampled')
            for item in failures:
                errors.append({'Error Type': 'Link failure', 'Detail': item})
            record('Stability', 'Zero JS Console Errors', '0 errors', len(js_errors), not js_errors)
            record('Stability', 'Zero Failed Network Requests', '0 failures', len(network_errors), not network_errors, 'HTTP error responses; blocked requests not included')
            errors.extend({'Error Type': 'Console', 'Detail': x} for x in js_errors)
            errors.extend({'Error Type': 'HTTP error', 'Detail': x} for x in network_errors)
            title = page.title().strip()
            record('Security & SEO', 'Page Title Present', 'Present', title or 'Empty', bool(title))
            viewport = page.locator("meta[name='viewport']").count() > 0
            record('Security & SEO', 'Viewport Meta Tag', 'Present', viewport, viewport)
            text = page.locator('body').inner_text().strip()
            record('Availability', 'Page Content Present', 'Non-empty', len(text), bool(text))
    except Exception as exc:
        log.exception('Audit interrupted')
        errors.append({'Error Type': 'Audit interrupted', 'Detail': str(exc)[:4000]})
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
    for cat, name, expected in planned:
        if (cat, name) not in completed:
            record(cat, name, expected, 'Not executed', None, 'Audit interrupted; not a website failure')
    results = pd.DataFrame(rows)
    errdf = pd.DataFrame(errors, columns=['Error Type', 'Detail'])
    passed = int((results.Status == 'Pass').sum())
    failed = int((results.Status == 'Fail').sum())
    unknown = int((results.Status == 'Not assessed').sum())
    score = 'N/A (incomplete)' if unknown else f'{round(passed / len(results) * 100)}%'
    summary = pd.DataFrame({'Parameter': ['Target URL', 'Timestamp', 'Health Score', 'Passed', 'Failed', 'Not assessed'],
                            'Value': [url, started, score, passed, failed, unknown]})
    txt = '\n\n'.join([summary.to_string(index=False), results.to_string(index=False), errdf.to_string(index=False)])
    return summary, results, errdf, txt

access()
st.title('🔍 Automated Website Health Auditor')
st.info('Only audit websites you own or are authorized to test.')
with st.expander('Browser and font diagnostics'):
    st.write('Fontconfig file exists:', os.path.isfile('/etc/fonts/fonts.conf'))
    st.write('fc-match available:', bool(shutil.which('fc-match')))
    if st.button('Check Fontconfig'):
        try:
            st.success(configure_fontconfig())
        except Exception as exc:
            st.error(str(exc))
with st.form('audit_form'):
    url = st.text_input('Website URL', 'https://amitdhaulan.github.io/GoogleBusiness/').strip()
    user = st.text_input('Username (optional)')
    password = st.text_input('Password (optional)', type='password')
    submit = st.form_submit_button('Run audit', type='primary')
if submit:
    if bool(user) != bool(password):
        st.error('Enter both username and password or neither.')
        st.stop()
    valid, reason = validate(url)
    if not valid:
        st.error(reason)
        st.stop()
    with st.spinner('Auditing website...'):
        summary, results, errors, txt = audit(url, user, password)
    vals = dict(zip(summary.Parameter, summary.Value))
    if 'incomplete' in str(vals['Health Score']):
        st.warning('Audit incomplete. Check errors and Fontconfig diagnostics.')
    cols = st.columns(4)
    for col, label in zip(cols, ('Health Score', 'Passed', 'Failed', 'Not assessed')):
        col.metric(label, vals[label])
    st.dataframe(results, use_container_width=True, hide_index=True)
    st.subheader('Results by status')
    fig = px.pie(
        results,
        names='Status',
        title='Website Audit Results',
        color='Status',
        color_discrete_map={
            'Pass': '#2ECC71',
            'Fail': '#E74C3C',
            'Not assessed': '#95A5A6',
        },
        hole=0.35,
    )
    fig.update_traces(textinfo='percent+label', textposition='inside')
    st.plotly_chart(fig, width='stretch')
    st.subheader('Errors')
    st.dataframe(errors, use_container_width=True, hide_index=True)
    for path in results.Screenshot:
        if path != 'N/A' and os.path.isfile(path):
            st.image(path, caption=path)
    st.download_button('Download Excel', export_excel(summary, results, errors), 'website_audit.xlsx', mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    st.download_button('Download TXT', txt, 'website_audit.txt', mime='text/plain')
