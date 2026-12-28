"""WebsiteAudit customer UI. Deploy only behind a network egress policy blocking internal/metadata IPs."""
import io
import os
import re
import sys
import time
import hmac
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

st.set_page_config(page_title="Website Health Auditor", page_icon="🔍", layout="wide")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("WebsiteAudit")
Path("screenshots").mkdir(exist_ok=True)
CHECKS = [
 ("Availability","HTTP Status Healthy","200-399"),
 ("Security & SEO","HTTPS Protocol Active","HTTPS"),
 ("Performance","Total Load Time","< 3 seconds"),
 ("Performance","Server TTFB","< 800 ms"),
 ("Performance","Page Weight","< 5 MB"),
 ("Layout & UI","Header / Nav Visible","Visible"),
 ("Layout & UI","Footer Visible","Visible"),
 ("Layout & UI","All Images Loaded","0 broken"),
 ("Layout & UI","Mobile Responsive","No overflow"),
 ("Navigation","Sampled Links Healthy","0 broken"),
 ("Stability","Zero JS Console Errors","0 errors"),
 ("Stability","Zero Failed Network Requests","0 failures"),
 ("Security & SEO","Page Title Present","Present"),
 ("Security & SEO","Viewport Meta Tag","Present"),
 ("Availability","Page Content Present","Non-empty"),
]

def secret(name):
    try:
        return st.secrets.get(name)
    except Exception:
        return os.environ.get(name)

def normalize_url(raw):
    """Normalize customer input without relaxing destination restrictions."""
    value = raw.strip()
    if not value:
        return value
    # Only add HTTPS when the customer has not supplied a URL scheme.
    if "://" not in value:
        value = "https://" + value
    # Fragments are browser-side identifiers and are not part of the audit target.
    return urldefrag(value).url

def public_url(url):
    try:
        p = urlparse(url)
        if p.scheme != "https" or not p.hostname or p.port not in (None,443) or p.username or p.password or p.fragment:
            return False, "Use a public HTTPS URL on port 443, without credentials or fragments."
        if len(url)>2048 or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}",p.hostname) or "." not in p.hostname:
            return False,"Enter a valid domain name, not an IP address."
        if p.hostname.endswith(".") or ".." in p.hostname or any(not label or label[0]=="-" or label[-1]=="-" for label in p.hostname.split(".")):
            return False,"Invalid hostname."
        addrs = socket.getaddrinfo(p.hostname,443,type=socket.SOCK_STREAM)
        if not addrs or any(not ipaddress.ip_address(a[4][0]).is_global for a in addrs):
            return False,"Private or reserved destinations are blocked."
        return True,"OK"
    except Exception as exc:
        return False,"URL validation failed: " + str(exc)

def fonts_ready():
    if not os.path.isfile('/etc/fonts/fonts.conf') or not shutil.which('fc-match'):
        raise RuntimeError('Fontconfig missing. Keep fontconfig and fontconfig-config in packages.txt.')
    os.environ['FONTCONFIG_FILE']='/etc/fonts/fonts.conf'
    os.environ['FONTCONFIG_PATH']='/etc/fonts'
    result=subprocess.run(['fc-match','sans-serif'],capture_output=True,text=True,timeout=10)
    if result.returncode or not result.stdout.strip():
        raise RuntimeError('Fontconfig verification failed: '+result.stderr[-400:])
    return result.stdout.strip()

@st.cache_resource(show_spinner="Preparing browser...")
def install_browser():
    r=subprocess.run([sys.executable,'-m','playwright','install','--only-shell','chromium'],capture_output=True,text=True,timeout=240)
    if r.returncode:
        raise RuntimeError('Chromium installation failed: '+r.stderr[-1200:])
    return True

def screenshot(page):
    try:
        if page is not None and not page.is_closed():
            path='screenshots/'+uuid4().hex+'.png'
            page.screenshot(path=path,timeout=2500)
            return path
    except Exception:
        pass
    return 'N/A'

def excel_safe(v):
    if isinstance(v,str):
        v=re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]','',v)[:32760]
        if v.lstrip().startswith(('=','+','-','@')):
            v="'"+v
    return v

def excel_report(summary,results,errors):
    out=io.BytesIO()
    with pd.ExcelWriter(out,engine='openpyxl') as writer:
        for name,df in [('Summary',summary),('Audit Results',results),('Errors',errors)]:
            clean=df.copy()
            for col in clean.columns:
                clean[col]=clean[col].map(excel_safe)
            clean.to_excel(writer,sheet_name=name,index=False)
    return out.getvalue()

def audit(url):
    rows=[];errors=[];completed=set();page=context=browser=None
    js=[];http_errors=[]
    stamp=datetime.now(timezone.utc).isoformat(timespec='seconds')
    host=urlparse(url).hostname
    def record(cat,name,expected,actual,passed=None,details=''):
        if (cat,name) in completed:return
        completed.add((cat,name))
        status='Not assessed' if passed is None else ('Pass' if passed else 'Fail')
        rows.append({'Timestamp':stamp,'Target URL':url,'Category':cat,'Check':name,'Expected':expected,
                     'Actual':str(actual),'Status':status,'Details':str(details),
                     'Screenshot':screenshot(page) if passed is False else 'N/A'})
    def checked(cat,name,expected,fn):
        try:
            passed,actual,detail=fn()
            record(cat,name,expected,actual,passed,detail)
        except Exception as exc:
            errors.append({'Error Type':'Check error','Detail':name+': '+str(exc)[:600]})
            record(cat,name,expected,'Unavailable',None,str(exc)[:250])
    try:
        fonts_ready();install_browser()
        with sync_playwright() as p:
            browser=p.chromium.launch(headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
            context=browser.new_context(viewport={'width':1280,'height':720},service_workers='block',accept_downloads=False)
            page=context.new_page();page.set_default_timeout(7000)
            page.on('pageerror',lambda e:js.append(str(e)))
            page.on('console',lambda m:js.append(m.text) if m.type=='error' else None)
            page.on('response',lambda r:http_errors.append(f'{r.status}: {r.url}') if r.status>=400 else None)
            # Same-origin, HTTPS-only, GET-only. DNS rebinding still requires network egress controls.
            def guard(route):
                req=route.request;rp=urlparse(req.url)
                if rp.scheme=='https' and rp.hostname==host and rp.port in (None,443) and req.method=='GET':
                    route.continue_()
                else:route.abort()
            context.route('**/*',guard)
            started=time.monotonic()
            response=page.goto(url,wait_until='domcontentloaded',timeout=25000)
            elapsed=round(time.monotonic()-started,2)
            final=urlparse(page.url)
            if final.scheme!='https' or final.hostname!=host:
                raise RuntimeError('Navigation left the authorized HTTPS host.')
            code=response.status if response else 0
            record('Availability','HTTP Status Healthy','200-399',code,200<=code<400)
            record('Security & SEO','HTTPS Protocol Active','HTTPS',page.url,True)
            record('Performance','Total Load Time','< 3 seconds',f'{elapsed}s',elapsed<3,'DOM readiness, not full load')
            nav=page.evaluate("""() => {let n=performance.getEntriesByType('navigation')[0];return n?{ttfb:n.responseStart-n.requestStart,bytes:n.transferSize}:null} """)
            ttfb=round(nav['ttfb']) if nav and nav['ttfb']>0 else None
            weight=round(nav['bytes']/1048576,2) if nav and nav['bytes']>0 else None
            record('Performance','Server TTFB','< 800 ms',ttfb if ttfb is not None else 'Unavailable',ttfb<800 if ttfb is not None else None)
            record('Performance','Page Weight','< 5 MB',weight if weight is not None else 'Unavailable',weight<5 if weight is not None else None,'Navigation transfer only')
            checked('Layout & UI','Header / Nav Visible','Visible',lambda:(page.locator('header,nav,[role=banner]').first.is_visible(),'Checked','Header/navigation'))
            checked('Layout & UI','Footer Visible','Visible',lambda:(page.locator('footer,[role=contentinfo]').first.is_visible(),'Checked','Footer'))
            broken=page.evaluate("""() => [...document.images].filter(i=>!i.complete||i.naturalWidth===0).map(i=>i.src)""")
            record('Layout & UI','All Images Loaded','0 broken',len(broken),not broken)
            errors.extend({'Error Type':'Broken image','Detail':x} for x in broken)
            page.set_viewport_size({'width':375,'height':812})
            overflow=page.evaluate('() => document.documentElement.scrollWidth > innerWidth')
            record('Layout & UI','Mobile Responsive','No overflow',overflow,not overflow,'Horizontal overflow check')
            page.set_viewport_size({'width':1280,'height':720})
            links=page.evaluate("""() => [...document.querySelectorAll('a[href]')].map(a=>a.href).filter(x=>/^https?:/.test(x)).slice(0,10)""")
            record('Navigation','Sampled Links Healthy','0 broken',len(links),None,'Link availability not tested in public mode')
            record('Stability','Zero JS Console Errors','0 errors',len(js),not js)
            record('Stability','Zero Failed Network Requests','0 failures',len(http_errors),not http_errors,'HTTP errors observed; blocked resources excluded')
            errors.extend({'Error Type':'JS console','Detail':x} for x in js)
            errors.extend({'Error Type':'HTTP error','Detail':x} for x in http_errors)
            title=page.title().strip()
            record('Security & SEO','Page Title Present','Present',title or 'Empty',bool(title))
            viewport=page.locator("meta[name='viewport']").count()>0
            record('Security & SEO','Viewport Meta Tag','Present',viewport,viewport)
            body=page.locator('body').inner_text().strip()
            record('Availability','Page Content Present','Non-empty',len(body),bool(body))
    except Exception as exc:
        logger.exception('Audit interrupted')
        errors.append({'Error Type':'Audit interrupted','Detail':str(exc)[:2500]})
    finally:
        page=None
        if context:
            try:context.close()
            except Exception:pass
        if browser:
            try:browser.close()
            except Exception:pass
    for cat,name,expected in CHECKS:
        if (cat,name) not in completed:record(cat,name,expected,'Not executed',None,'Audit interrupted')
    results=pd.DataFrame(rows)
    errdf=pd.DataFrame(errors,columns=['Error Type','Detail'])
    passed=int((results.Status=='Pass').sum());failed=int((results.Status=='Fail').sum());unknown=int((results.Status=='Not assessed').sum())
    score='N/A (partial)' if unknown else f'{round(passed/len(results)*100)}%'
    summary=pd.DataFrame({'Parameter':['Target','Timestamp','Health Score','Passed','Failed','Not assessed'],
                          'Value':[url,stamp,score,passed,failed,unknown]})
    report='\n\n'.join([summary.to_string(index=False),results.to_string(index=False),errdf.to_string(index=False)])
    return summary,results,errdf,report

st.title('🔍 Website Health Audit')
st.write('Enter a public HTTPS website address to check its availability, performance, layout and basic SEO signals.')
st.warning('Use only websites you own or have permission to test. This build requires network-level SSRF protection before public deployment.')
with st.sidebar.expander('Administrator diagnostics'):
    entered=st.text_input('Administrator password',type='password')
    admin=secret('AUDITOR_ADMIN_PASSWORD')
    if admin and entered and hmac.compare_digest(entered,str(admin)):
        if st.button('Check Fontconfig'):
            try:st.success(fonts_ready())
            except Exception as exc:st.error(str(exc))
    elif entered:st.error('Invalid administrator password')
with st.form('audit_form'):
    url=st.text_input('Website URL',placeholder='example.com or https://example.com/#about').strip()
    authorized=st.checkbox('I own or am authorized to audit this website')
    submitted=st.form_submit_button('Run Website Audit',type='primary')
if submitted:
    if not authorized:st.error('Please confirm authorization.');st.stop()
    normalized=normalize_url(url)
    if normalized != url:
        st.info('Using normalized URL: '+normalized)
    url=normalized
    ok,message=public_url(url)
    if not ok:st.error(message);st.stop()
    now=time.monotonic()
    if now-st.session_state.get('last_audit',-100000)<60:
        st.error('This session has reached its audit interval limit.');st.stop()
    st.session_state.last_audit=now
    with st.spinner('Running audit...'):
        summary,results,errors,report=audit(url)
    vals=dict(zip(summary.Parameter,summary.Value))
    if 'partial' in str(vals['Health Score']):st.warning('Partial audit: not all checks could be assessed.')
    cols=st.columns(4)
    for col,key in zip(cols,('Health Score','Passed','Failed','Not assessed')):col.metric(key,vals[key])
    st.dataframe(results,width='stretch',hide_index=True)
    fig=px.pie(results,names='Status',color='Status',hole=.35,title='Audit Results',color_discrete_map={'Pass':'#2ECC71','Fail':'#E74C3C','Not assessed':'#95A5A6'})
    fig.update_traces(textinfo='percent+label')
    st.plotly_chart(fig,width='stretch')
    st.subheader('Errors')
    st.dataframe(errors,width='stretch',hide_index=True)
    for path in results.Screenshot:
        if path!='N/A' and os.path.isfile(path):st.image(path,caption='Failure screenshot')
    st.download_button('Download Excel',excel_report(summary,results,errors),'website_audit.xlsx',mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    st.download_button('Download TXT',report,'website_audit.txt',mime='text/plain')
