import streamlit as st
import re
import io
import json
import time
from datetime import datetime

# ------------------------- App Config -------------------------
APP_NAME = "SentinelX"
SCAN_DEPTH = "normal"       # fixed default
PATCH_MODE = "suggest"

st.set_page_config(
    page_title=APP_NAME,
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ------------------------- Global Styling -------------------------
st.markdown("""
<style>
/* Hide sidebar */
[data-testid="stSidebar"] {display: none;}
/* Hero header */
.hero {
  text-align: center;
  padding: 2rem 1rem 1.5rem 1rem;
  border-radius: 16px;
  background: linear-gradient(90deg, #1f2937, #111827);
  box-shadow: 0 0 25px rgba(0,255,180,0.25);
}
.hero h1 {
  font-size: 3rem;
  background: -webkit-linear-gradient(45deg, #22d3ee, #4ade80);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  margin-bottom: 0.5rem;
}
.hero p {
  color: #cbd5e1;
  font-size: 1.1rem;
}
/* Tabs */
.stTabs [role="tablist"] {
  justify-content: center;
  gap: 1rem;
}
.stTabs [role="tab"] {
  background: #1e293b;
  padding: 0.6rem 1.2rem;
  border-radius: 12px;
  color: #e2e8f0;
  font-weight: 600;
  transition: 0.3s;
}
.stTabs [role="tab"]:hover {
  background: #334155;
}
.stTabs [aria-selected="true"] {
  background: linear-gradient(135deg,#22d3ee,#4ade80);
  color: black !important;
}
/* Buttons */
div.stButton > button {
  border-radius: 12px;
  padding: 0.6rem 1rem;
  font-weight: 600;
  border: none;
  transition: all 0.2s ease-in-out;
}
div.stButton > button:hover {
  transform: scale(1.03);
  box-shadow: 0 0 15px rgba(34,211,238,0.5);
}
/* Card styling */
.report-card {
  border-radius: 12px;
  padding: 1rem;
  margin-top: 1rem;
  background: rgba(255,255,255,0.03);
  border: 1px solid rgba(255,255,255,0.1);
}
</style>
""", unsafe_allow_html=True)

# ------------------------- Hero Section -------------------------
st.markdown(f"""
<div class="hero">
  <h1>🛡️ {APP_NAME}</h1>
  <p>Next-gen AI Security Dashboard — Scan • Detect • Patch</p>
</div>
""", unsafe_allow_html=True)

# ------------------------- Helpers -------------------------
TAB_SQLI = "SQL Injection"
TAB_CSRF = "CSRF"
TAB_LEAKS = "Sensitive Data Leak"
TABS = [TAB_SQLI, TAB_CSRF, TAB_LEAKS]

if "reports" not in st.session_state:
    st.session_state.reports = {t: None for t in TABS}
if "patched" not in st.session_state:
    st.session_state.patched = {t: None for t in TABS}

ALLOWED_EXTS = ["py", "js", "jsx", "ts", "tsx", "sql", "html", "htm", "txt", "env"]

def read_bytes_as_text(uploaded_file) -> str:
    if not uploaded_file:
        return ""
    bytes_data = uploaded_file.read()
    try:
        return bytes_data.decode("utf-8")
    except Exception:
        return bytes_data.decode("latin-1", errors="replace")

def simulate_progress(label: str, depth: str):
    prog = st.progress(0, text=label)
    steps = {"fast": 20, "normal": 35, "deep": 50}[depth]
    for i in range(steps + 1):
        time.sleep(0.01 if depth == "fast" else (0.02 if depth == "normal" else 0.03))
        prog.progress(int(i * 100 / steps), text=label)

def build_report(tab_name: str, findings: list, content: str) -> dict:
    return {
        "tab": tab_name,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "findings": findings,
        "summary": {
            "count": len(findings),
            "severity_breakdown": {
                s: sum(1 for f in findings if f["severity"] == s)
                for s in ["LOW", "MEDIUM", "HIGH"]
            },
        },
        "sample": content[:5000],
    }

# ------------------------- Scanners -------------------------
def scan_sqli(content: str) -> list:
    findings = []
    lines = content.splitlines()
    for i, line in enumerate(lines, start=1):
        if re.search(r"(?i)(select|update|delete|insert).*['\"]\s*\+\s*\w", line):
            findings.append({
                "line": i, "severity": "HIGH", "issue": "String-concatenated SQL",
                "snippet": line.strip(), "recommendation": "Use parameterized queries."
            })
    return findings

def patch_sqli(content: str, mode: str) -> str:
    return re.sub(r"(['\"]).*?(SELECT|UPDATE|DELETE|INSERT).*?\1\s*\+\s*(\w+)", 
                  "'-- PARAMETRIZE THIS QUERY --'", content, flags=re.IGNORECASE)

def scan_csrf(content: str) -> list:
    findings = []
    forms = list(re.finditer(r"<form[^>]*>([\s\S]*?)</form>", content, flags=re.IGNORECASE))
    for m in forms:
        body = m.group(1)
        if not re.search(r"csrf|token", body, flags=re.IGNORECASE):
            findings.append({
                "line": content[: m.start()].count("\n") + 1,
                "severity": "HIGH", "issue": "Form without CSRF token",
                "snippet": body.strip(), "recommendation": "Add CSRF hidden field and validate."
            })
    return findings

def patch_csrf(content: str, mode: str) -> str:
    return re.sub(r"<form[^>]*>([\s\S]*?)</form>",
                  lambda m: m.group(0).replace("</form>", 
                                               '<input type="hidden" name="csrf_token" value="{{ csrf_token }}"></form>'),
                  content, flags=re.IGNORECASE)

SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key", re.compile(r"-----BEGIN .*PRIVATE KEY-----")),
    ("Password", re.compile(r"(?i)(password|pwd)\s*[:=]\s*['\"][^'\"]+['\"]")),
]

def scan_leaks(content: str) -> list:
    findings = []
    for name, pat in SECRET_PATTERNS:
        for m in pat.finditer(content):
            line = content[: m.start()].count("\n") + 1
            findings.append({
                "line": line, "severity": "HIGH", "issue": name,
                "snippet": content[m.start(): m.start()+100], 
                "recommendation": "Remove secrets from source and rotate."
            })
    return findings

def patch_leaks(content: str, mode: str) -> str:
    return re.sub(r"(?im)^(.*(?:SECRET|TOKEN|PASSWORD|KEY).*)=(.*)$", r"\1=__REDACTED__", content)

# ------------------------- Tab Handler -------------------------
def handle_tab(tab_name: str, scanner, patcher):
    st.subheader(tab_name)
    col_left, col_right = st.columns([2, 1])

    with col_left:
        upload = st.file_uploader("📂 Upload file", type=ALLOWED_EXTS, key=f"up_{tab_name}")
        content = read_bytes_as_text(upload) if upload else ""
        text = st.text_area("Or paste code here 👇", value=content, height=200, key=f"txt_{tab_name}")

        c1, c2 = st.columns(2)
        with c1:
            if st.button("🔍 Scan", key=f"scan_{tab_name}"):
                simulate_progress("Scanning...", SCAN_DEPTH)
                st.session_state.reports[tab_name] = build_report(tab_name, scanner(text), text)
        with c2:
            if st.button("🛠️ Patch", key=f"patch_{tab_name}"):
                simulate_progress("Patching...", SCAN_DEPTH)
                st.session_state.patched[tab_name] = patcher(text, PATCH_MODE)

        st.markdown("---")
        report = st.session_state.reports.get(tab_name)
        if report:
            with st.container():
                if report["findings"]:
                    st.success(f"✅ Found {report['summary']['count']} issue(s).")
                    for f in report["findings"]:
                        with st.expander(f"🔎 {f['severity']} • Line {f['line']}: {f['issue']}"):
                            st.code(f["snippet"], language="text")
                            st.write("💡 Fix:", f["recommendation"])
                else:
                    st.info("No issues detected 🎉")

                st.download_button("⬇️ Download Report (JSON)",
                                data=json.dumps(report, indent=2).encode(),
                                file_name=f"report_{tab_name.lower()}.json",
                                mime="application/json")

    with col_right:
        st.markdown("### 📝 Patched Preview")
        patched = st.session_state.patched.get(tab_name)
        if patched:
            st.code(patched[:5000], language="text")
            st.download_button("⬇️ Download Patched", data=patched.encode(),
                               file_name=f"patched_{tab_name.lower()}.txt", mime="text/plain")
        else:
            st.info("Run Auto-Patch to preview changes.")

# ------------------------- Tabs -------------------------
tab1, tab2, tab3 = st.tabs([f"1️⃣ {TAB_SQLI}", f"2️⃣ {TAB_CSRF}", f"3️⃣ {TAB_LEAKS}"])
with tab1: handle_tab(TAB_SQLI, scan_sqli, patch_sqli)
with tab2: handle_tab(TAB_CSRF, scan_csrf, patch_csrf)
with tab3: handle_tab(TAB_LEAKS, scan_leaks, patch_leaks)

st.divider()
st.caption(f"© {datetime.utcnow().year} {APP_NAME} Demo. Built for hackathon ⚡")

