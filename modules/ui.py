import html
import re

import streamlit as st

THEME = {
    "bg": "#0B1120",
    "sidebar": "#0F172A",
    "card": "#111827",
    "card_hover": "#162033",
    "primary": "#38BDF8",
    "secondary": "#2563EB",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "critical": "#EF4444",
    "text": "#F8FAFC",
    "muted": "#94A3B8",
    "border": "#1E293B",
}

PAGE_ICONS = {
    "Dashboard": "🏠",
    "Phishing Analyzer": "🎣",
    "Security Log Analyzer": "📊",
    "AI Cyber Assistant": "🤖",
    "AI Security Agent": "🧠",
    "Investigation History": "📚",
    "Security Reports": "📄",
}

SECTION_HEADING_RE = re.compile(
    r"^(?:\*{0,2}|#+\s*\*{0,2})(RISK LEVEL|DETECTED INDICATORS|ANALYSIS|RECOMMENDATIONS|LIMITATIONS)\s*:?\*{0,2}\s*(.*)$",
    re.IGNORECASE,
)


def inject_soc_styles():
    st.markdown(
        """
        <style>
        html, body, .stApp {
            background-color: #0B1120;
            color: #F8FAFC;
            font-family: "Inter", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
        }
        * {
            box-sizing: border-box;
        }
        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2.5rem;
            max-width: 1400px;
        }
        [data-testid="stHeader"] {
            background-color: rgba(11, 17, 32, 0.9);
            border-bottom: 1px solid #1E293B;
        }
        [data-testid="stSidebar"] {
            background-color: #0F172A;
            border-right: 1px solid #1E293B;
        }
        [data-testid="stSidebar"] .block-container {
            padding-top: 1.25rem;
        }
        /* Sidebar Brand */
        .soc-brand {
            background: linear-gradient(135deg, #111827 0%, #0F172A 100%);
            border: 1px solid #1E293B;
            border-left: 3px solid #38BDF8;
            border-radius: 10px;
            padding: 0.9rem 1rem;
            margin-bottom: 0.75rem;
        }
        .soc-brand-title {
            color: #F8FAFC;
            font-size: 1.18rem;
            font-weight: 700;
            letter-spacing: -0.01em;
            margin: 0;
        }
        .soc-brand-sub {
            color: #38BDF8;
            font-size: 0.68rem;
            font-weight: 600;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            margin-top: 0.25rem;
        }
        /* Sidebar Radio Navigation */
        [data-testid="stSidebar"] [role="radiogroup"] {
            gap: 0.28rem;
        }
        [data-testid="stSidebar"] [role="radiogroup"] label {
            background-color: transparent;
            border: 1px solid transparent;
            border-radius: 8px;
            padding: 0.45rem 0.7rem;
            margin: 0;
            transition: background-color 0.15s ease, border-color 0.15s ease;
        }
        [data-testid="stSidebar"] [role="radiogroup"] label:hover {
            background-color: #111827;
            border-color: #1E293B;
        }
        [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
            background-color: #111827;
            border-color: #38BDF8;
            box-shadow: inset 3px 0 0 #38BDF8;
        }
        [data-testid="stSidebar"] [role="radiogroup"] label p {
            color: #F8FAFC;
            font-size: 0.9rem;
            font-weight: 500;
        }
        [data-testid="stSidebar"] [role="radiogroup"] label > div:first-child {
            display: none;
        }
        /* Sidebar Status Panel */
        .soc-sidebar-status {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 10px;
            padding: 0.75rem 0.9rem;
            font-size: 0.82rem;
        }
        .soc-status-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.28rem 0;
            border-bottom: 1px solid rgba(30, 41, 59, 0.7);
            color: #94A3B8;
        }
        .soc-status-row:last-child {
            border-bottom: none;
        }
        .soc-dot {
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            margin-right: 0.4rem;
        }
        .soc-sidebar-footer {
            color: #94A3B8;
            font-size: 0.76rem;
            text-align: center;
            margin-top: 0.85rem;
            padding-top: 0.65rem;
            border-top: 1px solid #1E293B;
        }
        /* Page Hero Header */
        .soc-hero {
            background: linear-gradient(135deg, #111827 0%, #0F172A 100%);
            border: 1px solid #1E293B;
            border-left: 4px solid #38BDF8;
            border-radius: 12px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 6px 20px rgba(2, 6, 23, 0.45);
        }
        .soc-hero-flex {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            flex-wrap: wrap;
            gap: 0.85rem;
        }
        .soc-hero-title {
            color: #F8FAFC;
            font-size: 1.65rem;
            font-weight: 700;
            margin: 0;
            letter-spacing: -0.015em;
            line-height: 1.2;
        }
        .soc-hero-sub {
            color: #94A3B8;
            font-size: 0.93rem;
            margin-top: 0.35rem;
            margin-bottom: 0;
        }
        /* KPI Metric Cards */
        .soc-kpi-card {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 12px;
            padding: 1rem 1.15rem;
            box-shadow: 0 4px 14px rgba(2, 6, 23, 0.35);
            transition: border-color 0.2s ease, transform 0.15s ease;
            overflow-wrap: anywhere;
        }
        .soc-kpi-card:hover {
            border-color: #38BDF8;
            transform: translateY(-1px);
        }
        .soc-kpi-label {
            color: #94A3B8;
            font-size: 0.74rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            margin-bottom: 0.45rem;
        }
        .soc-kpi-value {
            color: #F8FAFC;
            font-size: 1.85rem;
            font-weight: 700;
            line-height: 1.1;
        }
        .soc-kpi-sub {
            color: #94A3B8;
            font-size: 0.76rem;
            margin-top: 0.35rem;
        }
        /* Panels & Module Cards */
        .soc-panel {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 12px;
            padding: 1rem 1.2rem;
            margin-bottom: 0.75rem;
            box-shadow: 0 4px 14px rgba(2, 6, 23, 0.3);
            overflow-wrap: anywhere;
        }
        .soc-module-card {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 12px;
            padding: 1rem 1.15rem;
            margin-bottom: 0.5rem;
            min-height: 112px;
            box-shadow: 0 4px 14px rgba(2, 6, 23, 0.3);
            transition: border-color 0.2s ease, background-color 0.2s ease;
            overflow-wrap: anywhere;
        }
        .soc-module-card:hover {
            border-color: #38BDF8;
            background-color: #162033;
        }
        .soc-module-title {
            color: #F8FAFC;
            font-size: 1rem;
            font-weight: 600;
            margin-bottom: 0.35rem;
        }
        .soc-module-desc {
            color: #94A3B8;
            font-size: 0.85rem;
            line-height: 1.45;
        }
        .soc-section-title {
            color: #F8FAFC;
            font-size: 1.08rem;
            font-weight: 600;
            border-left: 3px solid #38BDF8;
            padding-left: 0.65rem;
            margin-top: 0.5rem;
            margin-bottom: 0.8rem;
        }
        .soc-empty {
            background-color: #111827;
            border: 1px dashed #1E293B;
            border-radius: 12px;
            padding: 1.4rem;
            text-align: center;
            color: #94A3B8;
        }
        /* Badges */
        .soc-badge {
            display: inline-block;
            padding: 0.18rem 0.6rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 600;
            letter-spacing: 0.02em;
            margin-right: 0.35rem;
            margin-bottom: 0.2rem;
        }
        .badge-ok {
            background-color: rgba(34, 197, 94, 0.15);
            color: #4ADE80;
            border: 1px solid rgba(34, 197, 94, 0.35);
        }
        .badge-fail {
            background-color: rgba(239, 68, 68, 0.15);
            color: #F87171;
            border: 1px solid rgba(239, 68, 68, 0.38);
        }
        .badge-high {
            background-color: rgba(239, 68, 68, 0.18);
            color: #FCA5A5;
            border: 1px solid rgba(239, 68, 68, 0.45);
        }
        .badge-medium {
            background-color: rgba(245, 158, 11, 0.16);
            color: #FBBF24;
            border: 1px solid rgba(245, 158, 11, 0.4);
        }
        .badge-low {
            background-color: rgba(34, 197, 94, 0.15);
            color: #4ADE80;
            border: 1px solid rgba(34, 197, 94, 0.35);
        }
        .badge-info {
            background-color: rgba(56, 189, 248, 0.14);
            color: #38BDF8;
            border: 1px solid rgba(56, 189, 248, 0.35);
        }
        .badge-accent {
            background-color: rgba(37, 99, 235, 0.2);
            color: #93C5FD;
            border: 1px solid rgba(37, 99, 235, 0.45);
        }
        .badge-muted {
            background-color: rgba(148, 163, 184, 0.12);
            color: #94A3B8;
            border: 1px solid #1E293B;
        }
        /* Risk Banner */
        .soc-risk-banner {
            border-radius: 10px;
            padding: 0.85rem 1.1rem;
            margin-bottom: 0.85rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.5rem;
        }
        /* Streamlit Native Controls Polishing */
        .stTextArea textarea, .stTextInput input, .stDateInput input {
            background-color: #111827 !important;
            color: #F8FAFC !important;
            border: 1px solid #1E293B !important;
            border-radius: 8px !important;
        }
        .stTextArea textarea:focus, .stTextInput input:focus {
            border-color: #38BDF8 !important;
            box-shadow: 0 0 0 1px #38BDF8 !important;
        }
        div[data-baseweb="select"] > div {
            background-color: #111827 !important;
            border-color: #1E293B !important;
            color: #F8FAFC !important;
            border-radius: 8px !important;
        }
        [data-testid="stFileUploader"] section {
            background-color: #111827;
            border: 1px dashed #38BDF8;
            border-radius: 10px;
        }
        [data-testid="stMetric"] {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 10px;
            padding: 0.85rem 1rem;
        }
        [data-testid="stMetricLabel"] {
            color: #94A3B8 !important;
        }
        [data-testid="stMetricValue"] {
            color: #F8FAFC !important;
        }
        .stButton > button, .stDownloadButton > button {
            border-radius: 8px;
            font-weight: 600;
            border: 1px solid #1E293B;
            transition: border-color 0.15s ease, background-color 0.15s ease;
        }
        .stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"] {
            background-color: #2563EB;
            border-color: #38BDF8;
            color: #F8FAFC;
        }
        .stButton > button[kind="primary"]:hover, .stDownloadButton > button[kind="primary"]:hover {
            background-color: #1D4ED8;
            border-color: #7DD3FC;
        }
        .stButton > button[kind="secondary"] {
            background-color: #111827;
            color: #F8FAFC;
            border-color: #1E293B;
        }
        .stButton > button[kind="secondary"]:hover {
            border-color: #38BDF8;
            color: #38BDF8;
        }
        [data-testid="stExpander"] {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 10px;
        }
        @media (max-width: 900px) {
            .soc-hero-title {
                font-size: 1.35rem;
            }
            .soc-module-card {
                min-height: auto;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def status_badge(status):
    clean = html.escape(str(status or "Success"))
    cls = "badge-ok" if clean == "Success" else "badge-fail"
    return f'<span class="soc-badge {cls}">{clean}</span>'


def risk_badge(risk_level):
    if not risk_level:
        return '<span class="soc-badge badge-muted">RISK: N/A</span>'
    clean = str(risk_level).strip().upper()
    cls = {
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
    }.get(clean, "badge-muted")
    return f'<span class="soc-badge {cls}">RISK: {html.escape(clean)}</span>'


def info_badge(text):
    return f'<span class="soc-badge badge-info">{html.escape(str(text))}</span>'


def muted_badge(text):
    return f'<span class="soc-badge badge-muted">{html.escape(str(text))}</span>'


def render_page_header(icon, title, subtitle, right_html=""):
    st.markdown(
        f"""
        <div class="soc-hero">
            <div class="soc-hero-flex">
                <div>
                    <div class="soc-hero-title">{icon} {html.escape(title)}</div>
                    <p class="soc-hero-sub">{html.escape(subtitle)}</p>
                </div>
                <div style="padding-top:0.2rem;">{right_html}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label, value, accent="#F8FAFC", subtitle=""):
    sub_html = (
        f'<div class="soc-kpi-sub">{html.escape(subtitle)}</div>' if subtitle else ""
    )
    st.markdown(
        f"""
        <div class="soc-kpi-card">
            <div class="soc-kpi-label">{html.escape(label)}</div>
            <div class="soc-kpi-value" style="color:{accent};">{html.escape(str(value))}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_empty_state(title, message):
    st.markdown(
        f"""
        <div class="soc-empty">
            <strong style="color:#F8FAFC;">{html.escape(title)}</strong><br/>
            <span>{html.escape(message)}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_outcome_meta(risk_level, elapsed_seconds, investigation_id=None, model_used=None):
    parts = [risk_badge(risk_level)]
    if isinstance(elapsed_seconds, (int, float)):
        parts.append(info_badge(f"TIME: {elapsed_seconds:.2f}s"))
    if model_used:
        parts.append(f'<span class="soc-badge badge-accent">MODEL: {html.escape(model_used)}</span>')
    if investigation_id is not None:
        parts.append(muted_badge(f"RECORD #{investigation_id}"))
    st.markdown(" ".join(parts), unsafe_allow_html=True)


def render_risk_banner(risk_level, label="Threat Risk Assessment"):
    clean = (risk_level or "NOT ASSESSED").strip().upper()
    styles = {
        "HIGH": ("rgba(239, 68, 68, 0.14)", "#EF4444", "#FCA5A5"),
        "MEDIUM": ("rgba(245, 158, 11, 0.14)", "#F59E0B", "#FBBF24"),
        "LOW": ("rgba(34, 197, 94, 0.14)", "#22C55E", "#4ADE80"),
    }
    bg, border, text_color = styles.get(
        clean, ("rgba(148, 163, 184, 0.1)", "#1E293B", "#94A3B8")
    )
    st.markdown(
        f"""
        <div class="soc-risk-banner" style="background:{bg}; border:1px solid {border};">
            <span style="color:#F8FAFC; font-weight:600; font-size:0.92rem;">{html.escape(label)}</span>
            <span style="color:{text_color}; font-weight:700; font-size:0.95rem; letter-spacing:0.04em;">{html.escape(clean)}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_altair_chart(chart):
    return (
        chart.configure(background="transparent")
        .configure_axis(
            labelColor="#94A3B8",
            titleColor="#F8FAFC",
            gridColor="#1E293B",
            domainColor="#1E293B",
            tickColor="#1E293B",
        )
        .configure_view(strokeWidth=0)
        .configure_legend(labelColor="#F8FAFC", titleColor="#94A3B8")
    )


def parse_structured_sections(text):
    """Split structured AI headings (e.g. Phishing Analyzer) into ordered dict."""
    sections = {}
    current = None
    buffer = []
    for line in (text or "").splitlines():
        match = SECTION_HEADING_RE.match(line.strip())
        if match:
            if current is not None:
                sections[current] = "\n".join(buffer).strip()
            current = match.group(1).upper()
            inline = match.group(2).strip()
            buffer = [inline] if inline else []
        elif current is not None:
            buffer.append(line)
    if current is not None:
        sections[current] = "\n".join(buffer).strip()
    return sections
