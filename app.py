import html
import time
from datetime import date, datetime
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from agent.security_agent import run_security_agent
from modules.gemini_client import MODEL_ID, api_key_configured, friendly_error
from modules.history import (
    HistoryError,
    get_dashboard_stats,
    get_investigation,
    initialize_database,
    list_analysis_types,
    list_reports,
    query_investigations,
    save_investigation,
)
from modules.log_analyzer import analyze_login_logs
from modules.phishing_detector import analyze_phishing
from modules.reports import generate_report, get_report_file_bytes
from modules.ui import (
    PAGE_ICONS,
    THEME,
    info_badge,
    inject_soc_styles,
    muted_badge,
    parse_structured_sections,
    render_empty_state,
    render_kpi_card,
    render_outcome_meta,
    render_page_header,
    render_risk_banner,
    risk_badge,
    status_badge,
)
from rag.knowledge_base import (
    ask_knowledge_base,
    ensure_knowledge_base_initialized,
    get_knowledge_base_stats,
    ingest_documents,
)

PAGES = [
    "Dashboard",
    "Phishing Analyzer",
    "Security Log Analyzer",
    "AI Cyber Assistant",
    "AI Security Agent",
    "Investigation History",
    "Security Reports",
]

SAMPLE_LOG_PATH = (
    Path(__file__).resolve().parent / "data" / "security_documents" / "sample_logs.csv"
)


st.set_page_config(
    page_title="CyberShield AI | Security Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _navigate_to(target_page):
    st.session_state["nav_page"] = target_page


def _open_investigation_in_history(investigation_id):
    st.session_state["history_selected_id"] = investigation_id
    st.session_state["nav_page"] = "Investigation History"


def _truncate(text, limit=110):
    clean = " ".join(str(text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3].rstrip() + "..."


def _safe_save_investigation(**kwargs):
    try:
        return save_investigation(**kwargs), None
    except HistoryError as error:
        return None, str(error)


def _format_log_report(source_name, summary, findings):
    lines = [
        f"Source: {source_name}",
        f"Total Events: {summary['total_events']}",
        f"Failed Logins: {summary['failed_attempts']}",
        f"Successful Logins: {summary['successful_attempts']}",
        f"Suspicious Findings: {summary['suspicious_events']}",
        "",
    ]
    if findings:
        lines.append("FINDINGS:")
        for idx, item in enumerate(findings, start=1):
            lines.append(
                f"{idx}. [{item['risk']}] {item['type']} | "
                f"IP: {item['ip']} | Count: {item['count']} | {item['description']}"
            )
    else:
        lines.append("No suspicious patterns detected by the implemented rules.")
    return "\n".join(lines)


def _highest_finding_risk(findings):
    risks = {f.get("risk") for f in findings if f.get("risk")}
    for level in ("HIGH", "MEDIUM", "LOW"):
        if level in risks:
            return level
    return None


def _render_sidebar(db_error, kb_count):
    api_ready = api_key_configured()
    with st.sidebar:
        st.markdown(
            """
            <div class="soc-brand">
                <div class="soc-brand-title">🛡️ CyberShield AI</div>
                <div class="soc-brand-sub">Intelligent Cybersecurity Platform</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.caption("NAVIGATION")
        page = st.radio(
            "Navigation",
            PAGES,
            key="nav_page",
            format_func=lambda p: f"{PAGE_ICONS.get(p, '•')}  {p}",
            label_visibility="collapsed",
        )

        st.divider()
        st.caption("APPLICATION STATUS")

        api_dot = THEME["success"] if api_ready else THEME["warning"]
        api_txt = "Configured" if api_ready else "Key Missing"
        db_dot = THEME["critical"] if db_error else THEME["success"]
        db_txt = "Error" if db_error else "Connected"
        kb_dot = THEME["primary"] if kb_count is not None else THEME["warning"]
        kb_txt = f"{kb_count} chunks" if kb_count is not None else "Unavailable"

        st.markdown(
            f"""
            <div class="soc-sidebar-status">
                <div class="soc-status-row">
                    <span><span class="soc-dot" style="background:{api_dot};"></span>Gemini API</span>
                    <strong style="color:#F8FAFC;">{api_txt}</strong>
                </div>
                <div class="soc-status-row">
                    <span><span class="soc-dot" style="background:{db_dot};"></span>SQLite DB</span>
                    <strong style="color:#F8FAFC;">{db_txt}</strong>
                </div>
                <div class="soc-status-row">
                    <span><span class="soc-dot" style="background:{kb_dot};"></span>Knowledge Base</span>
                    <strong style="color:#F8FAFC;">{kb_txt}</strong>
                </div>
            </div>
            <div class="soc-sidebar-footer">
                CyberShield AI &bull; v2.0 SOC<br/>
                <span style="font-size:0.7rem;">Model: {html.escape(MODEL_ID)}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    return page


def _render_dashboard(db_error):
    api_ready = api_key_configured()
    operational = api_ready and not db_error
    today_label = datetime.now().strftime("%A, %b %d, %Y")

    op_badge = (
        '<span class="soc-badge badge-ok">System Operational</span>'
        if operational
        else '<span class="soc-badge badge-medium">Degraded Status</span>'
    )
    right_badges = (
        f"{op_badge}"
        f"{info_badge(today_label)}"
        f"{muted_badge(f'Model: {MODEL_ID}')}"
    )

    render_page_header(
        "🛡️",
        "Security Command Center",
        "Unified AI-powered threat triage, authentication log monitoring, RAG advisory, and incident reporting.",
        right_html=right_badges,
    )

    if db_error:
        st.error(f"Database unavailable: {db_error}")
        return

    try:
        stats = get_dashboard_stats()
    except HistoryError as error:
        st.error(f"Could not load dashboard metrics: {error}")
        return

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        render_kpi_card("Total Investigations", stats["total"], THEME["primary"], "All stored records")
    with k2:
        render_kpi_card("Successful Analyses", stats["successful"], THEME["success"], "Completed runs")
    with k3:
        render_kpi_card("Failed Analyses", stats["failed"], THEME["critical"], "Errors & timeouts")
    with k4:
        render_kpi_card("High-Risk Findings", stats["high_risk"], THEME["warning"], "Severity: HIGH")
    with k5:
        render_kpi_card("Reports Generated", stats["reports"], THEME["primary"], "PDF incident files")

    st.markdown("<div style='height:0.9rem;'></div>", unsafe_allow_html=True)
    st.markdown('<div class="soc-section-title">Security Analytics</div>', unsafe_allow_html=True)

    def _apply_plotly_theme(fig, height=265, show_legend=False, y_max=None):
        yaxis_cfg = dict(
            gridcolor="rgba(30, 41, 59, 0.85)",
            zeroline=False,
            showline=True,
            linecolor="#1E293B",
            tickfont=dict(color="#94A3B8", size=11),
            title_font=dict(color="#94A3B8", size=12),
            rangemode="tozero",
        )
        if y_max is not None and y_max <= 10:
            yaxis_cfg["dtick"] = 1
        fig.update_layout(
            height=height,
            paper_bgcolor="#111827",
            plot_bgcolor="#0B1120",
            font=dict(color="#94A3B8", family="Inter, Segoe UI, sans-serif", size=12),
            margin=dict(l=38, r=18, t=26, b=36),
            showlegend=show_legend,
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="right",
                x=1,
                bgcolor="rgba(17, 24, 39, 0)",
                font=dict(color="#F8FAFC", size=11),
            ),
            hoverlabel=dict(
                bgcolor="#0F172A",
                bordercolor="#38BDF8",
                font=dict(color="#F8FAFC", size=12),
            ),
            xaxis=dict(
                gridcolor="rgba(30, 41, 59, 0.55)",
                zeroline=False,
                showline=True,
                linecolor="#1E293B",
                tickfont=dict(color="#94A3B8", size=11),
                title_font=dict(color="#94A3B8", size=12),
            ),
            yaxis=yaxis_cfg,
        )
        return fig

    if stats["total"] == 0:
        render_empty_state(
            "No investigation telemetry recorded yet.",
            "Run an analysis in any module below to populate live SOC charts and activity feeds.",
        )
    else:
        col_left, col_right = st.columns(2)
        with col_left:
            st.markdown("**Investigation Activity Over Time**")
            if stats["by_day"]:
                dates = [row[0] for row in stats["by_day"]]
                counts = [row[1] for row in stats["by_day"]]
                day_fig = go.Figure(
                    go.Scatter(
                        x=dates,
                        y=counts,
                        mode="lines+markers",
                        name="Investigations",
                        line=dict(color="#38BDF8", width=2.5, shape="spline"),
                        marker=dict(
                            size=7,
                            color="#38BDF8",
                            line=dict(width=1.5, color="#0B1120"),
                        ),
                        fill="tozeroy",
                        fillcolor="rgba(56, 189, 248, 0.12)",
                        hovertemplate="<b>%{x}</b><br>Investigations: %{y}<extra></extra>",
                    )
                )
                _apply_plotly_theme(day_fig, height=265, y_max=max(counts))
                day_fig.update_yaxes(title_text="Count")
                st.plotly_chart(day_fig, width="stretch", config={"displayModeBar": False})
            else:
                render_empty_state("No dated activity", "Daily activity will appear once investigations run.")

        with col_right:
            st.markdown("**Distribution by Module**")
            if stats["by_type"]:
                modules_x = [row[0] for row in stats["by_type"]]
                module_counts = [row[1] for row in stats["by_type"]]
                mean_count = sum(module_counts) / len(module_counts)
                palette = ["#38BDF8", "#2563EB", "#22C55E", "#F59E0B", "#818CF8", "#14B8A6"]

                mod_fig = go.Figure()
                mod_fig.add_trace(
                    go.Scatter(
                        x=modules_x,
                        y=module_counts,
                        mode="lines",
                        name="Module Volume",
                        line=dict(color="#38BDF8", width=2.2, shape="spline"),
                        hoverinfo="skip",
                    )
                )
                mod_fig.add_trace(
                    go.Scatter(
                        x=modules_x,
                        y=[round(mean_count, 2)] * len(modules_x),
                        mode="lines",
                        name="Mean Baseline",
                        line=dict(color="#94A3B8", width=1.8, dash="dash"),
                        hovertemplate="Mean Baseline: %{y:.2f}<extra></extra>",
                    )
                )
                for idx, (mod_name, mod_count) in enumerate(stats["by_type"]):
                    color = palette[idx % len(palette)]
                    mod_fig.add_trace(
                        go.Scatter(
                            x=[mod_name],
                            y=[mod_count],
                            mode="lines+markers",
                            name=mod_name,
                            line=dict(color=color, width=2.5),
                            marker=dict(
                                size=8,
                                color=color,
                                line=dict(width=1.5, color="#0B1120"),
                            ),
                            hovertemplate=f"<b>{html.escape(mod_name)}</b><br>Investigations: %{{y}}<extra></extra>",
                        )
                    )
                _apply_plotly_theme(mod_fig, height=265, show_legend=True, y_max=max(module_counts))
                mod_fig.update_xaxes(tickangle=-15)
                mod_fig.update_yaxes(title_text="Investigations")
                st.plotly_chart(mod_fig, width="stretch", config={"displayModeBar": False})
            else:
                render_empty_state("No module telemetry", "Module distribution appears after analyses run.")

        col_r1, col_r2 = st.columns(2)
        with col_r1:
            st.markdown("**Risk-Level Distribution**")
            if stats["by_risk"]:
                risk_map = {str(k).upper(): v for k, v in stats["by_risk"]}
                categories = ["Low", "Medium", "High", "Critical"]
                risk_counts = [
                    risk_map.get("LOW", 0),
                    risk_map.get("MEDIUM", 0),
                    risk_map.get("HIGH", 0),
                    risk_map.get("CRITICAL", 0),
                ]
                risk_colors = [THEME["success"], THEME["warning"], THEME["critical"], "#DC2626"]
                risk_fig = go.Figure(
                    go.Scatter(
                        x=categories,
                        y=risk_counts,
                        mode="lines+markers",
                        name="Risk Findings",
                        line=dict(color="#38BDF8", width=2.5, shape="spline"),
                        marker=dict(
                            size=8,
                            color=risk_colors,
                            line=dict(width=1.5, color="#0B1120"),
                        ),
                        fill="tozeroy",
                        fillcolor="rgba(56, 189, 248, 0.08)",
                        hovertemplate="<b>%{x} Risk</b><br>Findings: %{y}<extra></extra>",
                    )
                )
                _apply_plotly_theme(risk_fig, height=250, y_max=max(risk_counts))
                risk_fig.update_yaxes(title_text="Findings")
                st.plotly_chart(risk_fig, width="stretch", config={"displayModeBar": False})
            else:
                render_empty_state(
                    "No risk-classified investigations yet",
                    "Run a Phishing, Log, or Security Agent analysis to populate severity telemetry.",
                )

        with col_r2:
            st.markdown("**Execution Reliability (Success vs Failed)**")
            succ_val = stats["successful"]
            fail_val = stats["failed"]
            rel_fig = go.Figure()
            rel_fig.add_trace(
                go.Scatter(
                    x=["Successful", "Failed"],
                    y=[succ_val, fail_val],
                    mode="lines",
                    name="Comparison",
                    line=dict(color="#38BDF8", width=2.2, shape="spline"),
                    showlegend=False,
                    hoverinfo="skip",
                )
            )
            rel_fig.add_trace(
                go.Scatter(
                    x=["Successful"],
                    y=[succ_val],
                    mode="lines+markers+text",
                    name=f"Successful ({succ_val})",
                    line=dict(color=THEME["success"], width=2.5),
                    marker=dict(size=9, color=THEME["success"], line=dict(width=1.5, color="#0B1120")),
                    text=[str(succ_val)],
                    textposition="top center",
                    textfont=dict(color="#F8FAFC", size=12),
                    hovertemplate="<b>Successful</b><br>Investigations: %{y}<extra></extra>",
                )
            )
            rel_fig.add_trace(
                go.Scatter(
                    x=["Failed"],
                    y=[fail_val],
                    mode="lines+markers+text",
                    name=f"Failed ({fail_val})",
                    line=dict(color=THEME["critical"], width=2.5),
                    marker=dict(size=9, color=THEME["critical"], line=dict(width=1.5, color="#0B1120")),
                    text=[str(fail_val)],
                    textposition="top center",
                    textfont=dict(color="#F8FAFC", size=12),
                    hovertemplate="<b>Failed</b><br>Investigations: %{y}<extra></extra>",
                )
            )
            top_pad = max(succ_val, fail_val, 1)
            _apply_plotly_theme(rel_fig, height=250, show_legend=True, y_max=top_pad)
            rel_fig.update_yaxes(title_text="Investigations", range=[0, top_pad * 1.25 + 0.5])
            st.plotly_chart(rel_fig, width="stretch", config={"displayModeBar": False})

    st.divider()
    st.markdown('<div class="soc-section-title">Quick Access — All Platform Modules</div>', unsafe_allow_html=True)

    modules = [
        ("🏠", "Dashboard", "View live SOC metrics, analytics charts, and recent investigation activity.", "Refresh Command Center"),
        ("🎣", "Phishing Analyzer", "Inspect suspicious emails for urgency, credential traps, and link risk.", "Open Phishing Analyzer"),
        ("📊", "Security Log Analyzer", "Scan authentication CSV logs for brute-force streaks and post-failure logins.", "Open Log Analyzer"),
        ("🤖", "AI Cyber Assistant", "Query the ChromaDB cybersecurity knowledge base with grounded citations.", "Open Cyber Assistant"),
        ("🧠", "AI Security Agent", "Run Gemini automatic tool calling across phishing, log, and knowledge tools.", "Open Security Agent"),
        ("📚", "Investigation History", "Search, filter by date/module/status, and inspect stored investigations.", "Open History"),
        ("📄", "Security Reports", "Generate and download formatted PDF incident reports from saved records.", "Open Reports"),
    ]

    for row_start in range(0, len(modules), 3):
        batch = modules[row_start: row_start + 3]
        cols = st.columns(len(batch))
        for col, (icon, target, desc, btn_label) in zip(cols, batch):
            with col:
                st.markdown(
                    f"""
                    <div class="soc-module-card">
                        <div class="soc-module-title">{icon} {html.escape(target)}</div>
                        <div class="soc-module-desc">{html.escape(desc)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                st.button(
                    btn_label,
                    key=f"qa_{target}",
                    width="stretch",
                    on_click=_navigate_to,
                    args=(target,),
                )

    st.divider()
    st.markdown('<div class="soc-section-title">Recent Activity (Latest 5 Investigations)</div>', unsafe_allow_html=True)

    recent_items = stats["recent"][:5]
    if not recent_items:
        render_empty_state("No recent activity", "Completed and failed investigations will appear here.")
        return

    for item in recent_items:
        c_main, c_action = st.columns([5, 1])
        elapsed_txt = (
            f"{item['processing_time']:.2f}s"
            if isinstance(item.get("processing_time"), (int, float))
            else "N/A"
        )
        with c_main:
            st.markdown(
                f"""
                <div class="soc-panel" style="padding:0.8rem 1rem; margin-bottom:0.45rem;">
                    <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.4rem; margin-bottom:0.35rem;">
                        <div>
                            <strong style="color:#F8FAFC;">#{item['id']}</strong>
                            <span style="color:#38BDF8; font-weight:600; margin-left:0.45rem;">{html.escape(item['analysis_type'])}</span>
                        </div>
                        <div>
                            {status_badge(item.get('status'))}
                            {risk_badge(item.get('risk_level'))}
                            {muted_badge(elapsed_txt)}
                            <span style="color:#94A3B8; font-size:0.8rem;">{html.escape(item['timestamp'])}</span>
                        </div>
                    </div>
                    <div style="color:#94A3B8; font-size:0.88rem;">{html.escape(_truncate(item['user_request'], 135))}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c_action:
            st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)
            st.button(
                "Inspect",
                key=f"recent_inspect_{item['id']}",
                width="stretch",
                on_click=_open_investigation_in_history,
                args=(item["id"],),
            )


def _render_phishing_analyzer():
    render_page_header(
        "🎣",
        "AI Phishing Analyzer",
        "Analyze suspicious emails and messages for social engineering, urgency, and credential harvesting indicators.",
        right_html=info_badge(f"Model: {MODEL_ID}"),
    )

    message = st.text_area(
        "Suspicious Email or Message Content",
        height=210,
        placeholder="Paste the email body, SMS, or message content here (max 10,000 characters)...",
    )
    c_cap, c_btn = st.columns([3, 1])
    with c_cap:
        st.caption(f"Character count: {len(message)} / 10,000")
    with c_btn:
        run_clicked = st.button("Analyze Message", type="primary", width="stretch")

    if run_clicked:
        cleaned = (message or "").strip()
        if not cleaned:
            st.warning("Please enter a message before running the analysis.")
        elif len(cleaned) > 10000:
            st.warning("Please limit the message to 10,000 characters.")
        else:
            with st.spinner("CyberShield AI is analyzing phishing indicators..."):
                outcome = analyze_phishing(cleaned)

            if outcome.ok:
                inv_id, db_err = _safe_save_investigation(
                    analysis_type="Phishing Analysis",
                    user_request=cleaned,
                    result=outcome.text,
                    status="Success",
                    risk_level=outcome.risk_level,
                    processing_time=outcome.elapsed_seconds,
                )
            else:
                inv_id, db_err = _safe_save_investigation(
                    analysis_type="Phishing Analysis",
                    user_request=cleaned,
                    result=outcome.error or "Phishing analysis failed.",
                    status="Failed",
                    risk_level=None,
                    processing_time=outcome.elapsed_seconds,
                )

            st.session_state["phishing_last"] = {
                "outcome": outcome,
                "inv_id": inv_id,
                "db_err": db_err,
            }

    last = st.session_state.get("phishing_last")
    if last:
        outcome = last["outcome"]
        st.divider()
        st.markdown('<div class="soc-section-title">Threat Analysis Output</div>', unsafe_allow_html=True)
        render_outcome_meta(
            outcome.risk_level,
            outcome.elapsed_seconds,
            last["inv_id"],
            getattr(outcome, "model_used", None),
        )
        st.markdown("<div style='height:0.45rem;'></div>", unsafe_allow_html=True)

        if outcome.ok:
            render_risk_banner(outcome.risk_level, "Phishing Risk Classification")
            sections = parse_structured_sections(outcome.text)
            if sections and any(k in sections for k in ("DETECTED INDICATORS", "ANALYSIS", "RECOMMENDATIONS")):
                col_a, col_b = st.columns(2)
                with col_a:
                    st.markdown("#### Threat Findings & Analysis")
                    if sections.get("DETECTED INDICATORS"):
                        st.markdown("**Detected Indicators**")
                        st.markdown(sections["DETECTED INDICATORS"])
                    if sections.get("ANALYSIS"):
                        st.markdown("**Detailed Analysis**")
                        st.markdown(sections["ANALYSIS"])
                with col_b:
                    st.markdown("#### Security Recommendations")
                    if sections.get("RECOMMENDATIONS"):
                        st.markdown(sections["RECOMMENDATIONS"])
                    else:
                        st.info("No explicit recommendations section returned.")
                    if sections.get("LIMITATIONS"):
                        with st.expander("Analysis Limitations"):
                            st.markdown(sections["LIMITATIONS"])
            else:
                st.markdown(outcome.text)

            if last["db_err"]:
                st.warning(f"Analysis completed, but could not save to history: {last['db_err']}")
            else:
                st.success(f"Investigation #{last['inv_id']} completed in {outcome.elapsed_seconds:.2f}s and saved.")
        else:
            st.error(outcome.error)
            if last["db_err"]:
                st.warning(f"Failure could not be recorded in SQLite: {last['db_err']}")
            elif last["inv_id"] is not None:
                st.info(f"Failed attempt recorded as Investigation #{last['inv_id']}.")


def _render_log_analyzer():
    render_page_header(
        "📊",
        "Security Log Analyzer",
        "Inspect authentication CSV logs to detect repeated login failures and post-failure successful logins.",
        right_html=muted_badge("Columns: timestamp, source_ip, username, status"),
    )

    uploaded_file = st.file_uploader("Upload Authentication Logs (CSV)", type=["csv"])
    use_sample = False
    if SAMPLE_LOG_PATH.exists():
        use_sample = st.checkbox(
            "Use built-in sample authentication logs (sample_logs.csv)",
            value=False,
        )

    df = None
    source_label = None
    load_error = None

    if uploaded_file is not None:
        source_label = uploaded_file.name
        try:
            df = pd.read_csv(uploaded_file)
        except Exception as error:
            load_error = f"Could not parse CSV file '{source_label}': {error}"
    elif use_sample:
        source_label = SAMPLE_LOG_PATH.name
        try:
            df = pd.read_csv(SAMPLE_LOG_PATH)
        except Exception as error:
            load_error = f"Could not load sample logs: {error}"

    if load_error:
        st.error(load_error)
        return

    if df is not None:
        st.markdown('<div class="soc-section-title">Log Preview</div>', unsafe_allow_html=True)
        st.dataframe(df, width="stretch")

        if st.button("Analyze Security Logs", type="primary"):
            if df.empty:
                st.warning("The uploaded CSV contains no log rows to analyze.")
            else:
                started = time.perf_counter()
                try:
                    summary, findings = analyze_login_logs(df)
                    elapsed = time.perf_counter() - started
                    risk_level = _highest_finding_risk(findings)
                    report_text = _format_log_report(source_label, summary, findings)
                    inv_id, db_err = _safe_save_investigation(
                        analysis_type="Security Log Analysis",
                        user_request=f"Analyze authentication CSV: {source_label} ({len(df)} rows)",
                        result=report_text,
                        status="Success",
                        risk_level=risk_level,
                        processing_time=elapsed,
                    )
                    st.session_state["log_last"] = {
                        "ok": True,
                        "source": source_label,
                        "summary": summary,
                        "findings": findings,
                        "risk_level": risk_level,
                        "elapsed": elapsed,
                        "inv_id": inv_id,
                        "db_err": db_err,
                    }
                except Exception as error:
                    elapsed = time.perf_counter() - started
                    err_msg = f"Log analysis failed: {error}"
                    inv_id, db_err = _safe_save_investigation(
                        analysis_type="Security Log Analysis",
                        user_request=f"Analyze authentication CSV: {source_label}",
                        result=err_msg,
                        status="Failed",
                        risk_level=None,
                        processing_time=elapsed,
                    )
                    st.session_state["log_last"] = {
                        "ok": False,
                        "error": err_msg,
                        "elapsed": elapsed,
                        "inv_id": inv_id,
                        "db_err": db_err,
                    }

    last = st.session_state.get("log_last")
    if last:
        st.divider()
        if not last["ok"]:
            st.error(last["error"])
            if last["db_err"]:
                st.warning(f"Failure could not be recorded: {last['db_err']}")
            elif last["inv_id"] is not None:
                st.info(f"Failed attempt recorded as Investigation #{last['inv_id']}.")
            return

        st.markdown(f'<div class="soc-section-title">Analysis Summary — {html.escape(last["source"])}</div>', unsafe_allow_html=True)
        render_outcome_meta(last["risk_level"], last["elapsed"], last["inv_id"])
        st.markdown("<div style='height:0.45rem;'></div>", unsafe_allow_html=True)
        render_risk_banner(last["risk_level"] or "LOW", "Log Inspection Risk Status")

        summary = last["summary"]
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            render_kpi_card("Total Events", summary["total_events"], THEME["primary"])
        with c2:
            render_kpi_card("Failed Logins", summary["failed_attempts"], THEME["warning"])
        with c3:
            render_kpi_card("Successful Logins", summary["successful_attempts"], THEME["success"])
        with c4:
            render_kpi_card(
                "Suspicious Events",
                summary["suspicious_events"],
                THEME["critical"] if summary["suspicious_events"] else THEME["success"],
            )

        st.markdown("<div style='height:0.75rem;'></div>", unsafe_allow_html=True)
        st.markdown('<div class="soc-section-title">Threat Findings</div>', unsafe_allow_html=True)
        findings = last["findings"]
        if findings:
            for finding in findings:
                with st.expander(f"{finding['risk']} — {finding['type']} ({finding['ip']})", expanded=True):
                    st.write(finding["description"])
                    ip_badge = info_badge("IP: " + str(finding["ip"]))
                    cnt_badge = muted_badge("Attempts: " + str(finding["count"]))
                    st.markdown(
                        f"{risk_badge(finding['risk'])} {ip_badge} {cnt_badge}",
                        unsafe_allow_html=True,
                    )
        else:
            st.success("No suspicious patterns detected by the implemented rules.")

        if last["db_err"]:
            st.warning(f"Analysis completed, but could not save to history: {last['db_err']}")
        else:
            st.success(f"Log analysis saved as Investigation #{last['inv_id']}.")


def _render_cyber_assistant():
    kb_stats = get_knowledge_base_stats()
    files_txt = ", ".join(kb_stats["document_files"]) if kb_stats["document_files"] else "None"

    render_page_header(
        "🤖",
        "AI Cyber Assistant",
        "Ask cybersecurity questions grounded in your indexed ChromaDB knowledge base.",
        right_html=info_badge(f"Indexed Chunks: {kb_stats['chunk_count']}"),
    )

    c_info, c_action = st.columns([3.5, 1.3])
    with c_info:
        st.markdown(
            f"""
            <div class="soc-panel" style="padding:0.75rem 1rem;">
                {info_badge(f"Chunks: {kb_stats['chunk_count']}")}
                {muted_badge(f"Source Files: {files_txt}")}
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c_action:
        if st.button("Build / Refresh KB", width="stretch"):
            with st.spinner("Indexing cybersecurity documents with Gemini embeddings..."):
                try:
                    msg = ingest_documents()
                    st.success(msg)
                except Exception as error:
                    st.error(friendly_error(error))

    question = st.text_area(
        "Ask a Cybersecurity Question",
        height=125,
        placeholder="Example: What are common indicators of a brute force attack and how should we defend against it?",
    )

    if st.button("Ask CyberShield AI", type="primary"):
        cleaned = (question or "").strip()
        if not cleaned:
            st.warning("Please enter a question.")
        elif len(cleaned) > 5000:
            st.warning("Please limit your question to 5,000 characters.")
        else:
            with st.spinner("Retrieving context and generating grounded response..."):
                outcome = ask_knowledge_base(cleaned)

            if outcome.ok:
                result_for_db = outcome.text
                if outcome.sources:
                    result_for_db += "\n\nSources: " + ", ".join(outcome.sources)
                inv_id, db_err = _safe_save_investigation(
                    analysis_type="AI Cyber Assistant",
                    user_request=cleaned,
                    result=result_for_db,
                    status="Success",
                    risk_level=outcome.risk_level,
                    processing_time=outcome.elapsed_seconds,
                )
                st.session_state["rag_last"] = {
                    "outcome": outcome,
                    "inv_id": inv_id,
                    "db_err": db_err,
                    "kb_empty": False,
                }
            else:
                is_kb_empty = "Knowledge base is empty" in (outcome.error or "")
                inv_id, db_err = (None, None)
                if not is_kb_empty:
                    inv_id, db_err = _safe_save_investigation(
                        analysis_type="AI Cyber Assistant",
                        user_request=cleaned,
                        result=outcome.error or "Knowledge assistant query failed.",
                        status="Failed",
                        risk_level=None,
                        processing_time=outcome.elapsed_seconds,
                    )
                st.session_state["rag_last"] = {
                    "outcome": outcome,
                    "inv_id": inv_id,
                    "db_err": db_err,
                    "kb_empty": is_kb_empty,
                }

    last = st.session_state.get("rag_last")
    if last:
        outcome = last["outcome"]
        st.divider()
        st.markdown('<div class="soc-section-title">Grounded AI Response</div>', unsafe_allow_html=True)
        render_outcome_meta(
            outcome.risk_level,
            outcome.elapsed_seconds,
            last["inv_id"],
            getattr(outcome, "model_used", None),
        )
        st.markdown("<div style='height:0.45rem;'></div>", unsafe_allow_html=True)

        if outcome.ok:
            st.markdown(outcome.text)
            if outcome.sources:
                st.markdown('<div class="soc-section-title">Retrieved Sources</div>', unsafe_allow_html=True)
                source_badges = " ".join(info_badge(f"📄 {s}") for s in outcome.sources)
                st.markdown(f'<div class="soc-panel">{source_badges}</div>', unsafe_allow_html=True)
            if last["db_err"]:
                st.warning(f"Response generated, but could not save to history: {last['db_err']}")
            else:
                st.success(f"Query saved as Investigation #{last['inv_id']} ({outcome.elapsed_seconds:.2f}s).")
        elif last["kb_empty"]:
            st.warning(outcome.error)
        else:
            st.error(outcome.error)
            if last["inv_id"] is not None:
                st.info(f"Failed attempt recorded as Investigation #{last['inv_id']}.")


def _render_security_agent():
    render_page_header(
        "🧠",
        "AI Security Agent",
        "Autonomous cybersecurity agent using Gemini function calling across phishing, authentication log, and knowledge tools.",
        right_html=info_badge(f"Primary Model: {MODEL_ID}"),
    )

    user_request = st.text_area(
        "Investigation Request",
        height=155,
        placeholder="Example: Analyze this suspicious email for phishing indicators, or inspect the uploaded authentication logs.",
    )
    st.caption(f"Character count: {len(user_request)} / 10,000")

    uploaded_logs = st.file_uploader(
        "Optional: Attach Authentication Logs (CSV)",
        type=["csv"],
        key="agent_logs",
    )

    if st.button("Run AI Agent", type="primary"):
        cleaned = (user_request or "").strip()
        if not cleaned:
            st.warning("Please enter your request before running the agent.")
        elif len(cleaned) > 10000:
            st.warning("Please limit your request to 10,000 characters.")
        else:
            log_csv = None
            stored_request = cleaned
            decode_error = None
            if uploaded_logs is not None:
                try:
                    log_csv = uploaded_logs.getvalue().decode("utf-8-sig")
                    stored_request = f"{cleaned}\n[Attached CSV: {uploaded_logs.name}]"
                except UnicodeDecodeError as error:
                    decode_error = f"Could not decode uploaded CSV as UTF-8: {error}"

            if decode_error:
                st.error(decode_error)
            else:
                with st.spinner("CyberShield AI is selecting tools and investigating..."):
                    outcome = run_security_agent(cleaned, log_csv)

                if outcome.ok:
                    inv_id, db_err = _safe_save_investigation(
                        analysis_type="AI Security Agent",
                        user_request=stored_request,
                        result=outcome.text,
                        status="Success",
                        risk_level=outcome.risk_level,
                        processing_time=outcome.elapsed_seconds,
                    )
                else:
                    inv_id, db_err = _safe_save_investigation(
                        analysis_type="AI Security Agent",
                        user_request=stored_request,
                        result=outcome.text or outcome.error or "Agent execution failed.",
                        status="Failed",
                        risk_level=None,
                        processing_time=outcome.elapsed_seconds,
                    )

                st.session_state["agent_last"] = {
                    "outcome": outcome,
                    "inv_id": inv_id,
                    "db_err": db_err,
                }

    last = st.session_state.get("agent_last")
    if last:
        outcome = last["outcome"]
        st.divider()
        st.markdown('<div class="soc-section-title">Agent Investigation Results</div>', unsafe_allow_html=True)
        render_outcome_meta(
            outcome.risk_level,
            outcome.elapsed_seconds,
            last["inv_id"],
            getattr(outcome, "model_used", None),
        )
        st.markdown("<div style='height:0.45rem;'></div>", unsafe_allow_html=True)

        if outcome.ok:
            if outcome.risk_level:
                render_risk_banner(outcome.risk_level, "Agent Risk Classification")
            st.markdown(outcome.text)
            if last["db_err"]:
                st.warning(f"Investigation completed, but could not save to history: {last['db_err']}")
            else:
                st.success(f"Investigation #{last['inv_id']} completed in {outcome.elapsed_seconds:.2f}s and saved.")
        else:
            st.error(outcome.error or "Agent execution failed.")
            if outcome.text and outcome.text != outcome.error:
                with st.expander("Partial / Diagnostic Output"):
                    st.markdown(outcome.text)
            if last["db_err"]:
                st.warning(f"Failure could not be recorded in SQLite: {last['db_err']}")
            elif last["inv_id"] is not None:
                st.info(f"Failed attempt recorded as Investigation #{last['inv_id']}.")


def _render_investigation_history():
    render_page_header(
        "📚",
        "Investigation History",
        "Search, filter by date, module, and status, and inspect stored security investigations.",
    )

    try:
        available_types = list_analysis_types()
    except HistoryError as error:
        st.error(f"Could not load investigation filters: {error}")
        return

    f1, f2, f3, f4 = st.columns([2.2, 1.4, 1.1, 0.9])
    with f1:
        search = st.text_input(
            "Search Keyword",
            placeholder="Search request, findings, or module...",
        )
    with f2:
        selected_type = st.selectbox("Module", ["All", *available_types])
    with f3:
        selected_status = st.selectbox("Status", ["All", "Success", "Failed"])
    with f4:
        page_size = st.selectbox("Per Page", [8, 15, 25, 50], index=0)

    use_dates = st.checkbox("Filter by date range", value=False)
    date_from = None
    date_to = None
    if use_dates:
        d1, d2 = st.columns(2)
        with d1:
            date_from_val = st.date_input("From date", value=date.today())
            date_from = date_from_val.strftime("%Y-%m-%d")
        with d2:
            date_to_val = st.date_input("To date", value=date.today())
            date_to = date_to_val.strftime("%Y-%m-%d")
        if date_from > date_to:
            st.warning("'From date' cannot be after 'To date'.")
            return

    filter_sig = (search, selected_type, selected_status, date_from, date_to, page_size)
    if st.session_state.get("history_filter_sig") != filter_sig:
        st.session_state["history_filter_sig"] = filter_sig
        st.session_state["history_page"] = 1

    current_page = st.session_state.get("history_page", 1)
    offset = (current_page - 1) * page_size

    try:
        rows, total = query_investigations(
            search=search,
            analysis_type=selected_type,
            status=selected_status,
            date_from=date_from,
            date_to=date_to,
            limit=page_size,
            offset=offset,
        )
    except HistoryError as error:
        st.error(f"Could not query investigation history: {error}")
        return

    total_pages = max(1, (total + page_size - 1) // page_size)
    if current_page > total_pages:
        current_page = total_pages
        st.session_state["history_page"] = current_page

    st.caption(f"Showing {len(rows)} of {total} matching investigation(s) — Page {current_page} of {total_pages}")

    if not rows:
        render_empty_state("No matching investigations", "Adjust your search or filter criteria to see records.")
    else:
        table_df = pd.DataFrame(
            [
                {
                    "ID": f"#{r['id']}",
                    "Timestamp": r["timestamp"],
                    "Module": r["analysis_type"],
                    "Status": r.get("status") or "Success",
                    "Risk": r.get("risk_level") or "N/A",
                    "Time (s)": (
                        f"{r['processing_time']:.2f}"
                        if isinstance(r.get("processing_time"), (int, float))
                        else "—"
                    ),
                    "Request Summary": _truncate(r["user_request"], 90),
                }
                for r in rows
            ]
        )
        st.dataframe(table_df, width="stretch", hide_index=True)

        st.markdown('<div class="soc-section-title">Investigation Details</div>', unsafe_allow_html=True)
        preselected_id = st.session_state.get("history_selected_id")

        for item in rows:
            elapsed_txt = (
                f"{item['processing_time']:.2f}s"
                if isinstance(item.get("processing_time"), (int, float))
                else "N/A"
            )
            label = (
                f"#{item['id']} | {item['analysis_type']} | "
                f"{item.get('status') or 'Success'} | {item['timestamp']}"
            )
            with st.expander(label, expanded=(preselected_id == item["id"])):
                st.markdown(
                    f"{status_badge(item.get('status'))} "
                    f"{risk_badge(item.get('risk_level'))} "
                    f"{info_badge(f'TIME: {elapsed_txt}')}",
                    unsafe_allow_html=True,
                )
                st.markdown("**User Request**")
                st.code(item["user_request"], language="text")
                st.markdown("**Analysis Result**")
                st.markdown(item["result"])

        p_prev, p_mid, p_next = st.columns([1, 2, 1])
        with p_prev:
            if st.button("◀ Previous", disabled=current_page <= 1, width="stretch"):
                st.session_state["history_page"] = current_page - 1
                st.rerun()
        with p_mid:
            st.markdown(
                f"<div style='text-align:center; color:#94A3B8; padding-top:0.4rem;'>Page {current_page} of {total_pages}</div>",
                unsafe_allow_html=True,
            )
        with p_next:
            if st.button("Next ▶", disabled=current_page >= total_pages, width="stretch"):
                st.session_state["history_page"] = current_page + 1
                st.rerun()

    if preselected_id is not None and not any(r["id"] == preselected_id for r in rows):
        try:
            detail = get_investigation(preselected_id)
        except HistoryError as error:
            st.error(f"Could not load investigation #{preselected_id}: {error}")
            return
        if detail:
            st.divider()
            st.markdown(f'<div class="soc-section-title">Selected Investigation — #{detail["id"]}</div>', unsafe_allow_html=True)
            st.markdown(
                f"{status_badge(detail.get('status'))} {risk_badge(detail.get('risk_level'))} {muted_badge(detail['timestamp'])}",
                unsafe_allow_html=True,
            )
            st.code(detail["user_request"], language="text")
            st.markdown(detail["result"])


def _render_security_reports():
    render_page_header(
        "📄",
        "Security Reports",
        "Generate formatted, downloadable PDF security incident reports from stored SQLite investigations.",
    )

    tab_create, tab_archive = st.tabs(["Generate PDF Report", "Report History"])

    with tab_create:
        try:
            available_types = list_analysis_types()
            filter_options = ["All Investigations (excluding report logs)", "All", *available_types]
            selected_filter = st.selectbox("Filter source investigations by module", filter_options)

            if selected_filter == "All Investigations (excluding report logs)":
                records, _ = query_investigations(limit=50, offset=0)
                records = [r for r in records if r["analysis_type"] != "Security Report"]
            elif selected_filter == "All":
                records, _ = query_investigations(limit=50, offset=0)
            else:
                records, _ = query_investigations(analysis_type=selected_filter, limit=50, offset=0)
        except HistoryError as error:
            st.error(f"Could not load investigations for reporting: {error}")
            records = []

        if not records:
            render_empty_state(
                "No investigations available for reporting",
                "Run an analysis in any module first to generate a security incident report.",
            )
        else:
            options = {
                r["id"]: (
                    f"#{r['id']} | {r['analysis_type']} | {r.get('status') or 'Success'} | "
                    f"{r['timestamp']} — {_truncate(r['user_request'], 55)}"
                )
                for r in records
            }
            chosen_id = st.selectbox(
                "Select Investigation for PDF Report",
                list(options.keys()),
                format_func=lambda inv_id: options[inv_id],
            )
            chosen = next(r for r in records if r["id"] == chosen_id)

            st.markdown('<div class="soc-section-title">Report Preview</div>', unsafe_allow_html=True)
            st.markdown(
                f"""
                <div class="soc-panel">
                    <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.4rem; margin-bottom:0.45rem;">
                        <div>
                            <strong style="color:#F8FAFC;">Investigation #{chosen['id']}</strong>
                            <span style="color:#38BDF8; font-weight:600; margin-left:0.5rem;">{html.escape(chosen['analysis_type'])}</span>
                        </div>
                        <div>
                            {status_badge(chosen.get('status'))}
                            {risk_badge(chosen.get('risk_level'))}
                            {muted_badge(chosen['timestamp'])}
                        </div>
                    </div>
                    <div style="color:#F8FAFC; font-size:0.88rem; margin-bottom:0.4rem;">
                        <strong>User Request:</strong> <span style="color:#94A3B8;">{html.escape(_truncate(chosen['user_request'], 220))}</span>
                    </div>
                    <div style="color:#F8FAFC; font-size:0.88rem;">
                        <strong>Findings Preview:</strong> <span style="color:#94A3B8;">{html.escape(_truncate(chosen['result'], 260))}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            if st.button("Generate PDF Report", type="primary"):
                with st.spinner("Generating formatted PDF security report..."):
                    try:
                        report = generate_report(chosen_id)
                        st.session_state["latest_report"] = report
                    except Exception as error:
                        st.error(f"Could not generate PDF report: {error}")

            latest_report = st.session_state.get("latest_report")
            if latest_report:
                st.success(
                    f"Report {latest_report['report_uid']} generated and saved to reports/{latest_report['file_name']}."
                )
                st.download_button(
                    label="Download PDF Report",
                    data=latest_report["pdf_bytes"],
                    file_name=latest_report["file_name"],
                    mime="application/pdf",
                    type="primary",
                )

    with tab_archive:
        try:
            saved_reports = list_reports(limit=50)
        except HistoryError as error:
            st.error(f"Could not load report history: {error}")
            return

        if not saved_reports:
            render_empty_state("No reports generated yet", "Generated PDF incident reports will appear here.")
            return

        for rep in saved_reports:
            c_meta, c_dl = st.columns([4, 1.3])
            with c_meta:
                st.markdown(
                    f"""
                    <div class="soc-panel" style="padding:0.8rem 1rem; margin-bottom:0.45rem;">
                        <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.4rem;">
                            <strong style="color:#38BDF8;">{html.escape(rep['report_uid'])}</strong>
                            <span style="color:#94A3B8; font-size:0.82rem;">{html.escape(rep['timestamp'])}</span>
                        </div>
                        <div style="color:#F8FAFC; font-size:0.9rem; margin-top:0.2rem;">
                            {html.escape(rep['title'])} ({html.escape(rep.get('analysis_type') or 'N/A')})
                        </div>
                        <div style="color:#94A3B8; font-size:0.8rem; margin-top:0.15rem;">
                            File: {html.escape(rep['file_name'])}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with c_dl:
                st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)
                pdf_bytes = get_report_file_bytes(rep["file_name"])
                if pdf_bytes is not None:
                    st.download_button(
                        label="Download PDF",
                        data=pdf_bytes,
                        file_name=rep["file_name"],
                        mime="application/pdf",
                        key=f"dl_rep_{rep['id']}",
                        width="stretch",
                    )
                else:
                    st.caption("File missing on disk")


def main():
    inject_soc_styles()

    db_error = None
    try:
        initialize_database()
    except HistoryError as error:
        db_error = str(error)

    if not st.session_state.get("kb_bootstrap_attempted"):
        st.session_state["kb_bootstrap_attempted"] = True
        try:
            with st.spinner("Initializing CyberShield AI knowledge base..."):
                st.session_state["kb_init_status"] = ensure_knowledge_base_initialized()
        except Exception as error:
            st.session_state["kb_init_status"] = {
                "initialized": False,
                "ingested": False,
                "chunk_count": None,
                "message": None,
                "error": str(error),
            }

    try:
        kb_count = get_knowledge_base_stats()["chunk_count"]
    except Exception:
        kb_count = None

    st.session_state.setdefault("nav_page", "Dashboard")
    page = _render_sidebar(db_error, kb_count)

    kb_init = st.session_state.get("kb_init_status") or {}
    if kb_count == 0 and kb_init.get("error"):
        st.sidebar.warning(f"Knowledge Base auto-index skipped: {kb_init['error']}")
    elif kb_count == 0 and kb_init.get("message"):
        st.sidebar.info(kb_init["message"])

    if page == "Dashboard":
        _render_dashboard(db_error)
    elif page == "Phishing Analyzer":
        _render_phishing_analyzer()
    elif page == "Security Log Analyzer":
        _render_log_analyzer()
    elif page == "AI Cyber Assistant":
        _render_cyber_assistant()
    elif page == "AI Security Agent":
        _render_security_agent()
    elif page == "Investigation History":
        _render_investigation_history()
    elif page == "Security Reports":
        _render_security_reports()


if __name__ == "__main__":
    main()
