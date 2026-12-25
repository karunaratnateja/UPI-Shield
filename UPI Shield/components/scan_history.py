"""Private, SQLite-backed Scan History & Detail Inspector for UPI Shield."""

from __future__ import annotations

import datetime as dt
import math

import pandas as pd
import streamlit as st

from components.common import (
    esc,
    render_page_header,
    render_scan_table,
    render_threat_intel_cards,
    score_color,
    status_badge_html,
)
from database.models import (
    delete_user_scan,
    get_user_dashboard_stats,
    get_user_scan_by_id,
    query_user_scans,
)
from utils.translations import t


def _reset_history_filters() -> None:
    st.session_state["hist_search"] = ""
    st.session_state["hist_type"] = "All"
    st.session_state["hist_result"] = "All"
    st.session_state["hist_detection"] = "All"
    st.session_state["hist_sort"] = "Newest First"
    st.session_state["hist_use_dates"] = False
    st.session_state["hist_page"] = 1


def _scans_to_df(scans: list[dict]) -> pd.DataFrame:
    if not scans:
        return pd.DataFrame(
            columns=[
                "id",
                "Scan ID",
                "Scan Type",
                "URL / UPI ID",
                "Result",
                "Risk Score",
                "Explanation",
                "Source",
                "Date",
            ]
        )
    return pd.DataFrame(
        [
            {
                "id": s["id"],
                "Scan ID": f"SCN-{s['id']:04d}",
                "Scan Type": s["scan_type"],
                "URL / UPI ID": s["target_input"],
                "Result": s["risk_category"],
                "Risk Score": int(s["risk_score"]),
                "Explanation": s["explanation"],
                "Source": s["analysis_source"],
                "Date": s["created_at"],
            }
            for s in scans
        ]
    )


def render_scan_history(user: dict) -> None:
    """Render private, paginated, DB-filtered Scan History & Detail Inspector."""
    user_id = int(user["id"])

    render_page_header(
        t("history_title"),
        t("history_subtitle"),
        badge_text="Private SQLite History",
    )

    stats = get_user_dashboard_stats(user_id)
    if stats["total_scans"] == 0:
        st.markdown(
            '<div class="us-empty-state">'
            '<div class="us-empty-icon">🛡️</div>'
            '<div class="us-empty-title">No scan history yet</div>'
            f'<div class="us-empty-desc">{esc(t("dash_no_scans"))}</div>'
            '</div>',
            unsafe_allow_html=True,
        )
        return

    if "hist_page" not in st.session_state:
        st.session_state["hist_page"] = 1

    # Filter Controls
    with st.container(border=True):
        r1_c1, r1_c2, r1_c3, r1_c4 = st.columns([2.2, 1.1, 1.1, 1.3])
        with r1_c1:
            search_query = st.text_input(
                "Search Scan ID, URL, Domain, or Result",
                key="hist_search",
                placeholder="Search e.g. SCN-0001, bit.ly, @okicici...",
            )
        with r1_c2:
            type_filter = st.selectbox(
                "Scan Type",
                options=["All", "UPI Link", "QR Code"],
                key="hist_type",
            )
        with r1_c3:
            result_filter = st.selectbox(
                "Risk Level",
                options=["All", "Low Risk", "Medium Risk", "High Risk"],
                key="hist_result",
            )
        with r1_c4:
            detection_filter = st.selectbox(
                "Detection Result",
                options=["All", "Threats / Indicators Found", "No Indicators Found"],
                key="hist_detection",
            )

        r2_c1, r2_c2, r2_c3, r2_c4, r2_c5 = st.columns([1.15, 1.1, 1.1, 1.15, 0.8])
        with r2_c1:
            sort_option = st.selectbox(
                "Sort By",
                options=["Newest First", "Oldest First", "Highest Risk", "Lowest Risk"],
                key="hist_sort",
            )
        with r2_c2:
            use_dates = st.checkbox("Filter by Date Range", key="hist_use_dates", value=False)
        with r2_c3:
            start_date = st.date_input(
                "From Date",
                value=dt.date.today() - dt.timedelta(days=30),
                max_value=dt.date.today(),
                disabled=not use_dates,
                key="hist_date_from",
            )
        with r2_c4:
            end_date = st.date_input(
                "To Date",
                value=dt.date.today(),
                max_value=dt.date.today(),
                disabled=not use_dates,
                key="hist_date_to",
            )
        with r2_c5:
            st.markdown("<div style='height: 27px;'></div>", unsafe_allow_html=True)
            st.button(
                t("btn_reset"),
                key="hist_reset_btn",
                type="secondary",
                width="stretch",
                on_click=_reset_history_filters,
            )

    date_from_str = str(start_date) if use_dates else None
    date_to_str = str(end_date) if use_dates else None
    if use_dates and start_date > end_date:
        st.warning("Start Date cannot be after End Date.")
        return

    # Query matching total & paginated slice directly from SQLite
    page_size = int(st.session_state.get("hist_page_size", 10))
    all_matching, total_matching = query_user_scans(
        user_id=user_id,
        scan_type=type_filter,
        risk_level=result_filter,
        detection_filter=detection_filter,
        date_from=date_from_str,
        date_to=date_to_str,
        search_query=search_query,
        sort_by=sort_option,
    )

    total_pages = max(1, math.ceil(total_matching / page_size))
    current_page = min(max(1, int(st.session_state.get("hist_page", 1))), total_pages)
    st.session_state["hist_page"] = current_page

    offset = (current_page - 1) * page_size
    page_scans = all_matching[offset : offset + page_size]
    page_df = _scans_to_df(page_scans)
    export_df = _scans_to_df(all_matching)

    # Summary Strip
    s1, s2, s3, s4 = st.columns(4)
    low_count = sum(1 for s in all_matching if s["risk_category"] == "Low Risk")
    med_count = sum(1 for s in all_matching if s["risk_category"] == "Medium Risk")
    high_count = sum(1 for s in all_matching if s["risk_category"] == "High Risk")

    with s1:
        st.markdown(
            '<div class="us-mini-stat">'
            '<div class="us-mini-stat-label">Matching Records</div>'
            f'<div class="us-mini-stat-val">{total_matching} / {stats["total_scans"]}</div>'
            '</div>',
            unsafe_allow_html=True,
        )
    with s2:
        st.markdown(
            '<div class="us-mini-stat" style="border-left:3px solid #16A34A;">'
            '<div class="us-mini-stat-label">Low Risk</div>'
            f'<div class="us-mini-stat-val" style="color:var(--us-safe-text);">{low_count}</div>'
            '</div>',
            unsafe_allow_html=True,
        )
    with s3:
        st.markdown(
            '<div class="us-mini-stat" style="border-left:3px solid #F59E0B;">'
            '<div class="us-mini-stat-label">Medium Risk</div>'
            f'<div class="us-mini-stat-val" style="color:var(--us-warning-text);">{med_count}</div>'
            '</div>',
            unsafe_allow_html=True,
        )
    with s4:
        st.markdown(
            '<div class="us-mini-stat" style="border-left:3px solid #DC2626;">'
            '<div class="us-mini-stat-label">High Risk</div>'
            f'<div class="us-mini-stat-val" style="color:var(--us-danger-text);">{high_count}</div>'
            '</div>',
            unsafe_allow_html=True,
        )

    compact_mode = st.session_state.get("pref_compact_tables", False)
    render_scan_table(page_df, compact=compact_mode)

    # Pagination & CSV Export Row
    p_col1, p_col2, p_col3, p_col4, p_col5 = st.columns([0.9, 1.3, 0.9, 1.0, 1.2])
    with p_col1:
        if st.button("◀ Prev", key="hist_prev_page", disabled=current_page <= 1, width="stretch"):
            st.session_state["hist_page"] = current_page - 1
            st.rerun()
    with p_col2:
        st.markdown(
            f'<div style="text-align:center;padding-top:8px;font-size:0.86rem;color:var(--us-text-secondary);">'
            f'Page <strong>{current_page}</strong> of <strong>{total_pages}</strong></div>',
            unsafe_allow_html=True,
        )
    with p_col3:
        if st.button("Next ▶", key="hist_next_page", disabled=current_page >= total_pages, width="stretch"):
            st.session_state["hist_page"] = current_page + 1
            st.rerun()
    with p_col4:
        st.selectbox(
            "Rows/page",
            options=[10, 25, 50],
            key="hist_page_size",
            label_visibility="collapsed",
        )
    with p_col5:
        safe_export = export_df.drop(columns=["id"], errors="ignore")
        csv_bytes = safe_export.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇️ Export CSV",
            data=csv_bytes,
            file_name="upi_shield_scan_history.csv",
            mime="text/csv",
            key="hist_export_csv",
            width="stretch",
            disabled=safe_export.empty,
        )

    # Complete Scan Details Inspector
    if not page_df.empty:
        st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">🔎 Complete Scan Details &amp; Management</div>'
                '<div class="us-card-subtitle">Select a scan ID to inspect full indicators, ML &amp; threat intelligence status, and recommendations.</div>',
                unsafe_allow_html=True,
            )

            options = page_df["Scan ID"].tolist()
            sel_col, del_col = st.columns([3, 1])
            with sel_col:
                selected_code = st.selectbox(
                    "Select Scan ID",
                    options=options,
                    key="hist_detail_selector",
                    label_visibility="collapsed",
                )

            selected_id = int(selected_code.replace("SCN-", ""))
            selected_scan = get_user_scan_by_id(user_id, selected_id)

            with del_col:
                if st.button("🗑️ Delete Entry", key="hist_delete_btn", type="secondary", width="stretch"):
                    if selected_scan and delete_user_scan(user_id, int(selected_scan["id"])):
                        st.success(f"Deleted {selected_code} from your history.")
                        st.rerun()

            if selected_scan:
                details = selected_scan.get("details") or {}
                findings = details.get("findings") or []
                positives = details.get("positive_observations") or []
                recs = details.get("recommendations") or []
                ml_pred = details.get("ml_prediction") or {}
                ti_res = details.get("threat_intel") or {}
                score = int(selected_scan["risk_score"])
                accent = score_color(score)

                st.markdown(
                    '<div class="us-detail-grid" style="margin-top:8px;">'
                    f'<div class="us-detail-item"><div class="us-detail-label">Scanned Data</div><div class="us-detail-val us-mono">{esc(selected_scan["target_input"])}</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Risk Score &amp; Level</div><div class="us-detail-val" style="color:{accent};">{status_badge_html(selected_scan["risk_category"])} &nbsp; {score}/100</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Scan Type &amp; Timestamp</div><div class="us-detail-val">{esc(selected_scan["scan_type"])} · {esc(selected_scan["created_at"])}</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Analysis Source &amp; ML Status</div><div class="us-detail-val" style="font-size:0.84rem;">{esc(selected_scan["analysis_source"])} · ML: {esc(ml_pred.get("status", "Unavailable / Not Run"))}</div></div>'
                    '</div>'
                    '<div class="us-detail-item" style="margin-bottom:10px;">'
                    '<div class="us-detail-label">Explanation</div>'
                    f'<div style="font-size:0.88rem;color:var(--us-text-secondary);">{esc(selected_scan["explanation"])}</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

                c_ind, c_pos, c_rec = st.columns(3)
                with c_ind:
                    findings_html = (
                        "".join(f"<li><strong>{esc(f.get('title', ''))}</strong> — {esc(f.get('detail', ''))}</li>" for f in findings)
                        if findings
                        else "<li>No suspicious indicators triggered.</li>"
                    )
                    st.markdown(
                        '<div class="us-detail-item" style="height:100%;">'
                        '<div class="us-detail-label">Rule-Based Indicators</div>'
                        f'<ul class="us-list">{findings_html}</ul>'
                        '</div>',
                        unsafe_allow_html=True,
                    )
                with c_pos:
                    pos_html = (
                        "".join(f"<li>✅ {esc(p)}</li>" for p in positives)
                        if positives
                        else "<li>No positive observations stored.</li>"
                    )
                    st.markdown(
                        '<div class="us-detail-item" style="height:100%;border-left:3px solid #16A34A;">'
                        '<div class="us-detail-label">Passed Checks</div>'
                        f'<ul class="us-list">{pos_html}</ul>'
                        '</div>',
                        unsafe_allow_html=True,
                    )
                with c_rec:
                    recs_html = (
                        "".join(f"<li>{esc(r)}</li>" for r in recs)
                        if recs
                        else "<li>Verify recipient identity in your UPI app before paying.</li>"
                    )
                    st.markdown(
                        '<div class="us-detail-item" style="height:100%;border-left:3px solid #14B8A6;">'
                        '<div class="us-detail-label">Safety Recommendations</div>'
                        f'<ul class="us-list">{recs_html}</ul>'
                        '</div>',
                        unsafe_allow_html=True,
                    )

                st.markdown("<div style='height: 8px;'></div>", unsafe_allow_html=True)
                st.markdown("##### 🌐 Threat Intelligence Snapshot")
                render_threat_intel_cards(ti_res)
