import asyncio
import base64
import datetime
import html
import logging
import os
import time
from typing import Any, Dict, List, Optional

from app.config import Settings
from app.database import Database
from app.graph_client import GraphClient
from app.matcher import match_audit_rule, match_graph_activity_rule, match_signin_rule
from app.telegram_client import send_telegram_messages

logger = logging.getLogger("entra_alert.worker")


UTC8 = datetime.timezone(datetime.timedelta(hours=8))

SIGNIN_TYPE_LABELS: Dict[str, str] = {
    "interactive": "互動式登入",
    "non_interactive": "非互動式登入",
    "service_principal": "應用程式 (SP)",
}


def is_work_hours_taiwan(dt_utc8: Optional[datetime.datetime] = None) -> bool:
    """Return True if dt_utc8 is Mon-Fri 09:00-12:00 or 13:00-18:00 (UTC+8)."""
    now = dt_utc8 or datetime.datetime.now(UTC8)
    if now.weekday() >= 5:  # Saturday=5, Sunday=6
        return False
    minutes = now.hour * 60 + now.minute
    return (9 * 60 <= minutes < 12 * 60) or (13 * 60 <= minutes < 18 * 60)


def get_effective_interval_minutes(
    rule: Dict[str, Any], dt_utc8: Optional[datetime.datetime] = None
) -> int:
    if not rule.get("use_schedule_frequency"):
        return max(0, int(rule.get("digest_interval_minutes", 0)))
    if is_work_hours_taiwan(dt_utc8):
        return max(0, int(rule.get("work_interval_minutes", 30)))
    return max(0, int(rule.get("off_interval_minutes", 3)))


def _split_addrs(raw: str) -> List[str]:
    return [x.strip() for x in (raw or "").split(",") if x.strip()]


def _format_utc8(iso_str: str) -> str:
    raw = (iso_str or "").strip()
    if not raw:
        return "-"
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(UTC8).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return raw


def _format_utc8_two_lines(iso_str: str) -> str:
    formatted = _format_utc8(iso_str)
    if " " in formatted:
        date_part, time_part = formatted.split(" ", 1)
        return (
            f"{html.escape(date_part)}<br>"
            f"<span style='color:#6b7280;font-size:11.5px;'>{html.escape(time_part)}</span>"
        )
    return html.escape(formatted)


def _load_email_logo_attachment(db_path: str) -> Optional[Dict[str, str]]:
    """Load logo.png from the persistent data directory (e.g. /data/logo.png) or app/static/logo.png."""
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(db_path)), "logo.png"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "logo.png"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "rb") as f:
                    b64 = base64.b64encode(f.read()).decode("ascii")
                return {
                    "name": "logo.png",
                    "content_type": "image/png",
                    "content_b64": b64,
                    "content_id": "company-logo",
                }
            except OSError:
                logger.warning("Failed to read email logo at %s", path)
    return None


EMAIL_FONT = "\"Microsoft JhengHei\",\"Segoe UI\",Arial,sans-serif"


def _wrap_email_card(
    title: str,
    subtitle: str,
    accent_bg: str,
    table_html: str,
    eyebrow: str = "CSP 帳號安全通知",
    has_logo: bool = False,
    accent_solid: str = "#1e3a8a",
) -> str:
    now_dt = datetime.datetime.now(UTC8)
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
    logo_html = (
        "<img src='cid:company-logo' alt='Weblink 技術支援部' "
        "style='max-height:40px;width:auto;display:block;margin:0 auto 10px;' />"
        if has_logo
        else ""
    )
    return (
        f"<table width='100%' cellpadding='0' cellspacing='0' border='0' bgcolor='#f3f4f6' style='background-color:#f3f4f6;font-family:{EMAIL_FONT};color:#1f2937;'>"
        "<tr><td align='center' style='padding:20px 12px;'>"
        "<!--[if mso]><table width='980' cellpadding='0' cellspacing='0' border='0' align='center'><tr><td><![endif]-->"
        f"<table width='100%' cellpadding='0' cellspacing='0' border='0' bgcolor='#ffffff' style='max-width:980px;width:100%;margin:0 auto;background-color:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.05);font-family:{EMAIL_FONT};'>"
        f"<tr><td bgcolor='{accent_solid}' style='background-color:{accent_solid};background-image:{accent_bg};padding:18px 24px;color:#ffffff;font-family:{EMAIL_FONT};'>"
        f"<div style='font-size:12px;color:#e2e8f0;letter-spacing:0.4px;font-family:{EMAIL_FONT};'>{html.escape(eyebrow)}</div>"
        f"<div style='font-size:18px;font-weight:700;margin-top:4px;color:#ffffff;font-family:{EMAIL_FONT};'>{html.escape(title)}</div>"
        "</td></tr>"
        f"<tr><td style='padding:20px 24px;font-family:{EMAIL_FONT};'>"
        f"<p style='margin:0 0 14px;font-size:14px;color:#374151;line-height:1.5;font-family:{EMAIL_FONT};'>{subtitle}</p>"
        f"{table_html}"
        "</td></tr>"
        f"<tr><td bgcolor='#f9fafb' style='background-color:#f9fafb;border-top:1px solid #e5e7eb;padding:18px 24px;text-align:center;font-size:12px;color:#6b7280;line-height:1.7;font-family:{EMAIL_FONT};'>"
        f"{logo_html}"
        f"<div>© {now_dt.year} Weblink International Inc. All rights reserved.</div>"
        "<div>此郵件由 CSP 自動化安全通知系統發送。</div>"
        f"<div>This is an automated message. Please do not reply. ｜ 發送時間：{now_str}</div>"
        "</td></tr>"
        "</table>"
        "<!--[if mso]></td></tr></table><![endif]-->"
        "</td></tr></table>"
    )


def _format_signin_email(
    rule_name: str, items: List[Dict[str, Any]], has_logo: bool = False
) -> str:
    rows_html = []
    for idx, item in enumerate(items):
        s = item["summary"]
        bg = "#ffffff" if idx % 2 == 0 else "#f9fafb"
        type_label = SIGNIN_TYPE_LABELS.get(s.get("subtype", ""), s.get("subtype", ""))
        status_str = s.get("status", "")
        is_ok = status_str == "成功"
        status_badge = (
            "<span style='display:inline-block;padding:3px 8px;border-radius:6px;font-size:12px;font-weight:600;line-height:1.35;white-space:nowrap;background:#dcfce7;color:#166534;'>成功</span>"
            if is_ok
            else f"<span style='display:inline-block;padding:3px 8px;border-radius:6px;font-size:12px;font-weight:600;line-height:1.35;background:#fee2e2;color:#991b1b;'>{html.escape(status_str)}</span>"
        )
        mfa_str = s.get("mfa_status") or "-"
        app_cell = html.escape(s.get("app", ""))
        if s.get("target_tenant"):
            app_cell += (
                "<br><span style='color:#1d4ed8;font-size:11.5px;font-weight:600;'>"
                f"↳ 目標客戶: {html.escape(s['target_tenant'])}</span>"
            )
        rows_html.append(
            f"<tr style='background:{bg};'>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;'>{_format_utc8_two_lines(s.get('time', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600;color:#111827;word-break:break-word;'>{html.escape(s.get('actor', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;'>{html.escape(type_label)}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{app_cell}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;font-family:monospace;'>{html.escape(s.get('ip', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{html.escape(s.get('location', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{html.escape(mfa_str)}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{status_badge}</td>"
            f"</tr>"
        )
    table_html = (
        "<div style='overflow-x:auto;'>"
        f"<table cellpadding='0' cellspacing='0' style='width:100%;border-collapse:collapse;font-size:12.5px;border:1px solid #e5e7eb;font-family:{EMAIL_FONT};'>"
        "<thead><tr style='background:#f8fafc;color:#475569;text-align:left;'>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;white-space:nowrap;'>台灣時間</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;'>帳號 / 應用程式</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;white-space:nowrap;'>類型</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;'>平台</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;white-space:nowrap;'>來源 IP</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;'>地區</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;white-space:nowrap;'>MFA 狀態</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #e2e8f0;white-space:nowrap;'>狀態</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>"
    )
    subtypes = {item["summary"].get("subtype", "") for item in items}
    if subtypes == {"service_principal"}:
        title = f"CSP 應用程式認證通知（共 {len(items)} 筆）"
        subtitle = f"您好，系統偵測到以下 <b>{len(items)} 筆</b>應用程式 (Service Principal) 認證紀錄，請確認來源 IP 與存取是否為授權操作："
    elif "service_principal" in subtypes:
        title = f"CSP 登入活動通知（共 {len(items)} 筆）"
        subtitle = f"您好，系統偵測到以下 <b>{len(items)} 筆</b>帳號與應用程式登入活動紀錄，請確認是否為授權操作："
    else:
        title = f"CSP 登入活動通知（共 {len(items)} 筆）"
        subtitle = f"您好，系統偵測到以下 <b>{len(items)} 筆</b>登入活動紀錄，請確認是否為您本人操作："
    return _wrap_email_card(
        title=title,
        subtitle=subtitle,
        accent_bg="linear-gradient(135deg,#1e3a8a,#2563eb)",
        accent_solid="#1e3a8a",
        table_html=table_html,
        eyebrow="CSP 帳號安全通知",
        has_logo=has_logo,
    )


def _format_signin_telegram(rule_name: str, items: List[Dict[str, Any]]) -> str:
    lines = [f"<b>[CSP 登入通知] 帳號登入活動提醒</b> (共 {len(items)} 筆)"]
    for item in items[:20]:
        s = item["summary"]
        type_label = SIGNIN_TYPE_LABELS.get(s.get("subtype", ""), s.get("subtype", ""))
        target_line = (
            f"\n  目標客戶: {html.escape(s['target_tenant'])}"
            if s.get("target_tenant")
            else ""
        )
        lines.append(
            f"\n• <b>{html.escape(s.get('actor', ''))}</b> [{html.escape(type_label)}]\n"
            f"  平台: {html.escape(s.get('app', ''))} | 狀態: {html.escape(s.get('status', ''))}{target_line}\n"
            f"  MFA: {html.escape(s.get('mfa_status') or '-')}\n"
            f"  IP: {html.escape(s.get('ip', ''))} ({html.escape(s.get('location', ''))})\n"
            f"  時間 (UTC+8): {html.escape(_format_utc8(s.get('time', '')))}"
        )
    if len(items) > 20:
        lines.append(f"\n...其餘 {len(items) - 20} 筆請查看 Email 彙整。")
    return "\n".join(lines)


def _format_audit_email(
    rule_name: str, items: List[Dict[str, Any]], has_logo: bool = False
) -> str:
    rows_html = []
    for idx, item in enumerate(items):
        s = item["summary"]
        bg = "#ffffff" if idx % 2 == 0 else "#f9fafb"
        rows_html.append(
            f"<tr style='background:{bg};'>"
            f"<td style='padding:10px;border-bottom:1px solid #e5e7eb;white-space:nowrap;'>{_format_utc8_two_lines(s.get('time', ''))}</td>"
            f"<td style='padding:10px;border-bottom:1px solid #e5e7eb;font-weight:600;color:#111827;'>{html.escape(s.get('activity', ''))}</td>"
            f"<td style='padding:10px;border-bottom:1px solid #e5e7eb;'>{html.escape(s.get('actor', ''))}</td>"
            f"<td style='padding:10px;border-bottom:1px solid #e5e7eb;'>{html.escape(s.get('target', ''))}</td>"
            f"<td style='padding:10px;border-bottom:1px solid #e5e7eb;'>{html.escape(s.get('result', ''))}</td>"
            f"<td style='padding:10px;border-bottom:1px solid #e5e7eb;'>{html.escape(', '.join(s.get('reasons', [])))}</td>"
            f"</tr>"
        )
    table_html = (
        "<div style='overflow-x:auto;'>"
        f"<table cellpadding='0' cellspacing='0' style='width:100%;border-collapse:collapse;font-size:13px;border:1px solid #e5e7eb;font-family:{EMAIL_FONT};'>"
        "<thead><tr style='background:#fef2f2;color:#7f1d1d;text-align:left;'>"
        "<th style='padding:10px;border-bottom:2px solid #fecaca;white-space:nowrap;'>台灣時間</th>"
        "<th style='padding:10px;border-bottom:2px solid #fecaca;'>操作動作</th>"
        "<th style='padding:10px;border-bottom:2px solid #fecaca;'>執行者</th>"
        "<th style='padding:10px;border-bottom:2px solid #fecaca;'>目標對象</th>"
        "<th style='padding:10px;border-bottom:2px solid #fecaca;'>結果</th>"
        "<th style='padding:10px;border-bottom:2px solid #fecaca;'>分類</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>"
    )
    subtitle = f"您好，監控規則「<b>{html.escape(rule_name)}</b>」偵測到以下 <b>{len(items)} 筆</b>敏感操作異動，請確認是否為授權操作："
    return _wrap_email_card(
        title=f"敏感操作告警：{rule_name}（共 {len(items)} 筆）",
        subtitle=subtitle,
        accent_bg="linear-gradient(135deg,#991b1b,#dc2626)",
        accent_solid="#991b1b",
        table_html=table_html,
        has_logo=has_logo,
    )


def _format_audit_telegram(rule_name: str, items: List[Dict[str, Any]]) -> str:
    lines = [
        f"<b>[Entra ID 敏感操作告警] {html.escape(rule_name)}</b> (共 {len(items)} 筆)"
    ]
    for item in items[:20]:
        s = item["summary"]
        lines.append(
            f"\n• <b>{html.escape(s.get('activity', ''))}</b>\n"
            f"  執行者: {html.escape(s.get('actor', ''))}\n"
            f"  目標: {html.escape(s.get('target', ''))} | 結果: {html.escape(s.get('result', ''))}\n"
            f"  分類: {html.escape(', '.join(s.get('reasons', [])))}\n"
            f"  時間 (UTC+8): {html.escape(_format_utc8(s.get('time', '')))}"
        )
    if len(items) > 20:
        lines.append(f"\n...其餘 {len(items) - 20} 筆請查看 Email 彙整。")
    return "\n".join(lines)


def _format_graph_activity_email(
    rule_name: str, items: List[Dict[str, Any]], has_logo: bool = False
) -> str:
    rows_html = []
    for idx, item in enumerate(items):
        s = item["summary"]
        bg = "#ffffff" if idx % 2 == 0 else "#f9fafb"
        reasons_text = "；".join(s.get("reasons", []))
        rows_html.append(
            f"<tr style='background:{bg};'>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;'>{_format_utc8_two_lines(s.get('time', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600;color:#111827;word-break:break-word;'>{html.escape(s.get('app_id', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;color:#9a3412;'>{html.escape(reasons_text)}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;font-family:monospace;'>{html.escape(s.get('ip', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;word-break:break-word;'>{html.escape(s.get('user_agent', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;'>{html.escape(s.get('method_status', ''))}</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e5e7eb;word-break:break-all;font-size:11.5px;color:#4b5563;'>{html.escape(s.get('uri', ''))}</td>"
            f"</tr>"
        )
    table_html = (
        "<div style='overflow-x:auto;'>"
        f"<table cellpadding='0' cellspacing='0' style='width:100%;border-collapse:collapse;font-size:12.5px;border:1px solid #e5e7eb;font-family:{EMAIL_FONT};'>"
        "<thead><tr style='background:#fffbeb;color:#92400e;text-align:left;'>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;white-space:nowrap;'>台灣時間</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;'>應用程式 (AppId)</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;'>異常原因</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;white-space:nowrap;'>來源 IP</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;'>呼叫工具</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;white-space:nowrap;'>方式 / 狀態</th>"
        "<th style='padding:9px 8px;border-bottom:2px solid #fde68a;'>呼叫端點 (URI)</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>"
    )
    subtitle = (
        f"您好，系統在 Microsoft Graph 活動日誌中偵測到以下 <b>{len(items)} 筆</b>需要留意的活動特徵，"
        "請相關負責人員協助確認是否為預期內的操作："
    )
    return _wrap_email_card(
        title=f"CSP Graph API 活動異常提醒：{rule_name}（共 {len(items)} 筆）",
        subtitle=subtitle,
        accent_bg="linear-gradient(135deg,#9a3412,#d97706)",
        accent_solid="#b45309",
        table_html=table_html,
        eyebrow="CSP Graph API 安全提醒",
        has_logo=has_logo,
    )


def _format_graph_activity_telegram(rule_name: str, items: List[Dict[str, Any]]) -> str:
    lines = [
        f"<b>[CSP Graph API 活動異常提醒] {html.escape(rule_name)}</b> (共 {len(items)} 筆)"
    ]
    for item in items[:20]:
        s = item["summary"]
        lines.append(
            f"\n• <b>{html.escape(s.get('app_id', ''))}</b>\n"
            f"  原因: {html.escape('；'.join(s.get('reasons', [])))}\n"
            f"  IP: {html.escape(s.get('ip', ''))} | 工具: {html.escape(s.get('user_agent', ''))}\n"
            f"  狀態: {html.escape(s.get('method_status', ''))}\n"
            f"  台灣時間: {html.escape(_format_utc8(s.get('time', '')))}"
        )
    if len(items) > 20:
        lines.append(f"\n...其餘 {len(items) - 20} 筆請查看 Email 彙整。")
    return "\n".join(lines)


class AlertWorker:
    def __init__(self, db: Database, graph: GraphClient, settings: Settings) -> None:
        self.db = db
        self.graph = graph
        self.settings = settings
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    async def poll_once(self) -> None:
        cfg = self.db.get_settings_internal()
        tenant_id = cfg["tenant_id"]
        client_id = cfg["client_id"]
        client_secret = cfg["client_secret"]

        if not (tenant_id and client_id and client_secret):
            self.db.update_poller_state("Waiting Config", "尚未設定 Tenant ID / Client ID / Secret")
            return

        since_dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
            minutes=self.settings.lookback_minutes
        )
        since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        try:
            want_signins = bool(
                cfg["monitor_interactive"]
                or cfg["monitor_non_interactive"]
                or cfg["monitor_service_principal"]
            )
            if want_signins:
                signin_rules = self.db.list_signin_rules()
                signins = await self.graph.fetch_sign_ins(
                    tenant_id,
                    client_id,
                    client_secret,
                    since_iso,
                    include_interactive=bool(cfg["monitor_interactive"]),
                    include_non_interactive=bool(cfg["monitor_non_interactive"]),
                    include_service_principal=bool(cfg["monitor_service_principal"]),
                )
                for ev in signins:
                    if ev.get("servicePrincipalId") and ev.get("servicePrincipalName"):
                        self.graph.cache_service_principal_name(
                            ev["servicePrincipalId"], ev["servicePrincipalName"]
                        )
                    ev_id = ev.get("id")
                    if not ev_id or self.db.is_event_seen(ev_id):
                        continue
                    self.db.mark_event_seen(ev_id, "signin")
                    for rule in signin_rules:
                        matched = match_signin_rule(ev, rule)
                        if matched:
                            res_tid = matched.get("resource_tenant_id")
                            if res_tid and not matched.get("target_tenant"):
                                cached = self.db.get_cached_tenant(res_tid)
                                if cached is None:
                                    cached = await self.graph.resolve_tenant_info(
                                        tenant_id, client_id, client_secret, res_tid
                                    )
                                    if cached.get("display_name") or cached.get("default_domain"):
                                        self.db.upsert_cached_tenant(
                                            res_tid,
                                            cached.get("display_name", ""),
                                            cached.get("default_domain", ""),
                                        )
                                disp = cached.get("display_name", "")
                                dom = cached.get("default_domain", "")
                                if disp and dom:
                                    matched["target_tenant"] = f"{disp} ({dom})"
                                else:
                                    matched["target_tenant"] = disp or dom or res_tid
                            self.db.enqueue_notification("signin", rule["id"], ev_id, matched)

            if cfg["monitor_audits"]:
                audit_rules = self.db.list_audit_rules()
                audits = await self.graph.fetch_directory_audits(
                    tenant_id, client_id, client_secret, since_iso
                )
                for ev in audits:
                    for t in ev.get("targetResources") or []:
                        if t.get("id") and t.get("displayName"):
                            self.graph.cache_service_principal_name(
                                t["id"], t["displayName"]
                            )
                for ev in audits:
                    ev_id = ev.get("id")
                    if not ev_id or self.db.is_event_seen(ev_id):
                        continue
                    self.db.mark_event_seen(ev_id, "audit")
                    sp_names: Dict[str, str] = {}
                    for t in ev.get("targetResources") or []:
                        tid = (t.get("id") or "").strip()
                        t_type = (t.get("type") or "").strip().lower()
                        if (
                            tid
                            and not (t.get("userPrincipalName") or t.get("displayName"))
                            and t_type != "role"
                        ):
                            resolved = await self.graph.resolve_service_principal_name(
                                tenant_id, client_id, client_secret, tid
                            )
                            if resolved:
                                sp_names[tid.lower()] = resolved
                    for rule in audit_rules:
                        matched = match_audit_rule(ev, rule, sp_names=sp_names)
                        if matched:
                            self.db.enqueue_notification("audit", rule["id"], ev_id, matched)

            ws_id = (cfg.get("log_analytics_workspace_id") or "").strip()
            if cfg.get("monitor_graph_activity") and ws_id:
                ga_rules = [
                    r for r in self.db.list_graph_activity_rules() if r.get("enabled")
                ]
                if ga_rules:
                    app_names_cache: Dict[str, str] = {}
                    # 1. Multi-IP Token check over 90-minute token lifetime window
                    if any(r.get("detect_multi_ip_token") for r in ga_rules):
                        kql_multi = (
                            "MicrosoftGraphActivityLogs "
                            "| where TimeGenerated > ago(90m) "
                            "| where isnotempty(UniqueTokenId) "
                            "| summarize IPCount = dcount(IPAddress), IPs = make_set(IPAddress), "
                            "Requests = count(), LastSeen = max(TimeGenerated), "
                            "SampleUri = any(RequestUri), SampleUA = any(UserAgent) "
                            "by UniqueTokenId, AppId "
                            "| where IPCount > 1"
                        )
                        multi_rows = await self.graph.query_log_analytics(
                            tenant_id, client_id, client_secret, ws_id, kql_multi
                        )
                        for row in multi_rows:
                            tok_id = str(row.get("UniqueTokenId") or "")
                            ips = sorted(str(x) for x in (row.get("IPs") or []) if x)
                            ev_id = f"ga:multi:{tok_id}:{','.join(ips)}"
                            if not tok_id or self.db.is_event_seen(ev_id):
                                continue
                            self.db.mark_event_seen(ev_id, "graph_activity")
                            row["_event_kind"] = "multi_ip_token"
                            aid = (row.get("AppId") or "").strip()
                            if aid and aid.lower() not in app_names_cache:
                                nm = await self.graph.resolve_service_principal_name(
                                    tenant_id, client_id, client_secret, aid, by_app_id=True
                                )
                                if nm:
                                    app_names_cache[aid.lower()] = nm
                            for rule in ga_rules:
                                matched = match_graph_activity_rule(
                                    row, rule, app_names=app_names_cache
                                )
                                if matched:
                                    self.db.enqueue_notification(
                                        "graph_activity", rule["id"], ev_id, matched
                                    )

                    # 2. Per-request checks within lookback window
                    if any(
                        r.get("detect_non_whitelist_ip")
                        or r.get("detect_high_risk_ops")
                        or r.get("detect_suspicious_ua")
                        or r.get("detect_auth_errors")
                        for r in ga_rules
                    ):
                        lookback_m = max(15, int(self.settings.lookback_minutes))
                        kql_req = (
                            f"MicrosoftGraphActivityLogs "
                            f"| where TimeGenerated > ago({lookback_m}m) "
                            "| project TimeGenerated, RequestId, AppId, IPAddress, "
                            "UserAgent, RequestMethod, ResponseStatusCode, RequestUri "
                            "| order by TimeGenerated desc "
                            "| take 500"
                        )
                        req_rows = await self.graph.query_log_analytics(
                            tenant_id, client_id, client_secret, ws_id, kql_req
                        )
                        for row in req_rows:
                            req_id = str(row.get("RequestId") or "")
                            ev_id = f"ga:req:{req_id}"
                            if not req_id or self.db.is_event_seen(ev_id):
                                continue
                            self.db.mark_event_seen(ev_id, "graph_activity")
                            row["_event_kind"] = "request"
                            aid = (row.get("AppId") or "").strip()
                            if aid and aid.lower() not in app_names_cache:
                                nm = await self.graph.resolve_service_principal_name(
                                    tenant_id, client_id, client_secret, aid, by_app_id=True
                                )
                                if nm:
                                    app_names_cache[aid.lower()] = nm
                            for rule in ga_rules:
                                matched = match_graph_activity_rule(
                                    row, rule, app_names=app_names_cache
                                )
                                if matched:
                                    self.db.enqueue_notification(
                                        "graph_activity", rule["id"], ev_id, matched
                                    )

            self.db.purge_old_records(self.settings.retention_hours)
            self.db.purge_old_history(self.settings.history_retention_days)
            self.db.update_poller_state("Healthy", "")
        except Exception as exc:
            logger.exception("Poll failed")
            err_msg = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            self.db.update_poller_state("Error", err_msg)

    async def dispatch_once(self) -> None:
        cfg = self.db.get_settings_internal()
        now = int(time.time())

        for rule_type, rules in (
            ("signin", self.db.list_signin_rules()),
            ("audit", self.db.list_audit_rules()),
            ("graph_activity", self.db.list_graph_activity_rules()),
        ):
            for rule in rules:
                if not rule.get("enabled"):
                    continue
                pending = self.db.get_pending_for_rule(rule_type, rule["id"])
                if not pending:
                    continue
                interval_sec = get_effective_interval_minutes(rule) * 60
                last_sent = int(rule.get("last_notified_at", 0))
                if interval_sec > 0 and (now - last_sent) < interval_sec:
                    continue

                rule_name = rule.get("name", "通知")
                to_list = _split_addrs(rule.get("email_to", ""))
                cc_list = _split_addrs(rule.get("email_cc", ""))
                bcc_list = _split_addrs(rule.get("email_bcc", ""))
                tg_list = _split_addrs(rule.get("telegram_chats", ""))

                logo_att = _load_email_logo_attachment(self.settings.db_path)
                has_logo = logo_att is not None

                if rule_type == "signin":
                    subject = f"[CSP 登入通知] 帳號登入活動提醒 (共 {len(pending)} 筆)"
                    email_html = _format_signin_email(rule_name, pending, has_logo=has_logo)
                    tg_text = _format_signin_telegram(rule_name, pending)
                elif rule_type == "audit":
                    subject = f"[Entra ID 敏感操作告警] {rule_name} ({len(pending)} 筆)"
                    email_html = _format_audit_email(rule_name, pending, has_logo=has_logo)
                    tg_text = _format_audit_telegram(rule_name, pending)
                else:
                    subject = f"[CSP Graph API 活動異常提醒] {rule_name} (共 {len(pending)} 筆)"
                    email_html = _format_graph_activity_email(rule_name, pending, has_logo=has_logo)
                    tg_text = _format_graph_activity_telegram(rule_name, pending)

                try:
                    can_mail = bool(
                        cfg["sender_mailbox"]
                        and cfg["tenant_id"]
                        and cfg["client_id"]
                        and cfg["client_secret"]
                    )
                    if can_mail and to_list:
                        await self.graph.send_mail(
                            cfg["tenant_id"],
                            cfg["client_id"],
                            cfg["client_secret"],
                            cfg["sender_mailbox"],
                            to_list,
                            cc_list,
                            subject,
                            email_html,
                            inline_attachments=[logo_att] if logo_att else None,
                            save_to_sent_items=bool(rule.get("save_to_sent", False)),
                        )
                    # Send hidden BCC copies independently with save_to_sent_items=False so
                    # neither recipients nor Sent Items contain any trace of BCC recipients.
                    if can_mail and bcc_list:
                        for bcc_addr in bcc_list:
                            await self.graph.send_mail(
                                cfg["tenant_id"],
                                cfg["client_id"],
                                cfg["client_secret"],
                                cfg["sender_mailbox"],
                                [bcc_addr],
                                [],
                                subject,
                                email_html,
                                inline_attachments=[logo_att] if logo_att else None,
                                save_to_sent_items=False,
                            )
                    sent_channels: List[str] = []
                    if can_mail and (to_list or bcc_list):
                        sent_channels.append("Email")
                    if tg_list and cfg["telegram_bot_token"]:
                        tg_errs = await send_telegram_messages(
                            cfg["telegram_bot_token"], tg_list, tg_text
                        )
                        if tg_errs:
                            logger.warning("Telegram send errors: %s", tg_errs)
                        else:
                            sent_channels.append("Telegram")

                    if sent_channels and rule.get("save_history", 1):
                        self.db.record_notification_history(
                            rule_type=rule_type,
                            rule_id=rule["id"],
                            rule_name=rule_name,
                            channels=", ".join(sent_channels),
                            email_to=rule.get("email_to", ""),
                            email_cc=rule.get("email_cc", ""),
                            email_bcc=rule.get("email_bcc", ""),
                            telegram_chats=rule.get("telegram_chats", ""),
                            summaries=[p["summary"] for p in pending],
                        )

                    self.db.mark_notifications_sent(
                        [p["id"] for p in pending], rule_type, rule["id"]
                    )
                except Exception as exc:
                    logger.exception("Dispatch failed for %s rule %s", rule_type, rule["id"])
                    err_msg = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
                    self.db.update_poller_state("Dispatch Error", err_msg)

    async def check_secret_expiry_once(self) -> None:
        cfg = self.db.get_settings_internal()
        exp_str = (cfg.get("secret_expires_at") or "").strip()
        if not exp_str:
            return
        try:
            exp_date = datetime.date.fromisoformat(exp_str)
        except ValueError:
            return

        today = datetime.datetime.now(datetime.timezone.utc).date()
        today_str = today.isoformat()
        if cfg.get("last_expiry_notified_date") == today_str:
            return

        days_left = (exp_date - today).days
        notify_days = int(cfg.get("secret_notify_days") or 14)
        if days_left > notify_days:
            return

        to_list = _split_addrs(cfg.get("secret_notify_emails", ""))
        tg_list = _split_addrs(cfg.get("secret_notify_tg_chats", ""))
        if not to_list and not tg_list:
            return

        status_msg = (
            f"已過期 {abs(days_left)} 天" if days_left < 0 else f"將於 {days_left} 天後到期"
        )
        subject = f"[Entra ID Alert] Client Secret 金鑰到期提醒 ({exp_str})"
        body_html = (
            f"<h3>Entra ID 應用程式密碼 (Client Secret) 到期提醒</h3>"
            f"<p>Client ID: <code>{html.escape(cfg['client_id'])}</code></p>"
            f"<p>設定到期日: <b>{html.escape(exp_str)}</b>（{status_msg}）</p>"
            f"<p>請儘速至 Entra ID 產生新金鑰並於系統後台更新，以免監控中斷。</p>"
        )
        tg_text = (
            f"<b>[Entra ID 金鑰到期提醒]</b>\n"
            f"Client ID: <code>{html.escape(cfg['client_id'])}</code>\n"
            f"到期日: <b>{html.escape(exp_str)}</b> ({status_msg})"
        )

        try:
            if to_list and cfg["sender_mailbox"] and cfg["tenant_id"] and cfg["client_id"] and cfg["client_secret"]:
                await self.graph.send_mail(
                    cfg["tenant_id"],
                    cfg["client_id"],
                    cfg["client_secret"],
                    cfg["sender_mailbox"],
                    to_list,
                    [],
                    subject,
                    body_html,
                )
            if tg_list and cfg["telegram_bot_token"]:
                await send_telegram_messages(
                    cfg["telegram_bot_token"], tg_list, tg_text
                )
            self.db.mark_expiry_notified(today_str)
        except Exception:
            logger.exception("Failed to send secret expiry reminder")

    async def run_poller_loop(self) -> None:
        while not self._stop_event.is_set():
            await self.poll_once()
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=self.settings.poll_interval_seconds
                )
            except asyncio.TimeoutError:
                pass

    async def run_dispatcher_loop(self) -> None:
        while not self._stop_event.is_set():
            await self.dispatch_once()
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=30)
            except asyncio.TimeoutError:
                pass

    async def run_expiry_loop(self) -> None:
        while not self._stop_event.is_set():
            await self.check_secret_expiry_once()
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=21600)
            except asyncio.TimeoutError:
                pass
