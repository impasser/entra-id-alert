import asyncio
import datetime
import html
import logging
import time
from typing import Any, Dict, List

from app.config import Settings
from app.database import Database
from app.graph_client import GraphClient
from app.matcher import match_audit_rule, match_signin_rule
from app.telegram_client import send_telegram_messages

logger = logging.getLogger("entra_alert.worker")


def _split_addrs(raw: str) -> List[str]:
    return [x.strip() for x in (raw or "").split(",") if x.strip()]


def _format_signin_email(rule_name: str, items: List[Dict[str, Any]]) -> str:
    rows_html = []
    for item in items:
        s = item["summary"]
        rows_html.append(
            f"<tr>"
            f"<td>{html.escape(s.get('time', ''))}</td>"
            f"<td>{html.escape(s.get('actor', ''))}</td>"
            f"<td>{html.escape(s.get('subtype', ''))}</td>"
            f"<td>{html.escape(s.get('app', ''))}</td>"
            f"<td>{html.escape(s.get('ip', ''))}</td>"
            f"<td>{html.escape(s.get('location', ''))}</td>"
            f"<td>{html.escape(s.get('status', ''))}</td>"
            f"<td>{html.escape(', '.join(s.get('reasons', [])))}</td>"
            f"</tr>"
        )
    return (
        f"<h3>[Entra ID 登入通知] {html.escape(rule_name)} (共 {len(items)} 筆)</h3>"
        f"<table border='1' cellpadding='6' cellspacing='0' style='border-collapse:collapse;font-family:sans-serif;font-size:13px;'>"
        f"<thead style='background:#f2f4f7;'><tr>"
        f"<th>時間 (UTC)</th><th>帳號 / 應用程式</th><th>類型</th><th>平台</th>"
        f"<th>來源 IP</th><th>地區</th><th>狀態</th><th>觸發條件</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table>"
    )


def _format_signin_telegram(rule_name: str, items: List[Dict[str, Any]]) -> str:
    lines = [f"<b>[Entra ID 登入通知] {html.escape(rule_name)}</b> (共 {len(items)} 筆)"]
    for item in items[:20]:
        s = item["summary"]
        lines.append(
            f"\n• <b>{html.escape(s.get('actor', ''))}</b> [{html.escape(s.get('subtype', ''))}]\n"
            f"  平台: {html.escape(s.get('app', ''))} | 狀態: {html.escape(s.get('status', ''))}\n"
            f"  IP: {html.escape(s.get('ip', ''))} ({html.escape(s.get('location', ''))})\n"
            f"  觸發: {html.escape(', '.join(s.get('reasons', [])))}\n"
            f"  時間: {html.escape(s.get('time', ''))}"
        )
    if len(items) > 20:
        lines.append(f"\n...其餘 {len(items) - 20} 筆請查看 Email 彙整。")
    return "\n".join(lines)


def _format_audit_email(rule_name: str, items: List[Dict[str, Any]]) -> str:
    rows_html = []
    for item in items:
        s = item["summary"]
        rows_html.append(
            f"<tr>"
            f"<td>{html.escape(s.get('time', ''))}</td>"
            f"<td>{html.escape(s.get('activity', ''))}</td>"
            f"<td>{html.escape(s.get('actor', ''))}</td>"
            f"<td>{html.escape(s.get('target', ''))}</td>"
            f"<td>{html.escape(s.get('result', ''))}</td>"
            f"<td>{html.escape(', '.join(s.get('reasons', [])))}</td>"
            f"</tr>"
        )
    return (
        f"<h3>[Entra ID 敏感操作告警] {html.escape(rule_name)} (共 {len(items)} 筆)</h3>"
        f"<table border='1' cellpadding='6' cellspacing='0' style='border-collapse:collapse;font-family:sans-serif;font-size:13px;'>"
        f"<thead style='background:#fff1f0;'><tr>"
        f"<th>時間 (UTC)</th><th>操作動作</th><th>執行者</th><th>目標對象</th>"
        f"<th>結果</th><th>分類</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table>"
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
            f"  時間: {html.escape(s.get('time', ''))}"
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
                    include_service_principal=bool(
                        cfg["monitor_service_principal"] or cfg["monitor_non_interactive"]
                    ),
                )
                for ev in signins:
                    ev_id = ev.get("id")
                    if not ev_id or self.db.is_event_seen(ev_id):
                        continue
                    self.db.mark_event_seen(ev_id, "signin")
                    for rule in signin_rules:
                        matched = match_signin_rule(ev, rule)
                        if matched:
                            self.db.enqueue_notification("signin", rule["id"], ev_id, matched)

            if cfg["monitor_audits"]:
                audit_rules = self.db.list_audit_rules()
                audits = await self.graph.fetch_directory_audits(
                    tenant_id, client_id, client_secret, since_iso
                )
                for ev in audits:
                    ev_id = ev.get("id")
                    if not ev_id or self.db.is_event_seen(ev_id):
                        continue
                    self.db.mark_event_seen(ev_id, "audit")
                    for rule in audit_rules:
                        matched = match_audit_rule(ev, rule)
                        if matched:
                            self.db.enqueue_notification("audit", rule["id"], ev_id, matched)

            self.db.purge_old_records(self.settings.retention_hours)
            self.db.update_poller_state("Healthy", "")
        except Exception as exc:
            logger.exception("Poll failed")
            self.db.update_poller_state("Error", str(exc))

    async def dispatch_once(self) -> None:
        cfg = self.db.get_settings_internal()
        now = int(time.time())

        for rule_type, rules in (
            ("signin", self.db.list_signin_rules()),
            ("audit", self.db.list_audit_rules()),
        ):
            for rule in rules:
                if not rule.get("enabled"):
                    continue
                pending = self.db.get_pending_for_rule(rule_type, rule["id"])
                if not pending:
                    continue
                interval_sec = int(rule.get("digest_interval_minutes", 0)) * 60
                last_sent = int(rule.get("last_notified_at", 0))
                if interval_sec > 0 and (now - last_sent) < interval_sec:
                    continue

                rule_name = rule.get("name", "通知")
                to_list = _split_addrs(rule.get("email_to", ""))
                cc_list = _split_addrs(rule.get("email_cc", ""))
                tg_list = _split_addrs(rule.get("telegram_chats", ""))

                if rule_type == "signin":
                    subject = f"[Entra ID 登入通知] {rule_name} ({len(pending)} 筆)"
                    email_html = _format_signin_email(rule_name, pending)
                    tg_text = _format_signin_telegram(rule_name, pending)
                else:
                    subject = f"[Entra ID 敏感操作告警] {rule_name} ({len(pending)} 筆)"
                    email_html = _format_audit_email(rule_name, pending)
                    tg_text = _format_audit_telegram(rule_name, pending)

                try:
                    if to_list and cfg["sender_mailbox"] and cfg["tenant_id"] and cfg["client_id"] and cfg["client_secret"]:
                        await self.graph.send_mail(
                            cfg["tenant_id"],
                            cfg["client_id"],
                            cfg["client_secret"],
                            cfg["sender_mailbox"],
                            to_list,
                            cc_list,
                            subject,
                            email_html,
                        )
                    if tg_list and cfg["telegram_bot_token"]:
                        tg_errs = await send_telegram_messages(
                            cfg["telegram_bot_token"], tg_list, tg_text
                        )
                        if tg_errs:
                            logger.warning("Telegram send errors: %s", tg_errs)

                    self.db.mark_notifications_sent(
                        [p["id"] for p in pending], rule_type, rule["id"]
                    )
                except Exception as exc:
                    logger.exception("Dispatch failed for %s rule %s", rule_type, rule["id"])
                    self.db.update_poller_state("Dispatch Error", str(exc))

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
