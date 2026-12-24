import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

from app.crypto import SecretBox


class Database:
    """SQLite storage for settings, rules, deduplication, and digest batching."""

    def __init__(self, db_path: str, secret_box: SecretBox) -> None:
        self.db_path = db_path
        self.secret_box = secret_box
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    tenant_id TEXT NOT NULL DEFAULT '',
                    client_id TEXT NOT NULL DEFAULT '',
                    client_secret_enc TEXT NOT NULL DEFAULT '',
                    sender_mailbox TEXT NOT NULL DEFAULT '',
                    secret_expires_at TEXT NOT NULL DEFAULT '',
                    secret_notify_days INTEGER NOT NULL DEFAULT 14,
                    secret_notify_emails TEXT NOT NULL DEFAULT '',
                    secret_notify_tg_chats TEXT NOT NULL DEFAULT '',
                    last_expiry_notified_date TEXT NOT NULL DEFAULT '',
                    telegram_bot_token_enc TEXT NOT NULL DEFAULT '',
                    monitor_interactive INTEGER NOT NULL DEFAULT 1,
                    monitor_non_interactive INTEGER NOT NULL DEFAULT 1,
                    monitor_service_principal INTEGER NOT NULL DEFAULT 1,
                    monitor_audits INTEGER NOT NULL DEFAULT 1,
                    monitor_graph_activity INTEGER NOT NULL DEFAULT 0,
                    log_analytics_workspace_id TEXT NOT NULL DEFAULT '',
                    preset_monitor_platforms TEXT NOT NULL DEFAULT 'Azure Portal, Microsoft 365 Admin portal, Partner Center, Microsoft Entra admin center, Azure CLI, Microsoft Graph Command Line Tools',
                    preset_exclude_platforms TEXT NOT NULL DEFAULT 'Office365 Shell WCSS-Client, One Outlook Web, Microsoft Teams',
                    preset_exclude_actors TEXT NOT NULL DEFAULT 'EntraGDAP, MCAPI Authorization Prod, AssistAPI',
                    updated_at TEXT NOT NULL DEFAULT ''
                );

                INSERT OR IGNORE INTO app_settings (id) VALUES (1);

                CREATE TABLE IF NOT EXISTS signin_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    accounts TEXT NOT NULL DEFAULT '*',
                    platforms TEXT NOT NULL DEFAULT '',
                    exclude_platforms TEXT NOT NULL DEFAULT '',
                    exclude_only_normal INTEGER NOT NULL DEFAULT 1,
                    include_interactive INTEGER NOT NULL DEFAULT 1,
                    include_non_interactive INTEGER NOT NULL DEFAULT 0,
                    include_service_principal INTEGER NOT NULL DEFAULT 0,
                    notify_success INTEGER NOT NULL DEFAULT 1,
                    notify_failure INTEGER NOT NULL DEFAULT 0,
                    notify_non_tw INTEGER NOT NULL DEFAULT 0,
                    ip_whitelist TEXT NOT NULL DEFAULT '',
                    notify_non_whitelist_ip INTEGER NOT NULL DEFAULT 0,
                    digest_interval_minutes INTEGER NOT NULL DEFAULT 10,
                    use_schedule_frequency INTEGER NOT NULL DEFAULT 0,
                    work_interval_minutes INTEGER NOT NULL DEFAULT 30,
                    off_interval_minutes INTEGER NOT NULL DEFAULT 3,
                    save_to_sent INTEGER NOT NULL DEFAULT 0,
                    save_history INTEGER NOT NULL DEFAULT 1,
                    email_to TEXT NOT NULL DEFAULT '',
                    email_cc TEXT NOT NULL DEFAULT '',
                    email_bcc TEXT NOT NULL DEFAULT '',
                    telegram_chats TEXT NOT NULL DEFAULT '',
                    last_notified_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS audit_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    categories TEXT NOT NULL DEFAULT '[]',
                    custom_keywords TEXT NOT NULL DEFAULT '',
                    exclude_keywords TEXT NOT NULL DEFAULT '',
                    digest_interval_minutes INTEGER NOT NULL DEFAULT 0,
                    use_schedule_frequency INTEGER NOT NULL DEFAULT 0,
                    work_interval_minutes INTEGER NOT NULL DEFAULT 30,
                    off_interval_minutes INTEGER NOT NULL DEFAULT 3,
                    save_to_sent INTEGER NOT NULL DEFAULT 0,
                    save_history INTEGER NOT NULL DEFAULT 1,
                    email_to TEXT NOT NULL DEFAULT '',
                    email_cc TEXT NOT NULL DEFAULT '',
                    email_bcc TEXT NOT NULL DEFAULT '',
                    telegram_chats TEXT NOT NULL DEFAULT '',
                    last_notified_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS graph_activity_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    app_ids TEXT NOT NULL DEFAULT '*',
                    ip_whitelist TEXT NOT NULL DEFAULT '',
                    detect_multi_ip_token INTEGER NOT NULL DEFAULT 1,
                    detect_non_whitelist_ip INTEGER NOT NULL DEFAULT 1,
                    detect_high_risk_ops INTEGER NOT NULL DEFAULT 1,
                    detect_suspicious_ua INTEGER NOT NULL DEFAULT 1,
                    suspicious_ua_keywords TEXT NOT NULL DEFAULT 'powershell, curl, go-http',
                    detect_auth_errors INTEGER NOT NULL DEFAULT 0,
                    digest_interval_minutes INTEGER NOT NULL DEFAULT 10,
                    use_schedule_frequency INTEGER NOT NULL DEFAULT 0,
                    work_interval_minutes INTEGER NOT NULL DEFAULT 30,
                    off_interval_minutes INTEGER NOT NULL DEFAULT 3,
                    save_to_sent INTEGER NOT NULL DEFAULT 0,
                    save_history INTEGER NOT NULL DEFAULT 1,
                    email_to TEXT NOT NULL DEFAULT '',
                    email_cc TEXT NOT NULL DEFAULT '',
                    email_bcc TEXT NOT NULL DEFAULT '',
                    telegram_chats TEXT NOT NULL DEFAULT '',
                    last_notified_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS seen_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    created_at_epoch INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_seen_created ON seen_events(created_at_epoch);

                CREATE TABLE IF NOT EXISTS pending_notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL,
                    rule_id INTEGER NOT NULL,
                    event_id TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    queued_at_epoch INTEGER NOT NULL,
                    sent INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_pending_lookup
                    ON pending_notifications(sent, rule_type, rule_id);

                CREATE TABLE IF NOT EXISTS poller_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last_poll_at TEXT NOT NULL DEFAULT '',
                    last_status TEXT NOT NULL DEFAULT 'Idle',
                    last_error TEXT NOT NULL DEFAULT '',
                    events_matched_total INTEGER NOT NULL DEFAULT 0
                );

                INSERT OR IGNORE INTO poller_state (id) VALUES (1);

                CREATE TABLE IF NOT EXISTS tenant_cache (
                    tenant_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL DEFAULT '',
                    default_domain TEXT NOT NULL DEFAULT '',
                    updated_at_epoch INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS notification_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sent_at_epoch INTEGER NOT NULL,
                    rule_type TEXT NOT NULL,
                    rule_id INTEGER NOT NULL,
                    rule_name TEXT NOT NULL,
                    channels TEXT NOT NULL DEFAULT '',
                    email_to TEXT NOT NULL DEFAULT '',
                    email_cc TEXT NOT NULL DEFAULT '',
                    email_bcc TEXT NOT NULL DEFAULT '',
                    telegram_chats TEXT NOT NULL DEFAULT '',
                    event_count INTEGER NOT NULL DEFAULT 0,
                    rows_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE INDEX IF NOT EXISTS idx_history_sent_at ON notification_history(sent_at_epoch DESC);
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(signin_rules)").fetchall()
            }
            if "ip_whitelist" not in cols:
                conn.execute(
                    "ALTER TABLE signin_rules ADD COLUMN ip_whitelist TEXT NOT NULL DEFAULT ''"
                )
            if "notify_non_whitelist_ip" not in cols:
                conn.execute(
                    "ALTER TABLE signin_rules ADD COLUMN notify_non_whitelist_ip INTEGER NOT NULL DEFAULT 0"
                )
            for col_name, col_def in (
                ("use_schedule_frequency", "INTEGER NOT NULL DEFAULT 0"),
                ("work_interval_minutes", "INTEGER NOT NULL DEFAULT 30"),
                ("off_interval_minutes", "INTEGER NOT NULL DEFAULT 3"),
                ("save_to_sent", "INTEGER NOT NULL DEFAULT 0"),
                ("save_history", "INTEGER NOT NULL DEFAULT 1"),
                ("exclude_platforms", "TEXT NOT NULL DEFAULT ''"),
                ("exclude_only_normal", "INTEGER NOT NULL DEFAULT 1"),
                ("email_bcc", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in cols:
                    conn.execute(
                        f"ALTER TABLE signin_rules ADD COLUMN {col_name} {col_def}"
                    )
            settings_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(app_settings)").fetchall()
            }
            for col_name, col_def in (
                ("monitor_graph_activity", "INTEGER NOT NULL DEFAULT 0"),
                ("log_analytics_workspace_id", "TEXT NOT NULL DEFAULT ''"),
                (
                    "preset_monitor_platforms",
                    "TEXT NOT NULL DEFAULT 'Azure Portal, Microsoft 365 Admin portal, Partner Center, Microsoft Entra admin center, Azure CLI, Microsoft Graph Command Line Tools'",
                ),
                (
                    "preset_exclude_platforms",
                    "TEXT NOT NULL DEFAULT 'Office365 Shell WCSS-Client, One Outlook Web, Microsoft Teams'",
                ),
                (
                    "preset_exclude_actors",
                    "TEXT NOT NULL DEFAULT 'EntraGDAP, MCAPI Authorization Prod, AssistAPI'",
                ),
            ):
                if col_name not in settings_cols:
                    conn.execute(
                        f"ALTER TABLE app_settings ADD COLUMN {col_name} {col_def}"
                    )
            audit_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(audit_rules)").fetchall()
            }
            if "exclude_keywords" not in audit_cols:
                conn.execute(
                    "ALTER TABLE audit_rules ADD COLUMN exclude_keywords TEXT NOT NULL DEFAULT ''"
                )
            for col_name, col_def in (
                ("use_schedule_frequency", "INTEGER NOT NULL DEFAULT 0"),
                ("work_interval_minutes", "INTEGER NOT NULL DEFAULT 30"),
                ("off_interval_minutes", "INTEGER NOT NULL DEFAULT 3"),
                ("save_to_sent", "INTEGER NOT NULL DEFAULT 0"),
                ("save_history", "INTEGER NOT NULL DEFAULT 1"),
                ("email_bcc", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in audit_cols:
                    conn.execute(
                        f"ALTER TABLE audit_rules ADD COLUMN {col_name} {col_def}"
                    )
            ga_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(graph_activity_rules)").fetchall()
            }
            if "save_history" not in ga_cols:
                conn.execute(
                    "ALTER TABLE graph_activity_rules ADD COLUMN save_history INTEGER NOT NULL DEFAULT 1"
                )

    def get_settings_public(self) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM app_settings WHERE id = 1").fetchone()
            data = dict(row)
        return {
            "tenant_id": data["tenant_id"],
            "client_id": data["client_id"],
            "has_client_secret": bool(data["client_secret_enc"]),
            "sender_mailbox": data["sender_mailbox"],
            "secret_expires_at": data["secret_expires_at"],
            "secret_notify_days": data["secret_notify_days"],
            "secret_notify_emails": data["secret_notify_emails"],
            "secret_notify_tg_chats": data["secret_notify_tg_chats"],
            "has_telegram_token": bool(data["telegram_bot_token_enc"]),
            "monitor_interactive": bool(data["monitor_interactive"]),
            "monitor_non_interactive": bool(data["monitor_non_interactive"]),
            "monitor_service_principal": bool(data["monitor_service_principal"]),
            "monitor_audits": bool(data["monitor_audits"]),
            "monitor_graph_activity": bool(data.get("monitor_graph_activity", 0)),
            "log_analytics_workspace_id": data.get("log_analytics_workspace_id", ""),
            "preset_monitor_platforms": data.get("preset_monitor_platforms", ""),
            "preset_exclude_platforms": data.get("preset_exclude_platforms", ""),
            "preset_exclude_actors": data.get("preset_exclude_actors", ""),
            "updated_at": data["updated_at"],
        }

    def get_settings_internal(self) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM app_settings WHERE id = 1").fetchone()
            data = dict(row)
        data["client_secret"] = self.secret_box.decrypt(data["client_secret_enc"])
        data["telegram_bot_token"] = self.secret_box.decrypt(
            data["telegram_bot_token_enc"]
        )
        return data

    def update_settings(self, payload: Dict[str, Any]) -> None:
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT client_secret_enc, telegram_bot_token_enc FROM app_settings WHERE id = 1"
            ).fetchone()

            client_secret_enc = existing["client_secret_enc"]
            if payload.get("clear_client_secret"):
                client_secret_enc = ""
            elif payload.get("client_secret"):
                client_secret_enc = self.secret_box.encrypt(
                    payload["client_secret"].strip()
                )

            tg_token_enc = existing["telegram_bot_token_enc"]
            if payload.get("clear_telegram_token"):
                tg_token_enc = ""
            elif payload.get("telegram_bot_token"):
                tg_token_enc = self.secret_box.encrypt(
                    payload["telegram_bot_token"].strip()
                )

            conn.execute(
                """
                UPDATE app_settings SET
                    tenant_id = ?,
                    client_id = ?,
                    client_secret_enc = ?,
                    sender_mailbox = ?,
                    secret_expires_at = ?,
                    secret_notify_days = ?,
                    secret_notify_emails = ?,
                    secret_notify_tg_chats = ?,
                    telegram_bot_token_enc = ?,
                    monitor_interactive = ?,
                    monitor_non_interactive = ?,
                    monitor_service_principal = ?,
                    monitor_audits = ?,
                    monitor_graph_activity = ?,
                    log_analytics_workspace_id = ?,
                    preset_monitor_platforms = ?,
                    preset_exclude_platforms = ?,
                    preset_exclude_actors = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (
                    payload.get("tenant_id", "").strip(),
                    payload.get("client_id", "").strip(),
                    client_secret_enc,
                    payload.get("sender_mailbox", "").strip(),
                    payload.get("secret_expires_at", "").strip(),
                    max(1, int(payload.get("secret_notify_days", 14))),
                    payload.get("secret_notify_emails", "").strip(),
                    payload.get("secret_notify_tg_chats", "").strip(),
                    tg_token_enc,
                    int(bool(payload.get("monitor_interactive", True))),
                    int(bool(payload.get("monitor_non_interactive", True))),
                    int(bool(payload.get("monitor_service_principal", True))),
                    int(bool(payload.get("monitor_audits", True))),
                    int(bool(payload.get("monitor_graph_activity", False))),
                    payload.get("log_analytics_workspace_id", "").strip(),
                    payload.get("preset_monitor_platforms", "").strip(),
                    payload.get("preset_exclude_platforms", "").strip(),
                    payload.get("preset_exclude_actors", "").strip(),
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                ),
            )

    def mark_expiry_notified(self, date_str: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE app_settings SET last_expiry_notified_date = ? WHERE id = 1",
                (date_str,),
            )

    # --- Sign-in Rules ---
    def list_signin_rules(self) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM signin_rules ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def upsert_signin_rule(
        self, payload: Dict[str, Any], rule_id: Optional[int] = None
    ) -> int:
        fields = (
            payload.get("name", "未命名規則").strip(),
            int(bool(payload.get("enabled", True))),
            payload.get("accounts", "*").strip() or "*",
            payload.get("platforms", "").strip(),
            payload.get("exclude_platforms", "").strip(),
            int(bool(payload.get("exclude_only_normal", True))),
            int(bool(payload.get("include_interactive", True))),
            int(bool(payload.get("include_non_interactive", False))),
            int(bool(payload.get("include_service_principal", False))),
            int(bool(payload.get("notify_success", True))),
            int(bool(payload.get("notify_failure", False))),
            int(bool(payload.get("notify_non_tw", False))),
            payload.get("ip_whitelist", "").strip(),
            int(bool(payload.get("notify_non_whitelist_ip", False))),
            max(0, int(payload.get("digest_interval_minutes", 10))),
            int(bool(payload.get("use_schedule_frequency", False))),
            max(0, int(payload.get("work_interval_minutes", 30))),
            max(0, int(payload.get("off_interval_minutes", 3))),
            int(bool(payload.get("save_to_sent", False))),
            int(bool(payload.get("save_history", True))),
            payload.get("email_to", "").strip(),
            payload.get("email_cc", "").strip(),
            payload.get("email_bcc", "").strip(),
            payload.get("telegram_chats", "").strip(),
        )
        with self._conn() as conn:
            if rule_id is None:
                cur = conn.execute(
                    """
                    INSERT INTO signin_rules (
                        name, enabled, accounts, platforms, exclude_platforms, exclude_only_normal,
                        include_interactive, include_non_interactive, include_service_principal,
                        notify_success, notify_failure, notify_non_tw,
                        ip_whitelist, notify_non_whitelist_ip,
                        digest_interval_minutes, use_schedule_frequency, work_interval_minutes, off_interval_minutes,
                        save_to_sent, save_history, email_to, email_cc, email_bcc, telegram_chats
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    fields,
                )
                return int(cur.lastrowid)
            conn.execute(
                """
                UPDATE signin_rules SET
                    name = ?, enabled = ?, accounts = ?, platforms = ?, exclude_platforms = ?, exclude_only_normal = ?,
                    include_interactive = ?, include_non_interactive = ?, include_service_principal = ?,
                    notify_success = ?, notify_failure = ?, notify_non_tw = ?,
                    ip_whitelist = ?, notify_non_whitelist_ip = ?,
                    digest_interval_minutes = ?, use_schedule_frequency = ?, work_interval_minutes = ?, off_interval_minutes = ?,
                    save_to_sent = ?, save_history = ?, email_to = ?, email_cc = ?, email_bcc = ?, telegram_chats = ?
                WHERE id = ?
                """,
                (*fields, rule_id),
            )
            return rule_id

    def delete_signin_rule(self, rule_id: int) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM signin_rules WHERE id = ?", (rule_id,))
            conn.execute(
                "DELETE FROM pending_notifications WHERE rule_type = 'signin' AND rule_id = ?",
                (rule_id,),
            )

    # --- Audit Rules ---
    def list_audit_rules(self) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM audit_rules ORDER BY id ASC").fetchall()
            result = []
            for r in rows:
                d = dict(r)
                try:
                    d["categories"] = json.loads(d["categories"] or "[]")
                except Exception:
                    d["categories"] = []
                result.append(d)
            return result

    def upsert_audit_rule(
        self, payload: Dict[str, Any], rule_id: Optional[int] = None
    ) -> int:
        cats = json.dumps(payload.get("categories", []))
        fields = (
            payload.get("name", "敏感操作告警").strip(),
            int(bool(payload.get("enabled", True))),
            cats,
            payload.get("custom_keywords", "").strip(),
            payload.get("exclude_keywords", "").strip(),
            max(0, int(payload.get("digest_interval_minutes", 0))),
            int(bool(payload.get("use_schedule_frequency", False))),
            max(0, int(payload.get("work_interval_minutes", 30))),
            max(0, int(payload.get("off_interval_minutes", 3))),
            int(bool(payload.get("save_to_sent", False))),
            int(bool(payload.get("save_history", True))),
            payload.get("email_to", "").strip(),
            payload.get("email_cc", "").strip(),
            payload.get("email_bcc", "").strip(),
            payload.get("telegram_chats", "").strip(),
        )
        with self._conn() as conn:
            if rule_id is None:
                cur = conn.execute(
                    """
                    INSERT INTO audit_rules (
                        name, enabled, categories, custom_keywords, exclude_keywords,
                        digest_interval_minutes, use_schedule_frequency, work_interval_minutes, off_interval_minutes,
                        save_to_sent, save_history, email_to, email_cc, email_bcc, telegram_chats
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    fields,
                )
                return int(cur.lastrowid)
            conn.execute(
                """
                UPDATE audit_rules SET
                    name = ?, enabled = ?, categories = ?, custom_keywords = ?, exclude_keywords = ?,
                    digest_interval_minutes = ?, use_schedule_frequency = ?, work_interval_minutes = ?, off_interval_minutes = ?,
                    save_to_sent = ?, save_history = ?, email_to = ?, email_cc = ?, email_bcc = ?, telegram_chats = ?
                WHERE id = ?
                """,
                (*fields, rule_id),
            )
            return rule_id

    def delete_audit_rule(self, rule_id: int) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM audit_rules WHERE id = ?", (rule_id,))
            conn.execute(
                "DELETE FROM pending_notifications WHERE rule_type = 'audit' AND rule_id = ?",
                (rule_id,),
            )

    # --- Graph Activity Rules ---
    def list_graph_activity_rules(self) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM graph_activity_rules ORDER BY id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_graph_activity_rule(
        self, payload: Dict[str, Any], rule_id: Optional[int] = None
    ) -> int:
        fields = (
            payload.get("name", "Graph 活動異常告警").strip(),
            int(bool(payload.get("enabled", True))),
            payload.get("app_ids", "*").strip() or "*",
            payload.get("ip_whitelist", "").strip(),
            int(bool(payload.get("detect_multi_ip_token", True))),
            int(bool(payload.get("detect_non_whitelist_ip", True))),
            int(bool(payload.get("detect_high_risk_ops", True))),
            int(bool(payload.get("detect_suspicious_ua", True))),
            payload.get("suspicious_ua_keywords", "powershell, curl, go-http").strip(),
            int(bool(payload.get("detect_auth_errors", False))),
            max(0, int(payload.get("digest_interval_minutes", 10))),
            int(bool(payload.get("use_schedule_frequency", False))),
            max(0, int(payload.get("work_interval_minutes", 30))),
            max(0, int(payload.get("off_interval_minutes", 3))),
            int(bool(payload.get("save_to_sent", False))),
            int(bool(payload.get("save_history", True))),
            payload.get("email_to", "").strip(),
            payload.get("email_cc", "").strip(),
            payload.get("email_bcc", "").strip(),
            payload.get("telegram_chats", "").strip(),
        )
        with self._conn() as conn:
            if rule_id is None:
                cur = conn.execute(
                    """
                    INSERT INTO graph_activity_rules (
                        name, enabled, app_ids, ip_whitelist,
                        detect_multi_ip_token, detect_non_whitelist_ip,
                        detect_high_risk_ops, detect_suspicious_ua, suspicious_ua_keywords,
                        detect_auth_errors, digest_interval_minutes,
                        use_schedule_frequency, work_interval_minutes, off_interval_minutes,
                        save_to_sent, save_history, email_to, email_cc, email_bcc, telegram_chats
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    fields,
                )
                return int(cur.lastrowid)
            conn.execute(
                """
                UPDATE graph_activity_rules SET
                    name = ?, enabled = ?, app_ids = ?, ip_whitelist = ?,
                    detect_multi_ip_token = ?, detect_non_whitelist_ip = ?,
                    detect_high_risk_ops = ?, detect_suspicious_ua = ?, suspicious_ua_keywords = ?,
                    detect_auth_errors = ?, digest_interval_minutes = ?,
                    use_schedule_frequency = ?, work_interval_minutes = ?, off_interval_minutes = ?,
                    save_to_sent = ?, save_history = ?, email_to = ?, email_cc = ?, email_bcc = ?, telegram_chats = ?
                WHERE id = ?
                """,
                (*fields, rule_id),
            )
            return rule_id

    def delete_graph_activity_rule(self, rule_id: int) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM graph_activity_rules WHERE id = ?", (rule_id,))
            conn.execute(
                "DELETE FROM pending_notifications WHERE rule_type = 'graph_activity' AND rule_id = ?",
                (rule_id,),
            )

    # --- Deduplication & Queue ---
    def is_event_seen(self, event_id: str) -> bool:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM seen_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return row is not None

    def mark_event_seen(self, event_id: str, event_type: str) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO seen_events (event_id, event_type, created_at_epoch)
                VALUES (?, ?, ?)
                """,
                (event_id, event_type, int(time.time())),
            )

    def enqueue_notification(
        self, rule_type: str, rule_id: int, event_id: str, summary: Dict[str, Any]
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO pending_notifications (
                    rule_type, rule_id, event_id, summary_json, queued_at_epoch, sent
                ) VALUES (?, ?, ?, ?, ?, 0)
                """,
                (
                    rule_type,
                    rule_id,
                    event_id,
                    json.dumps(summary, ensure_ascii=False),
                    int(time.time()),
                ),
            )
            conn.execute(
                "UPDATE poller_state SET events_matched_total = events_matched_total + 1 WHERE id = 1"
            )

    def get_pending_for_rule(
        self, rule_type: str, rule_id: int
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, summary_json, queued_at_epoch
                FROM pending_notifications
                WHERE sent = 0 AND rule_type = ? AND rule_id = ?
                ORDER BY id ASC
                """,
                (rule_type, rule_id),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["summary"] = json.loads(item["summary_json"])
                out.append(item)
            return out

    def mark_notifications_sent(
        self, ids: List[int], rule_type: str, rule_id: int
    ) -> None:
        if not ids:
            return
        now = int(time.time())
        placeholders = ",".join("?" for _ in ids)
        table_map = {
            "signin": "signin_rules",
            "audit": "audit_rules",
            "graph_activity": "graph_activity_rules",
        }
        table = table_map[rule_type]
        with self._conn() as conn:
            conn.execute(
                f"UPDATE pending_notifications SET sent = 1 WHERE id IN ({placeholders})",
                ids,
            )
            conn.execute(
                f"UPDATE {table} SET last_notified_at = ? WHERE id = ?",
                (now, rule_id),
            )

    def purge_old_records(self, retention_hours: int) -> None:
        cutoff = int(time.time()) - retention_hours * 3600
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM seen_events WHERE created_at_epoch < ?", (cutoff,)
            )
            # Sent notifications only need brief retention (or immediate cleanup after 1 hour)
            conn.execute(
                "DELETE FROM pending_notifications WHERE sent = 1 AND queued_at_epoch < ?",
                (int(time.time()) - 3600,),
            )

    def record_notification_history(
        self,
        rule_type: str,
        rule_id: int,
        rule_name: str,
        channels: str,
        email_to: str,
        email_cc: str,
        email_bcc: str,
        telegram_chats: str,
        summaries: List[Dict[str, Any]],
    ) -> int:
        with self._conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO notification_history (
                    sent_at_epoch, rule_type, rule_id, rule_name, channels,
                    email_to, email_cc, email_bcc, telegram_chats,
                    event_count, rows_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(time.time()),
                    rule_type,
                    rule_id,
                    rule_name,
                    channels,
                    email_to,
                    email_cc,
                    email_bcc,
                    telegram_chats,
                    len(summaries),
                    json.dumps(summaries, ensure_ascii=False),
                ),
            )
            return int(cur.lastrowid)

    def list_notification_history(
        self, limit: int = 50, offset: int = 0, rule_type: str = ""
    ) -> Dict[str, Any]:
        limit = max(1, min(200, int(limit)))
        offset = max(0, int(offset))
        where = "WHERE rule_type = ?" if rule_type else ""
        params_count = (rule_type,) if rule_type else ()
        params_rows = (rule_type, limit, offset) if rule_type else (limit, offset)
        with self._conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS c FROM notification_history {where}",
                params_count,
            ).fetchone()["c"]
            rows = conn.execute(
                f"""
                SELECT * FROM notification_history
                {where}
                ORDER BY sent_at_epoch DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                params_rows,
            ).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            try:
                d["rows"] = json.loads(d.pop("rows_json", "[]") or "[]")
            except Exception:
                d["rows"] = []
            items.append(d)
        return {"total": total, "items": items}

    def purge_old_history(self, retention_days: int) -> None:
        cutoff = int(time.time()) - max(1, int(retention_days)) * 86400
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM notification_history WHERE sent_at_epoch < ?", (cutoff,)
            )

    def update_poller_state(self, status: str, error: str = "") -> None:
        with self._conn() as conn:
            conn.execute(
                """
                UPDATE poller_state
                SET last_poll_at = ?, last_status = ?, last_error = ?
                WHERE id = 1
                """,
                (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    status,
                    error[:1000],
                ),
            )

    def get_cached_tenant(
        self, tenant_id: str, max_age_seconds: int = 7 * 86400
    ) -> Optional[Dict[str, str]]:
        tid = (tenant_id or "").strip().lower()
        if not tid:
            return None
        cutoff = int(time.time()) - max_age_seconds
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT display_name, default_domain
                FROM tenant_cache
                WHERE tenant_id = ? AND updated_at_epoch >= ?
                """,
                (tid, cutoff),
            ).fetchone()
            return dict(row) if row else None

    def upsert_cached_tenant(
        self, tenant_id: str, display_name: str, default_domain: str
    ) -> None:
        tid = (tenant_id or "").strip().lower()
        if not tid:
            return
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO tenant_cache (tenant_id, display_name, default_domain, updated_at_epoch)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    default_domain = excluded.default_domain,
                    updated_at_epoch = excluded.updated_at_epoch
                """,
                (tid, display_name.strip(), default_domain.strip(), int(time.time())),
            )

    def get_dashboard_stats(self) -> Dict[str, Any]:
        with self._conn() as conn:
            state = dict(
                conn.execute("SELECT * FROM poller_state WHERE id = 1").fetchone()
            )
            pending_count = conn.execute(
                "SELECT COUNT(*) AS c FROM pending_notifications WHERE sent = 0"
            ).fetchone()["c"]
            seen_count = conn.execute("SELECT COUNT(*) AS c FROM seen_events").fetchone()[
                "c"
            ]
        return {
            **state,
            "pending_count": pending_count,
            "seen_cache_count": seen_count,
        }
