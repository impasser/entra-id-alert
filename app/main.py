import asyncio
import hmac
import logging
import os
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

from app.config import Settings, load_settings
from app.crypto import SecretBox
from app.database import Database
from app.graph_client import GraphClient
from app.telegram_client import send_telegram_messages
from app.worker import AlertWorker

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

SESSION_COOKIE = "entra_alert_session"
TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")


def _read_template(name: str) -> str:
    with open(os.path.join(TEMPLATES_DIR, name), "r", encoding="utf-8") as f:
        return f.read()


class LoginRequest(BaseModel):
    username: str
    password: str


class SettingsPayload(BaseModel):
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    clear_client_secret: bool = False
    sender_mailbox: str = ""
    secret_expires_at: str = ""
    secret_notify_days: int = 14
    secret_notify_emails: str = ""
    secret_notify_tg_chats: str = ""
    telegram_bot_token: str = ""
    clear_telegram_token: bool = False
    monitor_interactive: bool = True
    monitor_non_interactive: bool = True
    monitor_service_principal: bool = True
    monitor_audits: bool = True
    monitor_graph_activity: bool = False
    log_analytics_workspace_id: str = ""
    preset_monitor_platforms: str = "Azure Portal, Microsoft 365 Admin portal, Partner Center, Microsoft Entra admin center, Azure CLI, Microsoft Graph Command Line Tools"
    preset_exclude_platforms: str = "Office365 Shell WCSS-Client, One Outlook Web, Microsoft Teams"
    preset_exclude_actors: str = "EntraGDAP, MCAPI Authorization Prod, AssistAPI"


class SigninRulePayload(BaseModel):
    name: str
    enabled: bool = True
    accounts: str = "*"
    platforms: str = ""
    exclude_platforms: str = ""
    exclude_only_normal: bool = True
    include_interactive: bool = True
    include_non_interactive: bool = False
    include_service_principal: bool = False
    notify_success: bool = True
    notify_failure: bool = False
    notify_non_tw: bool = False
    ip_whitelist: str = ""
    notify_non_whitelist_ip: bool = False
    digest_interval_minutes: int = 10
    use_schedule_frequency: bool = False
    work_interval_minutes: int = 30
    off_interval_minutes: int = 3
    save_to_sent: bool = False
    save_history: bool = True
    email_to: str = ""
    email_cc: str = ""
    email_bcc: str = ""
    telegram_chats: str = ""


class AuditRulePayload(BaseModel):
    name: str
    enabled: bool = True
    categories: List[str] = []
    custom_keywords: str = ""
    exclude_keywords: str = ""
    digest_interval_minutes: int = 0
    use_schedule_frequency: bool = False
    work_interval_minutes: int = 30
    off_interval_minutes: int = 3
    save_to_sent: bool = False
    save_history: bool = True
    email_to: str = ""
    email_cc: str = ""
    email_bcc: str = ""
    telegram_chats: str = ""


class GraphActivityRulePayload(BaseModel):
    name: str
    enabled: bool = True
    app_ids: str = "*"
    ip_whitelist: str = ""
    detect_multi_ip_token: bool = True
    detect_non_whitelist_ip: bool = True
    detect_high_risk_ops: bool = True
    detect_suspicious_ua: bool = True
    suspicious_ua_keywords: str = "powershell, curl, go-http"
    detect_auth_errors: bool = False
    digest_interval_minutes: int = 10
    use_schedule_frequency: bool = False
    work_interval_minutes: int = 30
    off_interval_minutes: int = 3
    save_to_sent: bool = False
    save_history: bool = True
    email_to: str = ""
    email_cc: str = ""
    email_bcc: str = ""
    telegram_chats: str = ""


class TestNotifyPayload(BaseModel):
    email_to: str = ""
    telegram_chats: str = ""


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    settings = custom_settings or load_settings()
    secret_box = SecretBox(settings.app_secret_key)
    db = Database(settings.db_path, secret_box)
    graph = GraphClient()
    worker = AlertWorker(db, graph, settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        tasks = [
            asyncio.create_task(worker.run_poller_loop()),
            asyncio.create_task(worker.run_dispatcher_loop()),
            asyncio.create_task(worker.run_expiry_loop()),
        ]
        try:
            yield
        finally:
            worker.stop()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    app = FastAPI(
        title="Entra ID Alert Monitor",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    def _is_authenticated(request: Request) -> bool:
        token = request.cookies.get(SESSION_COOKIE, "")
        return secret_box.verify_session_token(token, settings.admin_username)

    def _require_auth(request: Request) -> None:
        if not _is_authenticated(request):
            raise HTTPException(status_code=401, detail="Unauthorized")

    @app.get("/healthz")
    async def healthz() -> Dict[str, str]:
        return {"status": "ok"}

    # Mount everything under the custom secret admin path
    admin_router = APIRouter(prefix=settings.admin_path)

    @admin_router.get("", response_class=HTMLResponse)
    @admin_router.get("/", response_class=HTMLResponse)
    async def admin_page(request: Request) -> HTMLResponse:
        if not _is_authenticated(request):
            html_content = _read_template("login.html").replace(
                "__ADMIN_PATH__", settings.admin_path
            )
            return HTMLResponse(html_content)
        html_content = _read_template("dashboard.html").replace(
            "__ADMIN_PATH__", settings.admin_path
        )
        return HTMLResponse(html_content)

    @admin_router.post("/login")
    async def login(payload: LoginRequest, response: Response) -> Dict[str, bool]:
        user_ok = hmac.compare_digest(payload.username, settings.admin_username)
        pass_ok = hmac.compare_digest(payload.password, settings.admin_password)
        if not (user_ok and pass_ok):
            raise HTTPException(status_code=401, detail="帳號或密碼錯誤")
        token = secret_box.create_session_token(settings.admin_username)
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=86400,
        )
        return {"ok": True}

    @admin_router.post("/logout")
    async def logout(response: Response) -> Dict[str, bool]:
        response.delete_cookie(SESSION_COOKIE)
        return {"ok": True}

    @admin_router.get("/api/state")
    async def get_state(request: Request) -> Dict[str, Any]:
        _require_auth(request)
        return {
            "settings": db.get_settings_public(),
            "stats": db.get_dashboard_stats(),
            "signin_rules": db.list_signin_rules(),
            "audit_rules": db.list_audit_rules(),
            "graph_activity_rules": db.list_graph_activity_rules(),
            "poll_interval_seconds": settings.poll_interval_seconds,
            "lookback_minutes": settings.lookback_minutes,
            "retention_hours": settings.retention_hours,
            "history_retention_days": settings.history_retention_days,
        }

    @admin_router.get("/api/history")
    async def get_history(
        request: Request,
        limit: int = 50,
        offset: int = 0,
        rule_type: str = "",
    ) -> Dict[str, Any]:
        _require_auth(request)
        return db.list_notification_history(
            limit=limit, offset=offset, rule_type=rule_type
        )

    @admin_router.post("/api/settings")
    async def save_settings(request: Request, payload: SettingsPayload) -> Dict[str, bool]:
        _require_auth(request)
        db.update_settings(payload.model_dump())
        return {"ok": True}

    @admin_router.post("/api/test-graph")
    async def test_graph(request: Request) -> Dict[str, Any]:
        _require_auth(request)
        cfg = db.get_settings_internal()
        if not (cfg["tenant_id"] and cfg["client_id"] and cfg["client_secret"]):
            raise HTTPException(
                status_code=400, detail="請先設定並儲存 Tenant ID、Client ID 與 Client Secret"
            )
        try:
            res = await graph.test_connection(
                cfg["tenant_id"], cfg["client_id"], cfg["client_secret"]
            )
            ws_id = (cfg.get("log_analytics_workspace_id") or "").strip()
            if ws_id:
                try:
                    await graph.query_log_analytics(
                        cfg["tenant_id"],
                        cfg["client_id"],
                        cfg["client_secret"],
                        ws_id,
                        "MicrosoftGraphActivityLogs | take 1",
                    )
                    res["log_analytics_ok"] = True
                    res["log_analytics_error"] = ""
                except Exception as la_exc:
                    res["log_analytics_ok"] = False
                    res["log_analytics_error"] = str(la_exc)[:250]
            return res
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @admin_router.post("/api/test-notify")
    async def test_notify(
        request: Request, payload: TestNotifyPayload
    ) -> Dict[str, Any]:
        _require_auth(request)
        cfg = db.get_settings_internal()
        results: Dict[str, Any] = {"email": "skipped", "telegram": "skipped"}

        to_list = [x.strip() for x in payload.email_to.split(",") if x.strip()]
        if to_list:
            if not (cfg["sender_mailbox"] and cfg["tenant_id"] and cfg["client_id"] and cfg["client_secret"]):
                results["email"] = "error: 尚未設定寄件信箱或 Entra 金鑰"
            else:
                try:
                    await graph.send_mail(
                        cfg["tenant_id"],
                        cfg["client_id"],
                        cfg["client_secret"],
                        cfg["sender_mailbox"],
                        to_list,
                        [],
                        "[Entra ID Alert] 測試通知信件",
                        "<p>這是一封來自 <b>Entra ID Alert Monitor</b> 的測試通知信件，代表寄信功能正常！</p>",
                    )
                    results["email"] = "ok"
                except Exception as exc:
                    results["email"] = f"error: {exc}"

        tg_list = [x.strip() for x in payload.telegram_chats.split(",") if x.strip()]
        if tg_list:
            if not cfg["telegram_bot_token"]:
                results["telegram"] = "error: 尚未設定 Telegram Bot Token"
            else:
                errs = await send_telegram_messages(
                    cfg["telegram_bot_token"],
                    tg_list,
                    "<b>[Entra ID Alert]</b> 這是一則測試通知訊息，代表 Telegram 機器人運作正常！",
                )
                results["telegram"] = "ok" if not errs else f"error: {'; '.join(errs)}"

        return results

    @admin_router.post("/api/poll-now")
    async def poll_now(request: Request) -> Dict[str, bool]:
        _require_auth(request)
        await worker.poll_once()
        await worker.dispatch_once()
        return {"ok": True}

    @admin_router.post("/api/signin-rules")
    async def create_signin_rule(
        request: Request, payload: SigninRulePayload
    ) -> Dict[str, int]:
        _require_auth(request)
        rid = db.upsert_signin_rule(payload.model_dump())
        return {"id": rid}

    @admin_router.put("/api/signin-rules/{rule_id}")
    async def update_signin_rule(
        request: Request, rule_id: int, payload: SigninRulePayload
    ) -> Dict[str, int]:
        _require_auth(request)
        db.upsert_signin_rule(payload.model_dump(), rule_id=rule_id)
        return {"id": rule_id}

    @admin_router.delete("/api/signin-rules/{rule_id}")
    async def delete_signin_rule(request: Request, rule_id: int) -> Dict[str, bool]:
        _require_auth(request)
        db.delete_signin_rule(rule_id)
        return {"ok": True}

    @admin_router.post("/api/audit-rules")
    async def create_audit_rule(
        request: Request, payload: AuditRulePayload
    ) -> Dict[str, int]:
        _require_auth(request)
        rid = db.upsert_audit_rule(payload.model_dump())
        return {"id": rid}

    @admin_router.put("/api/audit-rules/{rule_id}")
    async def update_audit_rule(
        request: Request, rule_id: int, payload: AuditRulePayload
    ) -> Dict[str, int]:
        _require_auth(request)
        db.upsert_audit_rule(payload.model_dump(), rule_id=rule_id)
        return {"id": rule_id}

    @admin_router.delete("/api/audit-rules/{rule_id}")
    async def delete_audit_rule(request: Request, rule_id: int) -> Dict[str, bool]:
        _require_auth(request)
        db.delete_audit_rule(rule_id)
        return {"ok": True}

    @admin_router.post("/api/graph-activity-rules")
    async def create_graph_activity_rule(
        request: Request, payload: GraphActivityRulePayload
    ) -> Dict[str, int]:
        _require_auth(request)
        rid = db.upsert_graph_activity_rule(payload.model_dump())
        return {"id": rid}

    @admin_router.put("/api/graph-activity-rules/{rule_id}")
    async def update_graph_activity_rule(
        request: Request, rule_id: int, payload: GraphActivityRulePayload
    ) -> Dict[str, int]:
        _require_auth(request)
        db.upsert_graph_activity_rule(payload.model_dump(), rule_id=rule_id)
        return {"id": rule_id}

    @admin_router.delete("/api/graph-activity-rules/{rule_id}")
    async def delete_graph_activity_rule(request: Request, rule_id: int) -> Dict[str, bool]:
        _require_auth(request)
        db.delete_graph_activity_rule(rule_id)
        return {"ok": True}

    app.include_router(admin_router)
    return app


app = create_app()
