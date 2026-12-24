import os
import secrets
from dataclasses import dataclass


def _normalize_admin_path(raw: str) -> str:
    cleaned = (raw or "").strip().strip("/")
    if not cleaned:
        return "/entra-admin"
    return f"/{cleaned}"


@dataclass(frozen=True)
class Settings:
    admin_path: str
    admin_username: str
    admin_password: str
    app_secret_key: str
    db_path: str
    poll_interval_seconds: int
    lookback_minutes: int
    retention_hours: int
    port: int
    history_retention_days: int = 30


def load_settings() -> Settings:
    secret_key = os.getenv("APP_SECRET_KEY", "").strip()
    if not secret_key:
        # Ephemeral fallback for dev; production should always set APP_SECRET_KEY
        secret_key = secrets.token_urlsafe(32)

    return Settings(
        admin_path=_normalize_admin_path(os.getenv("ADMIN_PATH", "/entra-admin")),
        admin_username=os.getenv("ADMIN_USERNAME", "admin").strip() or "admin",
        admin_password=os.getenv("ADMIN_PASSWORD", "ChangeMeNow!"),
        app_secret_key=secret_key,
        db_path=os.getenv("DB_PATH", "/data/entra_alert.db"),
        poll_interval_seconds=max(30, int(os.getenv("POLL_INTERVAL_SECONDS", "120"))),
        lookback_minutes=max(5, int(os.getenv("LOOKBACK_MINUTES", "15"))),
        retention_hours=max(1, int(os.getenv("RETENTION_HOURS", "24"))),
        port=int(os.getenv("PORT", "8000")),
        history_retention_days=max(1, int(os.getenv("HISTORY_RETENTION_DAYS", "30"))),
    )
