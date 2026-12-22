import base64
import hashlib
import hmac
import json
import time
from cryptography.fernet import Fernet, InvalidToken


def _derive_fernet_key(secret: str) -> bytes:
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


class SecretBox:
    """Encrypts sensitive secrets at rest and signs session tokens."""

    def __init__(self, app_secret_key: str) -> None:
        self._fernet = Fernet(_derive_fernet_key(app_secret_key))
        self._hmac_key = hashlib.sha256(
            f"session:{app_secret_key}".encode("utf-8")
        ).digest()

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except InvalidToken:
            return ""

    def create_session_token(self, username: str, ttl_seconds: int = 86400) -> str:
        payload = {
            "u": username,
            "exp": int(time.time()) + ttl_seconds,
        }
        body = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(self._hmac_key, body.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def verify_session_token(self, token: str, expected_username: str) -> bool:
        if not token or "." not in token:
            return False
        body, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            self._hmac_key, body.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False
        try:
            payload = json.loads(base64.urlsafe_b64decode(body.encode("ascii")))
        except Exception:
            return False
        if payload.get("u") != expected_username:
            return False
        return int(payload.get("exp", 0)) > int(time.time())
