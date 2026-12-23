import asyncio
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx


class GraphClient:
    """Microsoft Graph API client using OAuth2 Client Credentials."""

    def __init__(self) -> None:
        self._tokens: Dict[Tuple[str, str, str, str], Tuple[str, float]] = {}
        self._sp_name_cache: Dict[str, Optional[str]] = {}
        self._sp_lookup_forbidden: bool = False

    async def get_access_token(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        scope: str = "https://graph.microsoft.com/.default",
    ) -> str:
        fp = (tenant_id, client_id, client_secret, scope)
        cached = self._tokens.get(fp)
        if cached and time.time() < cached[1] - 60:
            return cached[0]

        url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        data = {
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
            "grant_type": "client_credentials",
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, data=data)
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Token acquisition failed ({resp.status_code}): {resp.text[:300]}"
                )
            payload = resp.json()

        token = payload["access_token"]
        expires_at = time.time() + int(payload.get("expires_in", 3599))
        self._tokens[fp] = (token, expires_at)
        return token

    async def _get_paged(
        self,
        token: str,
        initial_url: str,
        params: Optional[Dict[str, str]] = None,
        max_pages: int = 10,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        url: Optional[str] = initial_url
        current_params = params
        headers = {"Authorization": f"Bearer {token}"}

        async with httpx.AsyncClient(timeout=60.0) as client:
            pages = 0
            while url and pages < max_pages:
                try:
                    resp = await client.get(url, headers=headers, params=current_params)
                except httpx.TimeoutException:
                    await asyncio.sleep(3)
                    resp = await client.get(url, headers=headers, params=current_params)
                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", "5"))
                    await asyncio.sleep(min(retry_after, 30))
                    resp = await client.get(url, headers=headers, params=current_params)
                if resp.status_code != 200:
                    raise RuntimeError(
                        f"Graph GET failed ({resp.status_code}): {resp.text[:400]}"
                    )
                data = resp.json()
                results.extend(data.get("value", []))
                url = data.get("@odata.nextLink")
                current_params = None
                pages += 1
        return results

    async def query_log_analytics(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        workspace_id: str,
        kql: str,
    ) -> List[Dict[str, Any]]:
        ws_id = (workspace_id or "").strip()
        if not ws_id:
            return []
        token = await self.get_access_token(
            tenant_id,
            client_id,
            client_secret,
            scope="https://api.loganalytics.io/.default",
        )
        url = f"https://api.loganalytics.io/v1/workspaces/{ws_id}/query"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {token}"},
                json={"query": kql},
            )
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Log Analytics query failed ({resp.status_code}): {resp.text[:400]}"
                )
            payload = resp.json()

        tables = payload.get("tables") or []
        if not tables:
            return []
        cols = [c.get("name", "") for c in (tables[0].get("columns") or [])]
        out: List[Dict[str, Any]] = []
        for row in tables[0].get("rows") or []:
            out.append({cols[i]: row[i] for i in range(min(len(cols), len(row)))})
        return out

    async def fetch_sign_ins(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        since_iso: str,
        include_interactive: bool = True,
        include_non_interactive: bool = False,
        include_service_principal: bool = False,
    ) -> List[Dict[str, Any]]:
        token = await self.get_access_token(tenant_id, client_id, client_secret)
        # Microsoft Graph /beta/auditLogs/signIns only returns interactiveUser by default
        # unless signInEventTypes is explicitly specified in $filter.
        event_types: List[str] = []
        if include_interactive:
            event_types.append("interactiveUser")
        if include_non_interactive:
            event_types.append("nonInteractiveUser")
        if include_service_principal:
            event_types.append("servicePrincipal")

        if not event_types:
            return []

        results: List[Dict[str, Any]] = []
        base_url = "https://graph.microsoft.com/beta/auditLogs/signIns"
        for et in event_types:
            params = {
                "$filter": f"createdDateTime ge {since_iso} and signInEventTypes/any(t: t eq '{et}')",
                "$orderby": "createdDateTime desc",
                "$top": "200",
            }
            results.extend(await self._get_paged(token, base_url, params=params))
        return results

    async def query_log_analytics(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        workspace_id: str,
        kql: str,
    ) -> List[Dict[str, Any]]:
        ws_id = (workspace_id or "").strip()
        if not ws_id:
            return []
        token = await self.get_access_token(
            tenant_id,
            client_id,
            client_secret,
            scope="https://api.loganalytics.io/.default",
        )
        url = f"https://api.loganalytics.io/v1/workspaces/{ws_id}/query"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {token}"},
                json={"query": kql},
            )
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Log Analytics query failed ({resp.status_code}): {resp.text[:400]}"
                )
            payload = resp.json()

        tables = payload.get("tables") or []
        if not tables:
            return []
        cols = [c.get("name", "") for c in (tables[0].get("columns") or [])]
        out: List[Dict[str, Any]] = []
        for row in tables[0].get("rows") or []:
            out.append({cols[i]: row[i] for i in range(min(len(cols), len(row)))})
        return out

    async def fetch_directory_audits(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        since_iso: str,
    ) -> List[Dict[str, Any]]:
        token = await self.get_access_token(tenant_id, client_id, client_secret)
        url = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
        params = {
            "$filter": f"activityDateTime ge {since_iso}",
            "$orderby": "activityDateTime desc",
            "$top": "200",
        }
        return await self._get_paged(token, url, params=params)

    def cache_service_principal_name(self, sp_id: str, display_name: str) -> None:
        sid = (sp_id or "").strip().lower()
        name = (display_name or "").strip()
        if sid and name:
            self._sp_name_cache[sid] = name

    async def resolve_service_principal_name(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        sp_id: str,
        by_app_id: bool = False,
    ) -> Optional[str]:
        sid = (sp_id or "").strip().lower()
        if not sid or self._sp_lookup_forbidden:
            return None
        cache_key = f"app:{sid}" if by_app_id else sid
        if cache_key in self._sp_name_cache:
            return self._sp_name_cache[cache_key]
        try:
            token = await self.get_access_token(tenant_id, client_id, client_secret)
            url = (
                f"https://graph.microsoft.com/v1.0/servicePrincipals(appId='{sid}')?$select=displayName"
                if by_app_id
                else f"https://graph.microsoft.com/v1.0/servicePrincipals/{sid}?$select=displayName"
            )
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    url, headers={"Authorization": f"Bearer {token}"}
                )
            if resp.status_code == 200:
                name = (resp.json().get("displayName") or "").strip() or None
                self._sp_name_cache[cache_key] = name
                return name
            if resp.status_code == 403:
                self._sp_lookup_forbidden = True
        except Exception:
            pass
        self._sp_name_cache[cache_key] = None
        return None

    async def resolve_tenant_info(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        target_tenant_id: str,
    ) -> Dict[str, str]:
        tid = (target_tenant_id or "").strip().lower()
        if not tid:
            return {"display_name": "", "default_domain": ""}
        try:
            token = await self.get_access_token(tenant_id, client_id, client_secret)
            url = (
                "https://graph.microsoft.com/v1.0/tenantRelationships/"
                f"findTenantInformationByTenantId(tenantId='{tid}')"
            )
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    url, headers={"Authorization": f"Bearer {token}"}
                )
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "display_name": (data.get("displayName") or "").strip(),
                    "default_domain": (data.get("defaultDomainName") or "").strip(),
                }
        except Exception:
            pass
        return {"display_name": "", "default_domain": ""}

    async def send_mail(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        sender_mailbox: str,
        to_emails: List[str],
        cc_emails: List[str],
        subject: str,
        html_body: str,
        inline_attachments: Optional[List[Dict[str, str]]] = None,
        save_to_sent_items: bool = False,
    ) -> None:
        if not sender_mailbox or not to_emails:
            return
        token = await self.get_access_token(tenant_id, client_id, client_secret)
        url = f"https://graph.microsoft.com/v1.0/users/{sender_mailbox}/sendMail"
        message: Dict[str, Any] = {
            "subject": subject,
            "body": {"contentType": "HTML", "content": html_body},
            "toRecipients": [{"emailAddress": {"address": addr}} for addr in to_emails],
        }
        if cc_emails:
            message["ccRecipients"] = [
                {"emailAddress": {"address": addr}} for addr in cc_emails
            ]
        if inline_attachments:
            message["attachments"] = [
                {
                    "@odata.type": "#microsoft.graph.fileAttachment",
                    "name": att["name"],
                    "contentType": att["content_type"],
                    "contentBytes": att["content_b64"],
                    "isInline": True,
                    "contentId": att["content_id"],
                }
                for att in inline_attachments
            ]

        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {token}"},
                json={"message": message, "saveToSentItems": bool(save_to_sent_items)},
            )
            if resp.status_code not in (200, 202):
                raise RuntimeError(
                    f"Graph sendMail failed ({resp.status_code}): {resp.text[:400]}"
                )

    async def test_connection(
        self, tenant_id: str, client_id: str, client_secret: str
    ) -> Dict[str, Any]:
        token = await self.get_access_token(tenant_id, client_id, client_secret)
        headers = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient(timeout=20.0) as client:
            r1 = await client.get(
                "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=1",
                headers=headers,
            )
            r2 = await client.get(
                "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=1",
                headers=headers,
            )
        return {
            "token_ok": True,
            "signins_status": r1.status_code,
            "signins_ok": r1.status_code == 200,
            "signins_error": "" if r1.status_code == 200 else r1.text[:250],
            "audits_status": r2.status_code,
            "audits_ok": r2.status_code == 200,
            "audits_error": "" if r2.status_code == 200 else r2.text[:250],
        }
