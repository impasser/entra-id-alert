import ipaddress
import re
from typing import Any, Dict, List, Optional


AUDIT_CATEGORY_KEYWORDS: Dict[str, List[str]] = {
    "mfa": [
        "security info",
        "authentication method",
        "mfa",
        "reset user password",
        "reset password",
        "strongauthentication",
    ],
    "role": [
        "add member to role",
        "remove member from role",
        "add eligible member",
        "add member to group",
        "add owner to group",
        "rolemanagement",
    ],
    "key_secret": [
        "certificates and secrets",
        "credentials",
        "add service principal credentials",
        "password credential",
        "key credential",
    ],
    "app": [
        "add application",
        "delete application",
        "update application",
        "add service principal",
        "update service principal",
        "consent to application",
        "add app role assignment",
        "remove app role assignment",
        "delete app role assignment",
        "add delegated permission",
        "remove delegated permission",
        "delete delegated permission",
        "remove oauth2permissiongrant",
    ],
    "conditional_access": [
        "conditional access",
        "cross-tenant",
        "security defaults",
    ],
}

AUDIT_CATEGORY_LABELS: Dict[str, str] = {
    "mfa": "MFA / 密碼驗證異動",
    "role": "角色指派 / 群組提權",
    "key_secret": "新增金鑰 / 憑證",
    "app": "應用程式建立 / 授權同意",
    "conditional_access": "條件式存取 / 安全政策",
}

# Entra ID error codes that represent normal session/token refresh prompts
# (e.g. 1-hour Conditional Access sign-in frequency re-auth), not abnormal failures.
SESSION_REFRESH_ERROR_CODES = {
    50058,   # Silent sign-in failed; interactive sign-in required
    50173,   # Grant expired/revoked; fresh auth token needed
    70008,   # Refresh token expired due to inactivity
    700082,  # Refresh token expired due to inactivity
    70043,   # Refresh token expired due to Conditional Access sign-in frequency
}

# Non-TW alerts only trigger on actual sign-in success or when credentials passed
# initial checks and hit Conditional Access / MFA enforcement.
NON_TW_TRIGGER_ERROR_CODES = {
    0,       # Success
    53003,   # Blocked by Conditional Access
    50074,   # Strong authentication (MFA) required
    50076,   # Strong authentication (MFA) required due to location/policy
    50079,   # User needs to enroll in MFA
    500121,  # Authentication failed during MFA challenge
}

MFA_METHOD_LABELS: Dict[str, str] = {
    "phoneappnotification": "Authenticator App 推播",
    "phoneappotp": "Authenticator App 動態密碼",
    "onewaysms": "簡訊驗證碼 (SMS)",
    "twowayvoicemobile": "語音電話 (手機)",
    "twowayvoiceoffice": "語音電話 (辦公室)",
    "twowayvoicealternate": "語音電話 (備用電話)",
    "fido2": "FIDO2 安全金鑰",
    "windowshelloforbusiness": "Windows Hello 企業版",
    "temporaryaccesspass": "暫時存取通行證 (TAP)",
    "hardwareoath": "硬體 OATH 動態密碼",
    "softwareoath": "軟體 OATH 動態密碼",
    "certificate": "憑證驗證",
}


def _split_csv(raw: str) -> List[str]:
    return [x.strip().lower() for x in (raw or "").split(",") if x.strip()]


def _is_ip_in_whitelist(ip_str: str, whitelist_raw: str) -> bool:
    """Return True if ip_str matches any IP or CIDR in comma-separated whitelist_raw."""
    entries = _split_csv(whitelist_raw)
    if not entries:
        return True
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    for entry in entries:
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


def classify_signin_type(event: Dict[str, Any]) -> str:
    event_types = [t.lower() for t in (event.get("signInEventTypes") or [])]
    if "serviceprincipal" in event_types:
        return "service_principal"
    if "noninteractiveuser" in event_types:
        return "non_interactive"
    if "interactiveuser" in event_types:
        return "interactive"
    if event.get("servicePrincipalId") and not event.get("userPrincipalName"):
        return "service_principal"
    if event.get("isInteractive") is False:
        return "non_interactive"
    return "interactive"


def _format_permission_value(raw: str) -> str:
    """Extract concise Scope / ConsentType from noisy ConsentAction.Permissions strings."""
    cleaned = (raw or "").strip().strip('"')
    if "Scope:" in cleaned or "ConsentType:" in cleaned:
        scope_m = re.search(r"Scope:\s*([^,\]]+)", cleaned)
        consent_m = re.search(r"ConsentType:\s*([^,\]]+)", cleaned)
        scope = scope_m.group(1).strip() if scope_m else ""
        consent = consent_m.group(1).strip() if consent_m else ""
        if scope and consent:
            return f"{scope} ({consent})"
        if scope:
            return scope
    return cleaned[:300]


def _extract_mfa_status(event: Dict[str, Any], error_code: int) -> str:
    if error_code == 500121:
        return "驗證失敗"
    if error_code == 50079:
        return "未註冊 MFA"
    if error_code in {50074, 50076}:
        return "待完成 / 未通過"

    mfa_detail = event.get("mfaDetail") or {}
    auth_method = (mfa_detail.get("authMethod") or "").strip()
    auth_req = (event.get("authenticationRequirement") or "").strip().lower()

    if auth_method:
        method_label = MFA_METHOD_LABELS.get(auth_method.lower(), auth_method)
        prefix = "已通過" if error_code == 0 else "已觸發"
        return f"{prefix} ({method_label})"
    if auth_req == "multifactorauthentication":
        return "已通過" if error_code == 0 else "未完成 / 被阻擋"
    if auth_req == "singlefactorauthentication":
        return "未要求 (單一驗證)"
    return "-"


def match_signin_rule(
    event: Dict[str, Any], rule: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    if not rule.get("enabled"):
        return None

    subtype = classify_signin_type(event)
    if subtype == "interactive" and not rule.get("include_interactive"):
        return None
    if subtype == "non_interactive" and not rule.get("include_non_interactive"):
        return None
    if subtype == "service_principal" and not rule.get("include_service_principal"):
        return None

    # Account filter
    account_filters = _split_csv(rule.get("accounts", "*"))
    candidates = [
        (event.get("userPrincipalName") or "").lower(),
        (event.get("userDisplayName") or "").lower(),
        (event.get("servicePrincipalName") or "").lower(),
        (event.get("appId") or "").lower(),
    ]
    if "*" not in account_filters:
        if not any(c and c in account_filters for c in candidates):
            return None

    # Platform filter
    platform_filters = _split_csv(rule.get("platforms", ""))
    app_name = event.get("appDisplayName") or ""
    res_name = event.get("resourceDisplayName") or ""
    if platform_filters:
        haystack = f"{app_name} {res_name}".lower()
        if not any(p in haystack for p in platform_filters):
            return None

    # Scenario evaluation
    status_obj = event.get("status") or {}
    error_code = int(status_obj.get("errorCode") or 0)
    ca_status = (event.get("conditionalAccessStatus") or "").strip().lower()
    is_ca_blocked = (ca_status == "failure") or (error_code == 53003)
    is_success = (error_code == 0) and not is_ca_blocked

    location_obj = event.get("location") or {}
    country = (location_obj.get("countryOrRegion") or "").strip().upper()
    city = (location_obj.get("city") or "").strip()
    is_non_tw = bool(country) and country != "TW"

    reasons: List[str] = []
    if rule.get("notify_success") and is_success:
        reasons.append("登入成功")
    if (
        rule.get("notify_failure")
        and not is_success
        and error_code not in SESSION_REFRESH_ERROR_CODES
    ):
        reasons.append("被條件式存取阻擋" if is_ca_blocked else f"登入失敗 ({error_code})")
    if (
        rule.get("notify_non_tw")
        and is_non_tw
        and (is_ca_blocked or error_code in NON_TW_TRIGGER_ERROR_CODES)
    ):
        if is_ca_blocked:
            label = f"非台灣登入被條件式存取阻擋 ({country})"
        elif is_success:
            label = f"非台灣登入 ({country})"
        else:
            label = f"非台灣登入被阻擋 ({country}, {error_code})"
        reasons.append(label)
    ip_addr = (event.get("ipAddress") or "").strip()
    whitelist_raw = (rule.get("ip_whitelist") or "").strip()
    is_non_whitelist = bool(
        whitelist_raw
        and error_code not in SESSION_REFRESH_ERROR_CODES
        and not _is_ip_in_whitelist(ip_addr, whitelist_raw)
    )
    if rule.get("notify_non_whitelist_ip") and is_non_whitelist:
        reasons.append(f"非白名單 IP ({ip_addr or '未知'})")

    if not reasons:
        return None

    exclude_platforms = _split_csv(rule.get("exclude_platforms", ""))
    if exclude_platforms:
        plat_haystack = f"{app_name} {res_name}".lower()
        if any(ep in plat_haystack for ep in exclude_platforms):
            has_anomaly = (not is_success) or is_non_tw or is_non_whitelist
            exclude_only_normal = rule.get("exclude_only_normal", True)
            if (not exclude_only_normal) or (not has_anomaly):
                return None

    actor = (
        event.get("userPrincipalName")
        or event.get("servicePrincipalName")
        or event.get("userDisplayName")
        or event.get("appId")
        or "Unknown"
    )
    if is_success:
        status_text = "成功"
    elif is_ca_blocked:
        status_text = "失敗：已被條件式存取封鎖"
    elif error_code in {50074, 50076}:
        status_text = "失敗：需進行 MFA 驗證（未完成）"
    elif error_code == 50079:
        status_text = "失敗：尚未註冊 MFA"
    elif error_code == 500121:
        status_text = "失敗：MFA 驗證未通過"
    elif error_code == 50126:
        status_text = "失敗：帳號或密碼錯誤"
    elif error_code == 50053:
        status_text = "失敗：帳號已遭鎖定"
    elif error_code == 50057:
        status_text = "失敗：帳號已停用"
    else:
        reason = (status_obj.get("failureReason") or "").strip()
        short_reason = (reason[:42] + "...") if len(reason) > 45 else reason
        status_text = f"失敗：{short_reason}" if short_reason else f"失敗 ({error_code})"

    home_tid = (event.get("homeTenantId") or "").strip().lower()
    res_tid = (event.get("resourceTenantId") or "").strip().lower()
    cross_type = (event.get("crossTenantAccessType") or "").strip()
    is_cross_tenant = bool(res_tid) and (
        (bool(home_tid) and res_tid != home_tid)
        or (bool(cross_type) and cross_type.lower() != "none")
    )

    out: Dict[str, Any] = {
        "kind": "signin",
        "subtype": subtype,
        "time": event.get("createdDateTime", ""),
        "actor": actor,
        "app": app_name or res_name or "-",
        "ip": event.get("ipAddress") or "-",
        "location": f"{country} {city}".strip() or "-",
        "mfa_status": _extract_mfa_status(event, error_code),
        "status": status_text,
        "reasons": reasons,
    }
    if is_cross_tenant:
        out["resource_tenant_id"] = res_tid
        if cross_type and cross_type.lower() != "none":
            out["cross_tenant_type"] = cross_type
    return out


def match_audit_rule(
    event: Dict[str, Any],
    rule: Dict[str, Any],
    sp_names: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    if not rule.get("enabled"):
        return None

    activity = event.get("activityDisplayName") or ""
    category = event.get("category") or ""
    service = event.get("loggedByService") or ""
    haystack = f"{activity} {category} {service}".lower()

    matched_labels: List[str] = []
    for cat_key in rule.get("categories") or []:
        kws = AUDIT_CATEGORY_KEYWORDS.get(cat_key, [])
        if any(kw in haystack for kw in kws):
            matched_labels.append(AUDIT_CATEGORY_LABELS.get(cat_key, cat_key))

    custom_kws = _split_csv(rule.get("custom_keywords", ""))
    for kw in custom_kws:
        if kw in haystack:
            matched_labels.append(f"關鍵字:{kw}")

    if not matched_labels:
        return None

    # Extract actor
    initiated_by = event.get("initiatedBy") or {}
    user_actor = (initiated_by.get("user") or {}).get("userPrincipalName") or (
        initiated_by.get("user") or {}
    ).get("displayName")
    app_actor = (initiated_by.get("app") or {}).get("displayName") or (
        initiated_by.get("app") or {}
    ).get("appId")
    actor = user_actor or app_actor or "System"

    # Extract target (prefer human-readable role names, SP display names, and API permission scopes from modifiedProperties)
    targets = event.get("targetResources") or []
    role_names: List[str] = []
    perm_details: List[str] = []
    sp_prop_map: Dict[str, str] = {}
    for t in targets:
        sp_disp = ""
        sp_ids: List[str] = []
        for prop in t.get("modifiedProperties") or []:
            pname = (prop.get("displayName") or "").strip().lower()
            new_val = (prop.get("newValue") or "").strip().strip('"')
            old_val = (prop.get("oldValue") or "").strip().strip('"')
            val = new_val or old_val
            if pname in {"role.displayname", "roledefinition.displayname"}:
                if val and val not in role_names:
                    role_names.append(val)
            elif pname == "serviceprincipal.displayname" and val:
                sp_disp = val
            elif pname in {"serviceprincipal.appid", "serviceprincipal.name", "serviceprincipal.objectid"} and val:
                sp_ids.append(val.lower())
            elif pname in {
                "consentaction.permissions",
                "delegatedpermissiongrant.scope",
                "approle.value",
            }:
                if new_val:
                    entry = f"權限: {_format_permission_value(new_val)}"
                    if entry not in perm_details:
                        perm_details.append(entry)
                elif old_val:
                    entry = f"移除權限: {_format_permission_value(old_val)}"
                    if entry not in perm_details:
                        perm_details.append(entry)
        if sp_disp:
            for sid in sp_ids:
                sp_prop_map[sid] = sp_disp

    target_names: List[str] = []
    sp_lookup = {**{k.lower(): v for k, v in (sp_names or {}).items() if v}, **sp_prop_map}
    for t in targets:
        t_type = (t.get("type") or "").strip().lower()
        tid = (t.get("id") or "").strip()
        disp = (t.get("displayName") or "").strip()
        name = (
            t.get("userPrincipalName")
            or sp_lookup.get(disp.lower())
            or disp
            or sp_lookup.get(tid.lower())
        )
        if name:
            if name not in target_names:
                target_names.append(name)
        elif t_type == "role" and role_names:
            continue
        elif tid and tid not in target_names:
            target_names.append(tid)

    for rname in role_names:
        if rname not in target_names:
            target_names.append(f"角色: {rname}")
    for pdetail in perm_details:
        target_names.append(pdetail)

    target_str = ", ".join(x for x in target_names if x) or "-"

    exclude_kws = _split_csv(rule.get("exclude_keywords", ""))
    if exclude_kws:
        exclude_haystack = f"{actor} {activity} {target_str} {category} {service}".lower()
        if any(ek in exclude_haystack for ek in exclude_kws):
            return None

    return {
        "kind": "audit",
        "time": event.get("activityDateTime", ""),
        "activity": activity,
        "category": category,
        "actor": actor,
        "target": target_str,
        "result": event.get("result") or "-",
        "reasons": matched_labels,
    }


GRAPH_HIGH_RISK_URI_KEYWORDS = (
    "addpassword",
    "addkey",
    "roleassignments",
    "delegatedadminrelationships",
    "messages",
    "mailfolders",
)


def match_graph_activity_rule(
    event: Dict[str, Any],
    rule: Dict[str, Any],
    app_names: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    """Evaluate a MicrosoftGraphActivityLogs event (or multi-IP token summary) against a rule."""
    if not rule.get("enabled"):
        return None

    app_id = (event.get("AppId") or "").strip()
    app_filters = _split_csv(rule.get("app_ids", "*"))
    if "*" not in app_filters:
        if not app_id or app_id.lower() not in app_filters:
            return None

    kind = event.get("_event_kind", "request")
    reasons: List[str] = []

    if kind == "multi_ip_token":
        if not rule.get("detect_multi_ip_token"):
            return None
        ips = event.get("IPs") or []
        ip_display = ", ".join(str(x) for x in ips if x) or "-"
        reasons.append(f"同一張 Token 在 {len(ips)} 個不同 IP 使用")
        req_count = event.get("Requests") or 0
        method_status = f"共 {req_count} 次呼叫"
        raw_uri = (event.get("SampleUri") or "").strip()
        ua = (event.get("SampleUA") or "").strip() or "-"
        event_time = event.get("LastSeen") or ""
    else:
        ip_addr = (event.get("IPAddress") or "").strip()
        ip_display = ip_addr or "-"
        ua = (event.get("UserAgent") or "").strip() or "-"
        method = (event.get("RequestMethod") or "").strip().upper()
        status_code = int(event.get("ResponseStatusCode") or 0)
        raw_uri = (event.get("RequestUri") or "").strip()
        event_time = event.get("TimeGenerated") or ""
        method_status = f"{method} / HTTP {status_code}"

        whitelist_raw = (rule.get("ip_whitelist") or "").strip()
        if (
            rule.get("detect_non_whitelist_ip")
            and whitelist_raw
            and not _is_ip_in_whitelist(ip_addr, whitelist_raw)
        ):
            reasons.append(f"來源 IP ({ip_display}) 不在設定白名單內")

        if rule.get("detect_high_risk_ops"):
            uri_lower = raw_uri.lower()
            if method in {"POST", "PATCH", "PUT", "DELETE"} or any(
                kw in uri_lower for kw in GRAPH_HIGH_RISK_URI_KEYWORDS
            ):
                reasons.append(f"寫入或敏感端點呼叫 ({method})")

        if rule.get("detect_suspicious_ua"):
            ua_kws = _split_csv(rule.get("suspicious_ua_keywords", ""))
            ua_lower = ua.lower()
            matched_ua = [kw for kw in ua_kws if kw in ua_lower]
            if matched_ua:
                reasons.append(f"符合關注工具特徵 ({', '.join(matched_ua)})")

        if rule.get("detect_auth_errors") and status_code in {401, 403}:
            reasons.append(f"未授權或權限不足試探 (HTTP {status_code})")

    if not reasons:
        return None

    sp_lookup = {k.lower(): v for k, v in (app_names or {}).items() if v}
    app_label = sp_lookup.get(app_id.lower())
    app_display = f"{app_label} ({app_id})" if app_label else (app_id or "-")
    short_uri = (raw_uri[:110] + "...") if len(raw_uri) > 113 else (raw_uri or "-")

    return {
        "kind": "graph_activity",
        "time": event_time,
        "app_id": app_display,
        "ip": ip_display,
        "user_agent": ua,
        "method_status": method_status,
        "uri": short_uri,
        "reasons": reasons,
    }
