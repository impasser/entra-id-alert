import os
import tempfile
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.matcher import match_audit_rule, match_graph_activity_rule, match_signin_rule
from app.worker import _format_graph_activity_email, _format_signin_email, _format_utc8, _load_email_logo_attachment


def _make_test_client():
    tmpdir = tempfile.mkdtemp()
    settings = Settings(
        admin_path="/secret-console",
        admin_username="secadmin",
        admin_password="SuperSecretPassword123!",
        app_secret_key="unit-test-secret-key-32-bytes-long!!",
        db_path=os.path.join(tmpdir, "test.db"),
        poll_interval_seconds=120,
        lookback_minutes=15,
        retention_hours=24,
        port=8000,
    )
    app = create_app(settings)
    return TestClient(app)


def test_custom_admin_path_and_secret_masking():
    with _make_test_client() as client:
        # Default root must return 404
        assert client.get("/").status_code == 404
        assert client.get("/admin").status_code == 404

        # Custom path returns login page
        r = client.get("/secret-console")
        assert r.status_code == 200
        assert "管理員帳號與密碼" in r.text

        # Unauthenticated API call blocked
        assert client.get("/secret-console/api/state").status_code == 401

        # Wrong login rejected
        assert (
            client.post(
                "/secret-console/login",
                json={"username": "secadmin", "password": "wrong"},
            ).status_code
            == 401
        )

        # Valid login succeeds
        login_res = client.post(
            "/secret-console/login",
            json={"username": "secadmin", "password": "SuperSecretPassword123!"},
        )
        assert login_res.status_code == 200

        # Save secrets
        save_res = client.post(
            "/secret-console/api/settings",
            json={
                "tenant_id": "t-123",
                "client_id": "c-456",
                "client_secret": "very-sensitive-secret-value",
                "telegram_bot_token": "99999:AAABBBCCC",
                "sender_mailbox": "alert@example.com",
                "secret_expires_at": "2027-01-01",
                "secret_notify_days": 14,
            },
        )
        assert save_res.status_code == 200

        # Public state must NEVER leak secrets
        state = client.get("/secret-console/api/state").json()
        assert state["settings"]["has_client_secret"] is True
        assert state["settings"]["has_telegram_token"] is True
        assert "very-sensitive-secret-value" not in str(state)
        assert "99999:AAABBBCCC" not in str(state)

        # Create & list signin rule
        rule_res = client.post(
            "/secret-console/api/signin-rules",
            json={
                "name": "Admin Monitor",
                "accounts": "admin@example.com",
                "platforms": "Partner Center, Azure CLI",
                "include_interactive": True,
                "notify_success": True,
                "notify_failure": True,
                "notify_non_tw": True,
                "digest_interval_minutes": 10,
                "email_to": "soc@example.com, lead@example.com",
                "cc": "",
                "telegram_chats": "-100111,-100222",
            },
        )
        assert rule_res.status_code == 200
        state2 = client.get("/secret-console/api/state").json()
        assert len(state2["signin_rules"]) == 1


def test_signin_matcher_scenarios():
    rule = {
        "enabled": 1,
        "accounts": "alice@example.com, bob@example.com",
        "platforms": "Partner Center, Azure CLI",
        "include_interactive": 1,
        "include_non_interactive": 0,
        "include_service_principal": 1,
        "notify_success": 1,
        "notify_failure": 0,
        "notify_non_tw": 1,
    }
    ev_match = {
        "id": "e1",
        "createdDateTime": "2026-12-22T08:00:00Z",
        "userPrincipalName": "alice@example.com",
        "appDisplayName": "Azure CLI",
        "signInEventTypes": ["interactiveUser"],
        "ipAddress": "1.2.3.4",
        "location": {"countryOrRegion": "JP", "city": "Tokyo"},
        "status": {"errorCode": 0},
    }
    res = match_signin_rule(ev_match, rule)
    assert res is not None
    assert "登入成功" in res["reasons"]
    assert "非台灣登入 (JP)" in res["reasons"]

    # Wrong platform should not match
    ev_wrong_plat = {**ev_match, "appDisplayName": "Teams"}
    assert match_signin_rule(ev_wrong_plat, rule) is None

    # Service principal non-TW
    sp_rule = {**rule, "accounts": "*", "platforms": ""}
    ev_sp = {
        "id": "e2",
        "createdDateTime": "2026-12-22T08:05:00Z",
        "servicePrincipalName": "MyDaemonApp",
        "appId": "app-1",
        "appDisplayName": "MyDaemonApp",
        "signInEventTypes": ["servicePrincipal"],
        "ipAddress": "8.8.8.8",
        "location": {"countryOrRegion": "US", "city": "Ashburn"},
        "status": {"errorCode": 0},
    }
    res_sp = match_signin_rule(ev_sp, sp_rule)
    assert res_sp is not None
    assert res_sp["subtype"] == "service_principal"
    assert "非台灣登入 (US)" in res_sp["reasons"]

    # Non-TW wrong password (50126) or 1-hour session refresh (70043) should NOT trigger
    nontw_only_rule = {**rule, "accounts": "*", "platforms": "", "notify_success": 1, "notify_failure": 0, "notify_non_tw": 1}
    ev_nontw_wrong_pw = {
        **ev_match,
        "location": {"countryOrRegion": "JP", "city": "Tokyo"},
        "status": {"errorCode": 50126},
    }
    assert match_signin_rule(ev_nontw_wrong_pw, nontw_only_rule) is None

    ev_nontw_sif = {
        **ev_match,
        "location": {"countryOrRegion": "JP", "city": "Tokyo"},
        "status": {"errorCode": 70043},
    }
    assert match_signin_rule(ev_nontw_sif, nontw_only_rule) is None

    # Non-TW blocked by Conditional Access (53003) or MFA (50074) SHOULD trigger
    ev_nontw_ca = {
        **ev_match,
        "location": {"countryOrRegion": "US", "city": "Seattle"},
        "status": {"errorCode": 53003},
    }
    res_ca = match_signin_rule(ev_nontw_ca, nontw_only_rule)
    assert res_ca is not None
    assert "非台灣登入被條件式存取阻擋 (US)" in res_ca["reasons"]
    assert res_ca["status"] == "失敗：已被條件式存取封鎖"

    # Non-TW where errorCode is 0 but conditionalAccessStatus is "failure" MUST show blocked, not success
    ev_nontw_ca_status_fail = {
        **ev_match,
        "location": {"countryOrRegion": "SG", "city": "Singapore"},
        "conditionalAccessStatus": "failure",
        "status": {"errorCode": 0},
    }
    res_ca_fail = match_signin_rule(ev_nontw_ca_status_fail, nontw_only_rule)
    assert res_ca_fail is not None
    assert res_ca_fail["status"] == "失敗：已被條件式存取封鎖"
    assert "非台灣登入被條件式存取阻擋 (SG)" in res_ca_fail["reasons"]

    ev_nontw_mfa = {
        **ev_match,
        "location": {"countryOrRegion": "SG", "city": "Singapore"},
        "status": {"errorCode": 50074},
    }
    res_mfa = match_signin_rule(ev_nontw_mfa, nontw_only_rule)
    assert res_mfa is not None
    assert "非台灣登入被阻擋 (SG, 50074)" in res_mfa["reasons"]

    # Session refresh codes (e.g. 70043) should NOT trigger even when notify_failure is enabled
    fail_rule = {**nontw_only_rule, "notify_failure": 1}
    ev_tw_sif = {
        **ev_match,
        "location": {"countryOrRegion": "TW", "city": "Taipei"},
        "status": {"errorCode": 70043},
    }
    assert match_signin_rule(ev_tw_sif, fail_rule) is None

    # Multiple Service Principals sharing one IP whitelist rule
    sp_wl_rule = {
        "enabled": 1,
        "accounts": "app-id-1, MySecondApp",
        "platforms": "",
        "include_interactive": 0,
        "include_non_interactive": 0,
        "include_service_principal": 1,
        "notify_success": 0,
        "notify_failure": 0,
        "notify_non_tw": 0,
        "ip_whitelist": "220.135.81.43, 10.20.0.0/16",
        "notify_non_whitelist_ip": 1,
    }
    ev_sp_allowed = {
        "id": "sp-ok",
        "createdDateTime": "2026-12-22T14:00:00Z",
        "servicePrincipalName": "MySecondApp",
        "appId": "app-id-2",
        "appDisplayName": "MySecondApp",
        "signInEventTypes": ["servicePrincipal"],
        "ipAddress": "220.135.81.43",
        "location": {"countryOrRegion": "TW", "city": "Banqiao"},
        "status": {"errorCode": 0},
    }
    assert match_signin_rule(ev_sp_allowed, sp_wl_rule) is None

    ev_sp_cidr_allowed = {**ev_sp_allowed, "id": "sp-cidr", "ipAddress": "10.20.5.9"}
    assert match_signin_rule(ev_sp_cidr_allowed, sp_wl_rule) is None

    ev_sp_rogue = {
        **ev_sp_allowed,
        "id": "sp-rogue",
        "servicePrincipalName": "FirstApp",
        "appId": "app-id-1",
        "ipAddress": "1.160.10.20",
    }
    res_rogue = match_signin_rule(ev_sp_rogue, sp_wl_rule)
    assert res_rogue is not None
    assert "非白名單 IP (1.160.10.20)" in res_rogue["reasons"]


def test_audit_matcher():
    rule = {
        "enabled": 1,
        "categories": ["key_secret", "role"],
        "custom_keywords": "invite external",
    }
    ev_secret = {
        "id": "a1",
        "activityDateTime": "2026-12-22T09:00:00Z",
        "activityDisplayName": "Update application – Certificates and secrets management",
        "category": "ApplicationManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "admin@example.com"}},
        "targetResources": [{"displayName": "HR-App"}],
    }
    res = match_audit_rule(ev_secret, rule)
    assert res is not None
    assert "新增金鑰 / 憑證" in res["reasons"]

    # Add member to role should resolve Role.DisplayName instead of raw Role GUID
    ev_role = {
        "id": "a2",
        "activityDateTime": "2026-12-22T13:45:48Z",
        "activityDisplayName": "Add member to role",
        "category": "RoleManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "icka@icka.in"}},
        "targetResources": [
            {
                "type": "User",
                "userPrincipalName": "2019@icka.in",
                "modifiedProperties": [
                    {"displayName": "Role.DisplayName", "oldValue": None, "newValue": '"Global Administrator"'}
                ],
            },
            {"type": "Role", "id": "e8a5ad21-59da-4b28-8911-9a109cea8efc", "displayName": None},
        ],
    }
    res_role = match_audit_rule(ev_role, rule)
    assert res_role is not None
    assert "2019@icka.in" in res_role["target"]
    assert "角色: Global Administrator" in res_role["target"]
    assert "e8a5ad21-59da-4b28-8911-9a109cea8efc" not in res_role["target"]

    # App consent / permission removal / update application should match and extract permissions
    app_rule = {
        "enabled": 1,
        "categories": ["app"],
        "custom_keywords": "",
    }
    ev_consent = {
        "id": "a3",
        "activityDateTime": "2026-12-22T15:30:00Z",
        "activityDisplayName": "Consent to application",
        "category": "ApplicationManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"app": {"displayName": "ProvisioningDaemon"}},
        "targetResources": [
            {
                "type": "ServicePrincipal",
                "displayName": "MyCspApp",
                "modifiedProperties": [
                    {
                        "displayName": "ConsentAction.Permissions",
                        "oldValue": None,
                        "newValue": '"[] => [[Id: RcH9bhu29, ClientId: 6efdc145, ResourceId: 97e47844, ConsentType: AllPrincipals, Scope: Mail.ReadWrite User.Read.All, CreatedDateTime: , LastModifiedDateTime ]];"',
                    }
                ],
            }
        ],
    }
    res_consent = match_audit_rule(ev_consent, app_rule)
    assert res_consent is not None
    assert res_consent["actor"] == "ProvisioningDaemon"
    assert "MyCspApp" in res_consent["target"]
    assert "權限: Mail.ReadWrite User.Read.All (AllPrincipals)" in res_consent["target"]

    ev_revoke = {
        "id": "a4",
        "activityDateTime": "2026-12-22T15:35:00Z",
        "activityDisplayName": "Remove delegated permission grant",
        "category": "ApplicationManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "icka@icka.in"}},
        "targetResources": [
            {
                "type": "ServicePrincipal",
                "displayName": "MyCspApp",
                "modifiedProperties": [
                    {
                        "displayName": "DelegatedPermissionGrant.Scope",
                        "oldValue": '"Mail.ReadWrite"',
                        "newValue": None,
                    }
                ],
            }
        ],
    }
    res_revoke = match_audit_rule(ev_revoke, app_rule)
    assert res_revoke is not None
    assert "移除權限: Mail.ReadWrite" in res_revoke["target"]

    ev_update_app = {
        "id": "a5",
        "activityDateTime": "2026-12-22T15:40:00Z",
        "activityDisplayName": "Update application",
        "category": "ApplicationManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "icka@icka.in"}},
        "targetResources": [{"type": "Application", "displayName": "MyCspApp"}],
    }
    assert match_audit_rule(ev_update_app, app_rule) is not None

    # Service Principal Object ID should resolve to displayName when sp_names is provided
    ev_sp_guid = {
        "id": "a6",
        "activityDateTime": "2026-12-22T16:02:54Z",
        "activityDisplayName": "Remove app role assignment from service principal",
        "category": "ApplicationManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "icka@icka.in"}},
        "targetResources": [
            {"type": "ServicePrincipal", "displayName": "Microsoft Graph"},
            {"type": "ServicePrincipal", "id": "80ec3703-ca24-4687-881b-30a85b211d70", "displayName": None},
        ],
    }
    res_sp_resolved = match_audit_rule(
        ev_sp_guid,
        app_rule,
        sp_names={"80ec3703-ca24-4687-881b-30a85b211d70": "tempkyishanchu"},
    )
    assert res_sp_resolved is not None
    assert "tempkyishanchu" in res_sp_resolved["target"]
    assert "80ec3703-ca24-4687-881b-30a85b211d70" not in res_sp_resolved["target"]

    # Real Entra ID payload: displayName is AppId (80ec...), while ServicePrincipal.DisplayName is in modifiedProperties
    ev_sp_real = {
        "id": "a7",
        "activityDateTime": "2026-12-22T16:17:53Z",
        "activityDisplayName": "Add app role assignment to service principal",
        "category": "ApplicationManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "icka@icka.in"}},
        "targetResources": [
            {
                "id": "97e47844-c948-459d-a7ea-7f29dc127b4a",
                "displayName": "Microsoft Graph",
                "type": "ServicePrincipal",
                "modifiedProperties": [
                    {"displayName": "AppRole.Value", "oldValue": None, "newValue": '"AgentIdentity.EnableDisable.All"'},
                    {"displayName": "ServicePrincipal.ObjectID", "oldValue": None, "newValue": '"6efdc145-b61b-4af6-be6c-d2d3ef7814b8"'},
                    {"displayName": "ServicePrincipal.DisplayName", "oldValue": None, "newValue": '"tempkyishanchu"'},
                    {"displayName": "ServicePrincipal.AppId", "oldValue": None, "newValue": '"80ec3703-ca24-4687-881b-30a85b211d70"'},
                ],
            },
            {
                "id": "6efdc145-b61b-4af6-be6c-d2d3ef7814b8",
                "displayName": "80ec3703-ca24-4687-881b-30a85b211d70",
                "type": "ServicePrincipal",
                "modifiedProperties": [],
            },
        ],
    }
    res_sp_real = match_audit_rule(ev_sp_real, app_rule)
    assert res_sp_real is not None
    assert "Microsoft Graph, tempkyishanchu, 權限: AgentIdentity.EnableDisable.All" == res_sp_real["target"]


def test_signin_email_formatting_utc8_mfa_and_chinese_type():
    assert _format_utc8("2026-12-22T12:56:07Z") == "2026-12-22 20:56:07"
    rule = {
        "enabled": 1,
        "accounts": "*",
        "platforms": "",
        "include_interactive": 1,
        "include_non_interactive": 0,
        "include_service_principal": 0,
        "notify_success": 1,
        "notify_failure": 0,
        "notify_non_tw": 1,
    }
    ev = {
        "id": "e-mfa",
        "createdDateTime": "2026-12-22T12:56:07Z",
        "userPrincipalName": "icka@icka.in",
        "appDisplayName": "Azure Portal",
        "signInEventTypes": ["interactiveUser"],
        "ipAddress": "220.135.81.43",
        "location": {"countryOrRegion": "TW", "city": "Banqiao"},
        "authenticationRequirement": "multiFactorAuthentication",
        "mfaDetail": {"authMethod": "PhoneAppNotification"},
        "status": {"errorCode": 0},
    }
    summary = match_signin_rule(ev, rule)
    assert summary is not None
    assert summary["mfa_status"] == "已通過 (Authenticator App 推播)"

    html_body = _format_signin_email("icka帳號監控", [{"summary": summary}])
    assert "2026-12-22" in html_body
    assert "20:56:07" in html_body
    assert "台灣時間" in html_body
    assert "互動式登入" in html_body
    assert "MFA 狀態" in html_body
    assert "已通過 (Authenticator App 推播)" in html_body
    assert "觸發條件" not in html_body
    assert "icka帳號監控" not in html_body
    assert "CSP 登入活動通知" in html_body
    assert "此郵件由 CSP 自動化安全通知系統發送。" in html_body
    assert "cid:company-logo" not in html_body

    # When logo.png exists alongside DB_PATH (e.g. /data/logo.png), it loads as inline CID attachment
    tmpdir = tempfile.mkdtemp()
    logo_path = os.path.join(tmpdir, "logo.png")
    with open(logo_path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\nfake")
    att = _load_email_logo_attachment(os.path.join(tmpdir, "entra_alert.db"))
    assert att is not None
    assert att["content_id"] == "company-logo"
    html_with_logo = _format_signin_email("icka帳號監控", [{"summary": summary}], has_logo=True)
    assert "cid:company-logo" in html_with_logo

    # Service Principal only email should not ask "是否為您本人操作"
    sp_summary = {
        "kind": "signin",
        "subtype": "service_principal",
        "time": "2026-12-22T14:53:58Z",
        "actor": "lucas-outlook-support-mail",
        "app": "lucas-outlook-support-mail",
        "ip": "20.255.205.227",
        "location": "-",
        "mfa_status": "-",
        "status": "成功",
        "reasons": ["非白名單 IP (20.255.205.227)"],
    }
    sp_html = _format_signin_email("SP", [{"summary": sp_summary}])
    assert "是否為您本人操作" not in sp_html
    assert "CSP 應用程式認證通知" in sp_html


def test_audit_exclude_keywords():
    rule = {
        "enabled": 1,
        "categories": ["role"],
        "custom_keywords": "",
        "exclude_keywords": "EntraGDAP, MCAPI Authorization Prod",
    }
    ev_gdap = {
        "id": "gdap-1",
        "activityDateTime": "2026-12-23T02:05:37Z",
        "activityDisplayName": "Remove member from role",
        "category": "RoleManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"app": {"displayName": "EntraGDAP"}},
        "targetResources": [{"displayName": "Microsoft 365 Support Engineer"}],
    }
    assert match_audit_rule(ev_gdap, rule) is None

    ev_mcapi = {
        "id": "mcapi-1",
        "activityDateTime": "2026-12-23T02:04:20Z",
        "activityDisplayName": "Create role assignment",
        "category": "RoleManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"app": {"displayName": "MCAPI Authorization Prod"}},
        "targetResources": [{"displayName": "Commerce Assist"}],
    }
    assert match_audit_rule(ev_mcapi, rule) is None

    ev_real = {
        "id": "real-1",
        "activityDateTime": "2026-12-23T02:10:00Z",
        "activityDisplayName": "Add member to role",
        "category": "RoleManagement",
        "loggedByService": "Core Directory",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "admin@example.com"}},
        "targetResources": [{"userPrincipalName": "user@example.com"}],
    }
    res_real = match_audit_rule(ev_real, rule)
    assert res_real is not None
    assert "角色指派 / 群組提權" in res_real["reasons"]


def test_cross_tenant_target_customer_formatting():
    rule = {
        "enabled": 1,
        "accounts": "*",
        "platforms": "",
        "include_interactive": 1,
        "include_non_interactive": 0,
        "include_service_principal": 0,
        "notify_success": 1,
        "notify_failure": 0,
        "notify_non_tw": 0,
    }
    ev_jump = {
        "id": "jump-1",
        "createdDateTime": "2026-12-23T03:20:00Z",
        "userPrincipalName": "engineer@weblinkcsp.onmicrosoft.com",
        "appDisplayName": "Azure Portal",
        "signInEventTypes": ["interactiveUser"],
        "homeTenantId": "11111111-1111-1111-1111-111111111111",
        "resourceTenantId": "22222222-2222-2222-2222-222222222222",
        "crossTenantAccessType": "serviceProvider",
        "ipAddress": "61.219.174.61",
        "location": {"countryOrRegion": "TW", "city": "Taipei"},
        "status": {"errorCode": 0},
    }
    summary = match_signin_rule(ev_jump, rule)
    assert summary is not None
    assert summary["resource_tenant_id"] == "22222222-2222-2222-2222-222222222222"
    summary["target_tenant"] = "Contoso Taiwan (contosotw.onmicrosoft.com)"

    email_html = _format_signin_email("CSP", [{"summary": summary}])
    assert "目標客戶: Contoso Taiwan (contosotw.onmicrosoft.com)" in email_html

    from app.worker import _format_signin_telegram
    tg_text = _format_signin_telegram("CSP", [ {"summary": summary} ])
    assert "目標客戶: Contoso Taiwan (contosotw.onmicrosoft.com)" in tg_text


def test_schedule_frequency_taiwan_work_off_hours():
    import datetime
    from app.worker import UTC8, get_effective_interval_minutes, is_work_hours_taiwan

    # 2026-12-23 is Wednesday
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 8, 59, tzinfo=UTC8)) is False
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 9, 0, tzinfo=UTC8)) is True
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 11, 59, tzinfo=UTC8)) is True
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 12, 0, tzinfo=UTC8)) is False
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 12, 59, tzinfo=UTC8)) is False
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 13, 0, tzinfo=UTC8)) is True
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 17, 59, tzinfo=UTC8)) is True
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 23, 18, 0, tzinfo=UTC8)) is False
    # 2026-12-26 is Saturday, 2026-12-27 is Sunday
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 26, 10, 0, tzinfo=UTC8)) is False
    assert is_work_hours_taiwan(datetime.datetime(2026, 12, 27, 15, 0, tzinfo=UTC8)) is False

    fixed_rule = {
        "use_schedule_frequency": 0,
        "digest_interval_minutes": 2,
        "work_interval_minutes": 30,
        "off_interval_minutes": 3,
    }
    assert get_effective_interval_minutes(fixed_rule, datetime.datetime(2026, 12, 23, 10, 0, tzinfo=UTC8)) == 2
    assert get_effective_interval_minutes(fixed_rule, datetime.datetime(2026, 12, 23, 20, 0, tzinfo=UTC8)) == 2

    sched_rule = {**fixed_rule, "use_schedule_frequency": 1}
    assert get_effective_interval_minutes(sched_rule, datetime.datetime(2026, 12, 23, 10, 0, tzinfo=UTC8)) == 30
    assert get_effective_interval_minutes(sched_rule, datetime.datetime(2026, 12, 23, 12, 30, tzinfo=UTC8)) == 3
    assert get_effective_interval_minutes(sched_rule, datetime.datetime(2026, 12, 26, 10, 0, tzinfo=UTC8)) == 3


def test_signin_exclude_platforms_with_anomaly_protection():
    rule = {
        "enabled": 1,
        "accounts": "*",
        "platforms": "",
        "exclude_platforms": "Office365 Shell WCSS-Client, One Outlook Web",
        "exclude_only_normal": 1,
        "include_interactive": 1,
        "include_non_interactive": 0,
        "include_service_principal": 0,
        "notify_success": 1,
        "notify_failure": 1,
        "notify_non_tw": 1,
        "ip_whitelist": "61.219.174.61",
        "notify_non_whitelist_ip": 1,
    }
    normal_outlook = {
        "id": "p1",
        "createdDateTime": "2026-12-23T09:00:00Z",
        "userPrincipalName": "alice@example.com",
        "appDisplayName": "One Outlook Web",
        "signInEventTypes": ["interactiveUser"],
        "ipAddress": "61.219.174.61",
        "location": {"countryOrRegion": "TW", "city": "Taipei"},
        "status": {"errorCode": 0},
    }
    assert match_signin_rule(normal_outlook, rule) is None

    normal_shell = {**normal_outlook, "id": "p2", "appDisplayName": "Office365 Shell WCSS-Client"}
    assert match_signin_rule(normal_shell, rule) is None

    # Anomaly (non-TW / non-whitelist IP) MUST still alert even on excluded platform
    foreign_outlook = {
        **normal_outlook,
        "id": "p3",
        "ipAddress": "45.33.32.156",
        "location": {"countryOrRegion": "US", "city": "Fremont"},
    }
    res_foreign = match_signin_rule(foreign_outlook, rule)
    assert res_foreign is not None
    assert "非台灣登入 (US)" in res_foreign["reasons"]

    # When exclude_only_normal is 0, even foreign IP is excluded
    strict_rule = {**rule, "exclude_only_normal": 0}
    assert match_signin_rule(foreign_outlook, strict_rule) is None


def test_graph_activity_matcher_and_api_crud():
    # Per-app rule: monitors python app d80c76ac-... with IP whitelist 51.53.93.149
    # Only watches powershell/curl (NOT python), so normal python traffic from 51.53.93.149 is silent
    rule = {
        "enabled": 1,
        "app_ids": "d80c76ac-bc40-4d3f-a792-40e4e3bd7bd4",
        "ip_whitelist": "51.53.93.149",
        "detect_multi_ip_token": 1,
        "detect_non_whitelist_ip": 1,
        "detect_high_risk_ops": 0,
        "detect_suspicious_ua": 1,
        "suspicious_ua_keywords": "powershell, curl",
        "detect_auth_errors": 1,
    }
    ev_normal = {
        "_event_kind": "request",
        "TimeGenerated": "2026-12-23T15:20:00Z",
        "AppId": "d80c76ac-bc40-4d3f-a792-40e4e3bd7bd4",
        "IPAddress": "51.53.93.149",
        "UserAgent": "python-httpx/0.28.1",
        "RequestMethod": "GET",
        "ResponseStatusCode": 200,
        "RequestUri": "https://graph.microsoft.com/beta/auditLogs/signIns",
    }
    assert match_graph_activity_rule(ev_normal, rule) is None

    # Different app should not match this app-specific rule
    ev_other_app = {**ev_normal, "AppId": "6215127f-73c1-4b97-b074-42be99676b05", "IPAddress": "1.2.3.4"}
    assert match_graph_activity_rule(ev_other_app, rule) is None

    # Non-whitelist IP + powershell UA should trigger with soft explanation
    ev_bad = {
        **ev_normal,
        "IPAddress": "185.220.101.45",
        "UserAgent": "WindowsPowerShell/5.1",
    }
    res = match_graph_activity_rule(ev_bad, rule, app_names={"d80c76ac-bc40-4d3f-a792-40e4e3bd7bd4": "EntraAlertApp"})
    assert res is not None
    assert "EntraAlertApp (d80c76ac-bc40-4d3f-a792-40e4e3bd7bd4)" == res["app_id"]
    assert any("不在設定白名單內" in r for r in res["reasons"])
    assert any("powershell" in r for r in res["reasons"])

    # Multi-IP token summary
    ev_multi = {
        "_event_kind": "multi_ip_token",
        "AppId": "d80c76ac-bc40-4d3f-a792-40e4e3bd7bd4",
        "IPs": ["51.53.93.149", "185.220.101.45"],
        "Requests": 12,
        "LastSeen": "2026-12-23T15:25:00Z",
        "SampleUri": "https://graph.microsoft.com/v1.0/users",
        "SampleUA": "curl/8.0.1",
    }
    res_multi = match_graph_activity_rule(ev_multi, rule)
    assert res_multi is not None
    assert "同一張 Token 在 2 個不同 IP 使用" in res_multi["reasons"]

    email_html = _format_graph_activity_email("我的Python工具監控", [{"summary": res}, {"summary": res_multi}])
    assert "CSP Graph API 活動異常提醒" in email_html
    assert "協助確認是否為預期內的操作" in email_html

    # API CRUD test
    with _make_test_client() as client:
        assert client.post(
            "/secret-console/login",
            json={"username": "secadmin", "password": "SuperSecretPassword123!"},
        ).status_code == 200
        res_create = client.post(
            "/secret-console/api/graph-activity-rules",
            json={
                "name": "Python App Check",
                "app_ids": "d80c76ac-bc40-4d3f-a792-40e4e3bd7bd4",
                "ip_whitelist": "51.53.93.149",
                "suspicious_ua_keywords": "powershell, curl",
                "email_to": "me@example.com",
            },
        )
        assert res_create.status_code == 200
        state = client.get("/secret-console/api/state").json()
        assert len(state["graph_activity_rules"]) == 1
        assert state["settings"]["monitor_graph_activity"] is False


def test_hidden_bcc_not_saved_to_sent_items():
    import asyncio
    from app.crypto import SecretBox
    from app.database import Database
    from app.worker import AlertWorker

    tmpdir = tempfile.mkdtemp()
    settings = Settings(
        admin_path="/secret-console",
        admin_username="secadmin",
        admin_password="SuperSecretPassword123!",
        app_secret_key="unit-test-secret-key-32-bytes-long!!",
        db_path=os.path.join(tmpdir, "bcc.db"),
        poll_interval_seconds=120,
        lookback_minutes=15,
        retention_hours=24,
        port=8000,
    )
    db = Database(settings.db_path, SecretBox(settings.app_secret_key))
    db.update_settings(
        {
            "tenant_id": "t1",
            "client_id": "c1",
            "client_secret": "sec1",
            "sender_mailbox": "alert@example.com",
        }
    )
    rid = db.upsert_signin_rule(
        {
            "name": "BCC Rule",
            "enabled": True,
            "save_to_sent": True,
            "digest_interval_minutes": 0,
            "email_to": "user@example.com",
            "email_cc": "lead@example.com",
            "email_bcc": "sec-dept@example.com, audit@example.com",
        }
    )
    db.enqueue_notification(
        "signin",
        rid,
        "ev-bcc-1",
        {
            "kind": "signin",
            "subtype": "interactive",
            "time": "2026-12-23T17:00:00Z",
            "actor": "user@example.com",
            "app": "Azure Portal",
            "ip": "220.135.81.43",
            "location": "TW",
            "mfa_status": "已通過",
            "status": "成功",
            "reasons": ["登入成功"],
        },
    )

    sent_calls = []

    class FakeGraph:
        async def send_mail(
            self,
            tenant_id,
            client_id,
            client_secret,
            sender_mailbox,
            to_emails,
            cc_emails,
            subject,
            html_body,
            inline_attachments=None,
            save_to_sent_items=False,
        ):
            sent_calls.append(
                {
                    "to": to_emails,
                    "cc": cc_emails,
                    "save_to_sent_items": save_to_sent_items,
                }
            )

    worker = AlertWorker(db, FakeGraph(), settings)
    asyncio.run(worker.dispatch_once())

    assert len(sent_calls) == 3
    # Primary email saves to Sent Items (since save_to_sent=True) and contains NO BCC
    assert sent_calls[0] == {
        "to": ["user@example.com"],
        "cc": ["lead@example.com"],
        "save_to_sent_items": True,
    }
    # Each BCC copy is sent independently with save_to_sent_items=False
    assert sent_calls[1] == {
        "to": ["sec-dept@example.com"],
        "cc": [],
        "save_to_sent_items": False,
    }
    assert sent_calls[2] == {
        "to": ["audit@example.com"],
        "cc": [],
        "save_to_sent_items": False,
    }


def test_notification_history_and_save_toggle():
    with _make_test_client() as client:
        assert client.get("/secret-console/api/history").status_code == 401
        client.post(
            "/secret-console/login",
            json={"username": "secadmin", "password": "SuperSecretPassword123!"},
        )
        # Default save_history should be true when creating a rule
        res = client.post(
            "/secret-console/api/signin-rules",
            json={
                "name": "Rule With History",
                "accounts": "*",
                "email_to": "a@example.com",
            },
        )
        assert res.status_code == 200
        state = client.get("/secret-console/api/state").json()
        assert state["history_retention_days"] == 30
        assert state["signin_rules"][0]["save_history"] == 1

        # Can disable save_history per rule
        rid = state["signin_rules"][0]["id"]
        client.put(
            f"/secret-console/api/signin-rules/{rid}",
            json={
                "name": "Rule Without History",
                "accounts": "*",
                "email_to": "a@example.com",
                "save_history": False,
            },
        )
        state2 = client.get("/secret-console/api/state").json()
        assert state2["signin_rules"][0]["save_history"] == 0

        hist = client.get("/secret-console/api/history").json()
        assert hist["total"] == 0
        assert hist["items"] == []
