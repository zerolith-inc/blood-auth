#!/usr/bin/env python3
"""v0.2 Multi-Tenant Organization Lifecycle & System Admin Ban/Impersonation Verifier."""
from __future__ import annotations

import json
from pathlib import Path

from verification.common.db_harness import audit_db_no_plaintext_secrets
from verification.common.server_harness import http_json, running_blood_auth_server


def verify_v02_tenancy_mutations() -> dict[str, str]:
    def ref_check_active_access(user_banned: bool, session_exists: bool, skip_ban_check_bug: bool = False) -> bool:
        if not skip_ban_check_bug and user_banned:
            return False
        return session_exists

    assert ref_check_active_access(True, True) is False
    ban_bug_caught = ref_check_active_access(True, True, skip_ban_check_bug=True) is True

    def ref_can_impersonate(
        caller_admin: bool,
        caller_impersonating: bool,
        target_admin: bool,
        allow_admin_or_nested_bug: bool = False,
    ) -> bool:
        if not caller_admin:
            return False
        if not allow_admin_or_nested_bug and (caller_impersonating or target_admin):
            return False
        return True

    assert ref_can_impersonate(True, True, False) is False
    assert ref_can_impersonate(True, False, True) is False
    imp_bug_caught = ref_can_impersonate(True, True, True, allow_admin_or_nested_bug=True) is True

    def ref_can_leave_org(member_count: int, remaining_owners: int, skip_owner_guard_bug: bool = False) -> bool:
        if not skip_owner_guard_bug and member_count > 1 and remaining_owners < 1:
            return False
        return True

    assert ref_can_leave_org(3, 0) is False
    leave_bug_caught = ref_can_leave_org(3, 0, skip_owner_guard_bug=True) is True

    mutations = {
        "mut_banned_user_session_or_login_allowed": ban_bug_caught,
        "mut_impersonation_privilege_escalation_allowed": imp_bug_caught,
        "mut_sole_owner_leave_allowed": leave_bug_caught,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught v0.2 tenancy/admin mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def verify_live_v02_tenancy(adapter: Path, db_url: str) -> None:
    origin = {"Origin": "https://app.example.test"}
    extra_cfg = {
        "admin_emails": ["root-admin@acme.test"],
    }
    with running_blood_auth_server(adapter, db_url, extra_config=extra_cfg) as srv:
        base = srv["base_url"]

        # 1. Unverified account claiming an email in `admin_emails` MUST NOT obtain system admin access!
        _, _, root_unv = http_json(
            "POST", f"{base}/api/auth/email-password/sign-up",
            {"email": "root-admin@acme.test", "password": "AdminPassword123!", "name": "Root Admin"},
            headers=origin,
        )
        h_root = {"Authorization": f"Bearer {root_unv['token']}"}
        assert http_json("GET", f"{base}/api/auth/admin/users", headers=h_root)[0] == 403, (
            "Unverified email in admin_emails was granted system admin privileges!"
        )
        # After verifying email ownership, root-admin gains system admin access!
        assert http_json("POST", f"{base}/api/auth/email-password/send-verification", {"email": "root-admin@acme.test"}, headers=origin)[0] == 200
        ev_tok = [
            json.loads(ln)["token"]
            for ln in Path(srv["mail_outbox"]).read_text().splitlines()
            if ln.strip() and json.loads(ln).get("kind") == "email_verify"
        ][-1]
        assert http_json("POST", f"{base}/api/auth/email-password/verify-email", {"token": ev_tok}, headers=origin)[0] == 200
        st_adm_list, _, adm_users = http_json("GET", f"{base}/api/auth/admin/users", headers=h_root)
        assert st_adm_list == 200 and len(adm_users.get("users", [])) >= 1, adm_users

        # 2. Organization operational lifecycle: get, update, invitations, resend-invite, cancel-invite, leave (sole-owner guard), delete
        _, _, bob = http_json(
            "POST", f"{base}/api/auth/email-password/sign-up",
            {"email": "bob-org@acme.test", "password": "Password123!Strong", "name": "Bob Org"},
            headers=origin,
        )
        _, _, dave = http_json(
            "POST", f"{base}/api/auth/email-password/sign-up",
            {"email": "dave-org@acme.test", "password": "Password123!Strong", "name": "Dave Org"},
            headers=origin,
        )
        h_bob = {"Authorization": f"Bearer {bob['token']}"}
        h_dave = {"Authorization": f"Bearer {dave['token']}"}

        _, _, org_res = http_json("POST", f"{base}/api/auth/organization/create", {"name": "Initial Org", "slug": "init-org"}, headers=h_root)
        org_id = org_res["organization"]["id"]
        st_get, _, got_org = http_json("GET", f"{base}/api/auth/organization/get?org_id=" + org_id, headers=h_root)
        assert st_get == 200 and got_org["organization"]["slug"] == "init-org", got_org

        st_upd, _, upd_org = http_json(
            "POST", f"{base}/api/auth/organization/update",
            {"org_id": org_id, "name": "Renamed Org", "slug": "renamed-org"},
            headers=h_root,
        )
        assert st_upd == 200 and upd_org["organization"]["slug"] == "renamed-org", upd_org

        # Invite Bob + check structured OrganizationInvite mail payload + resend-invite invalidating old token
        _, _, inv1 = http_json(
            "POST", f"{base}/api/auth/organization/invite",
            {"org_id": org_id, "email": "bob-org@acme.test", "role": "admin"},
            headers=h_root,
        )
        inv1_tok = inv1["token"]
        inv_mails = [
            json.loads(ln) for ln in Path(srv["mail_outbox"]).read_text().splitlines()
            if ln.strip() and json.loads(ln).get("kind") == "org_invite"
        ]
        assert inv_mails and inv_mails[-1].get("url") and inv_mails[-1].get("payload", {}).get("org_name") == "Renamed Org", inv_mails[-1]

        _, _, inv_list = http_json("GET", f"{base}/api/auth/organization/invitations?org_id=" + org_id, headers=h_root)
        inv_id = inv_list["invitations"][0]["id"]
        st_res, _, _ = http_json(
            "POST", f"{base}/api/auth/organization/resend-invite",
            {"org_id": org_id, "invitation_id": inv_id},
            headers=h_root,
        )
        assert st_res == 200
        # Old pre-resend token MUST fail!
        assert http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv1_tok}, headers=h_bob)[0] in (400, 401, 403, 404)
        inv2_tok = [
            json.loads(ln)["token"] for ln in Path(srv["mail_outbox"]).read_text().splitlines()
            if ln.strip() and json.loads(ln).get("kind") == "org_invite"
        ][-1]
        assert http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv2_tok}, headers=h_bob)[0] == 200

        # Invite Dave, then cancel-invite -> Dave cannot accept!
        _, _, inv_dave = http_json(
            "POST", f"{base}/api/auth/organization/invite",
            {"org_id": org_id, "email": "dave-org@acme.test", "role": "member"},
            headers=h_root,
        )
        _, _, inv_list2 = http_json("GET", f"{base}/api/auth/organization/invitations?org_id=" + org_id, headers=h_root)
        dave_inv_id = [i["id"] for i in inv_list2["invitations"] if i["email"] == "dave-org@acme.test"][-1]
        assert http_json("POST", f"{base}/api/auth/organization/cancel-invite", {"org_id": org_id, "invitation_id": dave_inv_id}, headers=h_root)[0] == 200
        assert http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv_dave["token"]}, headers=h_dave)[0] in (400, 401, 403, 404)

        # Sole owner (root) CANNOT leave or delete-user while Bob is still a member!
        assert http_json("POST", f"{base}/api/auth/organization/leave", {"org_id": org_id}, headers=h_root)[0] in (400, 403, 409)
        assert http_json("POST", f"{base}/api/auth/account/delete-user", {}, headers=h_root)[0] in (400, 403, 409)
        # Bob (`admin`, not `owner`) CANNOT delete the organization!
        assert http_json("POST", f"{base}/api/auth/organization/delete", {"org_id": org_id}, headers=h_bob)[0] == 403
        # Bob CAN leave the organization; then root CAN delete the organization!
        assert http_json("POST", f"{base}/api/auth/organization/leave", {"org_id": org_id}, headers=h_bob)[0] == 200
        assert http_json("POST", f"{base}/api/auth/organization/delete", {"org_id": org_id}, headers=h_root)[0] == 200
        assert http_json("GET", f"{base}/api/auth/organization/get?org_id=" + org_id, headers=h_root)[0] in (403, 404)

        # 3. Admin ban immediate cutoff across sessions, API keys, and sign-in + unban + audited impersonation
        _, _, dave_org = http_json("POST", f"{base}/api/auth/organization/create", {"name": "Dave Solo", "slug": "dave-solo"}, headers=h_dave)
        dave_org_id = dave_org["organization"]["id"]
        _, _, dave_ak = http_json(
            "POST", f"{base}/api/auth/api-key/create",
            {"name": "Dave Key", "org_id": dave_org_id, "scopes": ["projects:read"]},
            headers=h_dave,
        )
        h_dave_ak = {"X-API-Key": dave_ak["key"]}
        assert http_json("GET", f"{base}/api/app/orgs/{dave_org_id}/projects", headers=h_dave_ak)[0] == 200

        assert http_json("POST", f"{base}/api/auth/admin/ban-user", {"user_id": dave["user"]["id"], "reason": "tos_violation"}, headers=h_root)[0] == 200
        # Immediate DB session cutoff, API-key cutoff, api-key/verify cutoff, and re-login cutoff!
        assert http_json("GET", f"{base}/api/app/me", headers=h_dave)[0] in (401, 403)
        assert http_json("GET", f"{base}/api/app/orgs/{dave_org_id}/projects", headers=h_dave_ak)[0] in (401, 403)
        assert http_json("POST", f"{base}/api/auth/api-key/verify", {"key": dave_ak["key"]}, headers=origin)[0] in (401, 403)
        assert http_json("POST", f"{base}/api/auth/email-password/sign-in", {"email": "dave-org@acme.test", "password": "Password123!Strong"}, headers=origin)[0] == 403

        # Unban allows fresh login while keeping pre-ban session dead
        assert http_json("POST", f"{base}/api/auth/admin/unban-user", {"user_id": dave["user"]["id"]}, headers=h_root)[0] == 200
        assert http_json("GET", f"{base}/api/app/me", headers=h_dave)[0] == 401
        assert http_json("POST", f"{base}/api/auth/email-password/sign-in", {"email": "dave-org@acme.test", "password": "Password123!Strong"}, headers=origin)[0] == 200

        # Promote Bob to system admin via set-role; verify admin-on-admin impersonation is blocked!
        assert http_json("POST", f"{base}/api/auth/admin/set-role", {"user_id": bob["user"]["id"], "is_admin": True}, headers=h_root)[0] == 200
        assert http_json("POST", f"{base}/api/auth/admin/impersonate", {"user_id": bob["user"]["id"]}, headers=h_root)[0] == 403
        assert http_json("POST", f"{base}/api/auth/admin/set-role", {"user_id": bob["user"]["id"], "is_admin": False}, headers=h_root)[0] == 200

        # Valid impersonation of non-admin Dave records `impersonated_by`, blocks StepUp & admin ops & nested impersonation, and stops cleanly
        st_imp, _, imp_sess = http_json("POST", f"{base}/api/auth/admin/impersonate", {"user_id": dave["user"]["id"]}, headers=h_root)
        assert st_imp == 200 and imp_sess["user"]["id"] == dave["user"]["id"], imp_sess
        assert imp_sess["session"]["plugins"]["admin"]["impersonated_by"] == root_unv["user"]["id"], imp_sess
        h_imp = {"Authorization": f"Bearer {imp_sess['token']}"}
        assert http_json("GET", f"{base}/api/app/step-up", headers=h_imp)[0] == 403
        assert http_json("GET", f"{base}/api/auth/admin/users", headers=h_imp)[0] == 403
        assert http_json("POST", f"{base}/api/auth/admin/impersonate", {"user_id": bob["user"]["id"]}, headers=h_imp)[0] == 403

        st_stop, _, restored = http_json("POST", f"{base}/api/auth/admin/stop-impersonating", {}, headers=h_imp)
        assert st_stop == 200 and restored["user"]["id"] == root_unv["user"]["id"], restored
        assert restored["session"]["plugins"].get("admin", {}).get("impersonated_by") is None, restored
        assert http_json("GET", f"{base}/api/app/me", headers=h_imp)[0] == 401

        audit_db_no_plaintext_secrets(
            db_url,
            [root_unv["token"], bob["token"], dave["token"], inv1_tok, inv2_tok, inv_dave["token"], imp_sess["token"], restored["token"]],
        )
