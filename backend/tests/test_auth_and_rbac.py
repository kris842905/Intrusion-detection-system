"""Authentication, JWT validation, and RBAC authorization tests."""

from __future__ import annotations


def test_unauthenticated_access_blocked(client):
    for path in ("/api/dashboard/overview", "/api/alerts", "/api/rules", "/api/users", "/api/settings"):
        res = client.get(path)
        assert res.status_code == 401


def test_invalid_login_rejected(client):
    res = client.post("/api/auth/login", json={"username": "admin", "password": "WrongPassword1"})
    assert res.status_code == 401


def test_rbac_enforcement(client, admin_headers, analyst_headers, viewer_headers):
    # Viewer can read dashboard & alerts
    assert client.get("/api/dashboard/overview", headers=viewer_headers).status_code == 200
    assert client.get("/api/alerts", headers=viewer_headers).status_code == 200

    # Viewer cannot start monitoring or manage users/rules
    assert client.post("/api/monitoring/start", json={"mode": "SIMULATION"}, headers=viewer_headers).status_code == 403
    assert client.get("/api/users", headers=viewer_headers).status_code == 403
    assert client.post("/api/rules", json={"rule_code": "SIG-TST"}, headers=viewer_headers).status_code == 403

    # Analyst cannot access admin-only user registration or rule creation
    assert client.get("/api/users", headers=analyst_headers).status_code == 403
    assert client.post(
        "/api/rules",
        json={"rule_code": "SIG-TST", "name": "Test", "description": "Desc", "conditions": {"protocol": "TCP"}},
        headers=analyst_headers,
    ).status_code == 403

    # Admin can register a new user
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "soc_operator",
            "email": "operator@nids.local",
            "password": "Operator@2026!",
            "role": "SECURITY_ANALYST",
        },
        headers=admin_headers,
    )
    assert reg.status_code == 201
    assert reg.get_json()["user"]["role"] == "SECURITY_ANALYST"

