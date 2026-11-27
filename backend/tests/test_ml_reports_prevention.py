"""ML pipeline, alert workflow, prevention approval, logging, reporting, and simulation tests."""

from __future__ import annotations

import time


def test_ml_training_and_prediction_separation(client, analyst_headers):
    train_res = client.post("/api/ml/train", json={}, headers=analyst_headers)
    assert train_res.status_code == 200
    metrics = train_res.get_json()["metrics"]
    assert metrics["models"]["random_forest"]["accuracy"] > 0.85
    assert "confusion_matrix" in metrics["models"]["decision_tree"]
    assert "f1_score" in metrics["models"]["isolation_forest"]

    pred_res = client.post(
        "/api/ml/predict",
        json={"protocol": "TCP", "packet_size": 60, "dst_port": 4444, "tcp_flags": "S", "rate_hint": 25},
        headers=analyst_headers,
    )
    assert pred_res.status_code == 200
    body = pred_res.get_json()
    assert body["confirmed_incident"] is False
    assert "prediction_label" in body["prediction"]


def test_simulation_alert_workflow_prevention_and_reports(client, admin_headers, analyst_headers):
    # Start simulation and verify safe stop
    start_res = client.post(
        "/api/monitoring/start",
        json={"mode": "SIMULATION", "scenario": "mixed_soc_drill", "packet_limit": 800},
        headers=analyst_headers,
    )
    assert start_res.status_code == 201
    for _ in range(25):
        time.sleep(0.3)
        if client.get("/api/alerts", headers=analyst_headers).get_json()["total"] >= 1:
            break

    stop_res = client.post("/api/monitoring/stop", headers=analyst_headers)
    assert stop_res.status_code == 200
    assert stop_res.get_json()["session"]["status"] == "STOPPED"

    # Verify alerts created and inspect detail + update status + add note
    alerts_res = client.get("/api/alerts", headers=analyst_headers).get_json()
    assert alerts_res["total"] >= 1
    first_alert_id = alerts_res["alerts"][0]["id"]

    detail_res = client.get(f"/api/alerts/{first_alert_id}", headers=analyst_headers)
    assert detail_res.status_code == 200
    assert "related_alerts" in detail_res.get_json()

    upd_res = client.patch(
        f"/api/alerts/{first_alert_id}/status",
        json={"status": "Under Investigation", "note": "Triaging alert"},
        headers=analyst_headers,
    )
    assert upd_res.status_code == 200
    assert upd_res.get_json()["alert"]["status"] == "Under Investigation"

    # Admin prevention approval workflow
    ips_res = client.get("/api/prevention/ips", headers=admin_headers).get_json()
    assert len(ips_res["ips"]) >= 1
    target_ip_id = ips_res["ips"][0]["id"]

    # Analyst cannot approve block
    assert client.post(
        f"/api/prevention/ips/{target_ip_id}/approve-block",
        json={"explicit_admin_approval": True},
        headers=analyst_headers,
    ).status_code == 403

    # Admin approves block cleanly with rollback command
    blk_res = client.post(
        f"/api/prevention/ips/{target_ip_id}/approve-block",
        json={"explicit_admin_approval": True},
        headers=admin_headers,
    )
    assert blk_res.status_code == 200
    assert "rollback_instructions" in blk_res.get_json()

    # Reports JSON, CSV, PDF
    assert client.get("/api/reports/summary", headers=analyst_headers).status_code == 200
    csv_res = client.get("/api/reports/export/csv", headers=analyst_headers)
    assert csv_res.status_code == 200
    assert b"SentinelNIDS Security Report" in csv_res.data

    pdf_res = client.get("/api/reports/export/pdf", headers=analyst_headers)
    assert pdf_res.status_code == 200
    assert pdf_res.data.startswith(b"%PDF-")

    # Audit log export
    audit_res = client.get("/api/logs/export?type=audit&format=json", headers=analyst_headers)
    assert audit_res.status_code == 200

