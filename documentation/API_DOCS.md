# SentinelNIDS REST & Socket.IO API Reference

All protected endpoints require header: `Authorization: Bearer <access_token>`.

## Authentication & Users
- `POST /api/auth/login` — Authenticate username/email + password, returns JWT & user profile.
- `POST /api/auth/logout` — Audited logout.
- `GET /api/auth/me` — Current authenticated user profile.
- `POST /api/auth/register` (`ADMIN`) — Register new user with RBAC role (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`).
- `GET /api/users` (`ADMIN`) — List all users.
- `PATCH /api/users/<id>` (`ADMIN`) — Update role, active status, full name, or password.

## Dashboard & Health
- `GET /api/health` — Public health check.
- `GET /api/dashboard/overview` — Live SOC overview cards, traffic timeline, protocol distribution, threat analytics, top talkers, and system status.

## Packet Capture & PCAP Analysis
- `GET /api/monitoring/interfaces` — List host interfaces and live capture capability check.
- `GET /api/monitoring/status` — Active session state.
- `POST /api/monitoring/start` (`ADMIN`, `SECURITY_ANALYST`) — Start `SIMULATION` or authorized `LIVE` capture.
- `POST /api/monitoring/pause` / `resume` / `stop` (`ADMIN`, `SECURITY_ANALYST`).
- `POST /api/monitoring/pcap` (`ADMIN`, `SECURITY_ANALYST`) — Multipart `.pcap`/`.pcapng`/`.cap` upload & analysis.
- `GET /api/monitoring/sessions` — Paginated capture/PCAP history.
- `GET /api/monitoring/packets` — Filterable/paginated packet metadata (`protocol`, `ip`, `suspicious`, `session_id`).
- `GET /api/monitoring/flows` — Aggregated 5-tuple network sessions.

## Security Alerts & Investigation
- `GET /api/alerts` — Paginated alerts filtered by `severity`, `status`, `category`, `ip`, `q`, `date_from`, `date_to`.
- `GET /api/alerts/<id>` — Full alert details, evidence, notes, related alerts, and related packets from same source IP.
- `PATCH /api/alerts/<id>/status` (`ADMIN`, `SECURITY_ANALYST`) — Transition status (`Open`, `Acknowledged`, `Under Investigation`, `Resolved`, `False Positive`).
- `POST /api/alerts/<id>/notes` (`ADMIN`, `SECURITY_ANALYST`) — Add investigation note.
- `POST /api/alerts/auth-event` (`ADMIN`, `SECURITY_ANALYST`) — Ingest explicit authentication log events for Brute Force correlation.

## Detection Rules
- `GET /api/rules` — List signature & heuristic rules.
- `POST /api/rules` (`ADMIN`) — Create custom detection rule.
- `PATCH /api/rules/<id>` (`ADMIN`) — Enable/disable or edit rule.
- `DELETE /api/rules/<id>` (`ADMIN`) — Delete custom rule.

## Machine Learning Pipeline
- `GET /api/ml/status` — Model readiness, metrics, confusion matrices, and available CSVs.
- `POST /api/ml/train` (`ADMIN`, `SECURITY_ANALYST`) — Train RF, DT, Isolation Forest on synthetic benchmark or uploaded/selected CSV.
- `POST /api/ml/predict` — Advisory single-packet classification & anomaly score (`confirmed_incident: false`).
- `GET /api/ml/predictions` — Paginated model inference history.

## Firewall & Prevention
- `GET /api/prevention/ips` — List blocklist, allowlist, watchlist entries.
- `POST /api/prevention/ips` (`ADMIN`, `SECURITY_ANALYST`) — Add/update IP policy.
- `POST /api/prevention/ips/<id>/approve-block` (`ADMIN`) — Explicit containment approval + OS firewall & rollback commands.
- `POST /api/prevention/ips/<id>/unblock` (`ADMIN`) — Unblock IP.
- `DELETE /api/prevention/ips/<id>` (`ADMIN`) — Remove IP record.
- `GET /api/prevention/geoip/<ip>` — Optional GeoIP lookup (disabled unless enabled in settings).

## Logs, Reports & Settings
- `GET /api/logs/audit` — Paginated audit trail.
- `GET /api/logs/export?type=alerts|audit|packets&format=csv|json` — Export logs.
- `GET /api/reports/summary` — JSON security report summary.
- `GET /api/reports/export/csv` / `pdf` — Downloadable CSV or ReportLab PDF report.
- `GET /api/settings` & `PATCH /api/settings` (`ADMIN`) — Dynamic thresholds and integrations.

## Socket.IO Events
- `packet_batch` — Emits recently captured packet metadata batches.
- `new_alert` — Emits newly correlated security alerts.
- `alert_updated` — Emits alert status transitions.
- `monitoring_update` — Emits active session state changes.

