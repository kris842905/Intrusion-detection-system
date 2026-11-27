# SentinelNIDS — Advanced Network Intrusion Detection & Prevention Monitoring System

## 1. Project Introduction
**SentinelNIDS** is a modular, full-stack, defensive Security Operations Center (SOC) platform built with **React 18 + Vite + Bootstrap 5 + Chart.js** on the frontend and **Python 3 + Flask + Flask-SocketIO + Scapy + Scikit-learn + SQLite/SQLAlchemy** on the backend. It continuously inspects authorized network packet metadata, analyzes offline PCAP captures, runs heuristic and signature-based intrusion detection, scores traffic with supervised and unsupervised Machine Learning models, streams real-time security alerts over WebSockets, and generates executive PDF/CSV reports.

## 2. Problem Statement
Modern networks face high-velocity reconnaissance (port scans), credential stuffing/brute-force attacks, Volumetric Denial of Service (DoS/DDoS), and unauthorized Command-and-Control (C2) communication. Small-to-medium environments and educational labs often lack an integrated, transparent, and locally runnable SOC platform that unifies packet metadata inspection, configurable signature rules, ML anomaly scoring, incident triage, and supervised containment workflows.

## 3. Objectives
- Capture and parse **packet metadata only** (IPs, ports, protocols, TCP flags, packet sizes, timestamps — never application passwords or payloads) on authorized interfaces or uploaded PCAP/PCAPNG files.
- Detect Port Scans, Brute Force auth patterns (from explicit auth logs/events), DoS, DDoS indicators, Suspicious IPs, and anomalous packet behavior.
- Provide an independent heuristic + signature engine with alert correlation and cooldown suppression.
- Integrate Scikit-learn (**Random Forest**, **Decision Tree**, and **Isolation Forest**) with evaluation metrics and confusion matrices while clearly distinguishing advisory ML predictions from confirmed security incidents.
- Deliver real-time Socket.IO alerts, RBAC authentication (Admin, Security Analyst, Viewer), audit logging, supervised firewall recommendations with rollback instructions, and PDF/CSV reporting.

## 4. Key Features
- **Enterprise Dark/Light SOC Dashboard**: Real-time KPI cards, incoming/outgoing/TCP/UDP/ICMP traffic charts, protocol & severity distributions, top suspicious IPs, targeted ports, top talkers, and live system health.
- **Packet Capture & PCAP Forensics**: Interface discovery, start/pause/resume/stop controls, safety packet limits, Npcap/root permission fallback handling, offline `.pcap`/`.pcapng` upload, and controlled educational simulation mode.
- **Intrusion Detection Engine**: Sliding-window Port Scan, DoS, DDoS, ICMP Flood, Auth-Log Brute Force, Allowlist/Blocklist/Watchlist matching, and custom declarative signature rule builder.
- **Machine Learning Anomaly Engine**: Feature extraction & `StandardScaler` preprocessing, Random Forest, Decision Tree, and Isolation Forest training/evaluation, and real-time prediction API.
- **Alert Investigation & Correlation**: Deduplicated alerts with cooldown tracking, status transitions (`Open`, `Acknowledged`, `Under Investigation`, `Resolved`, `False Positive`), analyst notes, related events by source IP, and optional GeoIP lookup.
- **Supervised Prevention & Firewall Module**: Detection-only by default; requires explicit Admin approval to stage blocklist entries and provides exact OS firewall + rollback commands without unsolicited host mutations.
- **Log Management & Reporting**: Paginated, searchable audit/alert/packet log exports (CSV/JSON) and date-filtered executive PDF/CSV reports.

## 5. Technology Stack
- **Frontend**: React.js 18, Vite, JavaScript (ES6+), Bootstrap 5, Chart.js (`react-chartjs-2`), Socket.IO Client, Axios, React Router, Lucide Icons.
- **Backend**: Python 3.12, Flask 3.1, Flask-SocketIO (`threading` + `simple-websocket`), Flask-JWT-Extended, Flask-CORS, Scapy, Pandas, NumPy, ReportLab, Psutil.
- **Machine Learning**: Scikit-learn (RandomForestClassifier, DecisionTreeClassifier, IsolationForest, StandardScaler), Joblib.
- **Database**: SQLite with SQLAlchemy ORM (11 relational tables).
- **Testing**: Pytest, React Testing Library, Vitest, controlled Scapy PCAP fixtures.

## 6. System Architecture
See [ARCHITECTURE_AND_ER.md](file:///C:/Users/Krishna%20Sahu/OneDrive/Desktop/INTRUSION%20Detection%20system/documentation/ARCHITECTURE_AND_ER.md) for the full Mermaid architecture diagram, database ER diagram, and detection workflow diagram.

## 7. Folder Structure
```text
INTRUSION Detection system/
├── backend/
│   ├── app/
│   │   ├── alerts/
│   │   ├── detection/       # IntrusionDetectionEngine (heuristics, signatures, correlation)
│   │   ├── ml/              # MLModelManager (RF, DT, Isolation Forest)
│   │   ├── models/          # 11 SQLAlchemy ORM models
│   │   ├── packet_capture/  # Scapy parser, simulator, PacketCaptureManager
│   │   ├── reports/         # ReportLab PDF & CSV report builder
│   │   ├── routes/          # REST API blueprints
│   │   └── utils/           # RBAC, input validators, audit logging, seeding
│   ├── config/              # Environment & testing configuration
│   ├── models_store/        # Persisted .joblib models and metrics.json
│   ├── tests/               # Pytest automated test suite
│   ├── requirements.txt
│   └── run.py
├── frontend/
│   ├── src/
│   │   ├── __tests__/       # Vitest + React Testing Library tests
│   │   ├── charts/          # Chart.js components
│   │   ├── components/
│   │   ├── context/         # AuthContext & theme state
│   │   ├── hooks/           # useSocket real-time hook
│   │   ├── layouts/         # SocLayout sidebar & topbar
│   │   ├── pages/           # Dashboard, Monitoring, Alerts, Rules, ML, Prevention, Logs, Reports, Users, Settings
│   │   ├── services/        # Axios API client
│   │   └── styles/
│   └── package.json
├── datasets/                # Sample PCAP generator, fixtures, and dataset download instructions
├── documentation/           # Architecture, ER, workflow, and API reference
├── logs/
├── uploads/
├── .env.example
└── README.md
```

## 8. Installation Instructions
### Prerequisites
- Python 3.10+ (tested on Python 3.12.6)
- Node.js 18+ and npm (tested on Node v22.11.0 / npm 10.9.0)
- Optional for live capture: Npcap (Windows) or `libpcap` + `CAP_NET_RAW`/root (Linux/macOS)

### Backend Setup
```powershell
python -m venv backend\.venv
backend\.venv\Scripts\pip.exe install -r backend\requirements.txt
```

### Frontend Setup
```powershell
cd frontend
npm install
```

## 9. Environment Configuration
Copy `.env.example` to `.env` in the project root and set strong random values for `SECRET_KEY` and `JWT_SECRET_KEY`:
```powershell
Copy-Item .env.example .env
```

## 10. Database Setup
The SQLite database (`backend/instance/nids.db`) and all 11 tables are automatically initialized and seeded idempotently on backend startup (`create_app()`), creating default built-in rules, system settings, and development accounts:
- **Admin**: `admin` / `Admin@NIDS2026!`
- **Security Analyst**: `analyst` / `Analyst@NIDS2026!`
- **Viewer**: `viewer` / `Viewer@NIDS2026!`

> Change default passwords immediately in any non-development environment.

## 11. Backend Startup
```powershell
cd backend
.\.venv\Scripts\python.exe run.py
```
The backend listens on `http://127.0.0.1:5000`.

## 12. Frontend Startup
```powershell
cd frontend
npm run dev
```
The frontend listens on `http://localhost:5173` and proxies `/api` and `/socket.io` to `http://127.0.0.1:5000`.

## 13. Packet Capture Instructions
1. Log in as `admin` or `analyst`.
2. Navigate to **Packet Capture & PCAP**.
3. **Simulation Mode (Recommended for Safe Demo)**: Select a scenario (e.g., `Mixed SOC Drill`) and click **Start Monitoring**.
4. **Live Capture Mode**: Select an authorized network interface, check the authorization consent box, and click **Start Monitoring**. If Npcap or elevated privileges are missing, the API returns a clear message and recommends PCAP or Simulation mode.

## 14. PCAP Upload Instructions
Generate sample controlled PCAP files with:
```powershell
backend\.venv\Scripts\python.exe datasets\generate_sample_pcaps.py
```
Then upload `datasets/sample_mixed_attacks.pcap` or `datasets/sample_normal_traffic.pcap` in the **Offline PCAP / PCAPNG Analysis** panel.

## 15. ML Dataset Preparation
See [datasets/README.md](file:///C:/Users/Krishna%20Sahu/OneDrive/Desktop/INTRUSION%20Detection%20system/datasets/README.md) for official links to **CIC-IDS2017**, **UNSW-NB15**, and **NSL-KDD**. Place downloaded CSVs in `datasets/` or upload them directly on the **ML Anomaly Engine** page.

## 16. Model Training Instructions
- Models train automatically on first startup using the controlled synthetic benchmark if no saved `.joblib` files exist.
- Retrain anytime via the **ML Anomaly Engine** page or `POST /api/ml/train`.

## 17. API Documentation
See [API_DOCS.md](file:///C:/Users/Krishna%20Sahu/OneDrive/Desktop/INTRUSION%20Detection%20system/documentation/API_DOCS.md).

## 18. Testing Instructions
### Backend Tests (Pytest)
```powershell
backend\.venv\Scripts\pytest.exe -v backend\tests
```
### Frontend Tests (Vitest + React Testing Library)
```powershell
cd frontend
npm test
```

## 19. Screenshots Section
Capture screenshots after starting both servers and place them in `documentation/screenshots/`:
- `01-soc-dashboard.png` — Live Overview Cards, Traffic & Threat Charts, System Status
- `02-packet-capture-pcap.png` — Live/Simulation Control Panel & Packet Metadata Table
- `03-alert-investigation.png` — Alert Details, Evidence JSON, Notes & Related Events
- `04-ml-anomaly-engine.png` — Random Forest, Decision Tree & Isolation Forest Confusion Matrices

## 20. Limitations
- Live packet capture requires OS-level raw socket permissions (Administrator + Npcap on Windows, root/`CAP_NET_RAW` on Linux).
- Default ML training uses a synthetic educational benchmark until external datasets (CIC-IDS2017, UNSW-NB15, NSL-KDD) are downloaded.
- Prevention mode does not execute OS firewall commands automatically; administrators must explicitly run proposed commands when host-level blocking is desired.

## 21. Future Enhancements
- Distributed remote sensor agents forwarding metadata over mTLS.
- STIX/TAXII threat intelligence feed ingestion.
- Scheduled automated email/webhook executive PDF reports.
- Deep flow-duration sequence modeling (LSTM/Autoencoder) on full CIC-IDS2017 sessions.

