# SentinelNIDS Architecture, Database ER & Detection Workflow

## System Architecture Diagram

```mermaid
flowchart LR
    UI["React 18 + Vite SOC UI\n(Bootstrap 5, Chart.js, Socket.IO)"] -->|REST + JWT| API["Flask REST API\n(Auth, Alerts, Rules, ML, Reports)"]
    UI <-->|WebSocket| WS["Flask-SocketIO\nReal-Time Event Stream"]
    API --> CAP["PacketCaptureManager\n(Live Scapy / PCAP / Simulation)"]
    CAP --> PARSE["Metadata Parser\n(No Payload Passwords)"]
    PARSE --> ENG["IntrusionDetectionEngine\n(Sliding Windows + Signatures + Cooldown)"]
    PARSE --> ML["MLModelManager\n(RF, DT, Isolation Forest)"]
    ENG --> DB["SQLite + SQLAlchemy\n(11 Relational Tables)"]
    ML --> DB
    CAP --> WS
    ENG --> WS
    DB --> REP["ReportLab PDF & CSV\nReport Generator"]
```

## Database Entity-Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ MONITORING_SESSIONS : starts
    USERS ||--o{ INVESTIGATION_NOTES : writes
    USERS ||--o{ AUDIT_LOGS : generates
    MONITORING_SESSIONS ||--o{ NETWORK_PACKETS : records
    MONITORING_SESSIONS ||--o{ NETWORK_SESSIONS : aggregates
    MONITORING_SESSIONS ||--o{ SECURITY_ALERTS : produces
    DETECTION_RULES ||--o{ SECURITY_ALERTS : triggers
    SECURITY_ALERTS ||--o{ INVESTIGATION_NOTES : has
    NETWORK_PACKETS ||--o{ MODEL_PREDICTIONS : scored_by
```

## Intrusion Detection & Correlation Workflow

```mermaid
flowchart TD
    IN["Packet Metadata / PCAP / Auth Log Event"] --> AL{"Source/Dest in\nALLOWLIST?"}
    AL -->|Yes| SKIP["Skip Heuristic Alerting"]
    AL -->|No| BLK{"In BLOCKLIST?"}
    BLK -->|Yes| CORR["Correlate & Upsert Alert\n(Cooldown Window)"]
    BLK -->|No| HEUR["Evaluate Sliding Windows\n(Port Scan, DoS, DDoS, ICMP, Auth Brute Force)"]
    HEUR --> SIG["Evaluate Declarative Signature Rules"]
    SIG --> ML["Run ML Classifier + Isolation Forest\n(Stored Separately as Advisory Prediction)"]
    HEUR -->|Match| CORR
    SIG -->|Match| CORR
    CORR --> DB["Persist to SQLite + Recommend Watchlist IP"]
    DB --> EMIT["Broadcast Socket.IO 'new_alert'"]
```

