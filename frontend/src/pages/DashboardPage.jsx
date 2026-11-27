import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Database,
  Network,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { dashboardAPI, alertsAPI } from '../services/api';
import { useSocket } from '../hooks/useSocket';
import {
  BandwidthTrendChart,
  CategoryBarChart,
  ProtocolDoughnutChart,
  SeverityDoughnutChart,
  ThreatTimelineChart,
  TrafficTimelineChart,
} from '../charts/SocCharts';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDashboard = useCallback(async () => {
    try {
      const [ovRes, alRes] = await Promise.all([
        dashboardAPI.getOverview(),
        alertsAPI.list({ page: 1, per_page: 8 }),
      ]);
      setData(ovRes.data);
      setRecentAlerts(alRes.data.alerts || []);
      setError('');
    } catch (err) {
      setError(err?.response?.data?.error || 'Failed to load SOC dashboard metrics.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
    const timer = setInterval(loadDashboard, 10000);
    return () => clearInterval(timer);
  }, [loadDashboard]);

  useSocket({
    enabled: true,
    onNewAlert: () => loadDashboard(),
    onMonitoringUpdate: () => loadDashboard(),
    onAlertUpdated: () => loadDashboard(),
  });

  if (loading && !data) {
    return (
      <div className="text-center py-5">
        <div className="spinner-border text-info" role="status" />
        <div className="mt-2 text-secondary">Loading live SOC telemetry...</div>
      </div>
    );
  }

  if (error && !data) {
    return <div className="alert alert-danger">{error}</div>;
  }

  const cards = data?.cards || {};
  const sys = data?.system_status || {};

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
          <h4 className="fw-bold mb-1">Security Operations Center (SOC) Dashboard</h4>
          <div className="text-secondary small">
            Real-time network traffic telemetry, threat analytics, and detection engine health
          </div>
        </div>
        <div className="d-flex gap-2">
          <Link to="/monitoring" className="btn btn-sm btn-primary">
            Manage Packet Capture
          </Link>
          <button className="btn btn-sm btn-outline-secondary d-flex align-items-center gap-1" onClick={loadDashboard}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      {/* Overview Cards */}
      <div className="row g-3">
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Packets Analyzed</div>
            <div className="soc-stat-value text-info font-mono">{cards.total_packets ?? 0}</div>
          </div>
        </div>
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Network Connections</div>
            <div className="soc-stat-value font-mono">{cards.total_connections ?? 0}</div>
          </div>
        </div>
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Total Threats Detected</div>
            <div className="soc-stat-value text-warning font-mono">{cards.total_threats ?? 0}</div>
          </div>
        </div>
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Monitoring Status</div>
            <div className="mt-2 d-flex align-items-center gap-2">
              <span className={`status-dot ${cards.active_monitoring ? (cards.monitoring_paused ? 'paused' : 'online') : 'idle'}`} />
              <span className="fw-bold">{cards.active_monitoring ? (cards.monitoring_paused ? 'PAUSED' : cards.monitoring_mode) : 'IDLE'}</span>
            </div>
          </div>
        </div>

        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Critical Threats</div>
            <div className="soc-stat-value text-danger font-mono">{cards.critical_threats ?? 0}</div>
          </div>
        </div>
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">High-Risk Threats</div>
            <div className="soc-stat-value font-mono" style={{ color: '#fb923c' }}>{cards.high_threats ?? 0}</div>
          </div>
        </div>
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Medium-Risk Threats</div>
            <div className="soc-stat-value font-mono" style={{ color: '#facc15' }}>{cards.medium_threats ?? 0}</div>
          </div>
        </div>
        <div className="col-6 col-md-3">
          <div className="soc-stat-card">
            <div className="soc-stat-label">Low-Risk Threats</div>
            <div className="soc-stat-value text-info font-mono">{cards.low_threats ?? 0}</div>
          </div>
        </div>
      </div>

      {/* Real-Time Network Traffic */}
      <div className="row g-3">
        <div className="col-lg-8">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3 d-flex align-items-center gap-2">
              <Network size={16} className="text-info" />
              Real-Time Network Traffic (Incoming, Outgoing, TCP/UDP/ICMP)
            </h6>
            <TrafficTimelineChart timeline={data?.traffic_timeline || []} />
          </div>
        </div>
        <div className="col-lg-4">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Protocol Distribution</h6>
            <ProtocolDoughnutChart distribution={data?.protocol_distribution || {}} />
          </div>
        </div>
      </div>

      <div className="row g-3">
        <div className="col-lg-6">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Bandwidth &amp; Packets / Interval Trends</h6>
            <BandwidthTrendChart timeline={data?.traffic_timeline || []} />
          </div>
        </div>
        <div className="col-lg-6">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3 d-flex align-items-center gap-2">
              <AlertTriangle size={16} className="text-danger" />
              Threat Detection Over Time
            </h6>
            <ThreatTimelineChart timeline={data?.threat_timeline || []} />
          </div>
        </div>
      </div>

      {/* Threat Analytics */}
      <div className="row g-3">
        <div className="col-lg-5">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Attack Category Distribution</h6>
            <CategoryBarChart distribution={data?.attack_category_distribution || {}} />
          </div>
        </div>
        <div className="col-lg-3">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Threat Severity Distribution</h6>
            <SeverityDoughnutChart distribution={data?.severity_distribution || {}} />
          </div>
        </div>
        <div className="col-lg-4">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3 d-flex align-items-center gap-2">
              <ShieldCheck size={16} className="text-success" />
              System Status
            </h6>
            <ul className="list-unstyled small d-flex flex-column gap-2 mb-0">
              <li className="d-flex justify-content-between">
                <span className="text-secondary">Backend Connectivity</span>
                <span className="badge text-bg-success">{sys.backend}</span>
              </li>
              <li className="d-flex justify-content-between">
                <span className="text-secondary">Database Status</span>
                <span className={`badge text-bg-${sys.database === 'CONNECTED' ? 'success' : 'danger'}`}>{sys.database}</span>
              </li>
              <li className="d-flex justify-content-between">
                <span className="text-secondary">Packet Capture</span>
                <span className="badge text-bg-info">{sys.packet_capture}</span>
              </li>
              <li className="d-flex justify-content-between">
                <span className="text-secondary">Detection Engine</span>
                <span className="badge text-bg-primary">{sys.detection_engine}</span>
              </li>
              <li className="d-flex justify-content-between">
                <span className="text-secondary">ML Model Status</span>
                <span className={`badge text-bg-${sys.ml_model === 'READY' ? 'success' : 'warning'}`}>{sys.ml_model}</span>
              </li>
              <li className="d-flex justify-content-between">
                <span className="text-secondary">Last Monitoring Update</span>
                <span className="font-mono text-end" style={{ fontSize: '0.75rem' }}>
                  {sys.last_update ? new Date(sys.last_update).toLocaleString() : 'No traffic yet'}
                </span>
              </li>
            </ul>
          </div>
        </div>
      </div>

      {/* Top Suspicious IPs, Targeted Ports, Top Talkers */}
      <div className="row g-3">
        <div className="col-md-4">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Top Suspicious Source IPs</h6>
            {data?.top_suspicious_ips?.length ? (
              <table className="soc-table">
                <thead>
                  <tr><th>Source IP</th><th>Alerts</th></tr>
                </thead>
                <tbody>
                  {data.top_suspicious_ips.map((item) => (
                    <tr key={item.ip}>
                      <td className="font-mono">{item.ip}</td>
                      <td><span className="badge text-bg-danger">{item.count}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="text-secondary small">No suspicious source IPs detected yet.</div>
            )}
          </div>
        </div>

        <div className="col-md-4">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Most Targeted Destination Ports</h6>
            {data?.top_targeted_ports?.length ? (
              <table className="soc-table">
                <thead>
                  <tr><th>Port</th><th>Threat Hits</th></tr>
                </thead>
                <tbody>
                  {data.top_targeted_ports.map((item) => (
                    <tr key={item.port}>
                      <td className="font-mono">{item.port}</td>
                      <td><span className="badge text-bg-warning">{item.count}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="text-secondary small">No targeted destination ports recorded yet.</div>
            )}
          </div>
        </div>

        <div className="col-md-4">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Top Talkers (Traffic Volume)</h6>
            {data?.top_talkers?.length ? (
              <table className="soc-table">
                <thead>
                  <tr><th>Host IP</th><th>Packets</th><th>Bytes</th></tr>
                </thead>
                <tbody>
                  {data.top_talkers.map((t) => (
                    <tr key={t.ip}>
                      <td className="font-mono">{t.ip}</td>
                      <td>{t.packets}</td>
                      <td className="font-mono">{t.bytes.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="text-secondary small">Start capture, simulation, or PCAP analysis to inspect top talkers.</div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Alerts Table */}
      <div className="soc-card">
        <div className="d-flex justify-content-between align-items-center mb-3">
          <h6 className="fw-bold mb-0 d-flex align-items-center gap-2">
            <AlertOctagon size={16} className="text-danger" />
            Latest Security Alerts
          </h6>
          <Link to="/alerts" className="btn btn-sm btn-outline-info">View All Alerts</Link>
        </div>
        {recentAlerts.length ? (
          <div className="table-responsive">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Alert ID</th>
                  <th>Severity</th>
                  <th>Category</th>
                  <th>Source IP</th>
                  <th>Destination</th>
                  <th>Method</th>
                  <th>Status</th>
                  <th>Last Seen</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {recentAlerts.map((a) => (
                  <tr key={a.id}>
                    <td className="font-mono">{a.alert_uid}</td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>{a.attack_category}</td>
                    <td className="font-mono">{a.src_ip}</td>
                    <td className="font-mono">{a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}</td>
                    <td>{a.detection_method}</td>
                    <td><StatusBadge status={a.status} /></td>
                    <td className="small text-secondary">{a.last_seen ? new Date(a.last_seen).toLocaleString() : '-'}</td>
                    <td>
                      <Link to={`/alerts/${a.id}`} className="btn btn-sm btn-outline-primary">Inspect</Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-secondary small">
            No security alerts recorded yet. Go to <Link to="/monitoring">Packet Capture &amp; PCAP</Link> to run a controlled simulation or upload a PCAP file.
          </div>
        )}
      </div>
    </div>
  );
}

