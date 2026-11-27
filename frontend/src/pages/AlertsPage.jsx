import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Search, ShieldAlert } from 'lucide-react';
import { alertsAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useSocket } from '../hooks/useSocket';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';

export default function AlertsPage() {
  const { canOperate } = useAuth();
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState('ALL');
  const [status, setStatus] = useState('ALL');
  const [ipSearch, setIpSearch] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState('');

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const res = await alertsAPI.list({
        page,
        per_page: 20,
        severity,
        status,
        ip: ipSearch || undefined,
        date_from: dateFrom ? new Date(dateFrom).toISOString() : undefined,
      });
      setAlerts(res.data.alerts || []);
      setTotal(res.data.total || 0);
      setPages(res.data.pages || 1);
    } finally {
      setLoading(false);
    }
  }, [page, severity, status, ipSearch, dateFrom]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  useSocket({
    enabled: true,
    onNewAlert: () => loadAlerts(),
    onAlertUpdated: () => loadAlerts(),
  });

  const quickStatus = async (alertId, newStatus) => {
    await alertsAPI.updateStatus(alertId, newStatus, `Quick transition to ${newStatus}`);
    loadAlerts();
  };

  const simulateAuthBruteForceTest = async () => {
    setMsg('');
    for (let i = 0; i < 5; i += 1) {
      await alertsAPI.ingestAuthEvent({
        src_ip: '203.0.113.88',
        dst_ip: '192.168.1.10',
        dst_port: 22,
        service: 'SSH',
        username: 'admin',
        success: false,
        source: 'AUTHORIZED_AUTH_LOG_TEST',
      });
    }
    setMsg('Sent 5 authorized SSH failed-login log events from 203.0.113.88 to verify Brute Force correlation.');
    loadAlerts();
  };

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
          <h4 className="fw-bold mb-1">Security Alerts &amp; Incident Triage</h4>
          <div className="text-secondary small">Correlated real-time alerts ({total} total)</div>
        </div>
        {canOperate && (
          <button className="btn btn-sm btn-outline-warning" onClick={simulateAuthBruteForceTest}>
            Test Auth-Log Brute Force Correlation
          </button>
        )}
      </div>

      {msg && <div className="alert alert-info py-2 mb-0 small">{msg}</div>}

      <div className="soc-card">
        <div className="row g-2 mb-3">
          <div className="col-md-4">
            <div className="input-group input-group-sm">
              <span className="input-group-text bg-transparent border-secondary border-opacity-50 text-secondary">
                <Search size={14} />
              </span>
              <input
                type="text"
                className="form-control"
                placeholder="Search by IP address..."
                value={ipSearch}
                onChange={(e) => { setIpSearch(e.target.value); setPage(1); }}
              />
            </div>
          </div>
          <div className="col-md-2">
            <select className="form-select form-select-sm" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
              <option value="ALL">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
          </div>
          <div className="col-md-3">
            <select className="form-select form-select-sm" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
              <option value="ALL">All Statuses</option>
              <option value="Open">Open</option>
              <option value="Acknowledged">Acknowledged</option>
              <option value="Under Investigation">Under Investigation</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>
          </div>
          <div className="col-md-3">
            <input
              type="date"
              className="form-control form-control-sm"
              value={dateFrom}
              onChange={(e) => { setDateFrom(e.target.value); setPage(1); }}
            />
          </div>
        </div>

        {loading ? (
          <div className="text-center py-4"><div className="spinner-border spinner-border-sm text-info" /></div>
        ) : alerts.length ? (
          <div className="table-responsive">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>UID</th>
                  <th>Severity</th>
                  <th>Title &amp; Reason</th>
                  <th>Source -&gt; Dest</th>
                  <th>Hits</th>
                  <th>Status</th>
                  <th>Last Seen</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td className="font-mono">{a.alert_uid}</td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>
                      <div className="fw-semibold">{a.title}</div>
                      <div className="small text-secondary">{a.attack_category} • {a.detection_method} ({Math.round(a.confidence_score * 100)}%)</div>
                    </td>
                    <td className="font-mono small">
                      {a.src_ip} -&gt; {a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}
                    </td>
                    <td><span className="badge text-bg-dark font-mono">{a.occurrence_count}</span></td>
                    <td><StatusBadge status={a.status} /></td>
                    <td className="small text-secondary">{a.last_seen ? new Date(a.last_seen).toLocaleString() : '-'}</td>
                    <td>
                      <div className="d-flex gap-1">
                        <Link to={`/alerts/${a.id}`} className="btn btn-sm btn-outline-info">Details</Link>
                        {canOperate && a.status === 'Open' && (
                          <button className="btn btn-sm btn-outline-warning" onClick={() => quickStatus(a.id, 'Acknowledged')}>Ack</button>
                        )}
                        {canOperate && a.status !== 'Resolved' && (
                          <button className="btn btn-sm btn-outline-success" onClick={() => quickStatus(a.id, 'Resolved')}>Resolve</button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-center py-4 text-secondary">
            <ShieldAlert size={28} className="mb-2 opacity-50" />
            <div>No alerts match the selected filters.</div>
          </div>
        )}

        <div className="d-flex justify-content-between align-items-center mt-3 small">
          <span className="text-secondary">Page {page} of {Math.max(1, pages)}</span>
          <div className="d-flex gap-2">
            <button className="btn btn-sm btn-outline-secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Prev</button>
            <button className="btn btn-sm btn-outline-secondary" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>Next</button>
          </div>
        </div>
      </div>
    </div>
  );
}

