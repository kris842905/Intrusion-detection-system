import React, { useCallback, useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import { logsAPI } from '../services/api';

function downloadBlob(blob, filename) {
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}

export default function LogsPage() {
  const [logs, setLogs] = useState([]);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState('ALL');
  const [ipFilter, setIpFilter] = useState('');
  const [query, setQuery] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [exportType, setExportType] = useState('alerts');

  const loadLogs = useCallback(async () => {
    const res = await logsAPI.audit({
      page,
      per_page: 25,
      severity,
      ip: ipFilter || undefined,
      q: query || undefined,
      date_from: dateFrom ? new Date(dateFrom).toISOString() : undefined,
    });
    setLogs(res.data.logs || []);
    setPages(res.data.pages || 1);
    setTotal(res.data.total || 0);
  }, [page, severity, ipFilter, query, dateFrom]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const handleExport = async (format) => {
    const res = await logsAPI.exportBlob({
      type: exportType,
      format,
      severity,
      ip: ipFilter || undefined,
    });
    downloadBlob(res.data, `nids_${exportType}_logs.${format}`);
  };

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
          <h4 className="fw-bold mb-1">Security &amp; Audit Log Management</h4>
          <div className="text-secondary small">Searchable system, user activity, and security audit trail ({total} records)</div>
        </div>
        <div className="d-flex flex-wrap gap-2 align-items-center">
          <select className="form-select form-select-sm" style={{ width: 150 }} value={exportType} onChange={(e) => setExportType(e.target.value)}>
            <option value="alerts">Alert History</option>
            <option value="audit">Audit Logs</option>
            <option value="packets">Packet Metadata</option>
          </select>
          <button className="btn btn-sm btn-outline-info d-flex align-items-center gap-1" onClick={() => handleExport('csv')}>
            <Download size={14} /> Export CSV
          </button>
          <button className="btn btn-sm btn-outline-primary d-flex align-items-center gap-1" onClick={() => handleExport('json')}>
            <Download size={14} /> Export JSON
          </button>
        </div>
      </div>

      <div className="soc-card">
        <div className="row g-2 mb-3">
          <div className="col-md-4">
            <input className="form-control form-control-sm" placeholder="Search action, user, details..." value={query} onChange={(e) => { setQuery(e.target.value); setPage(1); }} />
          </div>
          <div className="col-md-3">
            <input className="form-control form-control-sm font-mono" placeholder="Filter IP..." value={ipFilter} onChange={(e) => { setIpFilter(e.target.value); setPage(1); }} />
          </div>
          <div className="col-md-2">
            <select className="form-select form-select-sm" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
              <option value="ALL">All Severities</option>
              <option value="INFO">INFO</option>
              <option value="WARNING">WARNING</option>
              <option value="ERROR">ERROR</option>
            </select>
          </div>
          <div className="col-md-3">
            <input type="date" className="form-control form-control-sm" value={dateFrom} onChange={(e) => { setDateFrom(e.target.value); setPage(1); }} />
          </div>
        </div>

        <div className="table-responsive">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Severity</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Resource</th>
                <th>Details</th>
                <th>Client IP</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="small text-secondary font-mono">{l.created_at ? new Date(l.created_at).toLocaleString() : '-'}</td>
                  <td><span className={`badge text-bg-${l.severity === 'WARNING' ? 'warning' : (l.severity === 'ERROR' ? 'danger' : 'secondary')}`}>{l.severity}</span></td>
                  <td className="fw-semibold">{l.username}</td>
                  <td className="font-mono small">{l.action}</td>
                  <td className="small">{l.resource_type}{l.resource_id ? `:${l.resource_id}` : ''}</td>
                  <td className="small">{l.details}</td>
                  <td className="font-mono small">{l.ip_address || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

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

