import React, { useCallback, useEffect, useState } from 'react';
import { FileDown } from 'lucide-react';
import { reportsAPI } from '../services/api';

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

export default function ReportsPage() {
  const [report, setReport] = useState(null);
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [loading, setLoading] = useState(true);

  const loadSummary = useCallback(async () => {
    setLoading(true);
    try {
      const res = await reportsAPI.summary({
        date_from: dateFrom ? new Date(dateFrom).toISOString() : undefined,
        date_to: dateTo ? new Date(`${dateTo}T23:59:59`).toISOString() : undefined,
      });
      setReport(res.data);
    } finally {
      setLoading(false);
    }
  }, [dateFrom, dateTo]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  const exportFile = async (kind) => {
    const params = {
      date_from: dateFrom ? new Date(dateFrom).toISOString() : undefined,
      date_to: dateTo ? new Date(`${dateTo}T23:59:59`).toISOString() : undefined,
    };
    const res = kind === 'pdf' ? await reportsAPI.downloadPdf(params) : await reportsAPI.downloadCsv(params);
    downloadBlob(res.data, `sentinel_nids_report.${kind}`);
  };

  const s = report?.summary || {};

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
          <h4 className="fw-bold mb-1">Security Reports &amp; Executive Exports</h4>
          <div className="text-secondary small">Date-filtered PDF &amp; CSV incident and traffic monitoring summaries</div>
        </div>
        <div className="d-flex flex-wrap gap-2 align-items-center">
          <input type="date" className="form-control form-control-sm" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} />
          <input type="date" className="form-control form-control-sm" value={dateTo} onChange={(e) => setDateTo(e.target.value)} />
          <button className="btn btn-sm btn-danger d-flex align-items-center gap-1" onClick={() => exportFile('pdf')}>
            <FileDown size={14} /> Export PDF
          </button>
          <button className="btn btn-sm btn-info d-flex align-items-center gap-1" onClick={() => exportFile('csv')}>
            <FileDown size={14} /> Export CSV
          </button>
        </div>
      </div>

      {loading && !report ? (
        <div className="text-center py-4"><div className="spinner-border text-info" /></div>
      ) : (
        <>
          <div className="row g-3">
            <div className="col-6 col-md-3"><div className="soc-stat-card"><div className="soc-stat-label">Packets Analyzed</div><div className="soc-stat-value font-mono text-info">{s.total_packets_analyzed ?? 0}</div></div></div>
            <div className="col-6 col-md-3"><div className="soc-stat-card"><div className="soc-stat-label">Threats Detected</div><div className="soc-stat-value font-mono text-warning">{s.total_threats_detected ?? 0}</div></div></div>
            <div className="col-6 col-md-3"><div className="soc-stat-card"><div className="soc-stat-label">Resolved Alerts</div><div className="soc-stat-value font-mono text-success">{s.resolved_alerts ?? 0}</div></div></div>
            <div className="col-6 col-md-3"><div className="soc-stat-card"><div className="soc-stat-label">Unresolved Alerts</div><div className="soc-stat-value font-mono text-danger">{s.unresolved_alerts ?? 0}</div></div></div>
          </div>

          <div className="row g-3">
            <div className="col-md-4">
              <div className="soc-card h-100">
                <h6 className="fw-bold mb-3">Severity Breakdown</h6>
                {Object.entries(report?.severity_breakdown || {}).map(([k, v]) => (
                  <div key={k} className="d-flex justify-content-between py-1 border-bottom border-secondary border-opacity-25 small">
                    <span>{k}</span><strong className="font-mono">{v}</strong>
                  </div>
                ))}
              </div>
            </div>
            <div className="col-md-4">
              <div className="soc-card h-100">
                <h6 className="fw-bold mb-3">Category Breakdown</h6>
                {Object.entries(report?.category_breakdown || {}).map(([k, v]) => (
                  <div key={k} className="d-flex justify-content-between py-1 border-bottom border-secondary border-opacity-25 small">
                    <span>{k}</span><strong className="font-mono">{v}</strong>
                  </div>
                ))}
              </div>
            </div>
            <div className="col-md-4">
              <div className="soc-card h-100">
                <h6 className="fw-bold mb-3">Engine &amp; Top Suspicious IPs</h6>
                <div className="small mb-2">
                  Active Rules: <strong>{report?.engine_performance?.active_rules}</strong> | ML F1:{' '}
                  <strong className="font-mono">{report?.engine_performance?.ml_f1_score ?? 'N/A'}</strong>
                </div>
                {(report?.top_suspicious_ips || []).map((item) => (
                  <div key={item.ip} className="d-flex justify-content-between py-1 border-bottom border-secondary border-opacity-25 small">
                    <span className="font-mono">{item.ip}</span>
                    <span className="badge text-bg-danger">{item.alerts}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

