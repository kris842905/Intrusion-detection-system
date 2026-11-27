import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Globe, MessageSquarePlus } from 'lucide-react';
import { alertsAPI, preventionAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';

export default function AlertDetailPage() {
  const { id } = useParams();
  const { canOperate } = useAuth();
  const [detail, setDetail] = useState(null);
  const [status, setStatus] = useState('Open');
  const [noteText, setNoteText] = useState('');
  const [geoResult, setGeoResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState('');

  const loadDetail = useCallback(async () => {
    setLoading(true);
    try {
      const res = await alertsAPI.getDetail(id);
      setDetail(res.data);
      setStatus(res.data.alert.status);
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const handleStatusSave = async (e) => {
    e.preventDefault();
    await alertsAPI.updateStatus(id, status, noteText || undefined);
    setNoteText('');
    setFeedback('Alert status updated.');
    loadDetail();
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!noteText.trim()) return;
    await alertsAPI.addNote(id, noteText.trim());
    setNoteText('');
    setFeedback('Investigation note recorded.');
    loadDetail();
  };

  const handleGeoLookup = async (ip) => {
    try {
      const res = await preventionAPI.geoip(ip);
      setGeoResult(res.data);
    } catch (err) {
      setGeoResult({ error: err?.response?.data?.error || 'GeoIP lookup failed' });
    }
  };

  if (loading && !detail) {
    return <div className="text-center py-5"><div className="spinner-border text-info" /></div>;
  }
  if (!detail?.alert) {
    return <div className="alert alert-danger">Security alert not found.</div>;
  }

  const a = detail.alert;

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex align-items-center justify-content-between">
        <div className="d-flex align-items-center gap-3">
          <Link to="/alerts" className="btn btn-sm btn-outline-secondary">
            <ArrowLeft size={14} /> Back
          </Link>
          <div>
            <h4 className="fw-bold mb-0">{a.title}</h4>
            <div className="small text-secondary font-mono">{a.alert_uid} • Correlated Hits: {a.occurrence_count}</div>
          </div>
        </div>
        <div className="d-flex gap-2 align-items-center">
          <SeverityBadge severity={a.severity} />
          <StatusBadge status={a.status} />
        </div>
      </div>

      {feedback && <div className="alert alert-success py-2 mb-0 small">{feedback}</div>}

      <div className="row g-3">
        <div className="col-lg-7">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Incident Technical Metadata</h6>
            <div className="row g-2 small">
              <div className="col-sm-6"><span className="text-secondary">Attack Category:</span> <strong>{a.attack_category}</strong></div>
              <div className="col-sm-6"><span className="text-secondary">Detection Method:</span> <strong>{a.detection_method}</strong></div>
              <div className="col-sm-6"><span className="text-secondary">Source IP:</span> <span className="font-mono">{a.src_ip}</span></div>
              <div className="col-sm-6"><span className="text-secondary">Destination IP:</span> <span className="font-mono">{a.dst_ip}</span></div>
              <div className="col-sm-6"><span className="text-secondary">Source Port:</span> <span className="font-mono">{a.src_port ?? 'N/A'}</span></div>
              <div className="col-sm-6"><span className="text-secondary">Destination Port:</span> <span className="font-mono">{a.dst_port ?? 'N/A'}</span></div>
              <div className="col-sm-6"><span className="text-secondary">Protocol:</span> <span className="badge text-bg-secondary">{a.protocol}</span></div>
              <div className="col-sm-6"><span className="text-secondary">Confidence Score:</span> <strong>{Math.round(a.confidence_score * 100)}%</strong></div>
              <div className="col-sm-6"><span className="text-secondary">Rule Triggered:</span> <span className="font-mono">{a.rule_code} ({a.rule_name})</span></div>
              <div className="col-sm-6"><span className="text-secondary">Detected At:</span> {a.first_seen ? new Date(a.first_seen).toLocaleString() : '-'}</div>
            </div>

            <div className="mt-3">
              <div className="small text-secondary fw-semibold mb-1">Recommended Response</div>
              <div className="p-2 rounded border border-info border-opacity-25 bg-info bg-opacity-10 small">
                {a.recommended_response}
              </div>
            </div>

            <div className="mt-3">
              <div className="small text-secondary fw-semibold mb-1">Evidence Payload</div>
              <pre className="p-2 rounded font-mono small mb-0" style={{ background: '#070d1a', color: '#93c5fd', overflowX: 'auto' }}>
                {JSON.stringify(a.evidence, null, 2)}
              </pre>
            </div>

            <div className="mt-3 d-flex align-items-center gap-2">
              <button className="btn btn-sm btn-outline-info d-flex align-items-center gap-1" onClick={() => handleGeoLookup(a.src_ip)}>
                <Globe size={14} /> Check Source IP GeoIP
              </button>
              {geoResult && (
                <span className="small text-secondary">
                  {geoResult.error || geoResult.message || `${geoResult.country || 'Unknown'} (${geoResult.org || 'N/A'})`}
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Investigation Workflow */}
        <div className="col-lg-5">
          <div className="soc-card h-100 d-flex flex-column gap-3">
            <h6 className="fw-bold mb-0">Analyst Investigation &amp; Notes</h6>
            {canOperate && (
              <form onSubmit={handleStatusSave} className="d-flex flex-column gap-2">
                <label className="small text-secondary fw-semibold">Investigation Status</label>
                <div className="d-flex gap-2">
                  <select className="form-select form-select-sm" value={status} onChange={(e) => setStatus(e.target.value)}>
                    <option value="Open">Open</option>
                    <option value="Acknowledged">Acknowledged</option>
                    <option value="Under Investigation">Under Investigation</option>
                    <option value="Resolved">Resolved</option>
                    <option value="False Positive">False Positive</option>
                  </select>
                  <button type="submit" className="btn btn-sm btn-primary text-nowrap">Update Status</button>
                </div>

                <label className="small text-secondary fw-semibold mt-2">Add Investigation Note</label>
                <textarea
                  className="form-control form-control-sm"
                  rows={3}
                  placeholder="Document triage findings, ticket ID, or containment verification..."
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                />
                <button type="button" onClick={handleAddNote} className="btn btn-sm btn-outline-info align-self-start d-flex align-items-center gap-1">
                  <MessageSquarePlus size={14} /> Add Note
                </button>
              </form>
            )}

            <div className="border-top border-secondary border-opacity-25 pt-2 flex-grow-1">
              <div className="small fw-semibold mb-2">Timeline &amp; Notes</div>
              {a.investigation_notes?.length ? (
                <div className="d-flex flex-column gap-2">
                  {a.investigation_notes.map((n) => (
                    <div key={n.id} className="p-2 rounded border border-secondary border-opacity-25 small">
                      <div className="d-flex justify-content-between text-secondary" style={{ fontSize: '0.75rem' }}>
                        <span><strong>{n.author_username}</strong> {n.status_change ? `(${n.status_change})` : ''}</span>
                        <span>{n.created_at ? new Date(n.created_at).toLocaleString() : ''}</span>
                      </div>
                      <div className="mt-1">{n.note_text}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="small text-secondary">No investigation notes recorded yet.</div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Related Events from Same Source IP */}
      <div className="soc-card">
        <h6 className="fw-bold mb-3">Related Events from Source IP <span className="font-mono text-info">{a.src_ip}</span></h6>
        <div className="row g-3">
          <div className="col-md-6">
            <div className="small fw-semibold text-secondary mb-2">Related Alerts ({detail.related_alerts?.length || 0})</div>
            {detail.related_alerts?.length ? (
              <table className="soc-table">
                <thead><tr><th>UID</th><th>Category</th><th>Severity</th><th>Dest</th></tr></thead>
                <tbody>
                  {detail.related_alerts.map((r) => (
                    <tr key={r.id}>
                      <td><Link to={`/alerts/${r.id}`} className="font-mono">{r.alert_uid}</Link></td>
                      <td>{r.attack_category}</td>
                      <td><SeverityBadge severity={r.severity} /></td>
                      <td className="font-mono">{r.dst_ip}:{r.dst_port ?? '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <div className="small text-secondary">No other alerts from this source IP.</div>}
          </div>
          <div className="col-md-6">
            <div className="small fw-semibold text-secondary mb-2">Recent Packets ({detail.related_packets?.length || 0})</div>
            {detail.related_packets?.length ? (
              <table className="soc-table">
                <thead><tr><th>Time</th><th>Proto</th><th>Dst Port</th><th>Size</th></tr></thead>
                <tbody>
                  {detail.related_packets.slice(0, 10).map((p) => (
                    <tr key={p.id}>
                      <td className="small font-mono">{p.timestamp ? new Date(p.timestamp).toLocaleTimeString() : '-'}</td>
                      <td>{p.protocol}</td>
                      <td className="font-mono">{p.dst_port ?? '-'}</td>
                      <td className="font-mono">{p.packet_size} B</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <div className="small text-secondary">No packet metadata stored for this source IP.</div>}
          </div>
        </div>
      </div>
    </div>
  );
}

