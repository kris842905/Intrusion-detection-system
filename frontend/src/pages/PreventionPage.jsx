import React, { useCallback, useEffect, useState } from 'react';
import { ShieldBan, ShieldCheck, Trash2 } from 'lucide-react';
import { preventionAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function PreventionPage() {
  const { isAdmin, canOperate } = useAuth();
  const [data, setData] = useState({ ips: [], prevention_mode: 'detection_only', safety_notice: '' });
  const [filter, setFilter] = useState('ALL');
  const [form, setForm] = useState({ ip_address: '', list_type: 'WATCHLIST', threat_level: 'High', reason: '' });
  const [commandModal, setCommandModal] = useState(null);
  const [feedback, setFeedback] = useState('');

  const loadIps = useCallback(async () => {
    const res = await preventionAPI.listIps({ list_type: filter });
    setData(res.data);
  }, [filter]);

  useEffect(() => {
    loadIps();
  }, [loadIps]);

  const handleAdd = async (e) => {
    e.preventDefault();
    setFeedback('');
    try {
      await preventionAPI.addOrUpdateIp(form);
      setForm({ ip_address: '', list_type: 'WATCHLIST', threat_level: 'High', reason: '' });
      setFeedback('IP policy updated.');
      loadIps();
    } catch (err) {
      setFeedback(err?.response?.data?.error || 'Failed to add IP.');
    }
  };

  const handleApproveBlock = async (ipEntry) => {
    const res = await preventionAPI.approveBlock(ipEntry.id);
    setCommandModal(res.data);
    loadIps();
  };

  const handleUnblock = async (ipEntry) => {
    await preventionAPI.unblock(ipEntry.id);
    loadIps();
  };

  const handleDelete = async (ipEntry) => {
    await preventionAPI.remove(ipEntry.id);
    loadIps();
  };

  return (
    <div className="d-flex flex-column gap-4">
      <div>
        <h4 className="fw-bold mb-1">Firewall &amp; Supervised Prevention Module</h4>
        <div className="text-secondary small">
          Blocklist, allowlist, suspicious IP recommendations, and explicit admin containment approvals
        </div>
      </div>

      <div className="alert alert-info py-2 mb-0 small">
        <strong>Mode: {data.prevention_mode}</strong> — {data.safety_notice}
      </div>

      {feedback && <div className="alert alert-warning py-2 mb-0 small">{feedback}</div>}

      {commandModal && (
        <div className="soc-card border-warning">
          <div className="d-flex justify-content-between align-items-center mb-2">
            <h6 className="fw-bold text-warning mb-0">Approved Containment &amp; OS Rollback Instructions</h6>
            <button className="btn btn-sm btn-outline-secondary" onClick={() => setCommandModal(null)}>Dismiss</button>
          </div>
          <p className="small mb-2">{commandModal.message}</p>
          <div className="small text-secondary">Exact Proposed Host Firewall Command (requires elevated OS shell if applied):</div>
          <pre className="p-2 rounded font-mono small bg-dark text-info mb-2">{commandModal.proposed_os_command}</pre>
          <div className="small text-secondary">Rollback Instruction:</div>
          <pre className="p-2 rounded font-mono small bg-dark text-warning mb-0">{commandModal.rollback_instructions}</pre>
        </div>
      )}

      {canOperate && (
        <form onSubmit={handleAdd} className="soc-card">
          <h6 className="fw-bold mb-3">Add IP to Blocklist / Allowlist / Watchlist</h6>
          <div className="row g-2">
            <div className="col-md-3">
              <input className="form-control form-control-sm font-mono" placeholder="e.g. 203.0.113.50" value={form.ip_address} onChange={(e) => setForm({ ...form, ip_address: e.target.value })} required />
            </div>
            <div className="col-md-2">
              <select className="form-select form-select-sm" value={form.list_type} onChange={(e) => setForm({ ...form, list_type: e.target.value })}>
                <option value="WATCHLIST">WATCHLIST</option>
                <option value="BLOCKLIST">BLOCKLIST</option>
                <option value="ALLOWLIST">ALLOWLIST</option>
              </select>
            </div>
            <div className="col-md-2">
              <select className="form-select form-select-sm" value={form.threat_level} onChange={(e) => setForm({ ...form, threat_level: e.target.value })}>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
            <div className="col-md-3">
              <input className="form-control form-control-sm" placeholder="Reason / Reference ticket" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
            </div>
            <div className="col-md-2">
              <button type="submit" className="btn btn-sm btn-primary w-100">Save IP Policy</button>
            </div>
          </div>
        </form>
      )}

      <div className="soc-card">
        <div className="d-flex justify-content-between align-items-center mb-3">
          <h6 className="fw-bold mb-0">Managed IP Lists</h6>
          <select className="form-select form-select-sm" style={{ width: 170 }} value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="ALL">All Lists</option>
            <option value="WATCHLIST">Watchlist / Recommended</option>
            <option value="BLOCKLIST">Blocklist</option>
            <option value="ALLOWLIST">Allowlist</option>
          </select>
        </div>

        <div className="table-responsive">
          <table className="soc-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>List</th>
                <th>Threat</th>
                <th>Hits</th>
                <th>Prevention State</th>
                <th>Reason</th>
                {isAdmin && <th>Admin Actions</th>}
              </tr>
            </thead>
            <tbody>
              {data.ips.map((item) => (
                <tr key={item.id}>
                  <td className="font-mono">{item.ip_address}</td>
                  <td>
                    <span className={`badge text-bg-${item.list_type === 'BLOCKLIST' ? 'danger' : (item.list_type === 'ALLOWLIST' ? 'success' : 'warning')}`}>
                      {item.list_type}
                    </span>
                  </td>
                  <td>{item.threat_level}</td>
                  <td className="font-mono">{item.hit_count}</td>
                  <td className="small font-mono">{item.prevention_status}</td>
                  <td className="small text-secondary">{item.reason}</td>
                  {isAdmin && (
                    <td>
                      <div className="d-flex gap-1">
                        {item.list_type !== 'ALLOWLIST' && item.prevention_status !== 'BLOCKED_SIMULATED' && (
                          <button className="btn btn-sm btn-outline-danger d-flex align-items-center gap-1" onClick={() => handleApproveBlock(item)}>
                            <ShieldBan size={13} /> Approve Block
                          </button>
                        )}
                        {item.prevention_status === 'BLOCKED_SIMULATED' && (
                          <button className="btn btn-sm btn-outline-success d-flex align-items-center gap-1" onClick={() => handleUnblock(item)}>
                            <ShieldCheck size={13} /> Unblock
                          </button>
                        )}
                        <button className="btn btn-sm btn-outline-secondary" onClick={() => handleDelete(item)} title="Remove">
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

