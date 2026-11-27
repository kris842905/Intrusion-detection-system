import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { rulesAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from '../components/SeverityBadge';

export default function RulesPage() {
  const { isAdmin } = useAuth();
  const [rules, setRules] = useState([]);
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({
    rule_code: '',
    name: '',
    category: 'Signature Match',
    severity: 'High',
    description: '',
    protocol: 'TCP',
    dst_ports: '23, 2323',
    min_packet_size: '',
    recommended_response: 'Inspect source host and verify policy compliance.',
  });
  const [feedback, setFeedback] = useState('');

  const loadRules = useCallback(async () => {
    const res = await rulesAPI.list({ category: categoryFilter });
    setRules(res.data.rules || []);
  }, [categoryFilter]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const toggleRule = async (rule) => {
    await rulesAPI.update(rule.id, { enabled: !rule.enabled });
    loadRules();
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    setFeedback('');
    const conditions = {};
    if (form.protocol && form.protocol !== 'ANY') conditions.protocol = form.protocol;
    if (form.dst_ports.trim()) {
      conditions.dst_ports = form.dst_ports
        .split(',')
        .map((p) => Number(p.trim()))
        .filter((n) => !Number.isNaN(n) && n > 0);
    }
    if (form.min_packet_size) conditions.min_packet_size = Number(form.min_packet_size);

    try {
      await rulesAPI.create({
        rule_code: form.rule_code,
        name: form.name,
        category: form.category,
        severity: form.severity,
        description: form.description,
        recommended_response: form.recommended_response,
        conditions,
      });
      setShowForm(false);
      setForm({ ...form, rule_code: '', name: '', description: '' });
      setFeedback('Custom detection rule created.');
      loadRules();
    } catch (err) {
      setFeedback(err?.response?.data?.error || 'Failed to create rule.');
    }
  };

  const handleDelete = async (rule) => {
    await rulesAPI.remove(rule.id);
    loadRules();
  };

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
          <h4 className="fw-bold mb-1">Signature &amp; Heuristic Detection Rules</h4>
          <div className="text-secondary small">Configure, enable/disable, and author intrusion detection signatures</div>
        </div>
        <div className="d-flex gap-2">
          <select className="form-select form-select-sm" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
            <option value="ALL">All Categories</option>
            <option value="Port Scan">Port Scan</option>
            <option value="Brute Force">Brute Force</option>
            <option value="DoS">DoS</option>
            <option value="DDoS">DDoS</option>
            <option value="Signature Match">Signature Match</option>
            <option value="Suspicious IP">Suspicious IP</option>
            <option value="Anomaly">Anomaly</option>
          </select>
          {isAdmin && (
            <button className="btn btn-sm btn-primary d-flex align-items-center gap-1" onClick={() => setShowForm((s) => !s)}>
              <Plus size={14} /> Add Rule
            </button>
          )}
        </div>
      </div>

      {feedback && <div className="alert alert-info py-2 mb-0 small">{feedback}</div>}

      {showForm && isAdmin && (
        <form onSubmit={handleCreate} className="soc-card">
          <h6 className="fw-bold mb-3">Create Custom Signature Rule</h6>
          <div className="row g-3">
            <div className="col-md-3">
              <label className="form-label small">Rule Code</label>
              <input className="form-control form-control-sm font-mono" placeholder="SIG-CUSTOM-01" value={form.rule_code} onChange={(e) => setForm({ ...form, rule_code: e.target.value.toUpperCase() })} required />
            </div>
            <div className="col-md-5">
              <label className="form-label small">Rule Name</label>
              <input className="form-control form-control-sm" placeholder="Unauthorized RDP Probe" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            </div>
            <div className="col-md-2">
              <label className="form-label small">Category</label>
              <input className="form-control form-control-sm" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} required />
            </div>
            <div className="col-md-2">
              <label className="form-label small">Severity</label>
              <select className="form-select form-select-sm" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
            <div className="col-md-6">
              <label className="form-label small">Description</label>
              <input className="form-control form-control-sm" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} required />
            </div>
            <div className="col-md-2">
              <label className="form-label small">Protocol</label>
              <select className="form-select form-select-sm" value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value })}>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
                <option value="ANY">ANY</option>
              </select>
            </div>
            <div className="col-md-2">
              <label className="form-label small">Dst Ports (CSV)</label>
              <input className="form-control form-control-sm font-mono" value={form.dst_ports} onChange={(e) => setForm({ ...form, dst_ports: e.target.value })} />
            </div>
            <div className="col-md-2">
              <label className="form-label small">Min Packet Size</label>
              <input type="number" className="form-control form-control-sm" value={form.min_packet_size} onChange={(e) => setForm({ ...form, min_packet_size: e.target.value })} />
            </div>
          </div>
          <div className="mt-3 d-flex gap-2">
            <button type="submit" className="btn btn-sm btn-success">Save Detection Rule</button>
            <button type="button" className="btn btn-sm btn-outline-secondary" onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </form>
      )}

      <div className="soc-card">
        <div className="table-responsive">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Code</th>
                <th>Rule Name</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Conditions</th>
                <th>Enabled</th>
                {isAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="font-mono small">{r.rule_code}</td>
                  <td>
                    <div className="fw-semibold">{r.name}</div>
                    <div className="small text-secondary">{r.description}</div>
                  </td>
                  <td>{r.category}</td>
                  <td><SeverityBadge severity={r.severity} /></td>
                  <td className="font-mono small">{JSON.stringify(r.conditions)}</td>
                  <td>
                    <div className="form-check form-switch">
                      <input
                        className="form-check-input"
                        type="checkbox"
                        checked={r.enabled}
                        disabled={!isAdmin}
                        onChange={() => toggleRule(r)}
                      />
                    </div>
                  </td>
                  {isAdmin && (
                    <td>
                      {!r.is_builtin && (
                        <button className="btn btn-sm btn-outline-danger" onClick={() => handleDelete(r)} title="Delete Custom Rule">
                          <Trash2 size={14} />
                        </button>
                      )}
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

