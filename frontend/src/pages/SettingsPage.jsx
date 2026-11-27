import React, { useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import { settingsAPI } from '../services/api';

export default function SettingsPage() {
  const [settings, setSettings] = useState([]);
  const [draft, setDraft] = useState({});
  const [msg, setMsg] = useState('');

  useEffect(() => {
    settingsAPI.list().then((res) => {
      const list = res.data.settings || [];
      setSettings(list);
      const map = {};
      list.forEach((s) => { map[s.key] = s.raw_value; });
      setDraft(map);
    });
  }, []);

  const handleSave = async (e) => {
    e.preventDefault();
    setMsg('');
    const res = await settingsAPI.update(draft);
    setSettings(res.data.settings || []);
    setMsg('Detection thresholds and system settings saved.');
  };

  return (
    <div className="d-flex flex-column gap-4">
      <div>
        <h4 className="fw-bold mb-1">System &amp; Detection Threshold Settings</h4>
        <div className="text-secondary small">Tune sliding-window thresholds, cooldowns, capture limits, and optional integrations</div>
      </div>

      {msg && <div className="alert alert-success py-2 mb-0 small">{msg}</div>}

      <form onSubmit={handleSave} className="soc-card">
        <div className="table-responsive">
          <table className="soc-table">
            <thead>
              <tr><th>Category</th><th>Setting Key</th><th>Value</th><th>Description</th></tr>
            </thead>
            <tbody>
              {settings.map((s) => (
                <tr key={s.key}>
                  <td><span className="badge text-bg-secondary text-uppercase">{s.category}</span></td>
                  <td className="font-mono small">{s.key}</td>
                  <td style={{ width: 200 }}>
                    {s.value_type === 'bool' ? (
                      <select className="form-select form-select-sm" value={String(draft[s.key] ?? s.raw_value)} onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })}>
                        <option value="true">true</option>
                        <option value="false">false</option>
                      </select>
                    ) : (
                      <input className="form-control form-control-sm font-mono" value={draft[s.key] ?? ''} onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })} />
                    )}
                  </td>
                  <td className="small text-secondary">{s.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <button type="submit" className="btn btn-sm btn-primary mt-3 d-flex align-items-center gap-1">
          <Save size={14} /> Save All Settings
        </button>
      </form>
    </div>
  );
}

