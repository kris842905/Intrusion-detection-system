import React, { useCallback, useEffect, useState } from 'react';
import { Pause, Play, Radio, Square, Upload } from 'lucide-react';
import { monitoringAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useSocket } from '../hooks/useSocket';
import { StatusBadge } from '../components/SeverityBadge';

export default function MonitoringPage() {
  const { canOperate } = useAuth();
  const [ifaceData, setIfaceData] = useState({ interfaces: [], live_capture_supported: false, capability_message: '' });
  const [status, setStatus] = useState(null);
  const [packets, setPackets] = useState([]);
  const [packetTotal, setPacketTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [protoFilter, setProtoFilter] = useState('ALL');
  const [ipFilter, setIpFilter] = useState('');
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [sessions, setSessions] = useState([]);

  const [mode, setMode] = useState('SIMULATION');
  const [selectedIface, setSelectedIface] = useState('');
  const [scenario, setScenario] = useState('mixed_soc_drill');
  const [packetLimit, setPacketLimit] = useState(2000);
  const [consent, setConsent] = useState(false);
  const [pcapFile, setPcapFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const loadAll = useCallback(async () => {
    try {
      const [ifRes, stRes, pkRes, ssRes] = await Promise.all([
        monitoringAPI.getInterfaces(),
        monitoringAPI.getStatus(),
        monitoringAPI.getPackets({
          page,
          per_page: 25,
          protocol: protoFilter,
          ip: ipFilter || undefined,
          suspicious: suspiciousOnly ? 'true' : undefined,
        }),
        monitoringAPI.getSessions({ page: 1, per_page: 10 }),
      ]);
      setIfaceData(ifRes.data);
      if (!selectedIface && ifRes.data.interfaces?.length) {
        const upIface = ifRes.data.interfaces.find((i) => i.is_up) || ifRes.data.interfaces[0];
        setSelectedIface(upIface.name);
      }
      setStatus(stRes.data);
      setPackets(pkRes.data.packets || []);
      setPacketTotal(pkRes.data.total || 0);
      setSessions(ssRes.data.sessions || []);
    } catch (err) {
      setFeedback({ type: 'danger', text: err?.response?.data?.error || 'Failed to load monitoring state.' });
    }
  }, [page, protoFilter, ipFilter, suspiciousOnly, selectedIface]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useSocket({
    enabled: true,
    onPacketBatch: (payload) => {
      if (page === 1 && !ipFilter && protoFilter === 'ALL' && !suspiciousOnly) {
        setPackets((prev) => [...(payload.packets || []).reverse(), ...prev].slice(0, 25));
        setPacketTotal((t) => t + (payload.packets?.length || 0));
      }
    },
    onMonitoringUpdate: () => {
      monitoringAPI.getStatus().then((r) => setStatus(r.data)).catch(() => {});
      monitoringAPI.getSessions({ page: 1, per_page: 10 }).then((r) => setSessions(r.data.sessions || [])).catch(() => {});
    },
  });

  const handleStart = async () => {
    setBusy(true);
    setFeedback({ type: '', text: '' });
    try {
      const res = await monitoringAPI.start({
        mode,
        interface_name: selectedIface,
        scenario,
        packet_limit: Number(packetLimit),
        authorized_consent: consent,
      });
      setFeedback({ type: 'success', text: res.data.message });
      await loadAll();
    } catch (err) {
      setFeedback({
        type: 'danger',
        text: err?.response?.data?.error || 'Could not start monitoring.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleControl = async (action) => {
    setBusy(true);
    try {
      const res = await monitoringAPI[action]();
      setFeedback({ type: 'info', text: res.data.message });
      await loadAll();
    } catch (err) {
      setFeedback({ type: 'danger', text: err?.response?.data?.error || 'Control action failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handlePcapUpload = async (e) => {
    e.preventDefault();
    if (!pcapFile) return;
    setBusy(true);
    setFeedback({ type: '', text: '' });
    try {
      const res = await monitoringAPI.uploadPcap(pcapFile);
      setFeedback({
        type: 'success',
        text: `Analyzed PCAP '${pcapFile.name}': ${res.data.packets_processed} packets processed, ${res.data.alerts_created} alerts generated.`,
      });
      setPcapFile(null);
      await loadAll();
    } catch (err) {
      setFeedback({ type: 'danger', text: err?.response?.data?.error || 'PCAP analysis failed.' });
    } finally {
      setBusy(false);
    }
  };

  const activeSession = status?.active_session;
  const isRunning = status?.active && !status?.paused;
  const isPaused = status?.active && status?.paused;

  return (
    <div className="d-flex flex-column gap-4">
      <div>
        <h4 className="fw-bold mb-1">Network Packet Capture &amp; PCAP Forensic Analysis</h4>
        <div className="text-secondary small">
          Metadata-only inspection (TCP/UDP/ICMP headers, ports, sizes, timestamps — never application passwords or payloads)
        </div>
      </div>

      {feedback.text && <div className={`alert alert-${feedback.type} py-2 mb-0`}>{feedback.text}</div>}

      <div className="row g-3">
        {/* Capture Control */}
        <div className="col-lg-7">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3 d-flex align-items-center gap-2">
              <Radio size={16} className="text-info" /> Monitoring Control Panel
            </h6>

            <div className="alert alert-secondary py-2 small mb-3">
              <strong>Host Capability:</strong> {ifaceData.capability_message}
            </div>

            <div className="row g-3">
              <div className="col-md-4">
                <label className="form-label small fw-semibold">Capture Mode</label>
                <select className="form-select form-select-sm" value={mode} onChange={(e) => setMode(e.target.value)} disabled={!canOperate}>
                  <option value="SIMULATION">Controlled Simulation (Safe Demo)</option>
                  <option value="LIVE">Live Interface Capture (Scapy)</option>
                </select>
              </div>

              {mode === 'SIMULATION' ? (
                <div className="col-md-5">
                  <label className="form-label small fw-semibold">Simulation Scenario</label>
                  <select className="form-select form-select-sm" value={scenario} onChange={(e) => setScenario(e.target.value)} disabled={!canOperate}>
                    <option value="mixed_soc_drill">Mixed SOC Drill (Scan + DoS + DDoS + Brute Force + C2)</option>
                    <option value="normal">Normal Baseline Traffic Only</option>
                    <option value="port_scan">Horizontal Port Scan</option>
                    <option value="dos_flood">Single-Source DoS Flood</option>
                    <option value="ddos_spike">Multi-Source DDoS Spike</option>
                    <option value="brute_force_auth">Brute Force Auth Log Pattern</option>
                    <option value="c2_beacon">Suspicious C2 Port / Jumbo Packet</option>
                  </select>
                </div>
              ) : (
                <div className="col-md-5">
                  <label className="form-label small fw-semibold">Network Interface</label>
                  <select className="form-select form-select-sm" value={selectedIface} onChange={(e) => setSelectedIface(e.target.value)} disabled={!canOperate}>
                    {ifaceData.interfaces.map((iface) => (
                      <option key={iface.name} value={iface.name}>
                        {iface.name} {iface.ipv4 ? `(${iface.ipv4})` : ''} {iface.is_up ? '[UP]' : '[DOWN]'}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="col-md-3">
                <label className="form-label small fw-semibold">Safety Packet Limit</label>
                <input
                  type="number"
                  className="form-control form-control-sm"
                  value={packetLimit}
                  min={10}
                  max={50000}
                  onChange={(e) => setPacketLimit(e.target.value)}
                  disabled={!canOperate}
                />
              </div>
            </div>

            {mode === 'LIVE' && (
              <div className="form-check mt-3">
                <input
                  id="liveConsent"
                  type="checkbox"
                  className="form-check-input"
                  checked={consent}
                  onChange={(e) => setConsent(e.target.checked)}
                />
                <label htmlFor="liveConsent" className="form-check-label small text-warning">
                  I confirm I am authorized to capture packet metadata on the selected network interface.
                </label>
              </div>
            )}

            <div className="d-flex flex-wrap gap-2 mt-3">
              <button className="btn btn-sm btn-success d-flex align-items-center gap-1" onClick={handleStart} disabled={!canOperate || busy || isRunning}>
                <Play size={14} /> Start Monitoring
              </button>
              <button className="btn btn-sm btn-warning d-flex align-items-center gap-1" onClick={() => handleControl('pause')} disabled={!canOperate || busy || !isRunning}>
                <Pause size={14} /> Pause
              </button>
              <button className="btn btn-sm btn-info d-flex align-items-center gap-1" onClick={() => handleControl('resume')} disabled={!canOperate || busy || !isPaused}>
                <Play size={14} /> Resume
              </button>
              <button className="btn btn-sm btn-danger d-flex align-items-center gap-1" onClick={() => handleControl('stop')} disabled={!canOperate || busy || !status?.active}>
                <Square size={14} /> Stop Safely
              </button>
            </div>

            {activeSession && (
              <div className="mt-3 pt-3 border-top border-secondary border-opacity-25 small d-flex flex-wrap gap-3">
                <span>Session #{activeSession.id}</span>
                <span>Mode: <strong>{activeSession.mode}</strong></span>
                <StatusBadge status={activeSession.status} />
                <span>Packets: <strong className="font-mono">{activeSession.packets_captured}</strong></span>
                <span>Alerts: <strong className="font-mono text-danger">{activeSession.alerts_generated}</strong></span>
              </div>
            )}
          </div>
        </div>

        {/* PCAP Upload */}
        <div className="col-lg-5">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3 d-flex align-items-center gap-2">
              <Upload size={16} className="text-info" /> Offline PCAP / PCAPNG Analysis
            </h6>
            <p className="small text-secondary">
              Upload a captured <code className="font-mono">.pcap</code> or <code className="font-mono">.pcapng</code> file to run Scapy metadata extraction, rule evaluation, and ML scoring.
            </p>
            <form onSubmit={handlePcapUpload}>
              <input
                type="file"
                accept=".pcap,.pcapng,.cap"
                className="form-control form-control-sm mb-3"
                onChange={(e) => setPcapFile(e.target.files?.[0] || null)}
                disabled={!canOperate || busy}
              />
              <button type="submit" className="btn btn-sm btn-primary" disabled={!canOperate || busy || !pcapFile}>
                {busy ? 'Processing...' : 'Analyze PCAP File'}
              </button>
            </form>
          </div>
        </div>
      </div>

      {/* Packet Inspector */}
      <div className="soc-card">
        <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
          <h6 className="fw-bold mb-0">Captured Packet Metadata ({packetTotal} total)</h6>
          <div className="d-flex flex-wrap gap-2 align-items-center">
            <input
              type="text"
              className="form-control form-control-sm"
              style={{ width: 170 }}
              placeholder="Filter IP..."
              value={ipFilter}
              onChange={(e) => { setIpFilter(e.target.value); setPage(1); }}
            />
            <select
              className="form-select form-select-sm"
              style={{ width: 120 }}
              value={protoFilter}
              onChange={(e) => { setProtoFilter(e.target.value); setPage(1); }}
            >
              <option value="ALL">All Protos</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
            </select>
            <div className="form-check form-check-inline mb-0">
              <input
                id="suspFilter"
                type="checkbox"
                className="form-check-input"
                checked={suspiciousOnly}
                onChange={(e) => { setSuspiciousOnly(e.target.checked); setPage(1); }}
              />
              <label htmlFor="suspFilter" className="form-check-label small">Suspicious Only</label>
            </div>
          </div>
        </div>

        {packets.length ? (
          <div className="table-responsive">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Protocol</th>
                  <th>Flags</th>
                  <th>Size</th>
                  <th>Direction</th>
                  <th>Flagged</th>
                </tr>
              </thead>
              <tbody>
                {packets.map((p) => (
                  <tr key={p.id}>
                    <td className="small text-secondary font-mono">
                      {p.timestamp ? new Date(p.timestamp).toLocaleTimeString() : '-'}
                    </td>
                    <td className="font-mono">{p.src_ip}{p.src_port ? `:${p.src_port}` : ''}</td>
                    <td className="font-mono">{p.dst_ip}{p.dst_port ? `:${p.dst_port}` : ''}</td>
                    <td><span className="badge text-bg-secondary">{p.protocol}</span></td>
                    <td className="font-mono small">{p.tcp_flags || '-'}</td>
                    <td className="font-mono">{p.packet_size} B</td>
                    <td className="small">{p.direction}</td>
                    <td>
                      {p.is_suspicious ? (
                        <span className="badge text-bg-danger">SUSPICIOUS</span>
                      ) : (
                        <span className="badge text-bg-dark">Normal</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-secondary small">No packets recorded matching the current filter.</div>
        )}

        <div className="d-flex justify-content-between align-items-center mt-3 small">
          <span className="text-secondary">Page {page}</span>
          <div className="d-flex gap-2">
            <button className="btn btn-sm btn-outline-secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Prev</button>
            <button className="btn btn-sm btn-outline-secondary" disabled={packets.length < 25} onClick={() => setPage((p) => p + 1)}>Next</button>
          </div>
        </div>
      </div>

      {/* Session History */}
      <div className="soc-card">
        <h6 className="fw-bold mb-3">Monitoring &amp; PCAP Analysis History</h6>
        <div className="table-responsive">
          <table className="soc-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Mode</th>
                <th>Target / File</th>
                <th>Status</th>
                <th>Packets</th>
                <th>Alerts</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td className="font-mono">#{s.id}</td>
                  <td>{s.mode}</td>
                  <td className="font-mono small">{s.pcap_filename || s.interface_name || '-'}</td>
                  <td><StatusBadge status={s.status} /></td>
                  <td className="font-mono">{s.packets_captured}</td>
                  <td className="font-mono">{s.alerts_generated}</td>
                  <td className="small text-secondary">{s.started_at ? new Date(s.started_at).toLocaleString() : '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

