import React, { useCallback, useEffect, useState } from 'react';
import { Brain, Play, RefreshCw } from 'lucide-react';
import { mlAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function MlPage() {
  const { canOperate } = useAuth();
  const [status, setStatus] = useState(null);
  const [predictions, setPredictions] = useState([]);
  const [datasetFile, setDatasetFile] = useState(null);
  const [selectedCsv, setSelectedCsv] = useState('');
  const [training, setTraining] = useState(false);
  const [testInput, setTestInput] = useState({
    model_name: 'random_forest',
    protocol: 'TCP',
    packet_size: 60,
    src_port: 49152,
    dst_port: 4444,
    tcp_flags: 'S',
    direction: 'INBOUND',
    rate_hint: 25,
  });
  const [testResult, setTestResult] = useState(null);
  const [msg, setMsg] = useState('');

  const loadMl = useCallback(async () => {
    const [stRes, prRes] = await Promise.all([mlAPI.status(), mlAPI.predictions({ page: 1, per_page: 20 })]);
    setStatus(stRes.data);
    setPredictions(prRes.data.predictions || []);
  }, []);

  useEffect(() => {
    loadMl();
  }, [loadMl]);

  const handleTrain = async () => {
    setTraining(true);
    setMsg('');
    try {
      let res;
      if (datasetFile) {
        res = await mlAPI.uploadAndTrain(datasetFile);
        setDatasetFile(null);
      } else {
        res = await mlAPI.train(selectedCsv || undefined);
      }
      setMsg(`Trained models on ${res.data.metrics.dataset_source} (${res.data.metrics.sample_count} samples).`);
      await loadMl();
    } catch (err) {
      setMsg(err?.response?.data?.error || 'Training failed.');
    } finally {
      setTraining(false);
    }
  };

  const handlePredict = async (e) => {
    e.preventDefault();
    const res = await mlAPI.predict({
      ...testInput,
      packet_size: Number(testInput.packet_size),
      src_port: Number(testInput.src_port),
      dst_port: Number(testInput.dst_port),
      rate_hint: Number(testInput.rate_hint),
    });
    setTestResult(res.data);
    loadMl();
  };

  const metrics = status?.metrics;
  const models = metrics?.models || {};

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
          <h4 className="fw-bold mb-1">Machine Learning Anomaly &amp; Classification Engine</h4>
          <div className="text-secondary small">
            Random Forest, Decision Tree, and Isolation Forest (Scikit-learn)
          </div>
        </div>
        {canOperate && (
          <div className="d-flex flex-wrap gap-2 align-items-center">
            <select className="form-select form-select-sm" style={{ width: 210 }} value={selectedCsv} onChange={(e) => setSelectedCsv(e.target.value)}>
              <option value="">Synthetic Benchmark Dataset</option>
              {(status?.available_datasets || []).map((name) => (
                <option key={name} value={name}>{name}</option>
              ))}
            </select>
            <input type="file" accept=".csv" className="form-control form-control-sm" style={{ width: 200 }} onChange={(e) => setDatasetFile(e.target.files?.[0] || null)} />
            <button className="btn btn-sm btn-primary d-flex align-items-center gap-1" onClick={handleTrain} disabled={training}>
              <RefreshCw size={14} /> {training ? 'Training...' : 'Train / Evaluate'}
            </button>
          </div>
        )}
      </div>

      <div className="alert alert-warning py-2 mb-0 small">
        <strong>Governance Notice:</strong> Model predictions are advisory statistical anomaly indicators and are tracked separately from confirmed rule-corroborated security incidents.
      </div>

      {msg && <div className="alert alert-info py-2 mb-0 small">{msg}</div>}

      {/* Model Evaluation Cards */}
      <div className="row g-3">
        {['random_forest', 'decision_tree', 'isolation_forest'].map((key) => {
          const m = models[key];
          return (
            <div key={key} className="col-lg-4">
              <div className="soc-card h-100">
                <h6 className="fw-bold text-info text-capitalize mb-2">{key.replace('_', ' ')}</h6>
                {m ? (
                  <>
                    <div className="row g-2 small mb-3">
                      <div className="col-6">Accuracy: <strong className="font-mono">{(m.accuracy * 100).toFixed(2)}%</strong></div>
                      <div className="col-6">Precision: <strong className="font-mono">{(m.precision * 100).toFixed(2)}%</strong></div>
                      <div className="col-6">Recall: <strong className="font-mono">{(m.recall * 100).toFixed(2)}%</strong></div>
                      <div className="col-6">F1-Score: <strong className="font-mono">{(m.f1_score * 100).toFixed(2)}%</strong></div>
                    </div>
                    <div className="small text-secondary fw-semibold mb-1">Confusion Matrix</div>
                    <div className="table-responsive">
                      <table className="table table-sm table-bordered border-secondary mb-0 font-mono" style={{ fontSize: '0.72rem' }}>
                        <thead>
                          <tr>
                            <th>Actual\Pred</th>
                            {(m.labels || []).map((lbl) => <th key={lbl}>{lbl}</th>)}
                          </tr>
                        </thead>
                        <tbody>
                          {(m.confusion_matrix || []).map((row, idx) => (
                            <tr key={idx}>
                              <th>{m.labels?.[idx]}</th>
                              {row.map((val, cIdx) => <td key={cIdx}>{val}</td>)}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                ) : (
                  <div className="small text-secondary">Model not yet evaluated. Click Train / Evaluate.</div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Interactive Predictor + Recent Predictions */}
      <div className="row g-3">
        <div className="col-lg-5">
          <form onSubmit={handlePredict} className="soc-card h-100">
            <h6 className="fw-bold mb-3 d-flex align-items-center gap-2">
              <Brain size={16} className="text-info" /> Test Prediction API
            </h6>
            <div className="row g-2 small">
              <div className="col-6">
                <label className="form-label">Classifier</label>
                <select className="form-select form-select-sm" value={testInput.model_name} onChange={(e) => setTestInput({ ...testInput, model_name: e.target.value })}>
                  <option value="random_forest">Random Forest</option>
                  <option value="decision_tree">Decision Tree</option>
                </select>
              </div>
              <div className="col-6">
                <label className="form-label">Protocol</label>
                <select className="form-select form-select-sm" value={testInput.protocol} onChange={(e) => setTestInput({ ...testInput, protocol: e.target.value })}>
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ICMP">ICMP</option>
                </select>
              </div>
              <div className="col-4">
                <label className="form-label">Packet Size</label>
                <input type="number" className="form-control form-control-sm" value={testInput.packet_size} onChange={(e) => setTestInput({ ...testInput, packet_size: e.target.value })} />
              </div>
              <div className="col-4">
                <label className="form-label">Dst Port</label>
                <input type="number" className="form-control form-control-sm" value={testInput.dst_port} onChange={(e) => setTestInput({ ...testInput, dst_port: e.target.value })} />
              </div>
              <div className="col-4">
                <label className="form-label">TCP Flags</label>
                <input className="form-control form-control-sm font-mono" value={testInput.tcp_flags} onChange={(e) => setTestInput({ ...testInput, tcp_flags: e.target.value })} />
              </div>
              <div className="col-6">
                <label className="form-label">Direction</label>
                <select className="form-select form-select-sm" value={testInput.direction} onChange={(e) => setTestInput({ ...testInput, direction: e.target.value })}>
                  <option value="INBOUND">INBOUND</option>
                  <option value="OUTBOUND">OUTBOUND</option>
                  <option value="INTERNAL">INTERNAL</option>
                </select>
              </div>
              <div className="col-6">
                <label className="form-label">Burst Rate Hint</label>
                <input type="number" className="form-control form-control-sm" value={testInput.rate_hint} onChange={(e) => setTestInput({ ...testInput, rate_hint: e.target.value })} />
              </div>
            </div>
            <button type="submit" className="btn btn-sm btn-primary mt-3 d-flex align-items-center gap-1">
              <Play size={14} /> Run Prediction
            </button>
            {testResult && (
              <div className="mt-3 p-2 rounded border border-info border-opacity-25 small">
                <div>Predicted Class: <strong>{testResult.prediction.prediction_label}</strong></div>
                <div>Anomaly Flag: <strong>{testResult.prediction.is_anomaly ? 'YES (Suspicious)' : 'NO (Normal)'}</strong></div>
                <div>Anomaly Score: <span className="font-mono">{testResult.prediction.anomaly_score}</span> | Confidence: <span className="font-mono">{testResult.prediction.confidence}</span></div>
                <div className="text-warning mt-1">{testResult.disclaimer}</div>
              </div>
            )}
          </form>
        </div>

        <div className="col-lg-7">
          <div className="soc-card h-100">
            <h6 className="fw-bold mb-3">Recent Model Inferences</h6>
            <div className="table-responsive">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Model</th>
                    <th>Label</th>
                    <th>Anomaly Score</th>
                    <th>Confidence</th>
                    <th>Confirmed Incident?</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {predictions.map((p) => (
                    <tr key={p.id}>
                      <td className="font-mono small">{p.model_name}</td>
                      <td>
                        <span className={`badge text-bg-${p.is_anomaly ? 'warning' : 'success'}`}>
                          {p.prediction_label}
                        </span>
                      </td>
                      <td className="font-mono">{p.anomaly_score}</td>
                      <td className="font-mono">{p.confidence}</td>
                      <td>{p.confirmed_incident ? <span className="badge text-bg-danger">Corroborated Alert</span> : <span className="text-secondary small">ML Prediction Only</span>}</td>
                      <td className="small text-secondary">{p.created_at ? new Date(p.created_at).toLocaleTimeString() : '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

