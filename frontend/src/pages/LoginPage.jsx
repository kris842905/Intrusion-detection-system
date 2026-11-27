import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Lock, ShieldAlert, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await login(username.trim(), password);
      navigate('/');
    } catch (err) {
      setError(err?.response?.data?.error || 'Authentication failed. Check credentials and backend connectivity.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="min-vh-100 d-flex align-items-center justify-content-center p-3"
      style={{ background: 'radial-gradient(circle at top, #132242 0%, #070d1a 70%)' }}
    >
      <div className="soc-card shadow-lg" style={{ maxWidth: 430, width: '100%' }}>
        <div className="text-center mb-4">
          <div
            className="mx-auto mb-3 d-grid"
            style={{
              width: 54,
              height: 54,
              placeItems: 'center',
              borderRadius: 12,
              background: 'linear-gradient(135deg, #0ea5e9, #2563eb)',
              color: '#fff',
            }}
          >
            <ShieldAlert size={28} />
          </div>
          <h4 className="fw-bold mb-1">SentinelNIDS SOC</h4>
          <p className="text-secondary small mb-0">
            Advanced Network Intrusion Detection &amp; Prevention Platform
          </p>
        </div>

        {error && <div className="alert alert-danger py-2 small">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="mb-3">
            <label className="form-label small fw-semibold">Username or Email</label>
            <div className="input-group">
              <span className="input-group-text bg-transparent border-secondary border-opacity-50 text-secondary">
                <User size={16} />
              </span>
              <input
                type="text"
                className="form-control"
                placeholder="admin"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoFocus
              />
            </div>
          </div>

          <div className="mb-3">
            <label className="form-label small fw-semibold">Password</label>
            <div className="input-group">
              <span className="input-group-text bg-transparent border-secondary border-opacity-50 text-secondary">
                <Lock size={16} />
              </span>
              <input
                type="password"
                className="form-control"
                placeholder="••••••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
          </div>

          <button type="submit" className="btn btn-primary w-100 fw-semibold py-2" disabled={loading}>
            {loading ? 'Authenticating...' : 'Sign In to SOC Console'}
          </button>
        </form>

        <div className="mt-4 pt-3 border-top border-secondary border-opacity-25 small text-secondary">
          <div className="fw-semibold mb-1">Seeded Roles (Development Defaults):</div>
          <div className="font-mono" style={{ fontSize: '0.76rem' }}>
            Admin: admin / Admin@NIDS2026!
            <br />
            Analyst: analyst / Analyst@NIDS2026!
            <br />
            Viewer: viewer / Viewer@NIDS2026!
          </div>
        </div>
      </div>
    </div>
  );
}

