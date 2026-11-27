import React, { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Brain,
  FileBarChart2,
  ListChecks,
  LogOut,
  Menu,
  Moon,
  Radio,
  ScrollText,
  Settings,
  Shield,
  ShieldBan,
  Sun,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useSocket } from '../hooks/useSocket';

export default function SocLayout() {
  const { user, logout, isAdmin, theme, toggleTheme } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [liveAlertToast, setLiveAlertToast] = useState(null);

  const { connected } = useSocket({
    enabled: Boolean(user),
    onNewAlert: (alert) => {
      setLiveAlertToast(alert);
      setTimeout(() => setLiveAlertToast(null), 7000);
    },
  });

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const navItems = [
    { section: 'Operations', items: [
      { to: '/', label: 'SOC Dashboard', icon: Activity },
      { to: '/monitoring', label: 'Packet Capture & PCAP', icon: Radio },
      { to: '/alerts', label: 'Security Alerts', icon: AlertTriangle },
    ]},
    { section: 'Detection & Intelligence', items: [
      { to: '/rules', label: 'Detection Rules', icon: ListChecks },
      { to: '/ml', label: 'ML Anomaly Engine', icon: Brain },
      { to: '/prevention', label: 'Firewall & Prevention', icon: ShieldBan },
    ]},
    { section: 'Governance & Reporting', items: [
      { to: '/logs', label: 'Security Logs', icon: ScrollText },
      { to: '/reports', label: 'Reports & Export', icon: FileBarChart2 },
      ...(isAdmin ? [
        { to: '/users', label: 'User & Role Management', icon: Users },
        { to: '/settings', label: 'System Settings', icon: Settings },
      ] : []),
    ]},
  ];

  return (
    <div className="soc-shell">
      <aside className={`soc-sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="soc-brand">
          <div className="soc-brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <div className="fw-bold text-white" style={{ fontSize: '0.95rem' }}>SentinelNIDS</div>
            <div className="text-secondary" style={{ fontSize: '0.7rem' }}>Intrusion Detection SOC</div>
          </div>
        </div>

        <nav className="soc-nav">
          {navItems.map((group) => (
            <div key={group.section}>
              <div className="soc-nav-section">{group.section}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/'}
                    className={({ isActive }) => `soc-nav-link ${isActive ? 'active' : ''}`}
                    onClick={() => setSidebarOpen(false)}
                  >
                    <Icon size={16} />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="p-3 border-top border-secondary border-opacity-25">
          <div className="small text-secondary mb-1">Signed in as</div>
          <div className="fw-semibold text-white">{user?.username}</div>
          <span className="badge text-bg-info mt-1">{user?.role}</span>
        </div>
      </aside>

      <div className="soc-main">
        <header className="soc-topbar">
          <div className="d-flex align-items-center gap-3">
            <button
              className="btn btn-sm btn-outline-secondary d-lg-none"
              onClick={() => setSidebarOpen((o) => !o)}
              aria-label="Toggle navigation"
            >
              <Menu size={16} />
            </button>
            <div className="d-flex align-items-center gap-2 small">
              <span className={`status-dot ${connected ? 'online' : 'idle'}`} />
              <span className="fw-medium">
                Real-Time Stream: {connected ? 'Connected' : 'Polling / Reconnecting'}
              </span>
            </div>
          </div>

          <div className="d-flex align-items-center gap-2">
            <button
              className="btn btn-sm btn-outline-secondary d-flex align-items-center gap-1"
              onClick={toggleTheme}
              title="Toggle Dark / Light Theme"
            >
              {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
              <span className="d-none sm-inline">{theme === 'dark' ? 'Light' : 'Dark'}</span>
            </button>
            <button
              className="btn btn-sm btn-outline-danger d-flex align-items-center gap-1"
              onClick={handleLogout}
            >
              <LogOut size={14} />
              <span>Logout</span>
            </button>
          </div>
        </header>

        {liveAlertToast && (
          <div className="mx-4 mt-3 alert alert-danger d-flex justify-content-between align-items-center mb-0 py-2">
            <div>
              <strong>REAL-TIME ALERT [{liveAlertToast.severity}]:</strong> {liveAlertToast.title} —{' '}
              <span className="font-mono">{liveAlertToast.src_ip}</span>
            </div>
            <button
              className="btn btn-sm btn-outline-light"
              onClick={() => {
                navigate(`/alerts/${liveAlertToast.id}`);
                setLiveAlertToast(null);
              }}
            >
              Investigate
            </button>
          </div>
        )}

        <main className="soc-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

