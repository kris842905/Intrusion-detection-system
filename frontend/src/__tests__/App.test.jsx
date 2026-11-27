import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import LoginPage from '../pages/LoginPage';
import { AuthProvider } from '../context/AuthContext';
import DashboardPage from '../pages/DashboardPage';
import * as apiModule from '../services/api';

vi.mock('../hooks/useSocket', () => ({
  useSocket: () => ({ connected: true }),
}));

vi.mock('react-chartjs-2', () => ({
  Line: () => <div data-testid="mock-line-chart" />,
  Bar: () => <div data-testid="mock-bar-chart" />,
  Doughnut: () => <div data-testid="mock-doughnut-chart" />,
}));

describe('SentinelNIDS Frontend Components', () => {
  it('renders login form with username and password fields', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </AuthProvider>
    );
    expect(screen.getByText(/SentinelNIDS SOC/i)).toBeInTheDocument();
    expect(screen.getByPlaceholderText('admin')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Sign In to SOC Console/i })).toBeInTheDocument();
  });

  it('renders SOC dashboard metrics from backend API', async () => {
    vi.spyOn(apiModule.dashboardAPI, 'getOverview').mockResolvedValue({
      data: {
        cards: {
          total_packets: 1250,
          total_connections: 48,
          total_threats: 7,
          critical_threats: 2,
          high_threats: 3,
          medium_threats: 1,
          low_threats: 1,
          active_monitoring: false,
          monitoring_mode: 'IDLE',
          monitoring_paused: false,
        },
        traffic_timeline: [],
        protocol_distribution: { TCP: 1000, UDP: 200, ICMP: 50 },
        threat_timeline: [],
        attack_category_distribution: { 'Port Scan': 4, DoS: 3 },
        severity_distribution: { Critical: 2, High: 3 },
        top_suspicious_ips: [{ ip: '203.0.113.45', count: 4 }],
        top_targeted_ports: [{ port: 22, count: 3 }],
        top_talkers: [],
        system_status: {
          backend: 'ONLINE',
          database: 'CONNECTED',
          packet_capture: 'IDLE',
          detection_engine: 'ACTIVE (10 rules)',
          ml_model: 'READY',
          last_update: null,
        },
      },
    });
    vi.spyOn(apiModule.alertsAPI, 'list').mockResolvedValue({ data: { alerts: [] } });

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('1250')).toBeInTheDocument();
      expect(screen.getByText('203.0.113.45')).toBeInTheDocument();
      expect(screen.getByText('CONNECTED')).toBeInTheDocument();
    });
  });
});

