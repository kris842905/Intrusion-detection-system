import React from 'react';
import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Title,
  Tooltip,
} from 'chart.js';
import { Bar, Doughnut, Line } from 'react-chartjs-2';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend,
  Filler
);

const commonOptions = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: {
      labels: { color: '#94a3b8', boxWidth: 12, font: { size: 11 } },
    },
  },
  scales: {
    x: {
      ticks: { color: '#64748b', maxRotation: 0, font: { size: 10 } },
      grid: { color: 'rgba(148, 163, 184, 0.08)' },
    },
    y: {
      beginAtZero: true,
      ticks: { color: '#64748b', font: { size: 10 } },
      grid: { color: 'rgba(148, 163, 184, 0.08)' },
    },
  },
};

export function TrafficTimelineChart({ timeline = [] }) {
  const data = {
    labels: timeline.map((t) => t.label),
    datasets: [
      {
        label: 'Incoming',
        data: timeline.map((t) => t.inbound),
        borderColor: '#38bdf8',
        backgroundColor: 'rgba(56, 189, 248, 0.14)',
        fill: true,
        tension: 0.3,
      },
      {
        label: 'Outgoing',
        data: timeline.map((t) => t.outbound),
        borderColor: '#34d399',
        backgroundColor: 'rgba(52, 211, 153, 0.08)',
        fill: true,
        tension: 0.3,
      },
      {
        label: 'TCP',
        data: timeline.map((t) => t.tcp),
        borderColor: '#a78bfa',
        borderDash: [4, 4],
        tension: 0.3,
      },
      {
        label: 'UDP',
        data: timeline.map((t) => t.udp),
        borderColor: '#fbbf24',
        borderDash: [4, 4],
        tension: 0.3,
      },
      {
        label: 'ICMP',
        data: timeline.map((t) => t.icmp),
        borderColor: '#f87171',
        tension: 0.3,
      },
    ],
  };
  return (
    <div style={{ height: 260 }}>
      <Line data={data} options={commonOptions} />
    </div>
  );
}

export function BandwidthTrendChart({ timeline = [] }) {
  const data = {
    labels: timeline.map((t) => t.label),
    datasets: [
      {
        label: 'Bytes / Interval',
        data: timeline.map((t) => t.bytes),
        backgroundColor: 'rgba(56, 189, 248, 0.5)',
        borderColor: '#38bdf8',
        borderWidth: 1,
        borderRadius: 4,
      },
      {
        label: 'Packets / Interval',
        data: timeline.map((t) => t.packets),
        backgroundColor: 'rgba(167, 139, 250, 0.45)',
        borderColor: '#a78bfa',
        borderWidth: 1,
        borderRadius: 4,
      },
    ],
  };
  return (
    <div style={{ height: 230 }}>
      <Bar data={data} options={commonOptions} />
    </div>
  );
}

export function ProtocolDoughnutChart({ distribution = {} }) {
  const labels = Object.keys(distribution);
  const values = Object.values(distribution);
  const data = {
    labels: labels.length ? labels : ['No Data'],
    datasets: [
      {
        data: values.length ? values : [1],
        backgroundColor: labels.length
          ? ['#38bdf8', '#fbbf24', '#f87171', '#94a3b8']
          : ['rgba(148,163,184,0.2)'],
        borderWidth: 0,
      },
    ],
  };
  return (
    <div style={{ height: 230 }}>
      <Doughnut
        data={data}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } } },
        }}
      />
    </div>
  );
}

export function ThreatTimelineChart({ timeline = [] }) {
  const data = {
    labels: timeline.map((t) => t.label),
    datasets: [
      {
        label: 'Threats Detected',
        data: timeline.map((t) => t.count),
        borderColor: '#f87171',
        backgroundColor: 'rgba(248, 113, 113, 0.2)',
        fill: true,
        tension: 0.25,
      },
    ],
  };
  return (
    <div style={{ height: 230 }}>
      <Line data={data} options={commonOptions} />
    </div>
  );
}

export function CategoryBarChart({ distribution = {} }) {
  const labels = Object.keys(distribution);
  const values = Object.values(distribution);
  const data = {
    labels,
    datasets: [
      {
        label: 'Alert Count',
        data: values,
        backgroundColor: ['#f87171', '#fb923c', '#facc15', '#38bdf8', '#a78bfa', '#34d399'],
        borderRadius: 5,
      },
    ],
  };
  return (
    <div style={{ height: 230 }}>
      <Bar data={data} options={{ ...commonOptions, indexAxis: 'y' }} />
    </div>
  );
}

export function SeverityDoughnutChart({ distribution = {} }) {
  const order = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
  const colors = ['#ef4444', '#f97316', '#eab308', '#38bdf8', '#94a3b8'];
  const labels = order.filter((k) => (distribution[k] || 0) > 0);
  const values = labels.map((k) => distribution[k]);
  const bg = labels.map((k) => colors[order.indexOf(k)]);

  const data = {
    labels: labels.length ? labels : ['No Alerts'],
    datasets: [
      {
        data: values.length ? values : [1],
        backgroundColor: labels.length ? bg : ['rgba(148,163,184,0.2)'],
        borderWidth: 0,
      },
    ],
  };

  return (
    <div style={{ height: 230 }}>
      <Doughnut
        data={data}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } } },
        }}
      />
    </div>
  );
}

