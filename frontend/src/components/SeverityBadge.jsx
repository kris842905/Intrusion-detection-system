import React from 'react';

export function SeverityBadge({ severity }) {
  const safe = severity || 'Informational';
  return <span className={`sev-badge sev-${safe}`}>{safe}</span>;
}

export function StatusBadge({ status }) {
  const colorMap = {
    Open: 'danger',
    Acknowledged: 'warning',
    'Under Investigation': 'info',
    Resolved: 'success',
    'False Positive': 'secondary',
    RUNNING: 'success',
    PAUSED: 'warning',
    STOPPED: 'secondary',
    COMPLETED: 'primary',
    ERROR: 'danger',
  };
  const variant = colorMap[status] || 'secondary';
  return <span className={`badge text-bg-${variant}`}>{status}</span>;
}

