import { useEffect, useRef, useState } from 'react';
import { io } from 'socket.io-client';

export function useSocket({ enabled, onPacketBatch, onNewAlert, onAlertUpdated, onMonitoringUpdate }) {
  const [connected, setConnected] = useState(false);
  const handlersRef = useRef({ onPacketBatch, onNewAlert, onAlertUpdated, onMonitoringUpdate });
  handlersRef.current = { onPacketBatch, onNewAlert, onAlertUpdated, onMonitoringUpdate };

  useEffect(() => {
    if (!enabled) return;
    const isServerlessOrigin =
      typeof window !== 'undefined' &&
      window.location.hostname.endsWith('.vercel.app') &&
      !import.meta.env.VITE_API_BASE_URL;
    if (isServerlessOrigin) {
      return;
    }

    const baseUrl = import.meta.env.VITE_API_BASE_URL || undefined;
    const socket = io(baseUrl, {
      transports: ['websocket', 'polling'],
      autoConnect: true,
    });

    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => setConnected(false));
    socket.on('packet_batch', (data) => handlersRef.current.onPacketBatch?.(data));
    socket.on('new_alert', (data) => handlersRef.current.onNewAlert?.(data));
    socket.on('alert_updated', (data) => handlersRef.current.onAlertUpdated?.(data));
    socket.on('monitoring_update', (data) => handlersRef.current.onMonitoringUpdate?.(data));

    return () => {
      socket.disconnect();
      setConnected(false);
    };
  }, [enabled]);

  return { connected };
}
