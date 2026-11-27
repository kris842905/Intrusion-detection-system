import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

const api = axios.create({
  baseURL: API_BASE,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('nids_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error?.response?.status === 401 && !error.config?.url?.includes('/api/auth/login')) {
      localStorage.removeItem('nids_token');
      localStorage.removeItem('nids_user');
      window.dispatchEvent(new Event('nids:unauthorized'));
    }
    return Promise.reject(error);
  }
);

export const authAPI = {
  login: (username, password) => api.post('/api/auth/login', { username, password }),
  logout: () => api.post('/api/auth/logout'),
  me: () => api.get('/api/auth/me'),
  register: (payload) => api.post('/api/auth/register', payload),
  listUsers: () => api.get('/api/users'),
  updateUser: (id, payload) => api.patch(`/api/users/${id}`, payload),
};

export const dashboardAPI = {
  getOverview: () => api.get('/api/dashboard/overview'),
  health: () => api.get('/api/health'),
};

export const monitoringAPI = {
  getInterfaces: () => api.get('/api/monitoring/interfaces'),
  getStatus: () => api.get('/api/monitoring/status'),
  start: (payload) => api.post('/api/monitoring/start', payload),
  pause: () => api.post('/api/monitoring/pause'),
  resume: () => api.post('/api/monitoring/resume'),
  stop: () => api.post('/api/monitoring/stop'),
  uploadPcap: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return api.post('/api/monitoring/pcap', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
  },
  getSessions: (params) => api.get('/api/monitoring/sessions', { params }),
  getPackets: (params) => api.get('/api/monitoring/packets', { params }),
  getFlows: (params) => api.get('/api/monitoring/flows', { params }),
};

export const alertsAPI = {
  list: (params) => api.get('/api/alerts', { params }),
  getDetail: (id) => api.get(`/api/alerts/${id}`),
  updateStatus: (id, status, note) => api.patch(`/api/alerts/${id}/status`, { status, note }),
  addNote: (id, note_text) => api.post(`/api/alerts/${id}/notes`, { note_text }),
  ingestAuthEvent: (payload) => api.post('/api/alerts/auth-event', payload),
};

export const rulesAPI = {
  list: (params) => api.get('/api/rules', { params }),
  create: (payload) => api.post('/api/rules', payload),
  update: (id, payload) => api.patch(`/api/rules/${id}`, payload),
  remove: (id) => api.delete(`/api/rules/${id}`),
};

export const mlAPI = {
  status: () => api.get('/api/ml/status'),
  train: (datasetFilename) => api.post('/api/ml/train', datasetFilename ? { dataset_filename: datasetFilename } : {}),
  uploadAndTrain: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return api.post('/api/ml/train', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
  },
  predict: (payload) => api.post('/api/ml/predict', payload),
  predictions: (params) => api.get('/api/ml/predictions', { params }),
};

export const logsAPI = {
  audit: (params) => api.get('/api/logs/audit', { params }),
  exportBlob: (params) => api.get('/api/logs/export', { params, responseType: 'blob' }),
};

export const preventionAPI = {
  listIps: (params) => api.get('/api/prevention/ips', { params }),
  addOrUpdateIp: (payload) => api.post('/api/prevention/ips', payload),
  approveBlock: (id) => api.post(`/api/prevention/ips/${id}/approve-block`, { explicit_admin_approval: true }),
  unblock: (id) => api.post(`/api/prevention/ips/${id}/unblock`),
  remove: (id) => api.delete(`/api/prevention/ips/${id}`),
  geoip: (ip) => api.get(`/api/prevention/geoip/${encodeURIComponent(ip)}`),
};

export const reportsAPI = {
  summary: (params) => api.get('/api/reports/summary', { params }),
  downloadCsv: (params) => api.get('/api/reports/export/csv', { params, responseType: 'blob' }),
  downloadPdf: (params) => api.get('/api/reports/export/pdf', { params, responseType: 'blob' }),
};

export const settingsAPI = {
  list: () => api.get('/api/settings'),
  update: (settingsMap) => api.patch('/api/settings', { settings: settingsMap }),
};

export default api;

