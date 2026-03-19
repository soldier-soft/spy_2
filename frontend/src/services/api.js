import axios from 'axios';

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL;
const API_BASE = `${BACKEND_URL}/api`;

// Create axios instance with default config
const api = axios.create({
  baseURL: API_BASE,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Response interceptor for error handling
api.interceptors.response.use(
  (response) => response,
  (error) => {
    console.error('API Error:', error.response?.data || error.message);
    return Promise.reject(error);
  }
);

// ============== Device APIs ==============
export const deviceAPI = {
  getAll: (params = {}) => api.get('/devices', { params }),
  getById: (deviceId) => api.get(`/devices/${deviceId}`),
  create: (data) => api.post('/devices', data),
  update: (deviceId, data) => api.patch(`/devices/${deviceId}`, data),
  delete: (deviceId) => api.delete(`/devices/${deviceId}`),
  approve: (deviceId) => api.post(`/devices/${deviceId}/approve`),
  block: (deviceId) => api.post(`/devices/${deviceId}/block`),
  monitor: (deviceId) => api.post(`/devices/${deviceId}/monitor`),
};

// ============== Threat APIs ==============
export const threatAPI = {
  getAll: (params = {}) => api.get('/threats', { params }),
  getRecent: (limit = 10) => api.get('/threats/recent', { params: { limit } }),
  getStats: () => api.get('/threats/stats'),
  getById: (threatId) => api.get(`/threats/${threatId}`),
  acknowledge: (threatId) => api.post(`/threats/${threatId}/acknowledge`),
  resolve: (threatId) => api.post(`/threats/${threatId}/resolve`),
};

// ============== Alert APIs ==============
export const alertAPI = {
  getAll: (params = {}) => api.get('/alerts', { params }),
  getUnread: (limit = 20) => api.get('/alerts/unread', { params: { limit } }),
  markRead: (alertId) => api.post(`/alerts/${alertId}/read`),
  acknowledge: (alertId) => api.post(`/alerts/${alertId}/acknowledge`),
  delete: (alertId) => api.delete(`/alerts/${alertId}`),
};

// ============== Analytics APIs ==============
export const analyticsAPI = {
  getDashboard: () => api.get('/analytics/dashboard'),
  getRiskTrend: (days = 7) => api.get('/analytics/risk-trend', { params: { days } }),
  getThreatTypes: () => api.get('/analytics/threat-types'),
  getTopDevices: (limit = 5) => api.get('/analytics/top-devices', { params: { limit } }),
  getTimeline: (hours = 24) => api.get('/analytics/timeline', { params: { hours } }),
  exportData: (format = 'csv') => api.get('/analytics/export', { params: { format }, responseType: format === 'csv' ? 'blob' : 'json' }),
  exportDevices: () => api.get('/analytics/export/devices', { responseType: 'blob' }),
};

// ============== File Analysis APIs ==============
export const fileAnalysisAPI = {
  analyze: (filename, contentHex = null) => {
    const params = { filename };
    if (contentHex) params.content_hex = contentHex;
    return api.get('/file/analyze', { params });
  },
};

// ============== USB Detection APIs ==============
export const usbAPI = {
  detectDevices: () => api.get('/usb/detect'),
};

// ============== Settings APIs ==============
export const settingsAPI = {
  getAll: () => api.get('/settings'),
  update: (settings) => api.put('/settings', settings),
  getRiskWeights: () => api.get('/settings/risk-weights'),
  updateRiskWeights: (weights) => api.put('/settings/risk-weights', weights),
};

// ============== Whitelist/Blacklist APIs ==============
export const listAPI = {
  getWhitelist: () => api.get('/whitelist'),
  addToWhitelist: (targetType, value, reason = '') => 
    api.post('/whitelist', null, { params: { target_type: targetType, value, reason } }),
  removeFromWhitelist: (entryId) => api.delete(`/whitelist/${entryId}`),
  getBlacklist: () => api.get('/blacklist'),
  addToBlacklist: (targetType, value, reason = '') => 
    api.post('/blacklist', null, { params: { target_type: targetType, value, reason } }),
  removeFromBlacklist: (entryId) => api.delete(`/blacklist/${entryId}`),
};

// ============== Audit Log APIs ==============
export const auditAPI = {
  getLogs: (limit = 50) => api.get('/audit-logs', { params: { limit } }),
};

// ============== File Activity APIs ==============
export const activityAPI = {
  getAll: (params = {}) => api.get('/activities', { params }),
  getRecent: (limit = 20) => api.get('/activities/recent', { params: { limit } }),
  getStats: () => api.get('/activities/stats'),
  getByDevice: (deviceId, limit = 50) => api.get(`/activities/device/${deviceId}`, { params: { limit } }),
  clear: (deviceId = null) => api.delete('/activities/clear', { params: deviceId ? { device_id: deviceId } : {} }),
};

// ============== Simulation APIs ==============
export const simulationAPI = {
  connectDevice: () => api.post('/simulation/device'),
  createThreat: (deviceId = null) => 
    api.post('/simulation/threat', null, { params: deviceId ? { device_id: deviceId } : {} }),
  createActivity: (deviceId = null) => 
    api.post('/simulation/activity', null, { params: deviceId ? { device_id: deviceId } : {} }),
  createBulkActivity: (count = 5) => 
    api.post('/simulation/bulk-activity', null, { params: { count } }),
  disconnectDevice: (deviceId) => api.post(`/simulation/disconnect/${deviceId}`),
  seedData: () => api.post('/simulation/seed'),
};

export default api;
