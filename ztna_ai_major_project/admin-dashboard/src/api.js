import axios from 'axios';

export const GATEWAY_URL = import.meta.env.VITE_GATEWAY_URL || 'http://127.0.0.1:5000';

export const api = axios.create({
  baseURL: GATEWAY_URL,
  timeout: 8000,
});

export function setAdminToken(token) {
  if (token) {
    api.defaults.headers.common.Authorization = `Bearer ${token}`;
  } else {
    delete api.defaults.headers.common.Authorization;
  }
}
