/**
 * WebShield — Live Scan WebSocket Client
 */
import { store } from './store.js';

class WebSocketClient {
  constructor() {
    this.socket = null;
    this.scanId = null;
    this.reconnectTimer = null;
  }

  connect(scanId = '0', onMessage = null) {
    this.disconnect();
    this.scanId = scanId;

    const envUrl = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_URL)
      ? import.meta.env.VITE_API_URL.replace(/\/+$/, '')
      : '';
    let wsUrl;
    if (envUrl) {
      wsUrl = `${envUrl.replace(/^http/, 'ws')}/ws/scan/${scanId}`;
    } else {
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const host = window.location.host;
      wsUrl = `${protocol}//${host}/ws/scan/${scanId}`;
    }

    try {
      this.socket = new WebSocket(wsUrl);

      this.socket.onopen = () => {
        console.log(`[WS] Connected to live scan channel: ${scanId}`);
      };

      this.socket.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.event === 'progress') {
            store.setState({ scanProgress: data });
          }
          if (onMessage) onMessage(data);
        } catch (e) {
          console.error('[WS] Parse error:', e);
        }
      };

      this.socket.onerror = (err) => {
        console.warn('[WS] Error on connection:', err);
      };

      this.socket.onclose = () => {
        console.log(`[WS] Connection closed for channel ${scanId}`);
      };
    } catch (e) {
      console.error('[WS] Failed to connect:', e);
    }
  }

  disconnect() {
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }
}

export const wsClient = new WebSocketClient();
