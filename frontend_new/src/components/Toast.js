/**
 * WebShield — Toast Notification System Component & API
 */

class ToastManager {
  constructor() {
    this.toasts = [];
    this.container = null;
    this.counter = 0;
  }

  init(containerEl) {
    this.container = containerEl;
  }

  show(message, type = 'info', duration = 4000) {
    const id = ++this.counter;
    const toast = { id, message, type, duration, removing: false };

    // Max 3 visible — remove oldest if needed
    if (this.toasts.length >= 3) {
      this.dismiss(this.toasts[0].id);
    }

    this.toasts.push(toast);
    this.render();
    this._recordNotification(message, type);

    // Auto-dismiss timer
    if (duration > 0) {
      setTimeout(() => {
        this.dismiss(id);
      }, duration);
    }

    return id;
  }

  _recordNotification(message, type) {
    try {
      const msg = String(message || '').trim();
      if (!msg) return;
      const lower = msg.toLowerCase();
      const noisy = ['copied', 'signed out', 'initiated', 'exporting', 'testing', 'reloading'];
      if (noisy.some((word) => lower.includes(word))) return;

      const important =
        type === 'error' ||
        type === 'warning' ||
        /scan|vulnerab|finding|fix|verif|password|account|otp|delet|report|audit|welcome|signed in|created|updated|saved/i.test(msg);
      if (!important) return;

      const raw = localStorage.getItem('ws_notifications');
      const prev = raw ? JSON.parse(raw) : [];
      const list = Array.isArray(prev) ? prev : [];
      const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const next = [{ id: Date.now(), message: msg, type, time }, ...list].slice(0, 25);
      localStorage.setItem('ws_notifications', JSON.stringify(next));
      window.dispatchEvent(new CustomEvent('ws:notifications', { detail: next }));
    } catch {
      // Ignore storage errors
    }
  }

  success(msg, duration = 4000) {
    return this.show(msg, 'success', duration);
  }

  error(msg, duration = 5000) {
    return this.show(msg, 'error', duration);
  }

  warning(msg, duration = 4000) {
    return this.show(msg, 'warning', duration);
  }

  info(msg, duration = 4000) {
    return this.show(msg, 'info', duration);
  }

  dismiss(id) {
    const t = this.toasts.find(x => x.id === id);
    if (!t || t.removing) return;
    t.removing = true;
    this.render();

    setTimeout(() => {
      this.toasts = this.toasts.filter(x => x.id !== id);
      this.render();
    }, 250);
  }

  render() {
    if (!this.container) {
      this.container = document.getElementById('toast-container');
      if (!this.container) return;
    }

    if (this.toasts.length === 0) {
      this.container.innerHTML = '';
      return;
    }

    const icons = {
      success: '✓',
      error: '✕',
      warning: '⚠',
      info: 'ℹ',
    };

    this.container.innerHTML = `
      <div class="toast-stack">
        ${this.toasts.map(t => `
          <div class="ws-toast ws-toast-${t.type} ${t.removing ? 'ws-toast-exit' : ''}" data-id="${t.id}">
            <div class="ws-toast-icon">${icons[t.type] || 'ℹ'}</div>
            <div class="ws-toast-message">${t.message}</div>
            <button class="ws-toast-close" data-id="${t.id}" aria-label="Close">×</button>
            <div class="ws-toast-progress" style="animation-duration: ${t.duration}ms;"></div>
          </div>
        `).join('')}
      </div>
    `;

    this.container.querySelectorAll('.ws-toast-close').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const id = parseInt(e.currentTarget.getAttribute('data-id'), 10);
        this.dismiss(id);
      });
    });
  }
}

export const toast = new ToastManager();

export function renderToast(container) {
  toast.init(container);
  toast.render();
}
