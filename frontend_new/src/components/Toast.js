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

    // Auto-dismiss timer
    if (duration > 0) {
      setTimeout(() => {
        this.dismiss(id);
      }, duration);
    }

    return id;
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
