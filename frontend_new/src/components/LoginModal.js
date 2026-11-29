/**
 * WebShield — Split-Card Login / Switch Operator Modal
 * Matches WebShield Deep Forest & Alabaster/Mint theme.
 * Fields: Name, Email, Password (no OTP).
 */
import { store } from '../store.js';
import { api } from '../api.js';
import { toast } from './Toast.js';
import { escapeHtml } from '../utils/format.js';

export function renderLoginModal(container, onClose = null) {
  const currentUser = store.getState().user || { name: 'Parmanand Sahu', email: '' };

  container.innerHTML = `
    <div class="ws-modal-overlay" id="login-modal-overlay">
      <div class="ws-login-modal">
        <button id="login-close-btn" class="ws-login-close" title="Close">✕</button>

        <!-- Left Dark Forest Panel -->
        <div class="ws-login-left">
          <div class="ws-login-tag">🛡️ WEBSHIELD ENTERPRISE</div>
          <h2>Secure Your Web<br/>Applications</h2>
          <p>
            Sign in or switch your operator profile to personalize your security posture workspace and audit reports.
          </p>

          <div class="ws-login-pills">
            <span class="ws-login-pill">⚡ 8 Analyzers</span>
            <span class="ws-login-pill">🛡️ Real-time Audit</span>
            <span class="ws-login-pill">📊 Fix Verification</span>
          </div>

          <div class="ws-login-graphic">
            <svg width="72" height="84" viewBox="0 0 100 120" fill="none">
              <path d="M50 2L95 18V68C95 96 50 118 50 118C50 118 5 96 5 68V18L50 2Z" fill="url(#loginShieldGrad)" stroke="#88D8B0" stroke-width="3"/>
              <path d="M42 46V38C42 33.58 45.58 30 50 30C54.42 30 58 33.58 58 38V46" stroke="#FFFFFF" stroke-width="4.5" stroke-linecap="round"/>
              <rect x="36" y="46" width="28" height="22" rx="5" fill="#FFFFFF"/>
              <circle cx="50" cy="55" r="2.5" fill="#122C21"/>
              <defs>
                <linearGradient id="loginShieldGrad" x1="50" y1="2" x2="50" y2="118" gradientUnits="userSpaceOnUse">
                  <stop stop-color="#4EA87D"/>
                  <stop offset="1" stop-color="#122C21"/>
                </linearGradient>
              </defs>
            </svg>
          </div>
        </div>

        <!-- Right Form Panel -->
        <div class="ws-login-right">
          <div class="ws-login-eyebrow">OPERATOR ACCESS</div>
          <h3>Sign in to your workspace.</h3>
          <p class="ws-login-sub">Enter your details below to switch or update your active profile.</p>

          <form id="ws-login-form" onsubmit="return false;">
            <div class="ws-login-field">
              <input type="text" id="login-name-input" class="input" placeholder="Name" value="${escapeHtml(currentUser.name || '')}" required />
            </div>
            <div class="ws-login-field">
              <input type="email" id="login-email-input" class="input" placeholder="Email Id" value="${escapeHtml(currentUser.email || '')}" required />
            </div>
            <div class="ws-login-field">
              <input type="password" id="login-pass-input" class="input" placeholder="Password" required />
            </div>
            <button type="submit" class="btn btn-primary ws-login-submit">
              SIGN IN
            </button>
          </form>
        </div>
      </div>
    </div>
  `;

  const overlay = container.querySelector('#login-modal-overlay');
  const closeBtn = container.querySelector('#login-close-btn');
  const form = container.querySelector('#ws-login-form');

  function close() {
    store.setState({ loginModalOpen: false });
    if (onClose) onClose();
  }

  closeBtn.addEventListener('click', close);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) close();
  });

  form.addEventListener('submit', async () => {
    const name = container.querySelector('#login-name-input').value.trim();
    const email = container.querySelector('#login-email-input').value.trim();
    const password = container.querySelector('#login-pass-input').value;
    const submitBtn = container.querySelector('.ws-login-submit');

    if (!name || !email || !password) {
      toast.warning('Please fill in Name, Email, and Password');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = 'SIGNING IN...';

    try {
      const res = await api.login({ name, email, password });
      if (typeof localStorage !== 'undefined') {
        if (res.access_token) localStorage.setItem('ws_access_token', res.access_token);
        if (res.refresh_token) localStorage.setItem('ws_refresh_token', res.refresh_token);
      }
      store.setState({
        user: { id: res.id, name: res.name, email: res.email, role: res.role || 'Admin' },
        loginModalOpen: false,
      });
      toast.success(`Signed in as ${res.name} (${res.role || 'Admin'})`);
      if (onClose) onClose();
    } catch (err) {
      toast.error(err.message || 'Authentication failed');
      submitBtn.disabled = false;
      submitBtn.textContent = 'SIGN IN';
    }
  });
}
