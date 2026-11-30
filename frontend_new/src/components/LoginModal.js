/**
 * WebShield — Split-Card Sign In / Sign Up / Forgot Password Modal
 * Matches WebShield Deep Forest & Alabaster/Mint theme.
 */
import { store } from '../store.js';
import { api } from '../api.js';
import { toast } from './Toast.js';
import { escapeHtml } from '../utils/format.js';

export function renderLoginModal(container, onClose = null) {
  const currentUser = store.getState().user || { name: '', email: '' };

  container.innerHTML = `
    <div class="ws-modal-overlay" id="login-modal-overlay">
      <div class="ws-login-modal">
        <button id="login-close-btn" class="ws-login-close" title="Close">✕</button>

        <!-- Left Dark Forest Panel -->
        <div class="ws-login-left">
          <div class="ws-login-tag">🛡️ WEBSHIELD ENTERPRISE</div>
          <h2>Secure Your Web<br/>Applications</h2>
          <p>
            Create an operator account or sign in to access your security posture workspace, scans, and audit reports.
          </p>

          <div class="ws-login-pills">
            <span class="ws-login-pill">⚡ 12+ Analyzers</span>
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
          <h3 id="auth-modal-heading">Sign in to your workspace.</h3>
          <p class="ws-login-sub" id="auth-modal-sub">New here? Switch to Sign Up to create your account first.</p>

          <!-- Mode Switcher: Sign In / Sign Up -->
          <div id="auth-mode-tabs" style="display: flex; gap: 8px; margin-bottom: 16px;">
            <button type="button" id="tab-signin-btn" class="btn btn-primary" style="flex: 1; min-height: 40px; font-size: 13px;">Sign In</button>
            <button type="button" id="tab-signup-btn" class="btn btn-outline" style="flex: 1; min-height: 40px; font-size: 13px;">Sign Up</button>
          </div>

          <!-- Sign In Form -->
          <form id="ws-login-form" onsubmit="return false;">
            <div class="ws-login-field">
              <input type="email" id="login-email-input" class="input" placeholder="Email Id" value="${escapeHtml(currentUser.email || '')}" required />
            </div>
            <div class="ws-login-field ws-pass-wrap">
              <input type="password" id="login-pass-input" class="input" placeholder="Password" required />
              <button type="button" class="ws-pass-toggle" data-target="login-pass-input" aria-label="Show password" title="Show/Hide password">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
            </div>
            <div style="text-align: right; margin-bottom: 10px;">
              <a href="javascript:void(0)" id="open-forgot-link" style="font-size: 12px; color: var(--mint-500); font-weight: 600; text-decoration: none;">Forgot Password?</a>
            </div>
            <button type="submit" id="login-submit-btn" class="btn btn-primary ws-login-submit">
              SIGN IN
            </button>
          </form>

          <!-- Sign Up Form -->
          <form id="ws-signup-form" onsubmit="return false;" style="display: none;">
            <div class="ws-login-field">
              <input type="text" id="signup-name-input" class="input" placeholder="Full Name" required />
            </div>
            <div class="ws-login-field">
              <input type="email" id="signup-email-input" class="input" placeholder="Email Id" required />
            </div>
            <div class="ws-login-field ws-pass-wrap">
              <input type="password" id="signup-pass-input" class="input" placeholder="Password (min 6 chars)" minlength="6" required />
              <button type="button" class="ws-pass-toggle" data-target="signup-pass-input" aria-label="Show password" title="Show/Hide password">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
            </div>
            <div class="ws-login-field ws-pass-wrap">
              <input type="password" id="signup-confirm-input" class="input" placeholder="Confirm Password" minlength="6" required />
              <button type="button" class="ws-pass-toggle" data-target="signup-confirm-input" aria-label="Show password" title="Show/Hide password">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
            </div>
            <button type="submit" id="signup-submit-btn" class="btn btn-primary ws-login-submit">
              CREATE ACCOUNT
            </button>
          </form>

          <!-- Forgot Password Form -->
          <form id="ws-forgot-form" onsubmit="return false;" style="display: none;">
            <div class="ws-login-field">
              <input type="email" id="forgot-email-input" class="input" placeholder="Registered Email Id" value="${escapeHtml(currentUser.email || '')}" required />
            </div>
            <div id="forgot-otp-section" style="display: none;">
              <div class="ws-login-field">
                <input type="text" id="forgot-otp-input" class="input" placeholder="6-digit OTP" maxlength="6" />
              </div>
              <div class="ws-login-field ws-pass-wrap">
                <input type="password" id="forgot-newpass-input" class="input" placeholder="New Password" minlength="6" />
                <button type="button" class="ws-pass-toggle" data-target="forgot-newpass-input" aria-label="Show password" title="Show/Hide password">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
                </button>
              </div>
            </div>
            <button type="submit" id="forgot-submit-btn" class="btn btn-primary ws-login-submit">
              SEND OTP
            </button>
            <div style="text-align: center; margin-top: 12px;">
              <a href="javascript:void(0)" id="back-to-login-link" style="font-size: 12px; color: var(--text-muted); font-weight: 600; text-decoration: none;">← Back to Sign In</a>
            </div>
          </form>
        </div>
      </div>
    </div>
  `;

  const overlay = container.querySelector('#login-modal-overlay');
  const closeBtn = container.querySelector('#login-close-btn');
  const heading = container.querySelector('#auth-modal-heading');
  const sub = container.querySelector('#auth-modal-sub');
  const modeTabs = container.querySelector('#auth-mode-tabs');
  const tabSigninBtn = container.querySelector('#tab-signin-btn');
  const tabSignupBtn = container.querySelector('#tab-signup-btn');
  const loginForm = container.querySelector('#ws-login-form');
  const signupForm = container.querySelector('#ws-signup-form');
  const forgotForm = container.querySelector('#ws-forgot-form');
  const openForgotLink = container.querySelector('#open-forgot-link');
  const backToLoginLink = container.querySelector('#back-to-login-link');
  const otpSection = container.querySelector('#forgot-otp-section');
  const forgotBtn = container.querySelector('#forgot-submit-btn');
  let otpSent = false;

  function showMode(mode) {
    loginForm.style.display = mode === 'signin' ? 'block' : 'none';
    signupForm.style.display = mode === 'signup' ? 'block' : 'none';
    forgotForm.style.display = mode === 'forgot' ? 'block' : 'none';
    modeTabs.style.display = mode === 'forgot' ? 'none' : 'flex';

    if (mode === 'signin') {
      heading.textContent = 'Sign in to your workspace.';
      sub.textContent = 'New here? Switch to Sign Up to create your account first.';
      tabSigninBtn.className = 'btn btn-primary';
      tabSignupBtn.className = 'btn btn-outline';
    } else if (mode === 'signup') {
      heading.textContent = 'Create your operator account.';
      sub.textContent = 'Your password is stored securely as a salted PBKDF2 hash.';
      tabSigninBtn.className = 'btn btn-outline';
      tabSignupBtn.className = 'btn btn-primary';
    } else {
      heading.textContent = 'Reset your password.';
      sub.textContent = 'Enter your registered email to receive a 6-digit OTP.';
    }
  }

  tabSigninBtn.addEventListener('click', () => showMode('signin'));
  tabSignupBtn.addEventListener('click', () => showMode('signup'));

  if (store.getState().loginModalMode === 'signup') {
    showMode('signup');
  }

  container.querySelectorAll('.ws-pass-toggle').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = container.querySelector(`#${btn.dataset.target}`);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      btn.classList.toggle('active', show);
    });
  });

  if (openForgotLink) {
    openForgotLink.addEventListener('click', () => showMode('forgot'));
  }
  if (backToLoginLink) {
    backToLoginLink.addEventListener('click', () => {
      otpSent = false;
      otpSection.style.display = 'none';
      forgotBtn.textContent = 'SEND OTP';
      showMode('signin');
    });
  }

  if (forgotForm) {
    forgotForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = container.querySelector('#forgot-email-input').value.trim();
      if (!email) { toast.warning('Enter your registered email'); return; }

      if (!otpSent) {
        forgotBtn.disabled = true;
        forgotBtn.textContent = 'SENDING OTP...';
        try {
          const res = await api.forgotPassword(email);
          otpSent = true;
          otpSection.style.display = 'block';
          forgotBtn.textContent = 'RESET PASSWORD';
          toast.success(res.dev_otp ? `OTP sent! (Dev OTP: ${res.dev_otp})` : 'OTP sent to your email!');
        } catch (err) {
          toast.error(err.message || 'Failed to send OTP');
          forgotBtn.textContent = 'SEND OTP';
        } finally {
          forgotBtn.disabled = false;
        }
      } else {
        const otp = container.querySelector('#forgot-otp-input').value.trim();
        const newPassword = container.querySelector('#forgot-newpass-input').value;
        if (!otp || !newPassword) { toast.warning('Enter OTP and new password'); return; }
        forgotBtn.disabled = true;
        forgotBtn.textContent = 'RESETTING...';
        try {
          await api.resetPassword({ email, otp, new_password: newPassword });
          toast.success('Password reset! Please sign in with your new password.');
          backToLoginLink.click();
        } catch (err) {
          toast.error(err.message || 'Password reset failed');
          forgotBtn.textContent = 'RESET PASSWORD';
        } finally {
          forgotBtn.disabled = false;
        }
      }
    });
  }

  function close() {
    store.setState({ loginModalOpen: false });
    if (onClose) onClose();
  }

  closeBtn.addEventListener('click', close);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) close();
  });

  function completeAuth(res, fallbackName) {
    if (typeof localStorage !== 'undefined') {
      if (res.access_token) localStorage.setItem('ws_access_token', res.access_token);
      if (res.refresh_token) localStorage.setItem('ws_refresh_token', res.refresh_token);
    }
    const name = res.name || fallbackName || 'Operator';
    store.setState({
      user: { id: res.id, name, email: res.email, role: res.role || 'Admin' },
      loginModalOpen: false,
    });
    toast.success(`Signed in as ${name} (${res.role || 'Admin'})`);
    if (onClose) onClose();
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = container.querySelector('#login-email-input').value.trim();
    const password = container.querySelector('#login-pass-input').value;
    const submitBtn = container.querySelector('#login-submit-btn');

    if (!email || !password) {
      toast.warning('Please enter Email and Password');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = 'SIGNING IN...';

    try {
      const res = await api.login({ email, password });
      completeAuth(res);
    } catch (err) {
      toast.error(err.message || 'Sign in failed');
      submitBtn.disabled = false;
      submitBtn.textContent = 'SIGN IN';
    }
  });

  signupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = container.querySelector('#signup-name-input').value.trim();
    const email = container.querySelector('#signup-email-input').value.trim();
    const password = container.querySelector('#signup-pass-input').value;
    const confirm = container.querySelector('#signup-confirm-input').value;
    const submitBtn = container.querySelector('#signup-submit-btn');

    if (!name || !email || !password) {
      toast.warning('Please fill in Name, Email, and Password');
      return;
    }
    if (password.length < 6) {
      toast.warning('Password must be at least 6 characters');
      return;
    }
    if (password !== confirm) {
      toast.warning('Passwords do not match');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = 'CREATING ACCOUNT...';

    try {
      const res = await api.register({ name, email, password, role: 'Admin' });
      completeAuth(res, name);
    } catch (err) {
      toast.error(err.message || 'Sign up failed');
      submitBtn.disabled = false;
      submitBtn.textContent = 'CREATE ACCOUNT';
    }
  });
}
