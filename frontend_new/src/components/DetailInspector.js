/**
 * WebShield — Detail Inspector Component (Slide-Over Drawer)
 */
import { escapeHtml } from '../utils/format.js';
import { api } from '../api.js';
import { toast } from './Toast.js';

let activeEscHandler = null;

export function renderDetailInspector(container, finding = null, onClose = null) {
  if (activeEscHandler) {
    window.removeEventListener('keydown', activeEscHandler);
    activeEscHandler = null;
  }

  if (!finding) {
    container.innerHTML = `
      <div class="ws-drawer-overlay">
        <div class="ws-drawer-panel"></div>
      </div>
    `;
    return;
  }

  const sevLower = (finding.severity || 'info').toLowerCase();
  
  // Highlight evidence using payload as pattern if available
  let highlightedEvidence = escapeHtml(finding.evidence || 'No raw evidence captured.');
  if (finding.payload && finding.evidence) {
    try {
      const escapedPayload = finding.payload.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(`(${escapedPayload})`, 'gi');
      highlightedEvidence = escapeHtml(finding.evidence).replace(
        regex,
        '<span class="code-highlight">$1</span>'
      );
    } catch (e) {
      // fallback
    }
  }

  container.innerHTML = `
    <div class="ws-drawer-overlay open" id="inspector-overlay">
      <div class="ws-drawer-panel" id="inspector-panel">
        <!-- Header -->
        <div class="ws-drawer-header">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
            <span class="pill pill-${sevLower}">${finding.severity || 'Info'}</span>
            <span style="font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);">
              ${finding.finding_id || 'WS-000'}
            </span>
            <h3 style="font-size: 16px; margin: 0; color: var(--text-primary); font-weight: 700; width: 100%;">
              ${escapeHtml(finding.title)}
            </h3>
          </div>
          <button id="close-inspector-btn" class="btn-icon" style="flex-shrink: 0;" aria-label="Close">✕</button>
        </div>

        <!-- Body -->
        <div class="ws-drawer-body">
          <!-- 6-Column Metadata Grid -->
          <div class="card" style="margin-bottom: 20px; background: var(--bg-subtle); padding: 12px;">
            <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; font-size: 12px;">
              <div>
                <span style="color: var(--text-muted); display: block; font-size: 10px; text-transform: uppercase;">Category</span>
                <strong>${escapeHtml(finding.category || 'General')}</strong>
              </div>
              <div>
                <span style="color: var(--text-muted); display: block; font-size: 10px; text-transform: uppercase;">Confidence</span>
                <span class="pill pill-safe" style="font-size: 10px; padding: 2px 6px;">${finding.confidence || 'Firm'}</span>
              </div>
              <div>
                <span style="color: var(--text-muted); display: block; font-size: 10px; text-transform: uppercase;">Method</span>
                <code>${escapeHtml(finding.method || 'GET')}</code>
              </div>
              <div style="grid-column: span 2;">
                <span style="color: var(--text-muted); display: block; font-size: 10px; text-transform: uppercase;">Endpoint</span>
                <code style="word-break: break-all;">${escapeHtml(finding.endpoint || '/')}</code>
              </div>
              <div>
                <span style="color: var(--text-muted); display: block; font-size: 10px; text-transform: uppercase;">Parameter</span>
                <code>${escapeHtml(finding.parameter || '—')}</code>
              </div>
            </div>
          </div>

          <!-- 3 Tabs -->
          <div class="ws-tabs" id="inspector-tabs">
            <button class="ws-tab-btn active" data-tab="tab-evidence">Evidence & Payload</button>
            <button class="ws-tab-btn" data-tab="tab-remediation">Remediation</button>
            <button class="ws-tab-btn" data-tab="tab-raw">Raw JSON</button>
          </div>

          <!-- Tab Content 1: Evidence & Payload -->
          <div id="tab-evidence" class="inspector-tab-content" style="display: block;">
            <div style="margin-bottom: 16px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <label style="font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">
                  Injected Probe / Payload
                </label>
                <button class="btn btn-ghost copy-btn" data-copy="payload" style="padding: 2px 8px; font-size: 11px;">Copy</button>
              </div>
              <div class="code-box">
                <code>${escapeHtml(finding.payload || 'N/A (Passive / Header inspection)')}</code>
              </div>
            </div>

            <div>
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <label style="font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">
                  Captured Evidence & Matches
                </label>
                <button class="btn btn-ghost copy-btn" data-copy="evidence" style="padding: 2px 8px; font-size: 11px;">Copy</button>
              </div>
              <div class="code-box" style="max-height: 220px;">
                <pre style="margin: 0; white-space: pre-wrap;"><code>${highlightedEvidence}</code></pre>
              </div>
            </div>
          </div>

          <!-- Tab Content 2: Remediation -->
          <div id="tab-remediation" class="inspector-tab-content" style="display: none;">
            <div class="callout" style="margin-bottom: 16px;">
              <strong style="color: var(--forest); display: block; margin-bottom: 4px;">Recommended Remediation:</strong>
              ${escapeHtml(finding.remediation || 'Apply defensive parameter encoding, strict input validation, and secure headers.')}
            </div>

            <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 16px; flex-wrap: wrap;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <select id="ai-tech-stack" class="select" style="width: auto; padding: 6px 10px; font-size: 12px;">
                  <option value="Flask">Flask</option>
                  <option value="FastAPI">FastAPI</option>
                  <option value="Django">Django</option>
                  <option value="Express">Express.js</option>
                </select>
                <button id="ai-fix-btn" class="btn btn-primary" style="font-size: 12px; padding: 7px 14px;">
                  ✨ Explain &amp; Fix with AI
                </button>
              </div>
              <button class="btn btn-secondary copy-btn" data-copy="remediation" style="font-size: 12px;">
                Copy Fix Guidelines
              </button>
            </div>

            <div id="ai-fix-result" style="display: none; margin-bottom: 16px;"></div>

            <!-- Interactive Ask AI Q&A -->
            <div style="margin-bottom: 16px; padding: 12px; border: 1px solid var(--border-soft); border-radius: 10px; background: var(--bg-subtle);">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px;">
                <span style="font-size: 12px; font-weight: 700; color: var(--text-primary);">💬 AI Security Mentor</span>
                <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                  <button type="button" class="btn btn-outline ai-chip-btn" data-q="Explain this vulnerability in simple terms with a real-world attack example." style="font-size: 11px; padding: 4px 9px;">🔍 Explain Simply</button>
                  <button type="button" id="ai-why-safe-btn" class="btn btn-outline" style="font-size: 11px; padding: 4px 9px;">🛡️ Why Fix &amp; Safe?</button>
                  <button type="button" class="btn btn-outline ai-chip-btn" data-q="What exact next step should I take right now to fix and verify this?" style="font-size: 11px; padding: 4px 9px;">🎯 Next Step?</button>
                  <button type="button" class="btn btn-outline ai-chip-btn" data-q="Should I prioritize this first or after other issues? What is the real impact?" style="font-size: 11px; padding: 4px 9px;">⚡ Priority?</button>
                </div>
              </div>
              <div style="display: flex; gap: 8px;">
                <input type="text" id="ai-ask-input" class="input" placeholder="e.g. Isse kya nuksan ho sakta hai?" style="flex: 1; min-height: 38px; font-size: 12.5px;" />
                <button type="button" id="ai-ask-btn" class="btn btn-primary" style="min-height: 38px; padding: 0 14px; font-size: 12px;">Ask</button>
              </div>
              <div id="ai-ask-result" style="display: none; margin-top: 10px; font-size: 12.5px; color: var(--text-primary); line-height: 1.5;"></div>
            </div>

            <label style="font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); display: block; margin-bottom: 6px;">
              Defensive Implementation Example
            </label>
            <div class="code-box">
              <pre style="margin: 0;"><code># Defensive Header / Parameter Validation Snippet
# Ensure strict allowlist validation and contextual output encoding.
response.headers['X-Content-Type-Options'] = 'nosniff'
response.headers['Content-Security-Policy'] = "default-src 'self'"</code></pre>
            </div>
          </div>

          <!-- Tab Content 3: Raw JSON -->
          <div id="tab-raw" class="inspector-tab-content" style="display: none;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <label style="font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">
                Normalized Finding Object
              </label>
              <button class="btn btn-ghost copy-btn" data-copy="raw-json" style="padding: 2px 8px; font-size: 11px;">Copy JSON</button>
            </div>
            <div class="code-box" style="max-height: 320px;">
              <pre style="margin: 0;"><code>${escapeHtml(JSON.stringify(finding, null, 2))}</code></pre>
            </div>
          </div>
        </div>

        <!-- Footer -->
        <div class="ws-drawer-footer">
          <button id="mark-fixed-btn" class="btn btn-ghost" style="font-size: 12px;">
            Mark as Fixed
          </button>
          <button id="export-finding-btn" class="btn btn-secondary" style="font-size: 12px;">
            Export Finding (JSON)
          </button>
        </div>
      </div>
    </div>
  `;

  // Close actions
  const overlay = container.querySelector('#inspector-overlay');
  const panel = container.querySelector('#inspector-panel');
  const closeBtn = container.querySelector('#close-inspector-btn');

  function handleClose() {
    overlay.classList.remove('open');
    if (activeEscHandler) {
      window.removeEventListener('keydown', activeEscHandler);
      activeEscHandler = null;
    }
    if (onClose) onClose();
  }

  closeBtn.addEventListener('click', handleClose);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) handleClose();
  });

  activeEscHandler = (e) => {
    if (e.key === 'Escape') handleClose();
  };
  window.addEventListener('keydown', activeEscHandler);

  // Tab switching
  container.querySelectorAll('#inspector-tabs .ws-tab-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      container.querySelectorAll('#inspector-tabs .ws-tab-btn').forEach(b => b.classList.remove('active'));
      container.querySelectorAll('.inspector-tab-content').forEach(c => c.style.display = 'none');

      btn.classList.add('active');
      const tabId = btn.getAttribute('data-tab');
      const activeContent = container.querySelector(`#${tabId}`);
      if (activeContent) activeContent.style.display = 'block';
    });
  });

  // Copy buttons
  container.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const type = e.currentTarget.getAttribute('data-copy');
      let textToCopy = '';
      if (type === 'payload') textToCopy = finding.payload || '';
      else if (type === 'evidence') textToCopy = finding.evidence || '';
      else if (type === 'remediation') textToCopy = finding.remediation || '';
      else if (type === 'raw-json') textToCopy = JSON.stringify(finding, null, 2);

      navigator.clipboard.writeText(textToCopy).then(() => {
        toast.success(`Copied ${type} to clipboard!`);
      }).catch(() => {
        toast.error('Failed to copy text.');
      });
    });
  });

  // Export finding button
  container.querySelector('#export-finding-btn').addEventListener('click', () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(finding, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `${finding.finding_id || 'finding'}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    toast.success(`Exported ${finding.finding_id || 'finding'}.json`);
  });

  // Mark as fixed
  container.querySelector('#mark-fixed-btn').addEventListener('click', () => {
    toast.info('Status updated: Verification pending next scan.');
  });

  // AI Explain & Fix button
  const aiFixBtn = container.querySelector('#ai-fix-btn');
  const aiResultBox = container.querySelector('#ai-fix-result');
  const aiStackSelect = container.querySelector('#ai-tech-stack');
  if (aiFixBtn && aiResultBox) {
    aiFixBtn.addEventListener('click', async () => {
      const stack = aiStackSelect ? aiStackSelect.value : 'Flask';
      aiFixBtn.disabled = true;
      aiFixBtn.textContent = '⏳ Generating AI Patch...';
      aiResultBox.style.display = 'block';
      aiResultBox.innerHTML = `<div class="skeleton" style="height: 90px; border-radius: var(--radius-md);"></div>`;

      try {
        const res = await api.aiFix({ finding, tech_stack: stack });
        aiResultBox.innerHTML = `
          <div class="callout" style="margin-bottom: 10px; border-left-color: var(--emerald);">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
              <strong style="color: var(--forest);">✨ AI Explanation (${escapeHtml(res.tech_stack || stack)})</strong>
              <span class="pill pill-safe" style="font-size: 10px;">${escapeHtml(res.source || 'ai')}</span>
            </div>
            <div style="font-size: 12.5px;">${escapeHtml(res.explanation || '')}</div>
          </div>
          <div class="code-box">
            <button id="copy-ai-patch-btn" class="btn btn-ghost copy-btn" style="padding: 2px 8px; font-size: 11px;">Copy Patch</button>
            <pre style="margin: 0;"><code>${escapeHtml(res.code_patch || '')}</code></pre>
          </div>
        `;
        const copyPatchBtn = aiResultBox.querySelector('#copy-ai-patch-btn');
        if (copyPatchBtn) {
          copyPatchBtn.addEventListener('click', () => {
            navigator.clipboard?.writeText(res.code_patch || '').then(() => {
              toast.success('AI code patch copied!');
            });
          });
        }
      } catch (err) {
        aiResultBox.innerHTML = `<div style="color: var(--sev-critical); font-size: 12px;">AI fix failed: ${escapeHtml(err.message)}</div>`;
      } finally {
        aiFixBtn.disabled = false;
        aiFixBtn.innerHTML = '✨ Explain &amp; Fix with AI';
      }
    });
  }

  // Ask AI Q&A handlers
  const aiAskInput = container.querySelector('#ai-ask-input');
  const aiAskBtn = container.querySelector('#ai-ask-btn');
  const aiWhyBtn = container.querySelector('#ai-why-safe-btn');
  const aiAskResult = container.querySelector('#ai-ask-result');

  async function runAskAI(questionText) {
    if (!aiAskResult) return;
    aiAskResult.style.display = 'block';
    aiAskResult.innerHTML = '<span style="color: var(--text-muted);">Thinking...</span>';
    if (aiAskBtn) aiAskBtn.disabled = true;
    if (aiWhyBtn) aiWhyBtn.disabled = true;
    try {
      const res = await api.aiAsk({ finding, question: questionText });
      const formatted = escapeHtml(res.answer || '')
        .replace(/`([^`]+)`/g, '<code style="background:var(--bg-subtle);padding:1px 5px;border-radius:4px;font-size:11.5px;word-break:break-all;">$1</code>')
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/\b(Priority|Simple Explanation|Real Attack|Next Steps|Why Fix[^:]*|How It Stays Safe|Where to add[^:]*|Regarding[^:]*):/g, '<strong>$1:</strong>')
        .replace(/\n/g, '<br/>');
      aiAskResult.innerHTML = `
        <div style="padding: 12px 14px; border-radius: 8px; background: var(--bg-surface); border: 1px solid var(--border-soft); line-height: 1.65; overflow-wrap: anywhere; word-break: break-word;">
          <div>${formatted}</div>
        </div>
      `;
    } catch (err) {
      aiAskResult.innerHTML = `<span style="color: var(--sev-critical);">Failed: ${escapeHtml(err.message)}</span>`;
    } finally {
      if (aiAskBtn) aiAskBtn.disabled = false;
      if (aiWhyBtn) aiWhyBtn.disabled = false;
    }
  }

  if (aiWhyBtn) {
    aiWhyBtn.addEventListener('click', () => {
      runAskAI('Why should I fix this vulnerability and how does the fix keep my application safe?');
    });
  }
  container.querySelectorAll('.ai-chip-btn').forEach((chip) => {
    chip.addEventListener('click', () => runAskAI(chip.dataset.q));
  });
  if (aiAskBtn && aiAskInput) {
    aiAskBtn.addEventListener('click', () => {
      const q = aiAskInput.value.trim();
      if (!q) { toast.warning('Type a question first'); return; }
      runAskAI(q);
    });
    aiAskInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') aiAskBtn.click();
    });
  }
}
