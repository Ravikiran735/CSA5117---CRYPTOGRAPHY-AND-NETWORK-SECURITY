/* Shared CipherVault client utilities: CSRF, toast, modals, dropzones, safe DOM helpers */

window.CipherVault = (() => {
  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str == null ? '' : String(str);
    return div.innerHTML;
  }

  function formatBytes(bytes) {
    const num = Number(bytes) || 0;
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    const dotColor =
      type === 'success' ? '#10b981' : type === 'error' ? '#ef4444' : '#00f0ff';

    toast.innerHTML = `
      <span style="width:9px;height:9px;border-radius:50%;background:${dotColor};margin-top:6px;flex-shrink:0;"></span>
      <div style="font-size:0.86rem;color:#f8fafc;line-height:1.45;">${escapeHtml(message)}</div>
    `;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(8px)';
      toast.style.transition = 'all 0.2s ease';
      setTimeout(() => toast.remove(), 220);
    }, 4200);
  }

  async function copyText(text, label = 'Value') {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copied to clipboard.`, 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(`${label} copied to clipboard.`, 'success');
    }
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const headers = new Headers(options.headers || {});
    if (method !== 'GET' && method !== 'HEAD') {
      headers.set('X-CSRFToken', getCsrfToken());
    }

    const res = await fetch(url, {
      ...options,
      method,
      headers,
      credentials: 'same-origin',
    });

    const data = await res.json().catch(() => ({
      success: false,
      error: `Unexpected server response (${res.status})`,
    }));

    if (!res.ok || data.success === false) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function uploadWithProgress(url, formData, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', url, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('X-CSRFToken', getCsrfToken());

      xhr.upload.onprogress = (evt) => {
        if (evt.lengthComputable && typeof onProgress === 'function') {
          const pct = Math.min(90, Math.round((evt.loaded / evt.total) * 90));
          onProgress(pct);
        }
      };

      xhr.onload = () => {
        if (typeof onProgress === 'function') onProgress(100);
        try {
          const data = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300 && data.success !== false) {
            resolve(data);
          } else {
            reject(new Error(data.error || `Operation failed (${xhr.status})`));
          }
        } catch {
          reject(new Error(`Server error (${xhr.status})`));
        }
      };

      xhr.onerror = () => reject(new Error('Network error while communicating with CipherVault.'));
      xhr.send(formData);
    });
  }

  function setButtonLoading(btn, loading, loadingText = 'Processing...') {
    if (!btn) return;
    if (loading) {
      btn.dataset.origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<span class="spinner"></span><span>${escapeHtml(loadingText)}</span>`;
    } else {
      btn.disabled = false;
      if (btn.dataset.origHtml) {
        btn.innerHTML = btn.dataset.origHtml;
      }
    }
  }

  function setupDropzone({ dropzoneId, inputId, browseBtnId, pillId, nameId, sizeId, onFileSelected }) {
    const dropzone = document.getElementById(dropzoneId);
    const input = document.getElementById(inputId);
    const browseBtn = document.getElementById(browseBtnId);
    const pill = document.getElementById(pillId);
    const nameEl = document.getElementById(nameId);
    const sizeEl = document.getElementById(sizeId);

    if (!dropzone || !input) return { getFile: () => null };

    let selectedFile = null;

    function updateFile(file) {
      if (!file) return;
      selectedFile = file;
      if (nameEl) nameEl.textContent = file.name;
      if (sizeEl) sizeEl.textContent = formatBytes(file.size);
      if (pill) pill.classList.remove('hidden');
      if (typeof onFileSelected === 'function') onFileSelected(file);
    }

    if (browseBtn) {
      browseBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        input.click();
      });
    }

    dropzone.addEventListener('click', () => input.click());
    dropzone.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        input.click();
      }
    });

    input.addEventListener('change', () => {
      if (input.files && input.files[0]) {
        updateFile(input.files[0]);
      }
    });

    ['dragenter', 'dragover'].forEach((evtName) => {
      dropzone.addEventListener(evtName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add('drag-over');
      });
    });

    ['dragleave', 'drop'].forEach((evtName) => {
      dropzone.addEventListener(evtName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('drag-over');
      });
    });

    dropzone.addEventListener('drop', (e) => {
      const files = e.dataTransfer ? e.dataTransfer.files : null;
      if (files && files[0]) {
        updateFile(files[0]);
      }
    });

    return {
      getFile: () => selectedFile,
    };
  }

  function confirmDialog({ title = 'Confirm Action', message = 'Are you sure?', confirmLabel = 'Delete' }) {
    return new Promise((resolve) => {
      const modal = document.getElementById('confirm-modal');
      const titleEl = document.getElementById('confirm-modal-title');
      const bodyEl = document.getElementById('confirm-modal-body');
      const okBtn = document.getElementById('confirm-ok-btn');
      const cancelBtn = document.getElementById('confirm-cancel-btn');

      if (!modal) {
        resolve(window.confirm(message));
        return;
      }

      titleEl.textContent = title;
      bodyEl.textContent = message;
      okBtn.textContent = confirmLabel;
      modal.classList.remove('hidden');

      function cleanup(result) {
        modal.classList.add('hidden');
        okBtn.removeEventListener('click', onOk);
        cancelBtn.removeEventListener('click', onCancel);
        modal.removeEventListener('click', onBackdrop);
        resolve(result);
      }

      function onOk() { cleanup(true); }
      function onCancel() { cleanup(false); }
      function onBackdrop(e) {
        if (e.target === modal) cleanup(false);
      }

      okBtn.addEventListener('click', onOk);
      cancelBtn.addEventListener('click', onCancel);
      modal.addEventListener('click', onBackdrop);
    });
  }

  // Mobile sidebar + logout binding
  document.addEventListener('DOMContentLoaded', () => {
    const sidebar = document.getElementById('app-sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    const menuBtn = document.getElementById('mobile-menu-btn');

    if (menuBtn && sidebar && backdrop) {
      menuBtn.addEventListener('click', () => {
        sidebar.classList.toggle('open');
        backdrop.classList.toggle('open');
      });
      backdrop.addEventListener('click', () => {
        sidebar.classList.remove('open');
        backdrop.classList.remove('open');
      });
    }

    const logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', async () => {
        try {
          await apiFetch('/api/auth/logout', { method: 'POST' });
          showToast('Signed out successfully.', 'success');
          window.location.href = '/login';
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    }
  });

  return {
    apiFetch,
    confirmDialog,
    copyText,
    escapeHtml,
    formatBytes,
    setButtonLoading,
    setupDropzone,
    showToast,
    uploadWithProgress,
  };
})();
