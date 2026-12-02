/* AES-256-GCM Encryption & Decryption page controller */

document.addEventListener('DOMContentLoaded', () => {
  const {
    apiFetch,
    copyText,
    escapeHtml,
    formatBytes,
    setButtonLoading,
    setupDropzone,
    showToast,
    uploadWithProgress,
  } = window.CipherVault;

  const encryptZone = setupDropzone({
    dropzoneId: 'encrypt-dropzone',
    inputId: 'encrypt-file-input',
    browseBtnId: 'encrypt-browse-btn',
    pillId: 'encrypt-file-pill',
    nameId: 'encrypt-file-name',
    sizeId: 'encrypt-file-size',
  });

  const decryptZone = setupDropzone({
    dropzoneId: 'decrypt-dropzone',
    inputId: 'decrypt-file-input',
    browseBtnId: 'decrypt-browse-btn',
    pillId: 'decrypt-file-pill',
    nameId: 'decrypt-file-name',
    sizeId: 'decrypt-file-size',
  });

  const keySelect = document.getElementById('encrypt-key-select');

  async function loadAesKeys() {
    if (!keySelect) return;
    try {
      const res = await apiFetch('/keys?type=AES');
      const current = keySelect.value;
      keySelect.innerHTML =
        '<option value="">Auto-generate new 256-bit AES key in Key Vault (Recommended)</option>';
      (res.keys || []).forEach((k) => {
        const opt = document.createElement('option');
        opt.value = k.key_id;
        opt.textContent = `${k.key_id}${k.label ? ` — ${k.label}` : ''}`;
        keySelect.appendChild(opt);
      });
      if (current) keySelect.value = current;
    } catch {
      // Keep default auto-generate option
    }
  }

  loadAesKeys();

  const encryptForm = document.getElementById('encrypt-form');
  const encryptBtn = document.getElementById('encrypt-submit-btn');
  const encryptResult = document.getElementById('encrypt-result');
  const encProgWrap = document.getElementById('encrypt-progress-wrap');
  const encProgBar = document.getElementById('encrypt-progress-bar');
  const encProgPct = document.getElementById('encrypt-progress-pct');

  encryptForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = encryptZone.getFile();
    if (!file) {
      showToast('Please select a file to encrypt.', 'error');
      return;
    }

    const fd = new FormData();
    fd.append('file', file);
    if (keySelect && keySelect.value) {
      fd.append('key_id', keySelect.value);
    }

    encProgWrap.classList.remove('hidden');
    encProgBar.style.width = '10%';
    encProgPct.textContent = '10%';
    encryptResult.classList.add('hidden');
    setButtonLoading(encryptBtn, true, 'Encrypting...');

    try {
      const data = await uploadWithProgress('/encrypt', fd, (pct) => {
        encProgBar.style.width = `${pct}%`;
        encProgPct.textContent = `${pct}%`;
      });

      encryptResult.className = 'result-box success';
      encryptResult.innerHTML = `
        <div class="result-header">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="20 6 9 17 4 12"/></svg>
          <span>${escapeHtml(data.message)}</span>
        </div>
        <p style="font-size:0.84rem;color:var(--text-secondary);margin-bottom:10px;">
          Output: <strong style="color:#fff;">${escapeHtml(data.encrypted_name)}</strong> (${formatBytes(data.encrypted_size)})
        </p>
        <div style="font-size:0.78rem;color:var(--text-muted);margin-bottom:5px;">Generated Vault Key ID (save this to decrypt later):</div>
        <div class="code-display">${escapeHtml(data.key_id)}</div>
        <div class="action-row">
          <a href="${escapeHtml(data.download_url)}" class="btn btn-primary btn-sm">Download Encrypted File</a>
          <button type="button" id="copy-enc-key-btn" class="btn btn-secondary btn-sm">Copy Key ID</button>
        </div>
      `;
      encryptResult.classList.remove('hidden');
      document.getElementById('copy-enc-key-btn').addEventListener('click', () => {
        copyText(data.key_id, 'AES Key ID');
      });

      // Autofill decrypt key ID field for convenience
      const decKeyInput = document.getElementById('decrypt-key-id');
      if (decKeyInput && !decKeyInput.value) {
        decKeyInput.value = data.key_id;
      }

      showToast('File encrypted with AES-256-GCM.', 'success');
      loadAesKeys();
    } catch (err) {
      encryptResult.className = 'result-box error';
      encryptResult.innerHTML = `
        <div class="result-header"><span>Encryption Failed</span></div>
        <p style="font-size:0.86rem;">${escapeHtml(err.message)}</p>
      `;
      encryptResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(encryptBtn, false);
    }
  });

  const decryptForm = document.getElementById('decrypt-form');
  const decryptBtn = document.getElementById('decrypt-submit-btn');
  const decryptResult = document.getElementById('decrypt-result');
  const decProgWrap = document.getElementById('decrypt-progress-wrap');
  const decProgBar = document.getElementById('decrypt-progress-bar');
  const decProgPct = document.getElementById('decrypt-progress-pct');

  decryptForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = decryptZone.getFile();
    const keyId = document.getElementById('decrypt-key-id').value.trim();

    if (!file) {
      showToast('Please upload an encrypted .enc file.', 'error');
      return;
    }
    if (!keyId) {
      showToast('Please enter the corresponding Key ID.', 'error');
      return;
    }

    const fd = new FormData();
    fd.append('file', file);
    fd.append('key_id', keyId);

    decProgWrap.classList.remove('hidden');
    decProgBar.style.width = '15%';
    decProgPct.textContent = '15%';
    decryptResult.classList.add('hidden');
    setButtonLoading(decryptBtn, true, 'Decrypting...');

    try {
      const data = await uploadWithProgress('/decrypt', fd, (pct) => {
        decProgBar.style.width = `${pct}%`;
        decProgPct.textContent = `${pct}%`;
      });

      decryptResult.className = 'result-box success';
      decryptResult.innerHTML = `
        <div class="result-header">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="20 6 9 17 4 12"/></svg>
          <span>${escapeHtml(data.message)}</span>
        </div>
        <p style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:10px;">
          Recovered File: <strong style="color:#fff;">${escapeHtml(data.original_name)}</strong> (${formatBytes(data.decrypted_size)})
        </p>
        <div class="action-row">
          <a href="${escapeHtml(data.download_url)}" class="btn btn-primary btn-sm">Download Decrypted File</a>
        </div>
      `;
      decryptResult.classList.remove('hidden');
      showToast('File decrypted and authenticated.', 'success');
    } catch (err) {
      decryptResult.className = 'result-box error';
      decryptResult.innerHTML = `
        <div class="result-header">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
          <span>Decryption Rejected</span>
        </div>
        <p style="font-size:0.86rem;">${escapeHtml(err.message)}</p>
      `;
      decryptResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(decryptBtn, false);
    }
  });
});
