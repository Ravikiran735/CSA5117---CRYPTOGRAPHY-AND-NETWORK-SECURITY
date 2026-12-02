/* RSA Key Generation, Digital Signing & Verification controller */

document.addEventListener('DOMContentLoaded', () => {
  const {
    apiFetch,
    copyText,
    escapeHtml,
    setButtonLoading,
    setupDropzone,
    showToast,
  } = window.CipherVault;

  const signSelect = document.getElementById('sign-key-select');
  const verifySelect = document.getElementById('verify-key-select');

  async function loadRsaKeys() {
    try {
      const res = await apiFetch('/keys?type=RSA');
      const keys = res.keys || [];

      if (signSelect) {
        const prev = signSelect.value;
        signSelect.innerHTML = keys.length
          ? '<option value="">Select an RSA key pair...</option>'
          : '<option value="">No RSA keys yet — generate one above</option>';
        keys.forEach((k) => {
          const opt = document.createElement('option');
          opt.value = k.key_id;
          opt.textContent = `${k.key_id} (${k.key_type})${k.label ? ` — ${k.label}` : ''}`;
          signSelect.appendChild(opt);
        });
        if (prev) signSelect.value = prev;
      }

      if (verifySelect) {
        const prev = verifySelect.value;
        verifySelect.innerHTML = '<option value="">Auto-detect from .sig or select RSA key</option>';
        keys.forEach((k) => {
          const opt = document.createElement('option');
          opt.value = k.key_id;
          opt.textContent = `${k.key_id} (${k.key_type})${k.label ? ` — ${k.label}` : ''}`;
          verifySelect.appendChild(opt);
        });
        if (prev) verifySelect.value = prev;
      }
    } catch {
      // Ignore transient errors
    }
  }

  loadRsaKeys();

  const signZone = setupDropzone({
    dropzoneId: 'sign-dropzone',
    inputId: 'sign-file-input',
    browseBtnId: 'sign-browse-btn',
    pillId: 'sign-file-pill',
    nameId: 'sign-file-name',
    sizeId: 'sign-file-size',
  });

  const verifyZone = setupDropzone({
    dropzoneId: 'verify-dropzone',
    inputId: 'verify-file-input',
    browseBtnId: 'verify-browse-btn',
    pillId: 'verify-file-pill',
    nameId: 'verify-file-name',
    sizeId: 'verify-file-size',
  });

  // 1. Generate RSA Key Pair
  const keygenForm = document.getElementById('rsa-keygen-form');
  const keygenBtn = document.getElementById('rsa-keygen-btn');
  const keygenResult = document.getElementById('rsa-keygen-result');

  keygenForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const keySize = Number(document.getElementById('rsa-key-size').value);
    const label = document.getElementById('rsa-key-label').value.trim();

    setButtonLoading(keygenBtn, true, 'Generating Key Pair...');
    keygenResult.classList.add('hidden');

    try {
      const data = await apiFetch('/generate-rsa-keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key_size: keySize, label }),
      });

      keygenResult.className = 'result-box success';
      keygenResult.innerHTML = `
        <div class="result-header">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="20 6 9 17 4 12"/></svg>
          <span>${escapeHtml(data.message)}</span>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:14px;font-size:0.84rem;margin-bottom:10px;">
          <span><strong>Key ID:</strong> <span class="mono" style="color:var(--accent-cyan);">${escapeHtml(data.key_id)}</span></span>
          <span><strong>Type:</strong> ${escapeHtml(data.key_type)}</span>
        </div>
        <div style="font-size:0.78rem;color:var(--text-muted);margin-bottom:6px;">Public Key (PEM) — safe to share for verification:</div>
        <pre class="code-display" style="white-space:pre-wrap;">${escapeHtml(data.public_key_pem)}</pre>
        <div class="action-row">
          <button type="button" id="copy-rsa-id-btn" class="btn btn-secondary btn-sm">Copy Key ID</button>
          <button type="button" id="copy-rsa-pub-btn" class="btn btn-primary btn-sm">Copy Public Key</button>
        </div>
      `;
      keygenResult.classList.remove('hidden');

      document.getElementById('copy-rsa-id-btn').addEventListener('click', () => copyText(data.key_id, 'RSA Key ID'));
      document.getElementById('copy-rsa-pub-btn').addEventListener('click', () => copyText(data.public_key_pem, 'RSA Public Key'));

      await loadRsaKeys();
      if (signSelect) signSelect.value = data.key_id;
      showToast(`Generated ${data.key_type} key pair.`, 'success');
    } catch (err) {
      keygenResult.className = 'result-box error';
      keygenResult.innerHTML = `<div class="result-header"><span>Key Generation Failed</span></div><p>${escapeHtml(err.message)}</p>`;
      keygenResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(keygenBtn, false);
    }
  });

  // 2. Sign File
  const signForm = document.getElementById('rsa-sign-form');
  const signBtn = document.getElementById('rsa-sign-btn');
  const signResult = document.getElementById('rsa-sign-result');

  signForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = signZone.getFile();
    const keyId = signSelect ? signSelect.value : '';

    if (!keyId) {
      showToast('Please select an RSA Key ID first.', 'error');
      return;
    }
    if (!file) {
      showToast('Please select a file to sign.', 'error');
      return;
    }

    const fd = new FormData();
    fd.append('file', file);
    fd.append('key_id', keyId);

    setButtonLoading(signBtn, true, 'Signing File...');
    signResult.classList.add('hidden');

    try {
      const data = await apiFetch('/sign', { method: 'POST', body: fd });
      signResult.className = 'result-box success';
      signResult.innerHTML = `
        <div class="result-header">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="20 6 9 17 4 12"/></svg>
          <span>${escapeHtml(data.message)}</span>
        </div>
        <div style="font-size:0.78rem;color:var(--text-muted);margin-bottom:6px;">RSA-PSS Base64 Signature:</div>
        <div class="code-display">${escapeHtml(data.signature)}</div>
        <div class="action-row">
          <button type="button" id="copy-sig-btn" class="btn btn-secondary btn-sm">Copy Signature</button>
          <a href="${escapeHtml(data.download_url)}" class="btn btn-primary btn-sm">Download .sig File</a>
        </div>
      `;
      signResult.classList.remove('hidden');
      document.getElementById('copy-sig-btn').addEventListener('click', () => copyText(data.signature, 'Digital Signature'));

      // Populate verification fields for fast workflow
      const verSigText = document.getElementById('verify-sig-text');
      if (verSigText) verSigText.value = data.signature;
      if (verifySelect) verifySelect.value = data.key_id;

      showToast('Digital signature generated.', 'success');
    } catch (err) {
      signResult.className = 'result-box error';
      signResult.innerHTML = `<div class="result-header"><span>Signing Failed</span></div><p>${escapeHtml(err.message)}</p>`;
      signResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(signBtn, false);
    }
  });

  // 3. Verify Signature
  const verifyForm = document.getElementById('rsa-verify-form');
  const verifyBtn = document.getElementById('rsa-verify-btn');
  const verifyResult = document.getElementById('rsa-verify-result');

  verifyForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = verifyZone.getFile();
    const sigFileInput = document.getElementById('verify-sig-file');
    const sigText = document.getElementById('verify-sig-text').value.trim();
    const keyId = verifySelect ? verifySelect.value : '';

    if (!file) {
      showToast('Please upload the file to verify.', 'error');
      return;
    }
    if ((!sigFileInput.files || !sigFileInput.files[0]) && !sigText) {
      showToast('Please upload a .sig file or paste a Base64 signature.', 'error');
      return;
    }

    const fd = new FormData();
    fd.append('file', file);
    if (keyId) fd.append('key_id', keyId);
    if (sigFileInput.files && sigFileInput.files[0]) {
      fd.append('signature_file', sigFileInput.files[0]);
    } else {
      fd.append('signature', sigText);
    }

    setButtonLoading(verifyBtn, true, 'Verifying...');
    verifyResult.classList.add('hidden');

    try {
      const data = await apiFetch('/verify-signature', { method: 'POST', body: fd });
      const isValid = Boolean(data.valid);
      verifyResult.className = `result-box ${isValid ? 'success' : 'error'}`;
      verifyResult.innerHTML = `
        <div class="result-header">
          ${
            isValid
              ? '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>'
              : '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
          }
          <span>${isValid ? 'Valid Digital Signature' : 'Invalid Digital Signature'}</span>
        </div>
        <p style="font-size:0.86rem;">${escapeHtml(data.message)}</p>
        ${data.key_id ? `<p style="font-size:0.78rem;margin-top:8px;opacity:0.85;">Verified against Key ID: <span class="mono">${escapeHtml(data.key_id)}</span></p>` : ''}
      `;
      verifyResult.classList.remove('hidden');
      showToast(isValid ? 'Signature verified.' : 'Invalid signature detected.', isValid ? 'success' : 'error');
    } catch (err) {
      verifyResult.className = 'result-box error';
      verifyResult.innerHTML = `<div class="result-header"><span>Verification Error</span></div><p>${escapeHtml(err.message)}</p>`;
      verifyResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(verifyBtn, false);
    }
  });
});
