/* SHA-256 Hash Generation & Integrity Verification controller */

document.addEventListener('DOMContentLoaded', () => {
  const {
    apiFetch,
    copyText,
    escapeHtml,
    formatBytes,
    setButtonLoading,
    setupDropzone,
    showToast,
  } = window.CipherVault;

  const genZone = setupDropzone({
    dropzoneId: 'hash-gen-dropzone',
    inputId: 'hash-gen-input',
    browseBtnId: 'hash-gen-browse',
    pillId: 'hash-gen-pill',
    nameId: 'hash-gen-name',
    sizeId: 'hash-gen-size',
  });

  const verZone = setupDropzone({
    dropzoneId: 'hash-ver-dropzone',
    inputId: 'hash-ver-input',
    browseBtnId: 'hash-ver-browse',
    pillId: 'hash-ver-pill',
    nameId: 'hash-ver-name',
    sizeId: 'hash-ver-size',
  });

  const genForm = document.getElementById('hash-generate-form');
  const genBtn = document.getElementById('hash-gen-btn');
  const genResult = document.getElementById('hash-gen-result');

  genForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = genZone.getFile();
    if (!file) {
      showToast('Please select a file to hash.', 'error');
      return;
    }

    const fd = new FormData();
    fd.append('file', file);
    setButtonLoading(genBtn, true, 'Computing SHA-256...');
    genResult.classList.add('hidden');

    try {
      const data = await apiFetch('/hash', { method: 'POST', body: fd });
      genResult.className = 'result-box success';
      genResult.innerHTML = `
        <div class="result-header">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="20 6 9 17 4 12"/></svg>
          <span>SHA-256 Digest Generated</span>
        </div>
        <p style="font-size:0.83rem;color:var(--text-secondary);margin-bottom:8px;">
          ${escapeHtml(data.filename)} (${formatBytes(data.file_size)})
        </p>
        <div class="code-display">${escapeHtml(data.sha256)}</div>
        <div class="action-row">
          <button type="button" id="copy-hash-btn" class="btn btn-secondary btn-sm">Copy Hash</button>
          <a href="${escapeHtml(data.download_url)}" class="btn btn-primary btn-sm">Download Hash (.txt)</a>
        </div>
      `;
      genResult.classList.remove('hidden');

      document.getElementById('copy-hash-btn').addEventListener('click', () => copyText(data.sha256, 'SHA-256 Hash'));
      const expectedInput = document.getElementById('expected-hash-input');
      if (expectedInput && !expectedInput.value) {
        expectedInput.value = data.sha256;
      }

      showToast('SHA-256 hash generated.', 'success');
    } catch (err) {
      genResult.className = 'result-box error';
      genResult.innerHTML = `<div class="result-header"><span>Hash Failed</span></div><p>${escapeHtml(err.message)}</p>`;
      genResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(genBtn, false);
    }
  });

  const verForm = document.getElementById('hash-verify-form');
  const verBtn = document.getElementById('hash-ver-btn');
  const verResult = document.getElementById('hash-ver-result');

  verForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = verZone.getFile();
    const expectedHash = document.getElementById('expected-hash-input').value.trim();

    if (!file) {
      showToast('Please select a file to verify.', 'error');
      return;
    }
    if (!expectedHash) {
      showToast('Please enter the expected SHA-256 hash.', 'error');
      return;
    }

    const fd = new FormData();
    fd.append('file', file);
    fd.append('expected_hash', expectedHash);
    setButtonLoading(verBtn, true, 'Verifying Integrity...');
    verResult.classList.add('hidden');

    try {
      const data = await apiFetch('/verify-hash', { method: 'POST', body: fd });
      const verified = Boolean(data.verified);
      verResult.className = `result-box ${verified ? 'success' : 'error'}`;
      verResult.innerHTML = `
        <div class="result-header">
          ${
            verified
              ? '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>'
              : '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
          }
          <span>${verified ? 'File integrity verified' : 'File integrity compromised'}</span>
        </div>
        <p style="font-size:0.85rem;margin-bottom:10px;">${escapeHtml(data.message)}</p>
        <div style="font-size:0.75rem;color:var(--text-muted);margin-bottom:4px;">Computed SHA-256:</div>
        <div class="code-display" style="margin-bottom:8px;">${escapeHtml(data.actual_hash)}</div>
        <div style="font-size:0.75rem;color:var(--text-muted);margin-bottom:4px;">Expected SHA-256:</div>
        <div class="code-display">${escapeHtml(data.expected_hash)}</div>
      `;
      verResult.classList.remove('hidden');
      showToast(verified ? 'File integrity verified.' : 'File integrity compromised!', verified ? 'success' : 'error');
    } catch (err) {
      verResult.className = 'result-box error';
      verResult.innerHTML = `<div class="result-header"><span>Verification Failed</span></div><p>${escapeHtml(err.message)}</p>`;
      verResult.classList.remove('hidden');
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(verBtn, false);
    }
  });
});
