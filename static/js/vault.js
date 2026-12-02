/* Secure Key Vault page controller */

document.addEventListener('DOMContentLoaded', () => {
  const { apiFetch, confirmDialog, copyText, escapeHtml, showToast } = window.CipherVault;

  const tbody = document.getElementById('vault-table-body');
  const searchInput = document.getElementById('vault-search-input');
  const refreshBtn = document.getElementById('vault-refresh-btn');
  const filterBtns = document.querySelectorAll('.pill-btn[data-filter]');

  const pubModal = document.getElementById('pubkey-modal');
  const pubTitle = document.getElementById('pubkey-modal-title');
  const pubPem = document.getElementById('pubkey-modal-pem');
  const pubCopyBtn = document.getElementById('pubkey-copy-btn');
  const pubCloseBtn = document.getElementById('pubkey-close-btn');

  let activeFilter = 'ALL';
  let currentKeys = [];
  let searchTimer = null;

  async function loadKeys() {
    const q = searchInput ? searchInput.value.trim() : '';
    const params = new URLSearchParams({ type: activeFilter, q });
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Loading keys...</td></tr>';

    try {
      const data = await apiFetch(`/keys?${params.toString()}`);
      currentKeys = data.keys || [];
      renderKeys(currentKeys);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">${escapeHtml(err.message)}</td></tr>`;
      showToast(err.message, 'error');
    }
  }

  function renderKeys(keys) {
    if (!keys.length) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" class="empty-state">
            No keys found matching your filter. Encrypt a file or generate an RSA key pair to populate the vault.
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = keys
      .map((k) => {
        const isRsa = k.key_type.startsWith('RSA');
        const typeBadge = isRsa ? 'badge-blue' : 'badge-cyan';
        const statusBadge = k.status === 'Active' ? 'badge-green' : 'badge-amber';
        return `
          <tr>
            <td class="mono" style="color:var(--accent-cyan);font-weight:600;">${escapeHtml(k.key_id)}</td>
            <td><span class="badge ${typeBadge}">${escapeHtml(k.key_type)}</span></td>
            <td>
              <div style="color:var(--text-primary);font-weight:500;">${escapeHtml(k.label || 'Sealed Key')}</div>
              <div class="mono" style="font-size:0.75rem;color:var(--text-muted);">FP: ${escapeHtml((k.fingerprint || '').slice(0, 20))}...</div>
            </td>
            <td class="mono" style="font-size:0.8rem;">${escapeHtml(k.created_at)}</td>
            <td><span class="badge ${statusBadge}">${escapeHtml(k.status)}</span></td>
            <td>
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button type="button" class="btn btn-secondary btn-sm js-copy-id" data-key-id="${escapeHtml(k.key_id)}">Copy ID</button>
                ${
                  isRsa && k.public_key_pem
                    ? `<button type="button" class="btn btn-secondary btn-sm js-view-pub" data-key-id="${escapeHtml(k.key_id)}">Public Key</button>`
                    : ''
                }
                <button type="button" class="btn btn-danger btn-sm js-delete-key" data-key-id="${escapeHtml(k.key_id)}">Delete</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  tbody.addEventListener('click', async (e) => {
    const copyBtn = e.target.closest('.js-copy-id');
    if (copyBtn) {
      copyText(copyBtn.dataset.keyId, 'Key ID');
      return;
    }

    const pubBtn = e.target.closest('.js-view-pub');
    if (pubBtn) {
      const keyObj = currentKeys.find((item) => item.key_id === pubBtn.dataset.keyId);
      if (keyObj && keyObj.public_key_pem) {
        pubTitle.textContent = `RSA Public Key — ${keyObj.key_id}`;
        pubPem.textContent = keyObj.public_key_pem;
        pubModal.classList.remove('hidden');
      }
      return;
    }

    const delBtn = e.target.closest('.js-delete-key');
    if (delBtn) {
      const keyId = delBtn.dataset.keyId;
      const confirmed = await confirmDialog({
        title: 'Delete Key from Vault',
        message: `Are you sure you want to permanently delete "${keyId}"? Files encrypted or signed solely with this key cannot be decrypted/re-signed afterward.`,
        confirmLabel: 'Delete Key',
      });
      if (!confirmed) return;

      try {
        await apiFetch(`/keys/${encodeURIComponent(keyId)}`, { method: 'DELETE' });
        showToast(`Deleted key ${keyId}.`, 'success');
        loadKeys();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
  });

  filterBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      filterBtns.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      activeFilter = btn.dataset.filter || 'ALL';
      loadKeys();
    });
  });

  if (searchInput) {
    searchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadKeys, 240);
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', loadKeys);
  }

  if (pubCopyBtn) {
    pubCopyBtn.addEventListener('click', () => copyText(pubPem.textContent, 'RSA Public Key'));
  }
  if (pubCloseBtn) {
    pubCloseBtn.addEventListener('click', () => pubModal.classList.add('hidden'));
  }
  if (pubModal) {
    pubModal.addEventListener('click', (e) => {
      if (e.target === pubModal) pubModal.classList.add('hidden');
    });
  }

  loadKeys();
});
