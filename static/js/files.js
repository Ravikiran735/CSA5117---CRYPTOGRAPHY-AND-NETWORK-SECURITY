/* Processed File Management page controller */

document.addEventListener('DOMContentLoaded', () => {
  const { apiFetch, confirmDialog, escapeHtml, formatBytes, showToast } = window.CipherVault;

  const tbody = document.getElementById('files-table-body');
  const searchInput = document.getElementById('files-search-input');
  const refreshBtn = document.getElementById('files-refresh-btn');
  const purgeBtn = document.getElementById('files-purge-btn');
  const filterBtns = document.querySelectorAll('.pill-btn[data-op]');

  let activeOp = 'ALL';
  let searchTimer = null;

  async function loadFiles() {
    const q = searchInput ? searchInput.value.trim() : '';
    const params = new URLSearchParams({ operation: activeOp, q });
    tbody.innerHTML = '<tr><td colspan="7" class="empty-state">Loading files...</td></tr>';

    try {
      const data = await apiFetch(`/api/files?${params.toString()}`);
      renderFiles(data.files || []);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">${escapeHtml(err.message)}</td></tr>`;
      showToast(err.message, 'error');
    }
  }

  function opBadgeClass(op) {
    if (op === 'Encrypted') return 'badge-cyan';
    if (op === 'Decrypted') return 'badge-green';
    if (op === 'Signature') return 'badge-blue';
    return 'badge-amber';
  }

  function renderFiles(files) {
    if (!files.length) {
      tbody.innerHTML = `
        <tr>
          <td colspan="7" class="empty-state">
            No processed files available. Encrypted files, decrypted files, signatures, and hash reports appear here.
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = files
      .map((f) => `
        <tr>
          <td style="color:var(--text-primary);font-weight:500;">${escapeHtml(f.original_name)}</td>
          <td><span class="mono" style="font-size:0.8rem;">${escapeHtml(f.file_type)}</span></td>
          <td>${formatBytes(f.file_size)}</td>
          <td><span class="badge ${opBadgeClass(f.operation)}">${escapeHtml(f.operation)}</span></td>
          <td class="mono" style="font-size:0.8rem;color:var(--accent-cyan);">${escapeHtml(f.related_key_id || '—')}</td>
          <td class="mono" style="font-size:0.8rem;">${escapeHtml(f.created_at)}</td>
          <td>
            <div style="display:flex;gap:8px;">
              <a href="${escapeHtml(f.download_url)}" class="btn btn-secondary btn-sm">Download</a>
              <button type="button" class="btn btn-danger btn-sm js-delete-file" data-file-id="${escapeHtml(f.file_id)}" data-file-name="${escapeHtml(f.original_name)}">Delete</button>
            </div>
          </td>
        </tr>
      `)
      .join('');
  }

  tbody.addEventListener('click', async (e) => {
    const delBtn = e.target.closest('.js-delete-file');
    if (!delBtn) return;

    const fileId = delBtn.dataset.fileId;
    const fileName = delBtn.dataset.fileName;
    const ok = await confirmDialog({
      title: 'Delete Processed File',
      message: `Remove "${fileName}" from temporary workspace storage?`,
      confirmLabel: 'Delete File',
    });
    if (!ok) return;

    try {
      await apiFetch(`/api/files/${encodeURIComponent(fileId)}`, { method: 'DELETE' });
      showToast('File deleted securely.', 'success');
      loadFiles();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  if (purgeBtn) {
    purgeBtn.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: 'Purge All Temporary Files',
        message: 'This will remove all downloadable processed files from temporary storage. Keys in the Key Vault are not affected.',
        confirmLabel: 'Purge Files',
      });
      if (!ok) return;

      try {
        const res = await apiFetch('/api/files/cleanup', { method: 'POST' });
        showToast(res.message || 'Temporary storage purged.', 'success');
        loadFiles();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  filterBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      filterBtns.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      activeOp = btn.dataset.op || 'ALL';
      loadFiles();
    });
  });

  if (searchInput) {
    searchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadFiles, 240);
    });
  }

  if (refreshBtn) refreshBtn.addEventListener('click', loadFiles);

  loadFiles();
});
