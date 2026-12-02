/* Activity History page controller */

document.addEventListener('DOMContentLoaded', () => {
  const { apiFetch, escapeHtml, showToast } = window.CipherVault;

  const tbody = document.getElementById('activity-table-body');
  const filterSelect = document.getElementById('activity-filter-select');
  const searchInput = document.getElementById('activity-search-input');
  const refreshBtn = document.getElementById('activity-refresh-btn');
  let searchTimer = null;

  async function loadActivity() {
    const eventType = filterSelect ? filterSelect.value : 'ALL';
    const q = searchInput ? searchInput.value.trim() : '';
    const params = new URLSearchParams({ event_type: eventType, q });
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Loading audit trail...</td></tr>';

    try {
      const data = await apiFetch(`/api/activity?${params.toString()}`);
      renderActivity(data.logs || []);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">${escapeHtml(err.message)}</td></tr>`;
      showToast(err.message, 'error');
    }
  }

  function statusBadge(status) {
    if (status === 'Success' || status === 'Verified') {
      return `<span class="badge badge-green">${escapeHtml(status)}</span>`;
    }
    return `<span class="badge badge-red">${escapeHtml(status)}</span>`;
  }

  function renderActivity(logs) {
    if (!logs.length) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" class="empty-state">
            No matching activity records found.
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = logs
      .map((item) => `
        <tr>
          <td style="color:var(--text-primary);font-weight:500;">${escapeHtml(item.operation)}</td>
          <td class="mono" style="font-size:0.82rem;">${escapeHtml(item.target_name || '—')}</td>
          <td class="mono" style="font-size:0.82rem;color:var(--accent-cyan);">${escapeHtml(item.key_id || '—')}</td>
          <td>${statusBadge(item.status)}</td>
          <td style="font-size:0.83rem;">${escapeHtml(item.details || '—')}</td>
          <td class="mono" style="font-size:0.8rem;">${escapeHtml(item.created_at)}</td>
        </tr>
      `)
      .join('');
  }

  if (filterSelect) filterSelect.addEventListener('change', loadActivity);
  if (refreshBtn) refreshBtn.addEventListener('click', loadActivity);
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadActivity, 240);
    });
  }

  loadActivity();
});
