const API_URL = 'http://127.0.0.1:8000/api';
let allData = [];
let currentFilter = 'all';
let searchQuery = '';

// ── Boot ──────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  fetchData();

  document.getElementById('btn-refresh').addEventListener('click', () => fetchData());

  document.getElementById('search-input').addEventListener('input', e => {
    searchQuery = e.target.value.toLowerCase();
    renderGrid();
  });

  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', e => {
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      e.target.classList.add('active');
      currentFilter = e.target.dataset.filter;
      renderGrid();
    });
  });

  document.getElementById('modal-close').addEventListener('click', closeModal);
  document.getElementById('modal-overlay').addEventListener('click', e => {
    if (e.target === e.currentTarget) closeModal();
  });

  // Auto-refresh every 15 seconds
  setInterval(fetchData, 15000);
});

// ── Fetch ─────────────────────────────────
async function fetchData() {
  const refreshBtn = document.getElementById('btn-refresh');
  refreshBtn.classList.add('spinning');

  try {
    const res = await fetch(`${API_URL}/status`);
    if (!res.ok) throw new Error('API error');
    const data = await res.json();
    allData = data.computers;
    updateSummary(data.summary);
    renderGrid();
  } catch (err) {
    console.error('Fetch error:', err);
    document.getElementById('grid').innerHTML = `
      <div class="empty-state"><p>Cannot reach backend — is main.py running?</p></div>`;
  } finally {
    refreshBtn.classList.remove('spinning');
  }
}

// ── Summary ───────────────────────────────
function updateSummary(s) {
  document.getElementById('stat-total').textContent = s.total;
  document.getElementById('stat-active').textContent = s.active;
  document.getElementById('stat-inactive').textContent = s.inactive;
  document.getElementById('stat-conflicts').textContent = s.conflicts;
  document.getElementById('last-scan').textContent = `Last scan: ${s.scan_time}`;
}

// ── Grid ──────────────────────────────────
function renderGrid() {
  const grid = document.getElementById('grid');
  grid.innerHTML = '';

  let filtered = allData;

  if (currentFilter === 'active') {
    filtered = filtered.filter(c => c.status === 'active' || c.status === 'new');
  } else if (currentFilter !== 'all') {
    filtered = filtered.filter(c => c.status === currentFilter);
  }

  if (searchQuery) {
    filtered = filtered.filter(c =>
      c.ip.includes(searchQuery) ||
      (c.live_mac && c.live_mac.toLowerCase().includes(searchQuery)) ||
      (c.expected_mac && c.expected_mac.toLowerCase().includes(searchQuery)) ||
      (c.hostname && c.hostname.toLowerCase().includes(searchQuery))
    );
  }

  if (!filtered.length) {
    grid.innerHTML = `<div class="empty-state"><p>No systems match this filter.</p></div>`;
    return;
  }

  filtered.forEach(c => {
    const card = document.createElement('div');
    card.className = `card${c.status === 'conflict' ? ' is-conflict' : ''}${c.status === 'inactive' ? ' is-inactive' : ''}`;
    card.addEventListener('click', () => openModal(c));

    card.innerHTML = `
      <div class="card-top">
        <span class="card-id">${c.name}</span>
        <span class="card-status ${c.status}"></span>
      </div>
      <div class="card-ip">${c.ip}</div>
      ${c.hostname ? `<div class="card-hostname">${c.hostname}</div>` : ''}
      <div class="card-mac">${c.live_mac || '—'}</div>
    `;
    grid.appendChild(card);
  });
}

// ── Modal ─────────────────────────────────
function openModal(c) {
  const content = document.getElementById('modal-content');

  const tagClass =
    c.status === 'active' ? 'tag-active' :
      c.status === 'conflict' ? 'tag-conflict' :
        c.status === 'new' ? 'tag-new' : 'tag-inactive';

  const statusLabel =
    c.status === 'conflict' ? '⚠ IP CONFLICT — ROGUE LAPTOP DETECTED' :
      c.status === 'active' ? 'ONLINE — VERIFIED' :
        c.status === 'new' ? 'NEW — UNREGISTERED' : 'OFFLINE';

  let html = `
    <h2 class="modal-title">${c.name}  ·  ${c.ip}</h2>
    <span class="modal-tag ${tagClass}">${statusLabel}</span>
    <div class="detail-grid" style="margin-top:1.25rem">
      <span class="detail-label">IP Address</span>
      <span class="detail-value">${c.ip}</span>

      <span class="detail-label">Live MAC</span>
      <span class="detail-value ${c.status === 'conflict' ? 'conflict-value' : ''}">${c.live_mac || '—'}</span>

      <span class="detail-label">Expected MAC</span>
      <span class="detail-value">${c.expected_mac || 'Not set'}</span>

      <span class="detail-label">Hostname</span>
      <span class="detail-value">${c.hostname || '—'}</span>

      <span class="detail-label">Vendor</span>
      <span class="detail-value">${c.vendor}</span>

      <span class="detail-label">Device Type</span>
      <span class="detail-value">${c.device_type}</span>
    </div>
  `;

  if (c.status === 'conflict') {
    html += `
      <div class="modal-actions">
        <button class="btn-reclaim" id="btn-modal-reclaim">
          ⚡ Reclaim IP — Force Disconnect Laptop
        </button>
        <button class="btn-approve" id="btn-modal-approve">
          Approve this MAC as legitimate
        </button>
      </div>
      <div class="reclaim-result hidden" id="reclaim-result"></div>
    `;
  } else if (c.status === 'new') {
    html += `<button class="btn-approve" id="btn-modal-approve">Register this device</button>`;
  }

  content.innerHTML = html;
  document.getElementById('modal-overlay').classList.remove('hidden');

  // Reclaim button handler
  const reclaimBtn = document.getElementById('btn-modal-reclaim');
  if (reclaimBtn) {
    reclaimBtn.addEventListener('click', async () => {
      reclaimBtn.textContent = '⏳ Reclaiming...';
      reclaimBtn.disabled = true;
      try {
        const res = await fetch(`${API_URL}/reclaim?ip=${c.ip}`, { method: 'POST' });
        const data = await res.json();
        const resultDiv = document.getElementById('reclaim-result');
        resultDiv.classList.remove('hidden');
        if (data.success) {
          resultDiv.innerHTML = `<span class="reclaim-success">✅ ${data.message}</span>`;
        } else {
          resultDiv.innerHTML = `<span class="reclaim-error">❌ ${data.message}</span>`;
        }
        setTimeout(() => fetchData(), 2000);
      } catch (err) {
        reclaimBtn.textContent = '❌ Error';
      }
    });
  }

  // Approve button handler
  const approveBtn = document.getElementById('btn-modal-approve');
  if (approveBtn) {
    approveBtn.addEventListener('click', async () => {
      await fetch(`${API_URL}/baseline/update?ip=${c.ip}&mac=${c.live_mac}`, { method: 'POST' });
      closeModal();
      fetchData();
    });
  }
}

function closeModal() {
  document.getElementById('modal-overlay').classList.add('hidden');
}
