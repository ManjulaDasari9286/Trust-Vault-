const state = {
  user: null,
  activeShareDocId: null,
  activeShareToken: null,
  auditFilterDocId: null,
};

const el = (id) => document.getElementById(id);

function showToast(message, kind = 'success') {
  const toast = el('toast');
  toast.textContent = message;
  toast.className = `toast ${kind}`;
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => {
    toast.classList.add('hidden');
  }, 4000);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
  });

  const isJson = res.headers.get('content-type')?.includes('application/json');
  const data = isJson ? await res.json() : null;

  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function clearChildren(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function makeButton(label, className, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = className;
  btn.textContent = label;
  btn.addEventListener('click', onClick);
  return btn;
}

function renderAuthState() {
  const shareMatch = window.location.pathname.match(/^\/share\/([^/]+)$/);
  state.activeShareToken = shareMatch ? decodeURIComponent(shareMatch[1]) : null;

  if (!state.user) {
    el('auth-view').classList.remove('hidden');
    el('app-view').classList.add('hidden');
    el('share-link-view').classList.add('hidden');
    el('topbar-user').classList.add('hidden');
    return;
  }

  el('auth-view').classList.add('hidden');
  el('topbar-user').classList.remove('hidden');
  el('user-badge').textContent = `${state.user.name} (${state.user.email}) · ${state.user.role}`;

  if (state.activeShareToken) {
    el('app-view').classList.add('hidden');
    el('share-link-view').classList.remove('hidden');
    loadShareTokenView(state.activeShareToken);
  } else {
    el('share-link-view').classList.add('hidden');
    el('app-view').classList.remove('hidden');
    loadDocuments();
  }
}

async function initSession() {
  try {
    const data = await api('/api/auth/me');
    state.user = data.user;
  } catch {
    state.user = null;
  }
  renderAuthState();
}

function openPreview(title, subtitle, viewUrl, mimeType) {
  el('preview-title').textContent = title;
  el('preview-subtitle').textContent = subtitle;
  const body = el('preview-body');
  clearChildren(body);

  if (mimeType && mimeType.startsWith('image/') && mimeType !== 'image/svg+xml') {
    const img = document.createElement('img');
    img.src = viewUrl;
    img.alt = title;
    img.style.maxWidth = '100%';
    img.style.maxHeight = '62vh';
    body.appendChild(img);
  } else {
    const frame = document.createElement('iframe');
    frame.className = 'preview-frame';
    frame.src = `${viewUrl}#toolbar=0`;
    frame.title = title;
    body.appendChild(frame);
  }

  el('preview-modal').showModal();
}

async function loadDocuments() {
  try {
    const data = await api('/api/documents');
    renderOwnedDocuments(data.owned);
    renderSharedDocuments(data.sharedWithMe);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderOwnedDocuments(docs) {
  const container = el('owned-list');
  clearChildren(container);

  if (!docs.length) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'No uploaded documents yet.';
    container.appendChild(empty);
    return;
  }

  for (const doc of docs) {
    const item = document.createElement('div');
    item.className = 'doc-item';

    const left = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = doc.title;
    const meta = document.createElement('div');
    meta.className = 'doc-meta';
    meta.textContent = `${doc.originalFilename} · ${formatBytes(doc.sizeBytes)} · ${doc.activeShareCount} active share(s)`;
    left.append(title, meta);

    const actions = document.createElement('div');
    actions.className = 'row-gap';

    actions.appendChild(
      makeButton('View', 'btn btn-secondary btn-sm', () => {
        openPreview(doc.title, `${doc.originalFilename} · Owner view`, `/api/documents/${doc.id}/view`, doc.mimeType);
      })
    );

    const dlLink = document.createElement('a');
    dlLink.href = `/api/documents/${doc.id}/download`;
    dlLink.className = 'btn btn-secondary btn-sm';
    dlLink.textContent = 'Download';
    actions.appendChild(dlLink);

    actions.appendChild(
      makeButton('Share & Access', 'btn btn-primary btn-sm', () => openShareManager(doc))
    );

    actions.appendChild(
      makeButton('Audit', 'btn btn-secondary btn-sm', () => {
        state.auditFilterDocId = doc.id;
        switchMainTab('audit');
      })
    );

    actions.appendChild(
      makeButton('Delete', 'btn btn-danger btn-sm', async () => {
        if (!window.confirm(`Permanently delete "${doc.title}"? Audit history will remain intact.`)) return;
        try {
          await api(`/api/documents/${doc.id}`, { method: 'DELETE' });
          showToast('Document deleted and active shares revoked');
          loadDocuments();
        } catch (err) {
          showToast(err.message, 'error');
        }
      })
    );

    item.append(left, actions);
    container.appendChild(item);
  }
}

function renderSharedDocuments(docs) {
  const container = el('shared-list');
  clearChildren(container);

  if (!docs.length) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'No documents have been shared with you.';
    container.appendChild(empty);
    return;
  }

  for (const doc of docs) {
    const item = document.createElement('div');
    item.className = 'doc-item';

    const left = document.createElement('div');
    const titleRow = document.createElement('div');
    titleRow.className = 'row-gap';

    const title = document.createElement('strong');
    title.textContent = doc.title;

    const badge = document.createElement('span');
    badge.className = `pill ${doc.permission === 'download' ? 'pill-download' : 'pill-view'}`;
    badge.textContent = doc.permission === 'download' ? 'View & Download' : 'View only';

    titleRow.append(title, badge);

    const meta = document.createElement('div');
    meta.className = 'doc-meta';
    meta.textContent = `${doc.originalFilename} · ${formatBytes(doc.sizeBytes)} · Shared by ${doc.ownerName} (${doc.ownerEmail})`;
    left.append(titleRow, meta);

    const actions = document.createElement('div');
    actions.className = 'row-gap';

    actions.appendChild(
      makeButton('View', 'btn btn-secondary btn-sm', () => {
        openPreview(doc.title, `Shared by ${doc.ownerEmail} (${doc.permission})`, `/api/documents/${doc.id}/view`, doc.mimeType);
      })
    );

    if (doc.permission === 'download') {
      const dlLink = document.createElement('a');
      dlLink.href = `/api/documents/${doc.id}/download`;
      dlLink.className = 'btn btn-primary btn-sm';
      dlLink.textContent = 'Download';
      actions.appendChild(dlLink);
    }

    item.append(left, actions);
    container.appendChild(item);
  }
}

async function openShareManager(doc) {
  state.activeShareDocId = doc.id;
  el('share-modal-title').textContent = `Share "${doc.title}"`;
  el('share-modal-subtitle').textContent = `Document ID: ${doc.id}`;
  el('new-share-link-box').classList.add('hidden');
  el('share-email').value = '';
  el('share-permission').value = 'view';
  await refreshShareList();
  el('share-modal').showModal();
}

async function refreshShareList() {
  if (!state.activeShareDocId) return;
  try {
    const data = await api(`/api/documents/${state.activeShareDocId}/shares`);
    const container = el('share-list');
    clearChildren(container);

    if (!data.shares.length) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'Not shared with anyone yet.';
      container.appendChild(empty);
      return;
    }

    for (const share of data.shares) {
      const item = document.createElement('div');
      item.className = 'doc-item';

      const left = document.createElement('div');
      const who = document.createElement('strong');
      who.textContent = `${share.recipientName} (${share.recipientEmail})`;

      const statusPill = document.createElement('span');
      statusPill.className = `pill ${share.active ? (share.permission === 'download' ? 'pill-download' : 'pill-view') : 'pill-revoked'}`;
      statusPill.textContent = share.active ? share.permission : `revoked (${share.permission})`;
      statusPill.style.marginLeft = '8px';

      const meta = document.createElement('div');
      meta.className = 'doc-meta';
      meta.textContent = share.active
        ? `Granted ${new Date(share.createdAt).toLocaleString()}`
        : `Revoked ${new Date(share.revokedAt).toLocaleString()}`;

      left.append(who, statusPill, meta);

      const actions = document.createElement('div');
      actions.className = 'row-gap';

      if (share.active) {
        const nextPerm = share.permission === 'view' ? 'download' : 'view';
        actions.appendChild(
          makeButton(`Switch to ${nextPerm}`, 'btn btn-secondary btn-sm', async () => {
            try {
              await api(`/api/documents/${state.activeShareDocId}/shares`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: share.recipientEmail, permission: nextPerm }),
              });
              showToast(`Updated permission to ${nextPerm}`);
              await refreshShareList();
            } catch (err) {
              showToast(err.message, 'error');
            }
          })
        );

        actions.appendChild(
          makeButton('Revoke now', 'btn btn-danger btn-sm', async () => {
            try {
              await api(`/api/documents/${state.activeShareDocId}/shares/${share.id}`, {
                method: 'DELETE',
              });
              showToast(`Access revoked immediately for ${share.recipientEmail}`);
              await refreshShareList();
              await loadDocuments();
            } catch (err) {
              showToast(err.message, 'error');
            }
          })
        );
      }

      item.append(left, actions);
      container.appendChild(item);
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function loadShareTokenView(token) {
  const errBox = el('share-link-error');
  const actions = el('share-link-actions');
  errBox.classList.add('hidden');
  clearChildren(actions);

  try {
    const data = await api(`/api/shares/t/${encodeURIComponent(token)}`);
    const doc = data.doc;
    el('share-link-title').textContent = doc.title;
    el('share-link-meta').textContent = `${doc.originalFilename} · ${formatBytes(doc.sizeBytes)} · Shared by ${doc.ownerName} (${doc.ownerEmail}) · Permission: ${doc.permission}`;

    actions.appendChild(
      makeButton('View Document', 'btn btn-secondary', () => {
        openPreview(doc.title, `Direct Share Link (${doc.permission})`, `/api/shares/t/${encodeURIComponent(token)}/view`, doc.mimeType);
      })
    );

    if (doc.permission === 'download') {
      const dl = document.createElement('a');
      dl.href = `/api/shares/t/${encodeURIComponent(token)}/download`;
      dl.className = 'btn btn-primary';
      dl.textContent = 'Download Document';
      actions.appendChild(dl);
    }
  } catch (err) {
    el('share-link-title').textContent = 'Access Refused';
    el('share-link-meta').textContent = '';
    errBox.textContent = err.message;
    errBox.classList.remove('hidden');
  }
}

function switchMainTab(tab) {
  if (tab === 'audit') {
    el('nav-docs').classList.remove('active');
    el('nav-audit').classList.add('active');
    el('docs-panel').classList.add('hidden');
    el('audit-panel').classList.remove('hidden');
    loadAuditLogs();
  } else {
    state.auditFilterDocId = null;
    el('nav-audit').classList.remove('active');
    el('nav-docs').classList.add('active');
    el('audit-panel').classList.add('hidden');
    el('docs-panel').classList.remove('hidden');
    loadDocuments();
  }
}

async function loadAuditLogs() {
  try {
    const query = state.auditFilterDocId ? `?documentId=${encodeURIComponent(state.auditFilterDocId)}` : '';
    const data = await api(`/api/audit-logs${query}`);
    const tbody = el('audit-tbody');
    clearChildren(tbody);

    if (!data.entries.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 7;
      td.className = 'muted';
      td.textContent = 'No audit entries found.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const entry of data.entries) {
      const tr = document.createElement('tr');
      const cells = [
        String(entry.seq),
        entry.createdAt,
        entry.actorEmail,
        entry.action,
        entry.documentTitle || entry.documentId || '—',
        entry.targetEmail ? `target: ${entry.targetEmail}` : JSON.stringify(entry.metadata || {}),
        entry.entryHash.slice(0, 14) + '…',
      ];
      cells.forEach((val, idx) => {
        const td = document.createElement('td');
        if (idx === 6 || idx === 3) {
          const code = document.createElement('code');
          code.textContent = val;
          td.appendChild(code);
        } else {
          td.textContent = val;
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// Event bindings
el('tab-login').addEventListener('click', () => {
  el('tab-login').classList.add('active');
  el('tab-register').classList.remove('active');
  el('login-form').classList.remove('hidden');
  el('register-form').classList.add('hidden');
});

el('tab-register').addEventListener('click', () => {
  el('tab-register').classList.add('active');
  el('tab-login').classList.remove('active');
  el('register-form').classList.remove('hidden');
  el('login-form').classList.add('hidden');
});

el('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: el('login-email').value,
        password: el('login-password').value,
      }),
    });
    state.user = data.user;
    showToast('Logged in');
    renderAuthState();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

el('register-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: el('reg-name').value,
        email: el('reg-email').value,
        password: el('reg-password').value,
      }),
    });
    state.user = data.user;
    showToast('Account created');
    renderAuthState();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

el('logout-btn').addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', { method: 'POST' });
    state.user = null;
    renderAuthState();
    showToast('Logged out');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

el('upload-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fileInput = el('upload-file');
  if (!fileInput.files.length) return;

  const form = new FormData();
  form.append('title', el('upload-title').value);
  form.append('file', fileInput.files[0]);

  try {
    await api('/api/documents', { method: 'POST', body: form });
    el('upload-form').reset();
    showToast('Document uploaded privately');
    loadDocuments();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

el('share-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.activeShareDocId) return;

  try {
    const data = await api(`/api/documents/${state.activeShareDocId}/shares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: el('share-email').value,
        permission: el('share-permission').value,
      }),
    });

    const linkBox = el('new-share-link-box');
    if (data.shareToken) {
      const shareUrl = `${window.location.origin}/share/${encodeURIComponent(data.shareToken)}`;
      linkBox.textContent = `Recipient-locked share link (only works when signed in as ${data.share.recipientEmail}): ${shareUrl}`;
      linkBox.classList.remove('hidden');
    } else {
      linkBox.classList.add('hidden');
    }

    el('share-email').value = '';
    showToast('Share access updated');
    await refreshShareList();
    await loadDocuments();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

el('nav-docs').addEventListener('click', () => switchMainTab('docs'));
el('nav-audit').addEventListener('click', () => switchMainTab('audit'));
el('refresh-docs-btn').addEventListener('click', loadDocuments);
el('refresh-audit-btn').addEventListener('click', loadAuditLogs);
el('close-preview-btn').addEventListener('click', () => el('preview-modal').close());
el('close-share-btn').addEventListener('click', () => el('share-modal').close());

el('back-to-vault-btn').addEventListener('click', () => {
  window.history.pushState({}, '', '/');
  renderAuthState();
});

el('verify-chain-btn').addEventListener('click', async () => {
  try {
    const report = await api('/api/audit-logs/verify');
    const box = el('chain-status');
    box.className = `alert ${report.valid ? 'alert-success' : 'alert-error'}`;
    box.textContent = report.valid
      ? `Ledger integrity verified: ${report.totalEntries} sequential entries, head hash ${report.headHash.slice(0, 16)}…`
      : `Ledger integrity violation at seq ${report.brokenAtSeq}: ${report.reason}`;
    box.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

initSession();
