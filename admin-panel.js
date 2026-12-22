/* -- scope / pkce helpers -- */
function togglePkce(id) {
  document.getElementById(id).classList.toggle('on');
}

function getScopesFrom(containerId) {
  return [...document.querySelectorAll(`#${containerId} .scope-tag.on`)]
    .map(el => el.dataset.scope);
}

function setScopesIn(containerId, active) {
  document.querySelectorAll(`#${containerId} .scope-tag`).forEach(el => {
    el.classList.toggle('on', active.includes(el.dataset.scope));
  });
}

function initScopeTags(containerId) {
  document.querySelectorAll(`#${containerId} .scope-tag`).forEach(el => {
    el.onclick = () => {
      if (el.dataset.scope === 'openid') return; // always required
      el.classList.toggle('on');
    };
  });
}

/* -- state -- */
let _usersCache = [];
let _clientsCache = [];
let _editClientId = null;
let _rotateId = null;
let _mailEnabled = false;   // from /health.mail_enabled -- gates the "Email link" buttons
const NO_SMTP = 'SMTP is not configured on this server (SMTP_HOST, MAIL_FROM)';
// Mail buttons stay in place and are disabled with the reason, never hidden:
// a missing button reads as a missing feature.
function setMailButton(btn, reason) {
  btn.style.display = '';
  btn.disabled = !!reason;
  btn.title = reason || '';
}
let _inviteToken = null;    // token of the invite shown in the invite-link modal

/* -- helpers -- */
const $ = id => document.getElementById(id);
let _healthTimer = null;
const checkHealthDebounced = () => { clearTimeout(_healthTimer); _healthTimer = setTimeout(checkHealth, 600); };
const base = () => $('api-base').value.replace(/\/$/, '');
const secret = () => $('api-secret').value;
const hdrs = () => ({'Content-Type':'application/json','Authorization':`Bearer ${secret()}`});
// HTML-escape for text nodes AND double/single-quoted attribute values. Never
// build an inline handler from data -- there are none (CSP forbids them); the
// click dispatcher at the bottom reads data-* attributes instead.
const esc = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');

/* -- user <-> client links -------------------------------------------------
   The relation is stored on the user only (user:{sub}.clients) and it GATES
   LOGIN: /authorize/login rejects a user whose clients[] does not contain the
   client_id (hint: client_not_authorized). So an empty list is not a cosmetic
   detail -- that user cannot sign in anywhere. The client -> users direction is
   derived here in the browser; Redis holds no reverse index. */
const POP_MAX = 10;

const clientNameOf = id => _clientsCache.find(c => c.client_id === id)?.name ?? id;
const usersOfClient = id => _usersCache.filter(u => (u.clients ?? []).includes(id));

/** Count pill; the popover reads the data-pop* attributes on hover. */
function linkPill(kind, key, count) {
  const cls = count ? 'link-pill' : 'link-pill is-empty';
  const label = count || 'none';
  return `<span class="${cls}" data-pop="${kind}" data-pop-key="${esc(key)}">`
       + `<span class="dot"></span>${label}</span>`;
}

function popContent(kind, key) {
  if (kind === 'user-clients') {
    const ids = _usersCache.find(u => u.sub === key)?.clients ?? [];
    if (!ids.length) {
      return '<div class="pop-warn">No clients assigned &mdash; this user cannot sign in anywhere.</div>';
    }
    const items = ids.slice(0, POP_MAX).map(id =>
      `<div class="pop-item">${esc(clientNameOf(id))}<small>${esc(id)}</small></div>`).join('');
    const more = ids.length > POP_MAX
      ? `<div class="pop-more">+${ids.length - POP_MAX} more</div>` : '';
    return `<div class="pop-title">CAN SIGN IN TO</div>${items}${more}`;
  }

  const us = usersOfClient(key);
  if (!us.length) {
    return '<div class="pop-warn">No users assigned &mdash; nobody can sign in to this client.</div>';
  }
  const items = us.slice(0, POP_MAX).map(u =>
    `<div class="pop-item">${esc(u.username || u.sub)}<small>${esc(u.email ?? '')}</small></div>`).join('');
  const more = us.length > POP_MAX
    ? `<div class="pop-more">+${us.length - POP_MAX} more</div>` : '';
  return `<div class="pop-title">USERS ASSIGNED</div>${items}${more}`;
}

let _popEl = null;

function showPop(el) {
  const pop = $('pop');
  pop.innerHTML = popContent(el.dataset.pop, el.dataset.popKey);
  pop.classList.add('open');

  // position:fixed, measured after render -- .table has overflow:hidden for its
  // rounded corners, so an absolutely positioned popover would be clipped.
  const anchor = el.getBoundingClientRect();
  const box    = pop.getBoundingClientRect();
  let left = anchor.left;
  let top  = anchor.bottom + 6;
  if (left + box.width  > window.innerWidth  - 12) left = window.innerWidth - box.width - 12;
  if (top  + box.height > window.innerHeight - 12) top  = anchor.top - box.height - 6; // flip above
  pop.style.left = Math.max(12, left) + 'px';
  pop.style.top  = Math.max(12, top)  + 'px';
}

function hidePop() {
  _popEl = null;
  $('pop').classList.remove('open');
}

// Delegated: rows are re-rendered on every load, so per-element listeners would
// leak. mouseover fires on children too -- compare against the tracked element.
document.addEventListener('mouseover', e => {
  const el = e.target.closest?.('[data-pop]') ?? null;
  if (el === _popEl) return;
  if (el) { _popEl = el; showPop(el); }
  else if (_popEl) hidePop();
});
document.addEventListener('scroll', hidePop, true);

async function api(path, opts = {}) {
  const method     = (opts.method || 'GET').toUpperCase();
  const idempotent = method === 'GET';   // only these are safe to auto-retry

  let res = null;
  for (let attempt = 0; attempt < (idempotent ? 2 : 1); attempt++) {
    if (attempt > 0) await new Promise(r => setTimeout(r, 400));
    try {
      res = await fetch(base() + path, {
        ...opts,
        headers: {...hdrs(), ...(opts.headers || {})},
      });
    } catch {
      res = null;   // network error (backend down / connection reset) -- retry GET
      continue;
    }
    // 502/503/504 come from the reverse proxy when the backend is restarting or
    // briefly unreachable (transient). Retry once for idempotent GETs.
    if (idempotent && attempt === 0 && (res.status === 502 || res.status === 503 || res.status === 504)) continue;
    break;
  }
  if (!res) throw new Error('Server unreachable — try again in a moment.');

  if (res.status === 204) return null;

  // Read as text first: a proxy gateway error (502/504) returns an HTML page, not
  // JSON. Parsing that as JSON throws a cryptic SyntaxError that then leaks the
  // raw HTML into the UI -- surface the HTTP status with a clear message instead.
  const text = await res.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error(res.ok
        ? `Unexpected non-JSON response (HTTP ${res.status}).`
        : `Server error ${res.status} — try again in a moment.`);
    }
  }
  if (!res.ok) throw new Error(body?.error_description || body?.error || `HTTP ${res.status}`);
  return body;
}

function fmt(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  return d.toLocaleDateString(undefined, {day:'2-digit',month:'2-digit',year:'numeric'})
       + ' ' + d.toLocaleTimeString(undefined, {hour:'2-digit',minute:'2-digit'});
}

function toast(msg, type = 'ok') {
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  // textContent: messages carry server- and user-supplied strings (client
  // names, error_description) and must never be parsed as HTML.
  const icon = document.createElement('span'); icon.textContent = type === 'ok' ? '[ok]' : '[x]';
  const text = document.createElement('span'); text.textContent = msg;
  t.append(icon, text);
  $('toasts').appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

async function copyText(id, btn) {
  try {
    await navigator.clipboard.writeText($(id).textContent.trim());
  } catch { return toast('Copy failed - select the text and copy it by hand', 'err'); }
  toast('Copied to clipboard');
  // the icon in the field turns into a tick for a moment
  if (btn?.classList.contains('copy-btn')) {
    const icon = btn.innerHTML;
    btn.classList.add('done');
    btn.innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';
    setTimeout(() => { btn.classList.remove('done'); btn.innerHTML = icon; }, 1400);
  }
}

function toggleTheme() {
  const light = document.documentElement.classList.toggle('light');
  // theme label updated below
  $('theme-label').textContent = light ? 'Dark' : 'Light';
}

function showPage(name, btn) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.admin-nav-item').forEach(b => b.classList.remove('active'));
  $('page-' + name).classList.add('active');
  btn.classList.add('active');
  if (name === 'users')   loadUsers();
  if (name === 'clients') loadClients();
  if (name === 'audit')   loadAudit(true);
  if (name === 'invites') loadInvites();
}

function openModal(id)  { $(id).classList.add('open'); }
function closeModal(id) { $(id).classList.remove('open'); }

document.addEventListener('keydown', e => {
  if (e.key === 'Escape')
    document.querySelectorAll('.overlay.open').forEach(o => o.classList.remove('open'));
});
document.querySelectorAll('.overlay').forEach(o => {
  o.addEventListener('click', e => { if (e.target === o) o.classList.remove('open'); });
});

/* -- health -- */
async function checkHealth() {
  const dot = $('status-dot'), txt = $('status-text');
  try {
    const r = await fetch(base() + '/health');
    if (!r.ok) throw 0;
    const health = await r.json();
    if (health.commit) $('version-label').textContent = ' v ' + health.commit;
    _mailEnabled = !!health.mail_enabled;
    // URL reachable — check if secret is valid by probing admin endpoint
    const r2 = await fetch(base() + '/admin/users', {
      method: 'HEAD',
      headers: { Authorization: 'Bearer ' + secret() }
    });
    if (r2.ok || r2.status === 405) {
      // 200 or 405 (Method Not Allowed) = auth passed
      dot.className = 'status-dot'; dot.style.background = '';
      txt.textContent = new URL(base()).host;
      loadUsers();
    } else {
      // 401/403 = URL ok but secret wrong
      dot.className = 'status-dot'; dot.style.background = 'var(--amber)';
      txt.textContent = new URL(base()).host + ' — bad secret';
    }
  } catch { dot.className = 'status-dot red'; dot.style.background = ''; txt.textContent = 'unreachable'; }
}

/* ==================== USERS ==================== */

async function loadUsers() {
  const b = $('users-body');
  b.innerHTML = '<div class="loading-row"><span class="spinner"></span></div>';
  try {
    // Both lists: the CLIENTS column resolves client_id -> client name.
    const [users, clients] = await Promise.all([api('/admin/users'), api('/admin/clients')]);
    _usersCache = users;
    _clientsCache = clients;
    $('users-sub').textContent = users.length + ' registered user' + (users.length !== 1 ? 's' : '');
    if (!users.length) {
      b.innerHTML = '<div class="empty">No users yet</div>';
      return;
    }
    b.innerHTML = users.map((u, i) => `
      <div class="table-row" style="grid-template-columns:1fr 1.2fr 1.5fr 1fr .8fr .9fr 1fr;">
        <div class="cell-name">${esc(u.username || u.sub)}</div>
        <div class="cell-mono" style="color:var(--text)">${esc(u.name || '-')}</div>
        <div class="cell-mono">${esc(u.email || '-')}</div>
        <div class="cell-mono" style="font-size:10px">${esc(u.hsm_url)}</div>
        <div>${linkPill('user-clients', u.sub, (u.clients ?? []).length)}</div>
        <div class="cell-muted">${fmt(u.created_at)}</div>
        <div class="cell-actions">
          <button class="btn btn-xs" style="background:rgba(52,216,154,.12);border:1px solid rgba(52,216,154,.3);color:var(--green)" data-action="request-enrollment" data-idx="${i}">${u.pubkey ? 'Renew' : 'New Enrollment'}</button>
          <button class="btn btn-ghost btn-xs" data-action="edit-user" data-idx="${i}">Edit</button>
          <button class="btn btn-danger btn-xs" data-action="del-user" data-idx="${i}">Delete</button>
        </div>
      </div>`).join('');
  } catch (e) {
    b.innerHTML = `<div style="padding:16px 20px;font-family:var(--mono);font-size:11px;color:var(--red)">${esc(e.message)}</div>`;
  }
}

/* ADD */
function openAddUser() {
  ['u-username','u-firstname','u-lastname','u-email'].forEach(id => $(id).value = '');
  $('u-hsm').value = 'https://my.ence.do';
  $('u-key-type').value = 'Ed25519';
  // Nothing checked by default -- assigning a client is an explicit grant.
  _renderClientsChecklist([], 'au-clients-list');
  openModal('modal-add-user');
  setTimeout(() => $('u-username').focus(), 60);
}

async function submitAddUser() {
  const username  = $('u-username').value.trim();
  const firstname = $('u-firstname').value.trim();
  const lastname  = $('u-lastname').value.trim();
  const name      = [firstname, lastname].filter(Boolean).join(' ');
  const email     = $('u-email').value.trim();
  const hsm_url   = $('u-hsm').value.trim();
  const key_type  = $('u-key-type').value || 'Ed25519';

  if (!username)  return toast('Username required', 'err');
  if (!firstname) return toast('First name required', 'err');
  if (!lastname)  return toast('Last name required', 'err');
  if (!email)     return toast('Email required', 'err');
  if (!hsm_url)   return toast('HSM URL required', 'err');

  const clients = [...document.querySelectorAll('#au-clients-list input:checked')]
    .map(el => el.dataset.cid);

  try {
    const user = await api('/admin/users', {method:'POST', body:JSON.stringify({username, name, email, hsm_url, key_type, clients})});
    closeModal('modal-add-user');

    const { enrollment_url } = user;

    $('nu-username').textContent   = user.username;
    $('nu-sub').textContent        = user.sub;
    $('nu-enroll-url').textContent = enrollment_url;
    armEnrollEmail($('nu-email-btn'), user.sub, email);
    openModal('modal-user-created');

    loadUsers();
  } catch (e) { toast(e.message, 'err'); }
}

/* EDIT */
// One line on the key's attestation (HEM firmware 1.3), from the user record.
function attestSummary(u) {
  if (!u.kid) return '--';
  if (!u.attest_status) {
    return u.hw_attested === 'true'
      ? 'Enrolled before firmware 1.3: device check passed (legacy, no key attestation)'
      : 'Enrolled before firmware 1.3: no key attestation';
  }
  const label = { verified: 'Verified', token_only: 'Token only (device origin not proven)', failed: 'Failed', absent: 'None sent' }[u.attest_status] || u.attest_status;
  const bits = [label];
  if (u.attest_assurance) bits.push(u.attest_assurance === 'hard' ? 'hard (PPA)' : u.attest_assurance === 'soft' ? 'soft (EPA)' : u.attest_assurance);
  if (u.attest_online)    bits.push('online: ' + u.attest_online);
  if (u.attest_reason)    bits.push('reason: ' + u.attest_reason);
  if (u.attest_at)        bits.push(u.attest_at.slice(0, 10));
  return bits.join(' · ');
}

// What the Edit user form held when it opened: Save sends only the fields the
// admin changed, so a field changed elsewhere meanwhile (an enrollment saving a
// new hsm_url, an emailed link setting email_verified) is never written back.
let _euSnapshot = null;
let _euClaimsSnapshot = null;   // the same for the claims block (its own PUT)

/** The claims block of the Edit user form as its PUT body would carry it. */
function _editClaimsForm() {
  return JSON.stringify({ custom_claims: _getClaimsFromUI(), hsm_url_in_userinfo: $('eu-hsm-url-toggle').checked });
}

/** The Edit user form as the PATCH body would carry it. */
function _editUserForm() {
  return {
    username : $('eu-username').value.trim(),
    name     : [$('eu-firstname').value.trim(), $('eu-lastname').value.trim()].filter(Boolean).join(' '),
    email    : $('eu-email').value.trim(),
    hsm_url  : $('eu-hsm').value.trim(),
    clients  : [...document.querySelectorAll('#eu-clients-list input:checked')].map(el => el.dataset.cid).sort(),
    sso      : $('eu-sso').checked,
    attest_policy: $('eu-attest-policy').value,
    min_loa  : parseInt($('eu-min-loa').value, 10) || 0,
  };
}

async function openEditUser(idx) {
  _euSnapshot = null;
  _euClaimsSnapshot = null;
  // The list may be older than the record (the user enrolled or re-attested in
  // another tab): open the form on the record as it is now.
  let u = _usersCache[idx];
  try {
    u = await api(`/admin/users/${encodeURIComponent(u.sub)}`);
    _usersCache[idx] = u;
  } catch { /* keep the listed copy; Save still sends only what changed */ }
  const parts = (u.name || '').split(' ');
  $('eu-sub').textContent       = u.sub;
  $('eu-username').value        = u.username || '';
  $('eu-firstname').value       = parts[0] || '';
  $('eu-lastname').value        = parts.slice(1).join(' ') || '';
  $('eu-email').value           = u.email || '';
  _setEmailStatus(u.email_verified === true || u.email_verified === 'true');
  setMailButton($('eu-verify-btn'), _mailEnabled ? '' : NO_SMTP);
  $('eu-sso').checked = u.sso !== false;
  $('eu-hsm').value             = u.hsm_url || '';
  $('eu-kid').textContent       = u.kid || '--';
  $('eu-key-type').textContent  = u.key_type || 'EdDSA';
  $('eu-attest').textContent    = attestSummary(u);
  $('eu-attest-policy').value   = u.attest_policy || '';
  $('eu-min-loa').value         = String(u.min_loa ?? 0);
  $('eu-reattest-btn').style.display = u.kid ? '' : 'none';
  $('eu-pubkey-preview').textContent = u.pubkey
    ? btoa(u.pubkey.match(/../g).map(h=>String.fromCharCode(parseInt(h,16))).join(''))
    : '--';
  openModal('modal-edit-user');
  setTimeout(() => $('eu-username').focus(), 60);
  await _renderClientsChecklist(u.clients || []);
  _euSnapshot = _editUserForm();
  // load claims
  try {
    const claims = await api(`/admin/users/${u.sub}/claims`);
    $('eu-hsm-url-toggle').checked = claims.hsm_url_in_userinfo;
    _renderClaimRows(claims.custom_claims);
    _euClaimsSnapshot = _editClaimsForm();
  } catch { _renderClaimRows({}); }   // not loaded: Save leaves the stored claims alone
}

function _renderClaimRows(claims) {
  const list = $('eu-claims-list');
  list.innerHTML = '';
  for (const [k, v] of Object.entries(claims)) _addClaimRow(k, v);
}

function _addClaimRow(k = '', v = '') {
  const row = document.createElement('div');
  row.style.cssText = 'display:flex;gap:6px;margin-bottom:6px;align-items:center;';
  row.innerHTML = `
    <input class="field-input claim-key" placeholder="claim_key" value="${esc(k)}"
      style="width:160px;padding:7px 10px;font-size:12px;font-family:var(--mono);">
    <input class="field-input claim-val" placeholder="value" value="${esc(v)}"
      style="flex:1;padding:7px 10px;font-size:12px;font-family:var(--mono);">
    <button class="btn btn-danger btn-xs" data-action="remove-row" style="flex-shrink:0">&#215;</button>`;
  $('eu-claims-list').appendChild(row);
}

function addClaimRow() { _addClaimRow(); }

function _getClaimsFromUI() {
  const result = {};
  for (const row of $('eu-claims-list').children) {
    const k = row.querySelector('.claim-key').value.trim();
    const v = row.querySelector('.claim-val').value;
    if (k) result[k] = v;
  }
  return result;
}

/** Shared by the Add and Edit user modals -- same checklist, same markup. */
async function _renderClientsChecklist(selectedIds, listId = 'eu-clients-list') {
  const wrap = $(listId);
  wrap.innerHTML = '<div style="font-family:var(--mono);font-size:10px;color:var(--muted);padding:10px 0">loading...</div>';
  try {
    _clientsCache = await api('/admin/clients');
    if (!_clientsCache.length) {
      wrap.innerHTML = '<div style="font-family:var(--mono);font-size:10px;color:var(--muted);padding:10px 0">No clients defined yet</div>';
      return;
    }
    wrap.innerHTML = _clientsCache.map(c => `
      <label class="client-check">
        <input type="checkbox" data-cid="${esc(c.client_id)}" ${selectedIds.includes(c.client_id) ? 'checked' : ''}>
        <span class="client-check-name">${esc(c.name)}</span>
        <span class="client-check-id">${esc(c.client_id)}</span>
      </label>`).join('');
  } catch (e) {
    wrap.innerHTML = `<div style="font-family:var(--mono);font-size:10px;color:var(--red);padding:10px 0">${esc(e.message)}</div>`;
  }
}

async function submitEditUser() {
  const sub  = $('eu-sub').textContent.trim();
  const form = _editUserForm();
  if (!form.username) return toast('Username required', 'err');
  if (!form.hsm_url)  return toast('HSM URL required', 'err');
  if (!_euSnapshot) return toast('The form is still loading', 'err');
  // Only what the admin changed in this form (see _euSnapshot).
  const updates = Object.fromEntries(Object.entries(form)
    .filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(_euSnapshot[k])));
  try {
    if (Object.keys(updates).length) {
      await api(`/admin/users/${sub}`, {method:'PATCH', body:JSON.stringify(updates)});
    }
    const claims = _editClaimsForm();
    if (_euClaimsSnapshot !== null && claims !== _euClaimsSnapshot) {
      await api(`/admin/users/${sub}/claims`, {method:'PUT', body:claims});
    }
    closeModal('modal-edit-user');
    toast('User updated');
    loadUsers();
  } catch (e) { toast(e.message, 'err'); }
}

async function requestEnrollment(idx) {
  const u = _usersCache[idx];
  if (!u) return;
  const sub = u.sub;
  if (u.pubkey) {
    const ok = confirm('This user already has an enrolled key.\nGenerating a new enrollment link will overwrite the existing key when completed.\n\nContinue?');
    if (!ok) return;
  }
  try {
    const data = await api(`/admin/users/${encodeURIComponent(sub)}/enrollment`, { method: 'POST' });
    document.getElementById('enroll-url').textContent = data.enrollment_url;
    armEnrollEmail($('enroll-email-btn'), sub, u.email);
    openModal('modal-enrollment');
  } catch (e) { toast(e.message, 'err'); }
}


// "Email link" on both enrollment-link dialogs (Add user, Renew): the server
// emails the user's current link to the address on the record.
function armEnrollEmail(btn, sub, email) {
  btn.dataset.sub = sub;
  setMailButton(btn, !_mailEnabled ? NO_SMTP : !email ? 'This user has no email address' : '');
}
async function emailEnrollLink(btn) {
  btn.disabled = true;
  try {
    const r = await api(`/admin/users/${encodeURIComponent(btn.dataset.sub)}/enrollment/send-email`, { method: 'POST' });
    toast(`Enrollment link sent to ${r.to}`);
  } catch (e) { toast(e.message, 'err'); }
  finally { btn.disabled = false; }
}

// Re-attestation of the enrolled key (same kid): a one-time link for the user.
async function requestReattest() {
  const sub = $('eu-sub').textContent.trim();
  try {
    const data = await api(`/admin/users/${encodeURIComponent(sub)}/reattest`, { method: 'POST' });
    $('reattest-url').textContent = data.reattest_url;
    setMailButton($('reattest-email-btn'), !_mailEnabled ? NO_SMTP : !$('eu-email').value.trim() ? 'This user has no email address' : '');
    $('reattest-email-btn').dataset.sub = sub;
    openModal('modal-reattest');
  } catch (e) { toast(e.message, 'err'); }
}

async function emailReattestLink() {
  const btn = $('reattest-email-btn');
  btn.disabled = true;
  try {
    const r = await api(`/admin/users/${encodeURIComponent(btn.dataset.sub)}/reattest/send-email`, { method: 'POST' });
    toast(`Re-attestation link sent to ${r.to}`);
  } catch (e) { toast(e.message, 'err'); }
  finally { btn.disabled = false; }
}

// Invite branch of the shared New-user form: same fields as Add, minus HSM URL
// (the invitee supplies their device at enrollment). Identity is required for
// both branches -- that is what dissolved the old "leave empty" P0.
async function submitInviteUser() {
  const username = $('u-username').value.trim();
  const name     = [$('u-firstname').value.trim(), $('u-lastname').value.trim()].filter(Boolean).join(' ');
  const email    = $('u-email').value.trim();
  const key_type = $('u-key-type').value;   // '' = let the user choose at signup
  const clients  = [...document.querySelectorAll('#au-clients-list input:checked')].map(el => el.dataset.cid);

  if (!username)       return toast('Username required', 'err');
  if (!email)          return toast('Email required', 'err');
  if (!clients.length) return toast('Select at least one client', 'err');

  const body = { clients, username, email };
  if (name)     body.name     = name;
  if (key_type) body.key_type = key_type;
  try {
    const data = await api('/admin/invite', { method: 'POST', body: JSON.stringify(body) });
    closeModal('modal-add-user');
    $('inv-result-url').textContent = data.invite_url;
    // Token for the optional "Email link" action -- parse it out of the URL fragment.
    _inviteToken = (data.invite_url.split('#token=')[1] || '').split('&')[0] || null;
    const emailBtn = $('inv-email-btn');
    emailBtn.textContent = `✉ Email link to ${email}`;
    setMailButton(emailBtn, !_mailEnabled ? NO_SMTP : !_inviteToken ? 'No invite token' : '');
    openModal('modal-invite-link');
  } catch (e) { toast(e.message, 'err'); }
}

// Pull the current email_verified for one user (it can change outside the panel)
// and update the pill -- only if that user's modal is still open. Does NOT touch
// _usersCache: the table rows are indexed by position, so reordering the cache
// would make the Edit buttons open the wrong user.
// Green pill when the DB email_verified flag is true, amber otherwise.
function _setEmailStatus(verified) {
  const el = $('eu-email-status');
  if (verified) {
    el.style.cssText = 'cursor:default;background:rgba(52,216,154,.1);border-color:rgba(52,216,154,.35);color:var(--green)';
    el.innerHTML = '<span class="dot" style="background:var(--green)"></span>email verified';
  } else {
    el.style.cssText = 'cursor:default;background:rgba(255,176,32,.08);border-color:rgba(255,176,32,.3);color:var(--amber)';
    el.innerHTML = '<span class="dot" style="background:var(--amber)"></span>not verified';
  }
}

// (Re)send a confirm-your-email link to the edited user. Repeatable.
async function sendVerificationEmail() {
  const sub = $('eu-sub').textContent.trim();
  const btn = $('eu-verify-btn');
  btn.disabled = true;
  try {
    const r = await api(`/admin/users/${encodeURIComponent(sub)}/send-verification-email`, { method: 'POST' });
    toast(`Verification email sent to ${r.to}`);
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
  }
}

async function emailInviteLink() {
  if (!_inviteToken) return;
  const btn = $('inv-email-btn');
  btn.disabled = true;
  try {
    const r = await api(`/admin/invites/${encodeURIComponent(_inviteToken)}/send-email`, { method: 'POST' });
    toast(`Invite emailed to ${r.to}`);
    closeModal('modal-invite-link');
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
  }
}

async function delUser(idx) {
  const u = _usersCache[idx];
  if (!u) return;
  const { sub, username } = u;
  if (!confirm(`Delete user "${username || sub}"?`)) return;
  try {
    await api(`/admin/users/${sub}`, {method:'DELETE'});
    toast(`User "${username || sub}" deleted`);
    loadUsers();
  } catch (e) { toast(e.message, 'err'); }
}

/* ==================== AUDIT LOG ==================== */

let _auditPage  = [];   // current page entries (raw from server)
let _auditOffset = 0;
let _auditLimit  = 20;
let _auditTotal  = 0;

const AUDIT_DOT_COLOR = {
  'auth.login.ok':     'var(--green)',
  'auth.signature.ok': 'var(--green)',
  'auth.token.issued': 'var(--green)',
  'auth.context.ok':   'var(--green)',     // the login context reached the required level
  'auth.context.unusable': 'var(--amber)', // a warning; the refusal itself is auth.loa.insufficient
  'auth.logout':       'var(--soft)',
};
function auditColor(type) {
  if (AUDIT_DOT_COLOR[type])          return AUDIT_DOT_COLOR[type];
  if (type.startsWith('auth.'))       return 'var(--red)';
  if (type.startsWith('admin.'))      return 'var(--amber)';
  if (type.startsWith('enrollment.')) return 'var(--lavender)';
  if (type.startsWith('attestation.')) return 'var(--lavender)';
  if (type.startsWith('ratelimit.'))  return 'var(--amber)';
  return 'var(--soft)';
}

function fmtMs(ms) {
  const d = new Date(ms);
  return d.toLocaleDateString(undefined, {day:'2-digit',month:'2-digit',year:'numeric'})
       + ' ' + d.toLocaleTimeString(undefined, {hour:'2-digit',minute:'2-digit',second:'2-digit'});
}

function fmtIp(ip) {
  if (!ip) return '--';
  return ip.replace(/^::ffff:/, '');  // display IPv4-mapped as plain IPv4
}

async function loadAudit(reset = false) {
  if (reset) _auditOffset = 0;
  $('audit-body').innerHTML = '<div class="loading-row"><span class="spinner"></span></div>';
  try {
    const data = await api(`/admin/audit-log?limit=${_auditLimit}&offset=${_auditOffset}`);
    _auditPage  = data.entries;
    _auditTotal = data.total;
    const pageNum  = Math.floor(_auditOffset / _auditLimit) + 1;
    const pageCount = Math.max(1, Math.ceil(_auditTotal / _auditLimit));
    $('audit-sub').textContent       = `${_auditTotal} event${_auditTotal !== 1 ? 's' : ''} total`;
    $('audit-page-info').textContent = `Page ${pageNum} of ${pageCount}`;
    const atStart = _auditOffset === 0;
    const atEnd   = _auditOffset + _auditLimit >= _auditTotal;
    function setNavBtn(id, disabled) {
      const b = $(id);
      b.disabled       = disabled;
      b.style.opacity  = disabled ? '0.25' : '1';
      b.style.cursor   = disabled ? 'not-allowed' : 'pointer';
    }
    setNavBtn('audit-prev-btn', atStart);
    setNavBtn('audit-next-btn', atEnd);
    applyAuditFilter();
  } catch (e) {
    $('audit-body').innerHTML =
      `<div style="padding:16px 20px;font-family:var(--mono);font-size:11px;color:var(--red)">${esc(e.message)}</div>`;
  }
}

function auditPrevPage() {
  if (_auditOffset === 0) return;
  _auditOffset = Math.max(0, _auditOffset - _auditLimit);
  loadAudit(false);
}

function auditNextPage() {
  if (_auditOffset + _auditLimit >= _auditTotal) return;
  _auditOffset += _auditLimit;
  loadAudit(false);
}

function auditChangeLimit() {
  _auditLimit  = parseInt($('audit-limit').value, 10);
  _auditOffset = 0;
  loadAudit(false);
}

function applyAuditFilter() {
  const prefix   = $('audit-filter').value;
  const filtered = prefix ? _auditPage.filter(e => e.type.startsWith(prefix)) : _auditPage;
  renderAuditEntries(filtered);
}

function renderAuditEntries(entries) {
  const b    = $('audit-body');
  const COLS = '150px 210px 1fr 130px 36px';
  if (!entries.length) {
    b.innerHTML = '<div class="empty">No events</div>';
    return;
  }
  b.innerHTML = entries.map((e, i) => {
    const color = auditColor(e.type);
    const user  = e.username && e.sub
      ? `<span style="color:var(--text)">${esc(e.username)}</span><br><span style="color:var(--muted);font-size:9px;">${esc(e.sub)}</span>`
      : e.username ? esc(e.username)
      : e.sub      ? `<span style="font-size:9px;">${esc(e.sub)}</span>`
      : '--';
    const ip    = esc(fmtIp(e.ip));
    const extra = Object.entries(e)
      .filter(([k]) => !['ts','type','sub','username','ip'].includes(k))
      .map(([k,v]) => `<span class="info-key">${esc(k)}</span>&nbsp;<span class="info-value">${esc(Array.isArray(v) ? v.join(', ') : String(v))}</span>`)
      .join(' &nbsp;&middot;&nbsp; ');
    return `
      <div class="table-row" style="grid-template-columns:${COLS};cursor:pointer;" data-action="toggle-audit-row" data-idx="${i}">
        <div class="cell-mono" style="font-size:10px;color:var(--muted)">${fmtMs(e.ts)}</div>
        <div class="cell-mono" style="display:flex;align-items:center;gap:7px;">
          <span style="width:6px;height:6px;border-radius:50%;background:${color};flex-shrink:0;display:inline-block;"></span>
          ${esc(e.type)}
        </div>
        <div class="cell-mono">${user}</div>
        <div class="cell-mono" style="color:var(--muted)">${ip}</div>
        <div style="display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:9px;" id="audit-ch-${i}">></div>
      </div>
      <div id="audit-det-${i}" style="display:none;padding:7px 20px 9px;font-family:var(--mono);font-size:10px;color:var(--soft);border-bottom:1px solid var(--rim);background:rgba(0,0,0,.18);">
        <span class="info-key">ts</span>&nbsp;<span class="info-value">${e.ts}</span>
        ${e.sub ? ` &nbsp;&middot;&nbsp; <span class="info-key">sub</span>&nbsp;<span class="info-value">${esc(e.sub)}</span>` : ''}
        ${extra ? ' &nbsp;&middot;&nbsp; ' + extra : ''}
      </div>`;
  }).join('');
}

function toggleAuditRow(i) {
  const det  = $(`audit-det-${i}`);
  const ch   = $(`audit-ch-${i}`);
  const open = det.style.display !== 'none';
  det.style.display = open ? 'none' : 'block';
  ch.textContent    = open ? '>' : 'v';
}

/* ==================== CLIENTS ==================== */

async function loadClients() {
  const b = $('clients-body');
  b.innerHTML = '<div class="loading-row"><span class="spinner"></span></div>';
  try {
    // Both lists: the USERS pill is a reverse lookup over user.clients[].
    const [cls, users] = await Promise.all([api('/admin/clients'), api('/admin/users')]);
    _clientsCache = cls;
    _usersCache = users;
    $('clients-sub').textContent = cls.length + ' relying part' + (cls.length !== 1 ? 'ies' : 'y');
    $('jwks-panel').style.display = cls.length ? 'block' : 'none';
    $('jwks-url').textContent = base() + '/jwks.json';
    if (!cls.length) {
      b.innerHTML = '<div class="empty">No clients yet</div>';
      return;
    }
    b.innerHTML = cls.map((c,ci) => {
      const urimeta = (c.redirect_uris || []).map(u => u.replace(/^https?:\/\//, '')).join(' - ');
      const scopePills = (c.scopes || ['openid']).map(s =>
        `<span class="scope-pill">${esc(s)}</span>`).join('');
      const userCount = usersOfClient(c.client_id).length;
      const openBadge = c.allow_any_user
        ? `<span class="link-pill is-empty" style="cursor:default" title="Any enrolled user can sign in — the per-user allow-list is bypassed"><span class="dot"></span>open</span>`
        : '';
      const publicBadge = c.public
        ? `<span class="link-pill is-empty" style="cursor:default" title="Public client: no client_secret, PKCE only"><span class="dot"></span>public</span>`
        : '';
      return `<div class="client-card">
        <div class="client-card-body">
          <div class="client-card-name">${esc(c.name)}</div>
          <div class="client-card-meta">id: <span>${esc(c.client_id)}</span> &nbsp;&middot;&nbsp; ${esc(urimeta)}</div>
          <div class="client-card-scopes">${scopePills}
            ${linkPill('client-users', c.client_id, userCount)}
            ${publicBadge}
            ${openBadge}
          </div>
        </div>
        <div class="client-card-actions">
          <button class="btn btn-ghost btn-xs" data-action="edit-client" data-idx="${ci}">Edit</button>
          <button class="btn btn-danger btn-xs" data-action="del-client" data-idx="${ci}">Delete</button>
        </div>
      </div>`;
    }).join('');
  } catch (e) {
    b.innerHTML = `<div style="font-family:var(--mono);font-size:11px;color:var(--red);padding:16px">${esc(e.message)}</div>`;
  }
}

function openAddClient() {
  $('c-name').value = ''; $('c-uris').value = ''; $('c-plr').value = '';
  $('c-id-ttl').value = 3600; $('c-at-ttl').value = 3600;
  setScopesIn('c-scopes', ['openid','profile','email']);
  $('c-pkce').classList.add('on');
  $('c-public').classList.remove('on'); // confidential by default -- secret required at /token
  $('c-sso').classList.add('on');       // SSO allowed by default
  $('c-open').classList.remove('on');   // open access off by default -- explicit opt-in
  $('c-min-loa').value = '0';           // no minimum level by default
  initScopeTags('c-scopes');
  openModal('modal-add-client');
  setTimeout(() => $('c-name').focus(), 60);
}

async function submitAddClient() {
  const name   = $('c-name').value.trim();
  const uris   = $('c-uris').value.split('\n').map(s => s.trim()).filter(Boolean);
  const post_logout_redirect_uris = $('c-plr').value.split('\n').map(s => s.trim()).filter(Boolean);
  const scopes = getScopesFrom('c-scopes');
  const isPublic = $('c-public').classList.contains('on');
  const sso      = $('c-sso').classList.contains('on');
  const pkce   = isPublic || $('c-pkce').classList.contains('on');   // a public client is PKCE-only
  const allow_any_user = $('c-open').classList.contains('on');
  const min_loa = parseInt($('c-min-loa').value, 10) || 0;
  const id_token_ttl     = parseInt($('c-id-ttl').value) || 3600;
  const access_token_ttl = parseInt($('c-at-ttl').value) || 3600;
  if (!name)        return toast('Name required', 'err');
  if (!uris.length) return toast('At least one redirect URI required', 'err');
  try {
    const c = await api('/admin/clients', {method:'POST', body:JSON.stringify({
      name, redirect_uris:uris, post_logout_redirect_uris, scopes, pkce, public: isPublic, sso, allow_any_user, min_loa, id_token_ttl, access_token_ttl
    })});
    closeModal('modal-add-client');
    $('rc-id').textContent = c.client_id;
    $('rc-secret').textContent = c.client_secret;
    openModal('modal-client-created');
    loadClients();
  } catch (e) { toast(e.message, 'err'); }
}

function openEditClient(idx) {
  const c = _clientsCache[idx];
  _editClientId = c.client_id;
  $('ec-id-display').textContent = c.client_id;
  $('ec-name').value = c.name || '';
  $('ec-uris').value = (c.redirect_uris || []).join('\n');
  $('ec-plr').value  = (c.post_logout_redirect_uris || []).join('\n');
  $('ec-id-ttl').value = c.id_token_ttl || 3600;
  $('ec-at-ttl').value = c.access_token_ttl || 3600;
  setScopesIn('ec-scopes', c.scopes || ['openid','profile','email']);
  if (c.pkce !== false) $('ec-pkce').classList.add('on');
  else $('ec-pkce').classList.remove('on');
  $('ec-public').classList.toggle('on', c.public === true);
  $('ec-sso').classList.toggle('on', c.sso !== false);
  if (c.allow_any_user) $('ec-open').classList.add('on');
  else $('ec-open').classList.remove('on');
  $('ec-min-loa').value = String(c.min_loa ?? 0);
  initScopeTags('ec-scopes');
  openModal('modal-edit-client');
  setTimeout(() => $('ec-name').focus(), 60);
}

async function submitEditClient() {
  const name   = $('ec-name').value.trim();
  const uris   = $('ec-uris').value.split('\n').map(s => s.trim()).filter(Boolean);
  const post_logout_redirect_uris = $('ec-plr').value.split('\n').map(s => s.trim()).filter(Boolean);
  const scopes = getScopesFrom('ec-scopes');
  const isPublic = $('ec-public').classList.contains('on');
  const sso      = $('ec-sso').classList.contains('on');
  const pkce   = isPublic || $('ec-pkce').classList.contains('on');
  const allow_any_user = $('ec-open').classList.contains('on');
  const min_loa = parseInt($('ec-min-loa').value, 10) || 0;
  const id_token_ttl     = parseInt($('ec-id-ttl').value) || 3600;
  const access_token_ttl = parseInt($('ec-at-ttl').value) || 3600;
  if (!name)        return toast('Name required', 'err');
  if (!uris.length) return toast('At least one redirect URI required', 'err');
  try {
    await api(`/admin/clients/${_editClientId}`, {method:'PATCH', body:JSON.stringify({
      name, redirect_uris:uris, post_logout_redirect_uris, scopes, pkce, public: isPublic, sso, allow_any_user, min_loa, id_token_ttl, access_token_ttl
    })});
    closeModal('modal-edit-client');
    toast('Client updated');
    loadClients();
  } catch (e) { toast(e.message, 'err'); }
}

async function doRotateFromEdit() {
  if (!_editClientId) return;
  if (!confirm('Generate new client_secret? Old secret stops working immediately.')) return;
  try {
    const d = await api(`/admin/clients/${_editClientId}/rotate-secret`, {method:'POST'});
    closeModal('modal-edit-client');
    $('rr-id').textContent     = d.client_id;
    $('rr-secret').textContent = d.client_secret;
    openModal('modal-secret-rotated');
    toast('Secret rotated');
  } catch (e) { toast(e.message, 'err'); }
}

async function delClient(idx) {
  const c = _clientsCache[idx];
  if (!c) return;
  const { client_id: id, name } = c;
  if (!confirm(`Delete client "${name}"?`)) return;
  try {
    await api(`/admin/clients/${id}`, {method:'DELETE'});
    toast(`Client "${name}" deleted`);
    loadClients();
  } catch (e) { toast(e.message, 'err'); }
}

/* -- event wiring ------------------------------------------------------------
   No inline handlers anywhere (CSP script-src 'self', no script-src-attr).
   Every clickable element carries data-action; arguments travel as data-*
   attributes (indexes into _usersCache/_clientsCache, element ids), never as
   code -- so a client name like  x');alert(1);//  is inert. */
const ACTIONS = {
  'toggle-theme':            () => toggleTheme(),
  'show-page':               el => showPage(el.dataset.page, el),
  'forget-secret':           () => forgetSecret(),
  'open-add-user':           () => openAddUser(),
  'load-users':              () => loadUsers(),
  'load-invites':            () => loadInvites(),
  'load-audit':              () => loadAudit(true),
  'audit-prev-page':         () => auditPrevPage(),
  'audit-next-page':         () => auditNextPage(),
  'open-invite-client':      () => openInviteClient(),
  'open-add-client':         () => openAddClient(),
  'load-clients':            () => loadClients(),
  'close-modal':             el => closeModal(el.dataset.modal),
  'copy':                    el => copyText(el.dataset.target, el),
  'copy-close':              el => { copyText(el.dataset.target); closeModal(el.dataset.modal); },
  'open-url':                el => window.open($(el.dataset.target).textContent, '_blank'),
  'toggle-pkce':             el => togglePkce(el.id),
  'submit-invite-user':      () => submitInviteUser(),
  'submit-add-user':         () => submitAddUser(),
  'submit-invite-client':    () => submitInviteClient(),
  'email-invite-link':       () => emailInviteLink(),
  'send-verification-email': () => sendVerificationEmail(),
  'request-reattest':        () => requestReattest(),
  'email-reattest-link':     () => emailReattestLink(),
  'email-enroll-link':       el => emailEnrollLink(el),
  'add-claim-row':           () => addClaimRow(),
  'submit-edit-user':        () => submitEditUser(),
  'submit-add-client':       () => submitAddClient(),
  'do-rotate-from-edit':     () => doRotateFromEdit(),
  'submit-edit-client':      () => submitEditClient(),
  // rendered rows
  'request-enrollment':      el => requestEnrollment(Number(el.dataset.idx)),
  'edit-user':               el => openEditUser(Number(el.dataset.idx)),
  'del-user':                el => delUser(Number(el.dataset.idx)),
  'remove-row':              el => el.parentElement.remove(),
  'toggle-audit-row':        el => toggleAuditRow(Number(el.dataset.idx)),
  'edit-client':             el => openEditClient(Number(el.dataset.idx)),
  'del-client':              el => delClient(Number(el.dataset.idx)),
  'delete-invite':           el => deleteInvite(el),
};

document.addEventListener('click', e => {
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const fn = ACTIONS[el.dataset.action];
  if (!fn) return;
  e.preventDefault();
  fn(el, e);
});

// Config inputs: the base URL probes /health as you type (public endpoint);
// the secret is only sent when you press Enter -- probing on every keystroke
// would stream partial secrets into the audit log as admin.auth.fail.
$('api-base').addEventListener('input', checkHealthDebounced);
// Enter in the base URL moves to the secret (form[data-enter-next], see
// password-field.js); Enter in the secret submits the form -- a real submission
// is what tells a password manager to offer saving the secret. requestSubmit():
// the form has two fields and no submit button, so Enter alone would not submit.
$('api-secret').addEventListener('keydown', e => {
  if (e.key === 'Enter') { e.preventDefault(); $('config-form').requestSubmit(); }
});
$('config-form').addEventListener('submit', e => {
  e.preventDefault();
  connectAndSave();
});
$('audit-filter').addEventListener('change', applyAuditFilter);
$('audit-limit').addEventListener('change', auditChangeLimit);

/* -- boot -- */
/* -- connect & save config -- */
async function connectAndSave() {
  let url = $('api-base').value.trim();
  if (url && !url.startsWith('http')) url = 'https://' + url;
  $('api-base').value = url;
  try {
    const r = await fetch(url + '/health');
    if (!r.ok) throw 0;
    localStorage.setItem('encedo-api-base', url);
    // The secret lives in sessionStorage only: it dies with the tab and is
    // not shared with other tabs, so a script running on this origin later
    // (or the next person at the machine) does not find a full-power bearer.
    sessionStorage.setItem('encedo-api-secret', $('api-secret').value);
    $('status-text').textContent = '✔ saved — reloading…';
    setTimeout(() => location.reload(), 1200);
  } catch {
    $('status-text').textContent = 'unreachable — not saved';
  }
}

function forgetSecret() {
  sessionStorage.removeItem('encedo-api-secret');
  localStorage.removeItem('encedo-api-secret');   // pre-sessionStorage installs
  $('api-secret').value = '';
  $('status-text').textContent = 'secret forgotten — reloading…';
  setTimeout(() => location.reload(), 600);
}

/* ==================== INVITES ==================== */

function fmtTtl(seconds) {
  if (seconds < 0) return 'expired';
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

async function loadInvites() {
  const b = $('invites-body');
  b.innerHTML = '<div class="loading-row"><span class="spinner"></span></div>';
  try {
    const list = await api('/admin/invites');
    $('invites-sub').textContent = `${list.length} active invite${list.length !== 1 ? 's' : ''}`;
    if (list.length === 0) {
      b.innerHTML = '<div class="empty"><div class="empty-icon">✉</div>No active invites</div>';
      return;
    }
    const cols = 'grid-template-columns:110px 70px 1fr 1.1fr 1.3fr 90px 42px;';
    const typeBadge = t => t === 'client'
      ? '<span style="font-family:var(--mono);font-size:9px;padding:2px 7px;border-radius:5px;background:rgba(110,53,140,.12);color:var(--accent)">client</span>'
      : '<span style="font-family:var(--mono);font-size:9px;padding:2px 7px;border-radius:5px;background:rgba(52,216,154,.1);color:var(--green)">user</span>';
    b.innerHTML = list.map(inv => `
      <div class="table-row" style="${cols}">
        <div class="cell-mono">${esc(inv.token.slice(0, 8))}…</div>
        <div>${typeBadge(inv.type)}</div>
        <div class="cell-muted">${esc(inv.client_name) || '<span style="opacity:.4">—</span>'}</div>
        <div class="cell-muted">${esc(inv.username) || '<span style="opacity:.4">—</span>'}</div>
        <div class="cell-muted">${esc(inv.email) || '<span style="opacity:.4">—</span>'}</div>
        <div class="cell-muted">${fmtTtl(inv.ttl)}</div>
        <div class="cell-actions">
          <button class="btn btn-danger btn-xs" data-action="delete-invite" data-inv-type="${esc(inv.type)}" data-inv-token="${esc(inv.token)}">🗑</button>
        </div>
      </div>`).join('');
  } catch (e) {
    b.innerHTML = `<div class="empty">Error: ${esc(e.message)}</div>`;
  }
}

async function deleteInvite(btn) {
  if (!confirm('Revoke this invite?')) return;
  const type  = btn.dataset.invType;
  const token = btn.dataset.invToken;
  const endpoint = type === 'client'
    ? `/admin/client-invites/${encodeURIComponent(token)}`
    : `/admin/invites/${encodeURIComponent(token)}`;
  try {
    await api(endpoint, { method: 'DELETE' });
    toast('Invite revoked');
    loadInvites();
  } catch (e) {
    toast(e.message, 'err');
  }
}

function openInviteClient() {
  $('invc-note').value = '';
  openModal('modal-invite-client');
}

async function submitInviteClient() {
  try {
    const note = $('invc-note').value.trim();
    const data = await api('/admin/invite-client', {
      method: 'POST',
      body: JSON.stringify({ note }),
    });
    closeModal('modal-invite-client');
    $('invc-result-url').textContent = data.invite_url;
    openModal('modal-invite-client-link');
    loadInvites();
  } catch (e) {
    toast(e.message, 'err');
  }
}

// Restore theme
if (localStorage.getItem('encedo-theme') === 'light')
  document.documentElement.classList.add('light');

// Restore config (must run before checkHealth/loadUsers)
(function(){
  const savedBase   = localStorage.getItem('encedo-api-base');
  // One-time migration: older panels persisted the secret in localStorage.
  // Move it to this tab's sessionStorage and drop the durable copy.
  const legacySecret = localStorage.getItem('encedo-api-secret');
  if (legacySecret) {
    sessionStorage.setItem('encedo-api-secret', legacySecret);
    localStorage.removeItem('encedo-api-secret');
  }
  const savedSecret = sessionStorage.getItem('encedo-api-secret');
  if (savedBase)   document.getElementById('api-base').value   = savedBase;
  if (savedSecret) document.getElementById('api-secret').value = savedSecret;
  if (!savedBase) document.getElementById('api-base').value = window.location.origin;
  // Sync theme icon
  const isLight = document.documentElement.classList.contains('light');
  document.getElementById('theme-icon').textContent  = isLight ? '☾' : '☀';
  document.getElementById('theme-label').textContent = isLight ? 'Dark' : 'Light';
})();

checkHealth();
loadUsers();
