function defaultPortal() {
    return {
        id: '', name: '', enabled: true, title: 'Guest Network',
        welcome_text: 'Accept the Terms of Service to access the network.',
        button_text: 'Sign in', terms_of_service: 'Network activity may be monitored. Unauthorized activity is prohibited.',
        require_terms: true, session_timeout_minutes: 480, allowed_users: [],
        logo_object: null, background_object: null, logo_size_px: 96, logo_position: 'center',
        background_color: '#101722', card_color: '#f4f6f8', text_color: '#17202a',
        accent_color: '#f2752e', card_opacity_percent: 96, card_radius_px: 24, success_url: null,
    };
}

function searchableMultiSelectHtml(id, items, selected, allLabel, searchLabel = 'options') {
    const chosen = new Set(selected || []);
    const options = items.map(item => {
        const label = item.label ?? item.value;
        const search = `${label} ${item.value} ${item.detail || ''}`.toLowerCase();
        return `<label class="ms-option" data-ms-search-value="${esc(search)}"><input type="checkbox" data-ms-value value="${esc(item.value)}" data-ms-label="${esc(label)}" ${chosen.has(item.value) ? 'checked' : ''}><span class="ms-user">${esc(label)}${item.detail ? `<small>${esc(item.detail)}</small>` : ''}</span><span class="ms-check">✓</span></label>`;
    }).join('');
    return `<div class="user-multiselect searchable-multiselect" id="${esc(id)}" data-ms-container="${esc(id)}" data-ms-all-label="${esc(allLabel)}"><button type="button" class="ms-trigger" data-ms-trigger aria-expanded="false"><span class="ms-summary">${esc(allLabel)}</span><span class="ms-count"></span><span class="ms-chevron">⌄</span></button><div class="ms-popover hidden"><input type="search" class="ms-search" placeholder="Search ${esc(searchLabel)}…" autocomplete="off"><div class="ms-options">${options || '<div class="ms-empty">No options available.</div>'}</div><div class="ms-footer"><button type="button" data-ms-action="all">Select all</button><button type="button" data-ms-action="none">Clear = allow all</button></div></div></div>`;
}

function userMultiSelectHtml(id, users, selected, allLabel) {
    return searchableMultiSelectHtml(id, users.map(user => ({ value: user.username, label: user.username, detail: user.role === 'proxy_user' ? 'Proxy User' : user.role })), selected, allLabel, 'users');
}

function multiSelectValues(id) {
    return Array.from(document.querySelectorAll(`#${id} [data-ms-value]:checked`)).map(input => input.value);
}

function updateMultiSelectSummary(container, allLabel = null) {
    if (!container) return;
    const selected = Array.from(container.querySelectorAll('[data-ms-value]:checked')).map(input => input.dataset.msLabel || input.value);
    const summary = container.querySelector('.ms-summary');
    const fallback = allLabel || container.dataset.msAllLabel || 'All';
    summary.textContent = selected.length ? selected.slice(0, 2).join(', ') + (selected.length > 2 ? ` +${selected.length - 2}` : '') : fallback;
    container.querySelector('.ms-count').textContent = selected.length ? String(selected.length) : 'All';
}

function refreshMultiSelectSummaries(root = document) {
    root.querySelectorAll('[data-ms-container]').forEach(container => updateMultiSelectSummary(container));
}

function renderGlobalUserSelect(selected = multiSelectValues('global-user-select')) {
    const container = $('global-user-select');
    if (!container) return;
    const users = state.users.filter(user => user.enabled && ['admin', 'proxy_user'].includes(user.role));
    container.innerHTML = userMultiSelectHtml('global-user-select', users, selected, 'All global users');
    updateMultiSelectSummary(container, 'All global users');
}

function renderPortalUserSelect(selected = multiSelectValues('portal-user-select')) {
    const container = $('portal-user-select');
    if (!container) return;
    const users = state.captiveUsers.filter(user => user.enabled);
    container.innerHTML = userMultiSelectHtml('portal-user-select', users, selected, 'All captive portal users');
    updateMultiSelectSummary(container, 'All captive portal users');
}

function renderPortalOptions(selected) {
    const select = $('listener-portal-select');
    if (!select) return;
    const current = selected ?? select.value;
    const portals = state.config.ingress.captive_portals;
    const options = portals.map(portal => `<option value="${esc(portal.id)}">${esc(portal.name)} · ${portal.session_timeout_minutes} min${portal.enabled ? '' : ' · disabled'}</option>`).join('');
    select.innerHTML = '<option value="">Select a captive portal</option>' + options;
    select.value = current || '';
    if (!portals.length) select.innerHTML = '<option value="">No captive portals configured</option>';
    const gateway = $('gateway-captive-portal-select');
    gateway.innerHTML = '<option value="">Select a captive portal</option>' + options;
    gateway.value = state.config.gateway.captive_portal || '';
    if (!portals.length) gateway.innerHTML = '<option value="">No captive portals configured</option>';
}

function closeMultiSelects(except = null) {
    document.querySelectorAll('[data-ms-container]').forEach(container => {
        if (container === except) return;
        container.querySelector('.ms-popover')?.classList.add('hidden');
        container.querySelector('[data-ms-trigger]')?.setAttribute('aria-expanded', 'false');
    });
}

function renderCaptivePortals() {
    const list = $('portal-list');
    if (!list) return;
    const portals = state.config.ingress.captive_portals;
    list.innerHTML = portals.length ? portals.map(portal => {
        const assignments = state.config.ingress.listeners.filter(listener => listener.captive_portal_enabled && listener.captive_portal === portal.id);
        return `<article class="tunnel-card"><header><div><h3>${esc(portal.name)}</h3><p>${esc(portal.title)}</p></div><span class="badge ${portal.enabled ? 'connected' : 'disabled'}">${portal.enabled ? 'enabled' : 'disabled'}</span></header><div class="stats"><span>Expiration<b>${esc(portal.session_timeout_minutes)} minutes</b></span><span>User scope<b>${portal.allowed_users.length ? `${portal.allowed_users.length} selected` : 'All portal users'}</b></span><span>Listeners<b>${assignments.length}</b></span><span>Terms acceptance<b>${portal.require_terms ? 'Required' : 'Optional'}</b></span></div><small class="muted">${esc(assignments.map(listener => listener.name).join(', ') || 'Not assigned to a listener')}</small><div class="actions"><button class="secondary" data-do="edit-portal" data-id="${esc(portal.id)}">Edit design</button><button class="danger" data-do="delete-portal" data-id="${esc(portal.id)}">Delete</button></div></article>`;
    }).join('') : empty('No captive portals configured. Create one to design its landing page and user policy.');
    renderPortalOptions();
    renderPortalAssignments();
}

function editPortal(id = null) {
    const portal = id ? state.config.ingress.captive_portals.find(item => item.id === id) : defaultPortal();
    if (!portal) return;
    const form = $('portal-form');
    form.classList.remove('hidden');
    form.elements.namedItem('original_id').value = portal.id;
    for (const name of ['name', 'enabled', 'title', 'welcome_text', 'button_text', 'terms_of_service', 'require_terms', 'session_timeout_minutes', 'logo_object', 'background_object', 'logo_size_px', 'logo_position', 'background_color', 'card_color', 'text_color', 'accent_color', 'card_opacity_percent', 'card_radius_px', 'success_url']) {
        setField('portal-form', name, portal[name] ?? '');
    }
    renderObjectOptions();
    for (const name of ['logo_object', 'background_object']) setField('portal-form', name, portal[name] || '');
    renderPortalUserSelect(portal.allowed_users || []);
    $('portal-form-title').textContent = id ? `Edit ${portal.name}` : 'Create captive portal';
    $('portal-submit').textContent = id ? 'Save portal' : 'Create portal';
    updatePortalPreview();
    form.scrollIntoView({ behavior: 'smooth' });
}

function closePortalEditor() {
    $('portal-form').classList.add('hidden');
    $('portal-form').reset();
    $('portal-form').elements.namedItem('original_id').value = '';
}

function portalId(name) {
    return name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
}

async function savePortal(event) {
    event.preventDefault();
    const form = event.target;
    const original = field(form, 'original_id');
    const id = original || portalId(field(form, 'name'));
    if (!id) throw new Error('Portal name must contain letters or numbers');
    if (!original && state.config.ingress.captive_portals.some(portal => portal.id === id)) throw new Error(`A captive portal with ID ${id} already exists`);
    const portal = {
        id, name: field(form, 'name').trim(), enabled: checked(form, 'enabled'),
        title: field(form, 'title').trim(), welcome_text: field(form, 'welcome_text'),
        button_text: field(form, 'button_text').trim(), terms_of_service: field(form, 'terms_of_service'),
        require_terms: checked(form, 'require_terms'), session_timeout_minutes: numberField(form, 'session_timeout_minutes', 480),
        allowed_users: multiSelectValues('portal-user-select'), logo_object: field(form, 'logo_object') || null,
        background_object: field(form, 'background_object') || null, logo_size_px: numberField(form, 'logo_size_px', 96),
        logo_position: field(form, 'logo_position'), background_color: field(form, 'background_color'),
        card_color: field(form, 'card_color'), text_color: field(form, 'text_color'), accent_color: field(form, 'accent_color'),
        card_opacity_percent: numberField(form, 'card_opacity_percent', 96), card_radius_px: numberField(form, 'card_radius_px', 24),
        success_url: field(form, 'success_url') || null,
    };
    const index = state.config.ingress.captive_portals.findIndex(item => item.id === original);
    if (index >= 0) state.config.ingress.captive_portals[index] = portal;
    else state.config.ingress.captive_portals.push(portal);
    await saveConfig('Captive portal saved; Proxy Ingress reloaded without restarting other services.');
    closePortalEditor();
}

async function deletePortal(id) {
    const assigned = state.config.ingress.listeners.filter(listener => listener.captive_portal_enabled && listener.captive_portal === id);
    if (assigned.length) throw new Error(`Disable this portal on ${assigned.map(listener => listener.name).join(', ')} before deleting it`);
    if (!confirm(`Delete captive portal ${id}? Active client authorizations remain only until they expire or are revoked.`)) return;
    state.config.ingress.captive_portals = state.config.ingress.captive_portals.filter(portal => portal.id !== id);
    await saveConfig('Captive portal deleted; Proxy Ingress reloaded.');
    closePortalEditor();
}

function portalAssetUrl(reference) {
    return reference?.startsWith('object://') ? `/api/v1/portal-assets/${encodeURIComponent(reference.slice(9))}` : '';
}

function updatePortalPreview() {
    const form = $('portal-form');
    const preview = $('portal-preview');
    const card = $('portal-preview-card');
    const logo = $('portal-preview-logo');
    const color = field(form, 'card_color') || '#f4f6f8';
    const opacity = Math.max(10, Math.min(100, numberField(form, 'card_opacity_percent', 96))) / 100;
    const channels = [1, 3, 5].map(index => parseInt(color.slice(index, index + 2), 16) || 0);
    card.style.background = `rgba(${channels.join(',')},${opacity})`;
    card.style.color = field(form, 'text_color');
    card.style.borderRadius = `${numberField(form, 'card_radius_px', 24)}px`;
    preview.style.backgroundColor = field(form, 'background_color');
    const background = portalAssetUrl(field(form, 'background_object'));
    preview.style.backgroundImage = background ? `linear-gradient(0deg,#08101a88,#08101a88),url("${background}")` : 'none';
    $('portal-preview-title').textContent = field(form, 'title') || 'Guest Network';
    $('portal-preview-welcome').textContent = field(form, 'welcome_text');
    $('portal-preview-button').textContent = field(form, 'button_text') || 'Sign in';
    $('portal-preview-button').style.background = field(form, 'accent_color');
    $('portal-preview-consent').classList.toggle('hidden', !checked(form, 'require_terms') || !field(form, 'terms_of_service'));
    const logoUrl = portalAssetUrl(field(form, 'logo_object'));
    logo.innerHTML = logoUrl ? `<img src="${logoUrl}" alt="">` : 'U';
    const size = numberField(form, 'logo_size_px', 96);
    logo.style.width = `${size}px`;
    logo.style.height = `${size}px`;
    const position = field(form, 'logo_position');
    logo.style.marginLeft = position === 'left' ? '0' : 'auto';
    logo.style.marginRight = position === 'right' ? '0' : 'auto';
}

async function loadCaptiveUsers() {
    if (state.user?.role !== 'admin') return;
    state.captiveUsers = await api('/api/v1/captive-users');
    renderCaptiveUserList();
    renderPortalUserSelect();
}

async function createCaptiveUser(event) {
    event.preventDefault();
    const form = event.target;
    await api('/api/v1/captive-users', 'POST', { username: field(form, 'username'), password: field(form, 'password') });
    form.reset();
    toast('Captive portal user created.');
    await loadCaptiveUsers();
}

function renderCaptiveUserList() {
    const list = $('captive-user-list');
    if (!list) return;
    list.innerHTML = state.captiveUsers.length ? `<div class="table-wrap"><table><thead><tr><th>Username</th><th>Enabled</th><th>New password</th><th>Actions</th></tr></thead><tbody>${state.captiveUsers.map(user => `<tr><td><strong>${esc(user.username)}</strong><small>Created ${esc(user.created_at)}</small></td><td><label class="ios-switch" aria-label="Enable ${esc(user.username)}"><input type="checkbox" data-captive-enabled="${esc(user.username)}" ${user.enabled ? 'checked' : ''}><span class="ios-slider"></span></label></td><td><input type="password" data-captive-password="${esc(user.username)}" autocomplete="new-password" minlength="12" placeholder="Leave blank to keep"></td><td><div class="actions"><button class="secondary" data-do="save-captive-user" data-id="${esc(user.username)}">Save</button><button class="danger" data-do="delete-captive-user" data-id="${esc(user.username)}">Delete</button></div></td></tr>`).join('')}</tbody></table></div>` : empty('No captive portal users configured.');
}

async function captiveUserAction(action, username) {
    if (action === 'delete-captive-user') {
        if (!confirm(`Delete captive portal user ${username}? Their client authorizations will be revoked immediately.`)) return;
        await api(`/api/v1/captive-users/${encodeURIComponent(username)}`, 'DELETE');
    } else {
        const enabled = document.querySelector(`[data-captive-enabled="${CSS.escape(username)}"]`).checked;
        const password = document.querySelector(`[data-captive-password="${CSS.escape(username)}"]`).value;
        await api(`/api/v1/captive-users/${encodeURIComponent(username)}`, 'PUT', { enabled, ...(password ? { password } : {}) });
    }
    toast('Captive portal user updated; affected client authorizations were revoked.');
    await loadCaptiveUsers();
    await loadCaptiveManagement();
}

function renderPortalAssignments() {
    const list = $('portal-assignments');
    if (!list) return;
    const listeners = state.config.ingress.listeners.filter(listener => listener.captive_portal_enabled);
    list.innerHTML = listeners.length ? listeners.map(listener => {
        const portal = state.config.ingress.captive_portals.find(item => item.id === listener.captive_portal);
        return `<div class="health-row"><strong>${esc(listener.name)}</strong><span class="badge ${portal?.enabled ? 'connected' : 'failed'}">${esc(portal?.enabled ? 'active' : 'unavailable')}</span><small>${esc(portal?.name || listener.captive_portal)} · ${esc(listener.address)}</small></div>`;
    }).join('') : empty('No listener has captive portal authentication enabled.');
}

function renderPortalGrants() {
    const list = $('portal-grants');
    if (!list) return;
    list.innerHTML = state.portalGrants.length ? `<div class="table-wrap"><table><thead><tr><th>Client</th><th>User</th><th>Portal</th><th>Expires</th><th></th></tr></thead><tbody>${state.portalGrants.map(grant => `<tr><td><code>${esc(grant.client_ip)}</code></td><td>${esc(grant.username)}</td><td>${esc(grant.portal_id)}</td><td>${esc(new Date(Number(grant.expires_at) * 1000).toLocaleString())}</td><td><button class="danger" data-do="revoke-portal-grant" data-portal="${esc(grant.portal_id)}" data-id="${esc(grant.client_ip)}">Revoke</button></td></tr>`).join('')}</tbody></table></div>` : empty('No active captive portal authorizations.');
}

function renderCaptiveManagement() {
    renderPortalAssignments();
    renderPortalGrants();
    renderCaptiveUserList();
}

async function loadCaptiveManagement() {
    if (state.user?.role !== 'admin') return;
    const [users, grants] = await Promise.all([api('/api/v1/captive-users'), api('/api/v1/captive-grants')]);
    state.captiveUsers = users;
    state.portalGrants = grants;
    renderCaptiveManagement();
    renderPortalUserSelect();
}

async function loadCaptiveGrants() {
    if (state.user?.role !== 'admin') return;
    state.portalGrants = await api('/api/v1/captive-grants');
    renderPortalGrants();
}

async function revokePortalGrant(portalId, clientIp) {
    if (!confirm(`Revoke portal access for ${clientIp}?`)) return;
    await api('/api/v1/captive-grants/revoke', 'POST', { portal_id: portalId, client_ip: clientIp });
    toast('Client authorization revoked.');
    await loadCaptiveManagement();
}

$('portal-form').addEventListener('submit', event => savePortal(event).catch(error => toast(error.message, true)));
$('portal-form').addEventListener('input', updatePortalPreview);
$('portal-form').addEventListener('change', updatePortalPreview);
$('captive-user-form').addEventListener('submit', event => createCaptiveUser(event).catch(error => toast(error.message, true)));
document.addEventListener('click', event => {
    const trigger = event.target.closest('[data-ms-trigger]');
    if (trigger) {
        const container = trigger.closest('[data-ms-container]');
        const opening = container.querySelector('.ms-popover').classList.contains('hidden');
        closeMultiSelects(container);
        container.querySelector('.ms-popover').classList.toggle('hidden', !opening);
        trigger.setAttribute('aria-expanded', String(opening));
        if (opening) container.querySelector('.ms-search').focus();
        return;
    }
    const action = event.target.closest('[data-ms-action]');
    if (action) {
        const container = action.closest('[data-ms-container]');
        const checked = action.dataset.msAction === 'all';
        container.querySelectorAll('[data-ms-value]').forEach(input => { input.checked = checked; });
        updateMultiSelectSummary(container);
        return;
    }
    if (!event.target.closest('[data-ms-container]')) closeMultiSelects();
});
document.addEventListener('input', event => {
    if (!event.target.classList.contains('ms-search')) return;
    const search = event.target.value.trim().toLowerCase();
    const container = event.target.closest('[data-ms-container]');
    container.querySelectorAll('.ms-option').forEach(option => option.classList.toggle('hidden', !option.dataset.msSearchValue.includes(search)));
});
document.addEventListener('change', event => {
    if (!event.target.matches('[data-ms-value]')) return;
    const container = event.target.closest('[data-ms-container]');
    updateMultiSelectSummary(container);
});
document.addEventListener('keydown', event => { if (event.key === 'Escape') closeMultiSelects(); });

function updateObjectUploadKind() {
    const image = $('object-kind-select').value === 'image';
    $('object-text-label').classList.toggle('hidden', image);
    $('object-image-label').classList.toggle('hidden', !image);
    $('object-upload-form').elements.namedItem('contents').required = !image;
    $('object-upload-form').elements.namedItem('image_file').required = image;
}
$('object-kind-select').addEventListener('change', updateObjectUploadKind);
updateObjectUploadKind();

async function savePortalDelivery(event) {
    event.preventDefault();
    const form = event.target;
    const tlsListen = field(form, 'tls_listen');
    if (tlsListen && (!field(form, 'certificate_path') || !field(form, 'private_key_path'))) throw new Error('Select both a portal certificate and private key for HTTPS delivery');
    state.config.ingress.portal_delivery = {
        listen: field(form, 'listen') || null,
        tls_listen: tlsListen || null,
        certificate_path: field(form, 'certificate_path') || null,
        private_key_path: field(form, 'private_key_path') || null,
        public_url: field(form, 'public_url') || null,
    };
    await saveConfig('Secure portal delivery saved; Proxy Ingress reloaded.');
}
$('portal-delivery-form').addEventListener('submit', event => savePortalDelivery(event).catch(error => toast(error.message, true)));
$('portal-delivery-form').addEventListener('input', event => {
    if (event.target.name === 'public_url') $('dhcp-option-114').textContent = event.target.value ? `dhcp-option=114,"${event.target.value}"` : 'Configure the public portal URL to generate this value.';
});
$('gateway-form').addEventListener('change', event => { if (event.target.name === 'captive_portal_enabled') updateConditional(); });
