/**
 * NETSHIELD - IP Blocklist Controller
 * Manages IP containment table, modal block submissions, and unblock workflows.
 */

const BlocklistView = {
    init() {
        this.setupFilters();
        this.setupModalForm();
        this.load();
    },

    setupFilters() {
        const searchInput = document.getElementById('filter-block-search');
        const threatSelect = document.getElementById('filter-block-threat');
        const dirSelect = document.getElementById('filter-block-dir');
        const refreshBtn = document.getElementById('btn-refresh-blocklist');

        let timeout = null;
        if (searchInput) {
            searchInput.addEventListener('input', () => {
                clearTimeout(timeout);
                timeout = setTimeout(() => this.load(), 300);
            });
        }

        if (threatSelect) threatSelect.addEventListener('change', () => this.load());
        if (dirSelect) dirSelect.addEventListener('change', () => this.load());
        if (refreshBtn) refreshBtn.addEventListener('click', () => this.load());
    },

    async load() {
        const tbody = document.getElementById('blocklist-tbody');
        if (!tbody) return;

        const q = document.getElementById('filter-block-search')?.value.trim() || '';
        const threat = document.getElementById('filter-block-threat')?.value || 'all';
        const dir = document.getElementById('filter-block-dir')?.value || 'all';

        const url = `/api/firewall/rules?q=${encodeURIComponent(q)}&threat=${encodeURIComponent(threat)}&direction=${encodeURIComponent(dir)}`;

        try {
            const res = await fetch(url);
            const data = await res.json();
            if (data.status === 'success') {
                this.renderTable(data.data);
            }
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="9" class="text-center" style="color:#ef4444;">Failed to load blocklist data.</td></tr>';
        }
    },

    renderTable(rows) {
        const tbody = document.getElementById('blocklist-tbody');
        if (!tbody) return;

        if (!rows || rows.length === 0) {
            tbody.innerHTML = '<tr><td colspan="9" class="text-center" style="padding:24px; color:#64748b;">No blocked IPs matching criteria.</td></tr>';
            return;
        }

        tbody.innerHTML = rows.map(r => {
            const sevBadge = {
                Critical: 'badge-danger',
                High: 'badge-warning',
                Medium: 'badge-info',
                Low: 'badge-success'
            }[r.threat_level] || 'badge-info';

            const modeBadge = r.mode === 'real' ? 'badge-success' : 'badge-cyan';

            return `
                <tr>
                    <td>
                        <span class="mono" style="font-weight:600; color:#38bdf8;">${r.ip_address}</span>
                    </td>
                    <td><span class="badge badge-info">${(r.direction || 'inbound').toUpperCase()}</span></td>
                    <td class="mono">${r.port || 'ANY'}/${r.protocol || 'ANY'}</td>
                    <td><span class="badge ${sevBadge}">${r.threat_level}</span></td>
                    <td>
                        <span style="font-weight:500;">${r.threat_type}</span>
                        ${r.reason ? `<div style="font-size:0.75rem; color:#64748b;">${r.reason}</div>` : ''}
                    </td>
                    <td><span class="mono" style="color:#22d3ee; font-weight:700;">${r.block_count || 0}</span></td>
                    <td><span class="badge ${modeBadge}">${(r.mode || 'sim').toUpperCase()}</span></td>
                    <td class="mono" style="font-size:0.75rem;">${r.created_at || 'N/A'}</td>
                    <td>
                        <div style="display:flex; gap:6px;">
                            <button class="btn btn-secondary btn-sm" onclick="BlocklistView.inspectIP('${r.ip_address}')" title="Inspect IP Dossier">Inspect</button>
                            <button class="btn btn-danger btn-sm" onclick="BlocklistView.unblockIP('${r.ip_address}', '${r.mode}')" title="Unblock & Restore Access">Unblock</button>
                        </div>
                    </td>
                </tr>
            `;
        }).join('');
    },

    async unblockIP(ip, mode = 'simulation') {
        const isReal = mode === 'real' || NetShieldApp.currentMode === 'real';
        const msg = isReal
            ? `[REAL FIREWALL ACTION]\nAre you sure you want to remove Windows Defender Firewall blocking rules for ${ip} and restore network access?`
            : `Are you sure you want to unblock ${ip} in simulation sandbox?`;

        if (!confirm(msg)) return;

        try {
            const res = await fetch('/api/firewall/unblock', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip_address: ip })
            });
            const data = await res.json();
            if (data.status === 'success') {
                NetShieldApp.showToast(data.message, 'success');
                this.load();
                if (window.DashboardView) DashboardView.loadStats();
                if (window.RulesView) RulesView.load();
            } else {
                NetShieldApp.showToast(data.message, 'error');
            }
        } catch (err) {
            NetShieldApp.showToast('Network error while lifting IP block.', 'error');
        }
    },

    async inspectIP(ip) {
        NetShieldApp.openModal('modal-inspect-ip');
        const modalBody = document.getElementById('inspect-modal-body');
        if (!modalBody) return;

        modalBody.innerHTML = '<div class="loading-spinner"></div>';

        try {
            const res = await fetch(`/api/firewall/inspect/${encodeURIComponent(ip)}`);
            const data = await res.json();
            if (data.status === 'success') {
                modalBody.innerHTML = `
                    <div style="display:flex; flex-direction:column; gap:14px;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <span class="mono" style="font-size:1.2rem; font-weight:700; color:#38bdf8;">${data.ip}</span>
                            <span class="badge ${data.is_blocked ? 'badge-danger' : 'badge-success'}">${data.is_blocked ? 'CONTAINED // BLOCKED' : 'NOT BLOCKED'}</span>
                        </div>
                        <div style="background:rgba(0,0,0,0.3); padding:12px; border-radius:6px; border:1px solid #1e293b;">
                            <div style="font-size:0.75rem; color:#94a3b8;">CALCULATED THREAT SCORE</div>
                            <div class="mono" style="font-size:1.8rem; font-weight:700; color:${data.threat_score > 75 ? '#ef4444' : '#10b981'};">${data.threat_score} / 100</div>
                        </div>
                        ${data.block_details ? `
                            <div style="font-size:0.85rem; color:#cbd5e1;">
                                <div><strong>Vector:</strong> ${data.block_details.threat_type}</div>
                                <div><strong>Direction:</strong> ${(data.block_details.direction || '').toUpperCase()}</div>
                                <div><strong>Reason:</strong> ${data.block_details.reason || 'None specified'}</div>
                                <div><strong>Total Dropped Packets:</strong> ${data.block_details.block_count}</div>
                                <div><strong>Rule Mode:</strong> ${(data.block_details.mode || 'simulation').toUpperCase()}</div>
                            </div>
                        ` : ''}
                    </div>
                `;
            }
        } catch (err) {
            modalBody.innerHTML = '<div style="color:#ef4444;">Failed to fetch intelligence dossier.</div>';
        }
    },

    setupModalForm() {
        const form = document.getElementById('form-modal-block');
        if (!form) return;

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const ip = document.getElementById('modal-ip').value.trim();
            const direction = document.getElementById('modal-direction').value;
            const severity = document.getElementById('modal-severity').value;
            const protocol = document.getElementById('modal-protocol').value;
            const port = document.getElementById('modal-port').value.trim() || 'ANY';
            const attackType = document.getElementById('modal-attack-type').value;
            const reason = document.getElementById('modal-reason').value.trim();

            if (!ip) return;

            // Security requirement: Explicit confirmation if in Real Firewall mode
            let confirmReal = false;
            if (NetShieldApp.currentMode === 'real') {
                const confirmed = confirm(
                    `[SECURITY AUDIT CONFIRMATION - REAL FIREWALL MODE]\n\n` +
                    `You are operating in REAL FIREWALL MODE.\n` +
                    `This action will modify authentic Windows Defender Firewall rules on your operating system:\n\n` +
                    `* Target IP: ${ip}\n` +
                    `* Direction: ${direction.toUpperCase()}\n` +
                    `* Protocol: ${protocol}\n` +
                    `* Port: ${port}\n\n` +
                    `Do you want to proceed and write this rule to Windows Defender Firewall?`
                );
                if (!confirmed) return;
                confirmReal = true;
            }

            try {
                const res = await fetch('/api/firewall/block', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        ip_address: ip,
                        direction: direction,
                        threat_level: severity,
                        protocol: protocol,
                        port: port,
                        threat_type: attackType,
                        reason: reason,
                        confirm_real_block: confirmReal
                    })
                });
                const data = await res.json();
                if (data.status === 'success') {
                    NetShieldApp.showToast(data.message, 'success');
                    NetShieldApp.closeModal('modal-block-ip');
                    form.reset();
                    this.load();
                    if (window.DashboardView) DashboardView.loadStats();
                } else if (data.status === 'confirmation_required') {
                    // Prompt explicit confirmation if required by server
                    if (confirm(`[CONFIRMATION REQUIRED]\n\n${data.message}\n\nTarget: ${ip} (${direction.toUpperCase()})\n\nConfirm real rule creation?`)) {
                        const retryRes = await fetch('/api/firewall/block', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                ip_address: ip,
                                direction: direction,
                                threat_level: severity,
                                protocol: protocol,
                                port: port,
                                threat_type: attackType,
                                reason: reason,
                                confirm_real_block: true
                            })
                        });
                        const retryData = await retryRes.json();
                        if (retryData.status === 'success') {
                            NetShieldApp.showToast(retryData.message, 'success');
                            NetShieldApp.closeModal('modal-block-ip');
                            form.reset();
                            this.load();
                            if (window.DashboardView) DashboardView.loadStats();
                        } else {
                            NetShieldApp.showToast(retryData.message, 'error');
                        }
                    }
                } else {
                    NetShieldApp.showToast(data.message, 'error');
                }
            } catch (err) {
                NetShieldApp.showToast('Network error submitting block rule.', 'error');
            }
        });
    }
};

window.BlocklistView = BlocklistView;
