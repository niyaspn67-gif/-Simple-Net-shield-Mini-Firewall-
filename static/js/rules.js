/**
 * NETSHIELD - Windows Firewall Rules Registry Controller
 * Views synced firewall rules and allows force re-synchronization.
 */

const RulesView = {
    init() {
        const syncBtn = document.getElementById('btn-sync-rules-page');
        if (syncBtn) {
            syncBtn.addEventListener('click', () => {
                NetShieldApp.triggerRuleSync();
                this.load();
            });
        }
        this.load();
    },

    async load() {
        const tbody = document.getElementById('rules-tbody');
        if (!tbody) return;

        try {
            const res = await fetch('/api/firewall/rules');
            const data = await res.json();
            if (data.status === 'success') {
                this.renderRules(data.data);
            }
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center" style="color:#ef4444;">Failed to load firewall rules registry.</td></tr>';
        }
    },

    renderRules(rules) {
        const tbody = document.getElementById('rules-tbody');
        if (!tbody) return;

        if (!rules || rules.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center" style="padding:24px; color:#64748b;">No active firewall rules registered.</td></tr>';
            return;
        }

        tbody.innerHTML = rules.map(r => `
            <tr>
                <td class="mono" style="color:#06b6d4; font-size:0.8rem;">${r.rule_name || `NETSHIELD_${r.ip_address}`}</td>
                <td><span class="badge badge-info">${(r.direction || 'INBOUND').toUpperCase()}</span></td>
                <td><span class="badge badge-danger">BLOCK</span></td>
                <td class="mono" style="font-weight:600; color:#f8fafc;">${r.ip_address}</td>
                <td class="mono">${r.protocol || 'ANY'}</td>
                <td class="mono">${r.port || 'ANY'}</td>
                <td><span class="badge ${r.mode === 'real' ? 'badge-success' : 'badge-cyan'}">${(r.mode || 'sim').toUpperCase()}</span></td>
                <td><span class="badge badge-success">ACTIVE</span></td>
            </tr>
        `).join('');
    }
};

window.RulesView = RulesView;
