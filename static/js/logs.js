/**
 * NETSHIELD - Security Audit Logs Controller
 * Manages cybersecurity audit trail, search, filter, CSV/JSON export, and purging.
 */

const LogsView = {
    init() {
        this.setupFilters();
        this.setupExports();
        this.load();
    },

    setupFilters() {
        const searchInput = document.getElementById('filter-log-search');
        const sevSelect = document.getElementById('filter-log-severity');
        const actionSelect = document.getElementById('filter-log-action');

        let timeout = null;
        if (searchInput) {
            searchInput.addEventListener('input', () => {
                clearTimeout(timeout);
                timeout = setTimeout(() => this.load(), 300);
            });
        }

        if (sevSelect) sevSelect.addEventListener('change', () => this.load());
        if (actionSelect) actionSelect.addEventListener('change', () => this.load());
    },

    setupExports() {
        const csvBtn = document.getElementById('btn-export-logs-csv');
        const jsonBtn = document.getElementById('btn-export-logs-json');
        const clearBtn = document.getElementById('btn-clear-logs');

        if (csvBtn) {
            csvBtn.addEventListener('click', () => {
                window.location.href = '/api/logs/export?format=csv';
            });
        }

        if (jsonBtn) {
            jsonBtn.addEventListener('click', () => {
                window.location.href = '/api/logs/export?format=json';
            });
        }

        if (clearBtn) {
            clearBtn.addEventListener('click', async () => {
                if (!confirm('Are you sure you want to purge all security logs? An audit log entry will be created.')) return;
                try {
                    const res = await fetch('/api/logs/clear', { method: 'POST' });
                    const data = await res.json();
                    if (data.status === 'success') {
                        NetShieldApp.showToast(data.message, 'success');
                        this.load();
                    }
                } catch (err) {
                    NetShieldApp.showToast('Failed to clear logs.', 'error');
                }
            });
        }
    },

    async load() {
        const tbody = document.getElementById('logs-tbody');
        if (!tbody) return;

        const q = document.getElementById('filter-log-search')?.value.trim() || '';
        const severity = document.getElementById('filter-log-severity')?.value || 'all';
        const action = document.getElementById('filter-log-action')?.value || 'all';

        const url = `/api/logs?q=${encodeURIComponent(q)}&severity=${encodeURIComponent(severity)}&action=${encodeURIComponent(action)}&limit=100`;

        try {
            const res = await fetch(url);
            const data = await res.json();
            if (data.status === 'success') {
                this.renderLogs(data.data);
            }
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="7" class="text-center" style="color:#ef4444;">Failed to load audit logs.</td></tr>';
        }
    },

    renderLogs(logs) {
        const tbody = document.getElementById('logs-tbody');
        if (!tbody) return;

        if (!logs || logs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="text-center" style="padding:24px; color:#64748b;">No log records matching filter.</td></tr>';
            return;
        }

        tbody.innerHTML = logs.map(l => {
            const sevBadge = {
                CRITICAL: 'badge-danger',
                ALERT: 'badge-warning',
                WARNING: 'badge-info',
                INFO: 'badge-success'
            }[l.severity] || 'badge-info';

            return `
                <tr>
                    <td class="mono" style="font-size:0.75rem;">${l.timestamp}</td>
                    <td><span class="badge ${sevBadge}">${l.severity}</span></td>
                    <td style="font-weight:600; color:#e2e8f0;">${l.action}</td>
                    <td class="mono" style="color:#38bdf8;">${l.source_ip || '-'}</td>
                    <td class="mono">${l.port || '-'}/${l.protocol || '-'}</td>
                    <td style="color:#94a3b8; font-size:0.8rem;">${l.details || ''}</td>
                    <td><span class="badge ${l.mode === 'real' ? 'badge-success' : 'badge-cyan'}">${(l.mode || 'sim').toUpperCase()}</span></td>
                </tr>
            `;
        }).join('');
    }
};

window.LogsView = LogsView;
