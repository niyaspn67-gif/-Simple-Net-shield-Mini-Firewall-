/**
 * NETSHIELD - Dashboard Controller & Visual Analytics
 * Renders live metrics, threat breakdown charts, and quick-block form.
 */

const DashboardView = {
    severityChart: null,
    vectorChart: null,
    pollingInterval: null,

    init() {
        this.setupQuickBlockForm();
        this.initCharts();
        this.loadStats();

        // Poll stats every 4 seconds
        this.pollingInterval = setInterval(() => {
            if (NetShieldApp.currentView === 'dashboard') {
                this.loadStats();
            }
        }, 4000);
    },

    async loadStats() {
        try {
            const res = await fetch('/api/dashboard/stats');
            const data = await res.json();
            if (data.status === 'success') {
                this.renderMetrics(data.data);
                this.updateCharts(data.data);
                this.renderRecentAlerts(data.data.recent_alerts);
                this.renderFirewallHealth(data.data.firewall_health);
            }
        } catch (err) {
            console.error('Failed to load dashboard metrics:', err);
        }
    },

    renderMetrics(stats) {
        const elBlocked = document.getElementById('kpi-blocked-ips');
        const elDrops = document.getElementById('kpi-packet-drops');
        const elCritical = document.getElementById('kpi-critical-threats');
        const elEvents = document.getElementById('kpi-total-events');
        const navBlockCount = document.getElementById('nav-block-count');

        if (elBlocked) elBlocked.textContent = stats.total_blocked_ips || 0;
        if (elDrops) elDrops.textContent = Number(stats.total_packet_drops || 0).toLocaleString();
        if (elCritical) elCritical.textContent = stats.critical_threats || 0;
        if (elEvents) elEvents.textContent = stats.total_events || 0;
        if (navBlockCount) navBlockCount.textContent = stats.total_blocked_ips || 0;
    },

    renderFirewallHealth(health) {
        if (!health) return;

        const engineLabel = document.getElementById('firewall-engine-name');
        if (engineLabel) {
            engineLabel.textContent = `Mode: ${health.mode.toUpperCase()} // ${health.engine}`;
        }

        const profiles = health.profiles || {};
        ['domain', 'private', 'public'].forEach(p => {
            const key = p.charAt(0).toUpperCase() + p.slice(1);
            const stateEl = document.getElementById(`state-${p}`);
            const chip = stateEl ? stateEl.closest('.profile-chip') : null;
            if (stateEl && profiles[key]) {
                const state = profiles[key].state || 'UNKNOWN';
                stateEl.textContent = state;
                if (chip) {
                    if (state === 'ON' || state === 'ACTIVE') {
                        chip.classList.add('on');
                    } else {
                        chip.classList.remove('on');
                    }
                }
            }
        });
    },

    renderRecentAlerts(alerts) {
        const container = document.getElementById('dashboard-recent-alerts');
        if (!container) return;

        if (!alerts || alerts.length === 0) {
            container.innerHTML = '<div class="text-center" style="padding:20px; color:#64748b;">No recent alerts recorded.</div>';
            return;
        }

        container.innerHTML = alerts.map(a => {
            const sevClass = (a.severity || 'info').toLowerCase();
            return `
                <div class="alert-item ${sevClass}">
                    <span class="alert-time">${a.timestamp ? a.timestamp.split(' ')[1] || a.timestamp : ''}</span>
                    <div class="alert-content">
                        <div class="alert-title">
                            <span class="badge badge-${sevClass === 'critical' ? 'danger' : (sevClass === 'alert' ? 'warning' : 'info')}">${a.severity}</span>
                            <span>${a.action}</span>
                            ${a.source_ip ? `<span class="mono" style="color:#06b6d4; font-size:0.75rem;">${a.source_ip}</span>` : ''}
                        </div>
                        <div class="alert-desc">${a.details || ''}</div>
                    </div>
                </div>
            `;
        }).join('');
    },

    initCharts() {
        if (typeof Chart === 'undefined') {
            console.warn('Chart.js not available yet.');
            return;
        }

        // 1. Severity Doughnut Chart
        const ctxSev = document.getElementById('chart-severity');
        if (ctxSev) {
            this.severityChart = new Chart(ctxSev, {
                type: 'doughnut',
                data: {
                    labels: ['Critical', 'High', 'Medium', 'Low'],
                    datasets: [{
                        data: [0, 0, 0, 0],
                        backgroundColor: ['#ef4444', '#f59e0b', '#3b82f6', '#10b981'],
                        borderColor: '#0e1626',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#94a3b8', font: { family: 'Fira Code', size: 11 } } }
                    },
                    cutout: '70%'
                }
            });
        }

        // 2. Attack Vectors Bar Chart
        const ctxVec = document.getElementById('chart-vectors');
        if (ctxVec) {
            this.vectorChart = new Chart(ctxVec, {
                type: 'bar',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Incidents Intercepted',
                        data: [],
                        backgroundColor: 'rgba(6, 182, 212, 0.45)',
                        borderColor: '#06b6d4',
                        borderWidth: 1,
                        borderRadius: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        x: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
                        y: { ticks: { color: '#94a3b8', beginAtZero: true, stepSize: 1 }, grid: { color: 'rgba(30, 41, 59, 0.5)' } }
                    }
                }
            });
        }
    },

    updateCharts(stats) {
        if (!this.severityChart || !this.vectorChart) {
            this.initCharts();
            if (!this.severityChart) return;
        }

        // Update Severity Chart
        const dist = stats.severity_distribution || {};
        this.severityChart.data.datasets[0].data = [
            dist['Critical'] || 0,
            dist['High'] || 0,
            dist['Medium'] || 0,
            dist['Low'] || 0
        ];
        this.severityChart.update();

        // Update Vectors Chart
        const vectors = stats.attack_vectors || [];
        this.vectorChart.data.labels = vectors.map(v => v.type);
        this.vectorChart.data.datasets[0].data = vectors.map(v => v.count);
        this.vectorChart.update();
    },

    setupQuickBlockForm() {
        const form = document.getElementById('form-quick-block');
        if (!form) return;

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const ip = document.getElementById('quick-ip').value.trim();
            const threat = document.getElementById('quick-threat').value;
            const direction = document.getElementById('quick-direction').value;
            const reason = document.getElementById('quick-reason').value.trim();

            if (!ip) return;

            let confirmReal = false;
            if (NetShieldApp.currentMode === 'real') {
                const confirmed = confirm(
                    `[SECURITY CONFIRMATION - REAL FIREWALL MODE]\n\n` +
                    `You are about to add an authentic Windows Defender Firewall block rule for:\n` +
                    `Target IP: ${ip}\nDirection: ${direction.toUpperCase()}\n\n` +
                    `Confirm writing rule to Windows Defender Firewall?`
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
                        threat_level: threat,
                        direction: direction,
                        reason: reason || 'Manual quick containment',
                        threat_type: 'Manual Block',
                        confirm_real_block: confirmReal
                    })
                });
                const data = await res.json();
                if (data.status === 'success') {
                    NetShieldApp.showToast(data.message, 'success');
                    form.reset();
                    this.loadStats();
                    if (window.BlocklistView) BlocklistView.load();
                } else if (data.status === 'confirmation_required') {
                    if (confirm(`[CONFIRMATION REQUIRED]\n\n${data.message}\n\nApply live Windows Firewall block for ${ip}?`)) {
                        const retryRes = await fetch('/api/firewall/block', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                ip_address: ip,
                                threat_level: threat,
                                direction: direction,
                                reason: reason || 'Manual quick containment',
                                threat_type: 'Manual Block',
                                confirm_real_block: true
                            })
                        });
                        const retryData = await retryRes.json();
                        if (retryData.status === 'success') {
                            NetShieldApp.showToast(retryData.message, 'success');
                            form.reset();
                            this.loadStats();
                            if (window.BlocklistView) BlocklistView.load();
                        } else {
                            NetShieldApp.showToast(retryData.message, 'error');
                        }
                    }
                } else {
                    NetShieldApp.showToast(data.message, 'error');
                }
            } catch (err) {
                NetShieldApp.showToast('Network error while applying containment rule.', 'error');
            }
        });
    }
};

window.DashboardView = DashboardView;
