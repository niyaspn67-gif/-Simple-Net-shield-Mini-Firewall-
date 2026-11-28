/**
 * NETSHIELD - Traffic Simulator Controller
 * Visualizes simulated live network packets and tests intrusion detection in real time.
 */

const SimulatorView = {
    pollingInterval: null,
    isStreamActive: true,

    init() {
        this.setupButtons();
        this.loadStream();

        // Stream polling every 2.5s
        this.pollingInterval = setInterval(() => {
            if (NetShieldApp.currentView === 'simulator' && this.isStreamActive) {
                this.loadStream();
            }
        }, 2500);
    },

    setupButtons() {
        const fireBtn = document.getElementById('btn-fire-test-packet');
        const toggleBtn = document.getElementById('btn-toggle-sim-stream');

        if (fireBtn) {
            fireBtn.addEventListener('click', async () => {
                try {
                    const res = await fetch('/api/simulator/packet', { method: 'POST' });
                    const data = await res.json();
                    if (data.status === 'success') {
                        NetShieldApp.showToast(`Packet tested: ${data.packet.source_ip} -> [${data.packet.status}]`, data.packet.status === 'BLOCKED' ? 'warning' : 'info');
                        this.loadStream();
                        if (window.DashboardView) DashboardView.loadStats();
                    }
                } catch (err) {
                    NetShieldApp.showToast('Failed to fire test packet.', 'error');
                }
            });
        }

        if (toggleBtn) {
            toggleBtn.addEventListener('click', () => {
                this.isStreamActive = !this.isStreamActive;
                toggleBtn.textContent = this.isStreamActive ? 'Pause Stream' : 'Resume Stream';
                const statusLabel = document.getElementById('sim-status-label');
                if (statusLabel) {
                    statusLabel.textContent = this.isStreamActive ? 'Stream: Active' : 'Stream: Paused';
                    statusLabel.className = `badge ${this.isStreamActive ? 'badge-info' : 'badge-warning'}`;
                }
            });
        }
    },

    async loadStream() {
        const tbody = document.getElementById('traffic-tbody');
        if (!tbody) return;

        try {
            const res = await fetch('/api/simulator/stream');
            const data = await res.json();
            if (data.status === 'success') {
                this.renderTraffic(data.data);
            }
        } catch (err) {
            console.error('Failed to load simulator traffic:', err);
        }
    },

    renderTraffic(packets) {
        const tbody = document.getElementById('traffic-tbody');
        if (!tbody) return;

        if (!packets || packets.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="text-center" style="padding:20px; color:#64748b;">No network telemetry available yet.</td></tr>';
            return;
        }

        tbody.innerHTML = packets.map(p => {
            const isBlocked = p.status === 'BLOCKED' || p.status === 'AUTO_BLOCKED';
            const statusBadge = isBlocked ? 'badge-danger' : 'badge-success';
            const scoreColor = p.threat_score >= 80 ? '#ef4444' : (p.threat_score >= 50 ? '#f59e0b' : '#10b981');

            return `
                <tr>
                    <td class="mono" style="font-size:0.75rem;">${p.timestamp}</td>
                    <td class="mono" style="font-weight:600; color:#38bdf8;">${p.source_ip}</td>
                    <td class="mono" style="font-size:0.75rem;">${p.destination_ip}</td>
                    <td class="mono">${p.port}/${p.protocol}</td>
                    <td>${p.simulated_location || 'Unknown'}</td>
                    <td>
                        <span class="mono" style="font-weight:700; color:${scoreColor};">${p.threat_score}</span>
                    </td>
                    <td><span class="badge ${statusBadge}">${p.status}</span></td>
                </tr>
            `;
        }).join('');
    }
};

window.SimulatorView = SimulatorView;
