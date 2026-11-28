/**
 * NETSHIELD - System Settings & Whitelist Controller
 * Manages mode switching (Simulation vs Real), Admin verification, and safe IP Whitelist.
 */

const SettingsView = {
    init() {
        this.setupModeSelector();
        this.setupWhitelistModal();
        this.load();
        this.loadWhitelist();
    },

    load() {
        // Sync radio with active mode
        const radios = document.querySelectorAll('input[name="operating_mode_radio"]');
        radios.forEach(r => {
            r.checked = (r.value === NetShieldApp.currentMode);
            const box = r.closest('.mode-radio-box');
            if (box) {
                if (r.checked) box.classList.add('selected');
                else box.classList.remove('selected');
            }
        });
        this.updateAdminNotice(NetShieldApp.isAdmin, NetShieldApp.currentMode);
    },

    setupModeSelector() {
        const radios = document.querySelectorAll('input[name="operating_mode_radio"]');
        const saveBtn = document.getElementById('btn-save-mode-setting');

        radios.forEach(r => {
            r.addEventListener('change', () => {
                radios.forEach(other => {
                    const box = other.closest('.mode-radio-box');
                    if (box) box.classList.remove('selected');
                });
                const selectedBox = r.closest('.mode-radio-box');
                if (selectedBox) selectedBox.classList.add('selected');
            });
        });

        if (saveBtn) {
            saveBtn.addEventListener('click', () => {
                const checked = document.querySelector('input[name="operating_mode_radio"]:checked');
                if (!checked) return;
                const newMode = checked.value;
                NetShieldApp.setOperatingMode(newMode);
            });
        }
    },

    updateAdminNotice(isAdmin, currentMode) {
        const noticeEl = document.getElementById('admin-notice');
        const noticeText = document.getElementById('admin-notice-text');
        const modeBadge = document.getElementById('settings-mode-badge');

        if (modeBadge) {
            modeBadge.textContent = currentMode.toUpperCase();
            modeBadge.className = `badge ${currentMode === 'real' ? 'badge-success' : 'badge-cyan'}`;
        }

        if (noticeEl && noticeText) {
            if (isAdmin) {
                noticeEl.style.background = 'rgba(16, 185, 129, 0.1)';
                noticeEl.style.borderColor = 'rgba(16, 185, 129, 0.3)';
                noticeEl.style.color = '#10b981';
                noticeText.innerHTML = '<strong>Verified:</strong> Running with Windows Administrator privileges. Real Firewall Mode is fully accessible.';
            } else {
                noticeEl.style.background = 'rgba(245, 158, 11, 0.1)';
                noticeEl.style.borderColor = 'rgba(245, 158, 11, 0.3)';
                noticeEl.style.color = '#f59e0b';
                noticeText.innerHTML = '<strong>Standard User Mode:</strong> To activate Real Firewall Mode, NetShield must be started as Administrator (right-click run_admin.bat -> Run as Administrator). Simulation mode is fully functional.';
            }
        }
    },

    setupWhitelistModal() {
        const openBtn = document.getElementById('btn-open-whitelist-modal');
        const form = document.getElementById('form-modal-whitelist');

        if (openBtn) {
            openBtn.addEventListener('click', () => {
                NetShieldApp.openModal('modal-add-whitelist');
            });
        }

        if (form) {
            form.addEventListener('submit', async (e) => {
                e.preventDefault();
                const ip = document.getElementById('wl-ip').value.trim();
                const desc = document.getElementById('wl-desc').value.trim();
                const cat = document.getElementById('wl-category').value;

                if (!ip) return;

                try {
                    const res = await fetch('/api/whitelist/add', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ ip_address: ip, description: desc, category: cat })
                    });
                    const data = await res.json();
                    if (data.status === 'success') {
                        NetShieldApp.showToast(data.message, 'success');
                        NetShieldApp.closeModal('modal-add-whitelist');
                        form.reset();
                        this.loadWhitelist();
                    } else {
                        NetShieldApp.showToast(data.message, 'error');
                    }
                } catch (err) {
                    NetShieldApp.showToast('Failed to add IP to whitelist.', 'error');
                }
            });
        }
    },

    async loadWhitelist() {
        const tbody = document.getElementById('whitelist-tbody');
        if (!tbody) return;

        try {
            const res = await fetch('/api/whitelist');
            const data = await res.json();
            if (data.status === 'success') {
                this.renderWhitelist(data.data);
            }
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="5" class="text-center" style="color:#ef4444;">Failed to load whitelist.</td></tr>';
        }
    },

    renderWhitelist(items) {
        const tbody = document.getElementById('whitelist-tbody');
        if (!tbody) return;

        if (!items || items.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="text-center" style="padding:20px; color:#64748b;">Whitelist is currently empty.</td></tr>';
            return;
        }

        tbody.innerHTML = items.map(item => `
            <tr>
                <td class="mono" style="font-weight:600; color:#38bdf8;">${item.ip_address}</td>
                <td>${item.description || 'Protected entry'}</td>
                <td><span class="badge badge-info">${(item.category || 'custom').toUpperCase()}</span></td>
                <td class="mono" style="font-size:0.75rem;">${item.created_at || 'Default'}</td>
                <td>
                    ${item.category === 'system' ? '<span style="font-size:0.75rem; color:#64748b;">Protected (System)</span>' : `
                        <button class="btn btn-danger btn-sm" onclick="SettingsView.removeWhitelist(${item.id})">Remove</button>
                    `}
                </td>
            </tr>
        `).join('');
    },

    async removeWhitelist(id) {
        if (!confirm('Remove this IP address from the whitelist protection?')) return;
        try {
            const res = await fetch(`/api/whitelist/remove/${id}`, { method: 'DELETE' });
            const data = await res.json();
            if (data.status === 'success') {
                NetShieldApp.showToast(data.message, 'success');
                this.loadWhitelist();
            }
        } catch (err) {
            NetShieldApp.showToast('Failed to remove whitelist entry.', 'error');
        }
    }
};

window.SettingsView = SettingsView;
