/**
 * NETSHIELD - Master Application Controller
 * Handles SPA navigation, modal controllers, toast notifications, and global state.
 */

const NetShieldApp = {
    currentView: 'dashboard',
    currentMode: 'simulation',
    isAdmin: false,

    init() {
        this.setupNavigation();
        this.setupModals();
        this.setupGlobalEvents();
        this.fetchOperatingMode();

        // Initialize component views
        if (window.DashboardView) DashboardView.init();
        if (window.BlocklistView) BlocklistView.init();
        if (window.RulesView) RulesView.init();
        if (window.LogsView) LogsView.init();
        if (window.SimulatorView) SimulatorView.init();
        if (window.SettingsView) SettingsView.init();
    },

    setupNavigation() {
        const navItems = document.querySelectorAll('.nav-item');
        const viewTitle = document.getElementById('current-view-title');

        navItems.forEach(item => {
            item.addEventListener('click', () => {
                const viewName = item.dataset.view;
                if (!viewName) return;

                // Update active nav class
                navItems.forEach(n => n.classList.remove('active'));
                item.classList.add('active');

                // Switch view panels
                document.querySelectorAll('.view-panel').forEach(panel => {
                    panel.classList.remove('active');
                });

                const targetPanel = document.getElementById(`view-${viewName}`);
                if (targetPanel) {
                    targetPanel.classList.add('active');
                }

                // Update title
                const titles = {
                    dashboard: 'Cybersecurity Dashboard',
                    blocklist: 'IP Blocklist & Threat Containment',
                    rules: 'Windows Firewall Rules Registry',
                    simulator: 'Network Traffic & Intrusion Simulator',
                    logs: 'Security Event Audit Logs',
                    whitelist: 'Protected IP Whitelist',
                    settings: 'System Configuration & Engine Settings'
                };
                if (viewTitle) viewTitle.textContent = titles[viewName] || 'Dashboard';
                this.currentView = viewName;

                // Refresh specific view data on navigate
                if (viewName === 'blocklist' && window.BlocklistView) BlocklistView.load();
                if (viewName === 'rules' && window.RulesView) RulesView.load();
                if (viewName === 'logs' && window.LogsView) LogsView.load();
                if (viewName === 'whitelist' && window.SettingsView) SettingsView.loadWhitelist();
                if (viewName === 'settings' && window.SettingsView) SettingsView.load();

                // Close mobile sidebar if open
                document.querySelector('.sidebar').classList.remove('open');
            });
        });

        // Mobile sidebar toggle
        const toggleBtn = document.getElementById('btn-sidebar-toggle');
        if (toggleBtn) {
            toggleBtn.addEventListener('click', () => {
                document.querySelector('.sidebar').classList.toggle('open');
            });
        }
    },

    setupModals() {
        // Open block modal button in topbar
        const openBlockBtn = document.getElementById('btn-open-block-modal');
        if (openBlockBtn) {
            openBlockBtn.addEventListener('click', () => {
                this.openModal('modal-block-ip');
            });
        }

        // Close modal buttons (data-close="modal-id")
        document.querySelectorAll('[data-close]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const modalId = btn.dataset.close;
                this.closeModal(modalId);
            });
        });

        // Close on backdrop click
        document.querySelectorAll('.cyber-modal').forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    modal.classList.remove('active');
                }
            });
        });
    },

    openModal(id) {
        const modal = document.getElementById(id);
        if (modal) modal.classList.add('active');
    },

    closeModal(id) {
        const modal = document.getElementById(id);
        if (modal) modal.classList.remove('active');
    },

    setupGlobalEvents() {
        // Quick switch mode button in sidebar
        const quickSwitchBtn = document.getElementById('btn-quick-switch-mode');
        if (quickSwitchBtn) {
            quickSwitchBtn.addEventListener('click', () => {
                const newMode = this.currentMode === 'simulation' ? 'real' : 'simulation';
                this.setOperatingMode(newMode);
            });
        }

        // Global Sync Rules button in topbar
        const syncBtn = document.getElementById('btn-trigger-sync');
        if (syncBtn) {
            syncBtn.addEventListener('click', () => {
                this.triggerRuleSync();
            });
        }

        // View All Logs button in dashboard
        const viewAllLogsBtn = document.getElementById('btn-view-all-logs');
        if (viewAllLogsBtn) {
            viewAllLogsBtn.addEventListener('click', () => {
                const logsNav = document.querySelector('[data-view="logs"]');
                if (logsNav) logsNav.click();
            });
        }
    },

    async fetchOperatingMode() {
        try {
            const res = await fetch('/api/firewall/mode');
            const data = await res.json();
            if (data.status === 'success') {
                this.updateModeUI(data.mode, data.is_admin);
            }
        } catch (err) {
            console.error('Failed to query firewall mode:', err);
        }
    },

    async setOperatingMode(mode) {
        try {
            const res = await fetch('/api/firewall/mode', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mode })
            });
            const data = await res.json();
            if (data.status === 'success') {
                this.showToast(data.message, 'success');
                this.fetchOperatingMode();
                if (window.DashboardView) DashboardView.loadStats();
                if (window.BlocklistView) BlocklistView.load();
            } else {
                this.showToast(data.message, 'error');
            }
        } catch (err) {
            this.showToast('Network error updating operating mode.', 'error');
        }
    },

    updateModeUI(mode, isAdmin) {
        this.currentMode = mode;
        this.isAdmin = isAdmin;

        const modeDisplay = document.getElementById('current-mode-display');
        const modeCard = document.getElementById('global-mode-card');
        const adminDot = document.getElementById('admin-status-dot');
        const adminText = document.getElementById('admin-status-text');

        if (modeDisplay) {
            modeDisplay.textContent = mode.toUpperCase();
        }

        if (modeCard) {
            if (mode === 'real') {
                modeCard.classList.add('real-mode');
            } else {
                modeCard.classList.remove('real-mode');
            }
        }

        if (adminDot && adminText) {
            if (isAdmin) {
                adminDot.classList.add('admin');
                adminText.textContent = 'Administrator (Elevated)';
            } else {
                adminDot.classList.remove('admin');
                adminText.textContent = 'Standard Privileges';
            }
        }

        if (window.SettingsView) {
            SettingsView.updateAdminNotice(isAdmin, mode);
        }
    },

    async triggerRuleSync() {
        try {
            const res = await fetch('/api/firewall/sync', { method: 'POST' });
            const data = await res.json();
            if (data.status === 'success') {
                this.showToast(data.message, 'success');
                if (window.DashboardView) DashboardView.loadStats();
                if (window.RulesView) RulesView.load();
            } else {
                this.showToast(data.message, 'error');
            }
        } catch (err) {
            this.showToast('Failed to sync firewall rules.', 'error');
        }
    },

    showToast(message, type = 'info') {
        const container = document.getElementById('toast-container');
        if (!container) return;

        const toast = document.createElement('div');
        toast.className = `toast ${type}`;

        const icons = {
            success: '&#10004;',
            error: '&#10008;',
            warning: '&#9888;',
            info: '&#8505;'
        };

        toast.innerHTML = `
            <span class="toast-icon">${icons[type] || '&#8505;'}</span>
            <span class="toast-message">${message}</span>
        `;

        container.appendChild(toast);

        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateX(20px)';
            toast.style.transition = 'all 0.3s ease';
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    }
};

document.addEventListener('DOMContentLoaded', () => {
    NetShieldApp.init();
});
