document.addEventListener('DOMContentLoaded', () => {
    // --- Mobile Sidebar Toggle ---
    const sidebar = document.getElementById('sidebar');
    const toggleBtn = document.getElementById('sidebarToggle');
    const overlay = document.getElementById('sidebarOverlay');

    if (toggleBtn && sidebar && overlay) {
        const toggleSidebar = (forceState = null) => {
            const isCurrentlyOpen = sidebar.getAttribute('aria-expanded') === 'true';
            const newState = forceState !== null ? forceState : !isCurrentlyOpen;

            sidebar.setAttribute('aria-expanded', newState);
            toggleBtn.setAttribute('aria-expanded', newState);

            if (newState) {
                sidebar.classList.remove('-translate-x-full');
                overlay.classList.remove('hidden');
                document.body.style.overflow = 'hidden'; // Lock Body Scroll
                sidebar.focus(); // Trap Focus roughly
            } else {
                sidebar.classList.add('-translate-x-full');
                overlay.classList.add('hidden');
                document.body.style.overflow = '';
            }
        };

        toggleBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            toggleSidebar();
        });

        overlay.addEventListener('click', () => toggleSidebar(false));

        // Close on ESC
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && sidebar.getAttribute('aria-expanded') === 'true') {
                toggleSidebar(false);
                toggleBtn.focus();
            }
        });
    }

    // --- Tab Switching (Upload vs Paste) ---
    const tablist = document.querySelector('[role="tablist"]');
    if (tablist) {
        const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
        const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

        const switchTab = (tabId) => {
            tabs.forEach(t => {
                const isActive = t.id === tabId;
                t.setAttribute('aria-selected', isActive);
                t.setAttribute('tabindex', isActive ? '0' : '-1');

                if (isActive) {
                    t.classList.add('text-blue-400', 'border-blue-500', 'bg-white/5');
                    t.classList.remove('text-gray-400', 'border-transparent');
                } else {
                    t.classList.remove('text-blue-400', 'border-blue-500', 'bg-white/5');
                    t.classList.add('text-gray-400', 'border-transparent');
                }
            });

            panels.forEach(p => {
                if (p.getAttribute('aria-labelledby') === tabId) {
                    p.classList.remove('hidden');
                    p.classList.add('block');
                } else {
                    p.classList.add('hidden');
                    p.classList.remove('block');
                }
            });

            if (tabId === 'tab-paste') {
                const textarea = document.getElementById('pasted_code');
                if (textarea) textarea.focus();
            }
        };

        tabs.forEach(tab => {
            tab.addEventListener('click', (e) => {
                e.preventDefault();
                switchTab(tab.id);
            });

            tab.addEventListener('keydown', (e) => {
                const index = tabs.indexOf(tab);
                let nextIndex = null;

                if (e.key === 'ArrowRight') {
                    nextIndex = (index + 1) % tabs.length;
                } else if (e.key === 'ArrowLeft') {
                    nextIndex = (index - 1 + tabs.length) % tabs.length;
                }

                if (nextIndex !== null) {
                    e.preventDefault();
                    tabs[nextIndex].focus();
                    switchTab(tabs[nextIndex].id);
                }
            });
        });
    }

    // --- File Input Display ---
    const fileInput = document.getElementById('source_code');
    const fileNameDisplay = document.getElementById('file-name-display');
    if (fileInput && fileNameDisplay) {
        fileInput.addEventListener('change', function () {
            if (this.files && this.files[0]) {
                fileNameDisplay.value = this.files[0].name;
            } else {
                fileNameDisplay.value = '';
            }
        });
    }

    // --- Paste form enhancements/clear ---
    const clearBtn = document.getElementById('clear-paste-btn');
    const pastedCodeArea = document.getElementById('pasted_code');
    if (clearBtn && pastedCodeArea) {
        clearBtn.addEventListener('click', () => {
            pastedCodeArea.value = '';
            pastedCodeArea.focus();
        });
    }

    // prevent double submits
    const forms = document.querySelectorAll('form.prevent-double');
    forms.forEach(form => {
        form.addEventListener('submit', function (e) {
            const submitBtn = this.querySelector('button[type="submit"]');
            if (submitBtn) {
                if (submitBtn.disabled) {
                    e.preventDefault();
                    return;
                }
                // Check required fields manually if needed, else browser does it
                if (this.checkValidity()) {
                    submitBtn.disabled = true;
                    submitBtn.innerHTML = '<i class="inline-block animate-spin">&#8982;</i> Analyzing...';
                    submitBtn.classList.add('opacity-75', 'cursor-not-allowed');
                }
            }
        });
    });

    // --- Accordion Toggling for Findings ---
    const accordionToggles = Array.from(document.querySelectorAll('.accordion-toggle'));
    accordionToggles.forEach((toggle, index) => {
        toggle.addEventListener('click', () => {
            const isExpanded = toggle.getAttribute('aria-expanded') === 'true';
            toggle.setAttribute('aria-expanded', !isExpanded);

            const contentId = toggle.getAttribute('aria-controls');
            const content = document.getElementById(contentId);
            if (content) {
                if (isExpanded) {
                    content.classList.add('hidden');
                    content.classList.remove('block');
                } else {
                    content.classList.remove('hidden');
                    content.classList.add('block');
                }
            }

            const icon = toggle.querySelector('.accordion-icon');
            if (icon) {
                if (isExpanded) {
                    icon.classList.remove('rotate-180');
                } else {
                    icon.classList.add('rotate-180');
                }
            }
        });

        // P1: Keyboard Navigation (Arrow keys, Home, End)
        toggle.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                const next = accordionToggles[index + 1] || accordionToggles[0];
                next.focus();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                const prev = accordionToggles[index - 1] || accordionToggles[accordionToggles.length - 1];
                prev.focus();
            } else if (e.key === 'Home') {
                e.preventDefault();
                accordionToggles[0].focus();
            } else if (e.key === 'End') {
                e.preventDefault();
                accordionToggles[accordionToggles.length - 1].focus();
            }
        });
    });

    // P0: Auto-expand highest severity (first finding since it's pre-sorted on backend)
    if (accordionToggles.length > 0) {
        accordionToggles[0].click();
    }

    // P0: Copy Summary Action
    const btnCopySummary = document.getElementById('btn-copy-summary');
    if (btnCopySummary) {
        btnCopySummary.addEventListener('click', async () => {
            const summaryText = document.getElementById('executive-summary-text')?.innerText || '';
            try {
                await navigator.clipboard.writeText(summaryText.replace('\"', ''));
                const originalHTML = btnCopySummary.innerHTML;
                btnCopySummary.innerHTML = '<i class="bi bi-check2"></i> Copied!';
                btnCopySummary.classList.add('bg-emerald-600', 'hover:bg-emerald-500');
                btnCopySummary.classList.remove('bg-blue-600', 'hover:bg-blue-500');
                setTimeout(() => {
                    btnCopySummary.innerHTML = originalHTML;
                    btnCopySummary.classList.remove('bg-emerald-600', 'hover:bg-emerald-500');
                    btnCopySummary.classList.add('bg-blue-600', 'hover:bg-blue-500');
                }, 2000);
            } catch (err) {
                console.error('Failed to copy', err);
            }
        });
    }

    // P1: Copy Vulnerable Code Action
    document.querySelectorAll('.btn-copy-code').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            const container = e.currentTarget.parentElement;
            const codeBlock = container.querySelector('.snippet-content');
            if (codeBlock) {
                try {
                    await navigator.clipboard.writeText(codeBlock.innerText);
                    const originalHTML = e.currentTarget.innerHTML;
                    e.currentTarget.innerHTML = '<i class="bi bi-check2 text-emerald-400"></i>';
                    setTimeout(() => e.currentTarget.innerHTML = originalHTML, 2000);
                } catch (err) {
                    console.error('Failed to copy code', err);
                }
            }
        });
    });

    // P1: Copy Remediation Logic
    document.querySelectorAll('.btn-copy-remedy').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            const container = e.currentTarget.closest('.group\\/remedy');
            const remedyBlock = container.querySelector('.code-remedy-content');
            if (remedyBlock) {
                // Target <pre> block first if markdown generated code, otherwise fallback to entire text
                const codeNode = remedyBlock.querySelector('pre');
                const textToCopy = codeNode ? codeNode.innerText : remedyBlock.innerText;
                try {
                    await navigator.clipboard.writeText(textToCopy);
                    const originalHTML = e.currentTarget.innerHTML;
                    e.currentTarget.innerHTML = '<i class="bi bi-check2 text-emerald-400"></i>';
                    setTimeout(() => e.currentTarget.innerHTML = originalHTML, 2000);
                } catch (err) {
                    console.error('Failed to copy fix', err);
                }
            }
        });
    });

    // P1: Finding Filters (Severity)
    const severityFilter = document.getElementById('filter-severity');
    if (severityFilter) {
        severityFilter.addEventListener('change', (e) => {
            const selectedSeverity = e.target.value.toLowerCase();
            const findings = document.querySelectorAll('.finding-card');
            let visibleCount = 0;

            findings.forEach(card => {
                const cardSeverity = card.getAttribute('data-severity');
                if (selectedSeverity === 'all' || cardSeverity === selectedSeverity) {
                    card.classList.remove('hidden');
                    visibleCount++;
                } else {
                    card.classList.add('hidden');
                }
            });

            // Empty state handle
            let emptyState = document.getElementById('filter-empty-state');
            if (visibleCount === 0 && findings.length > 0) {
                if (!emptyState) {
                    emptyState = document.createElement('div');
                    emptyState.id = 'filter-empty-state';
                    emptyState.className = 'p-6 bg-space-800/50 border border-space-700 rounded-xl text-center text-gray-400 text-sm italic';
                    emptyState.innerText = 'No findings match the selected severity filter.';
                    const container = document.getElementById('findings-container');
                    if (container) container.appendChild(emptyState);
                }
                if (emptyState) emptyState.classList.remove('hidden');
            } else if (emptyState) {
                emptyState.classList.add('hidden');
            }
        });
    }

});
