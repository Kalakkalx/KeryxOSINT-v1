let selectedType = 'auto';
let currentTaskId = null;
let latestDossierData = null;
let activeView = 'cards'; // 'cards', 'images', 'graph'
let deepSearchInProgress = false;
let currentModalCaseId = null;
let savedVaultCases = [];
let buttonState = 'SCAN'; // 'SCAN', 'DEEP', 'DARK', 'COMPLETE'
let currentCategory = 'all';
let hasBioAvatarOnly = false;
let liveSearchTerm = '';
let rescanBaselineUrls = null;
let utcSleepChartInstance = null;
let cyEntityInstance = null;
let currentPdfDocumentId = null;

const byId = (id) => document.getElementById(id);

function normalizeProfileUrl(url) {
    if (!url || typeof url !== 'string') return '';
    let u = url.trim();
    if (!u.startsWith('http://') && !u.startsWith('https://')) {
        u = 'https://' + u;
    }
    try {
        const parsed = new URL(u);
        let host = parsed.hostname.toLowerCase();
        if (host.startsWith('www.')) host = host.slice(4);
        const path = parsed.pathname.replace(/\/+$/, '').toLowerCase();
        return `${host}${path}`;
    } catch {
        return url.trim().toLowerCase();
    }
}

// 0. URL-to-Handle Auto-Cleaner (Frontend)
function extractHandleFromUrl(raw) {
    if (!raw || typeof raw !== 'string') return '';
    const trimmed = raw.trim();
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://') && !trimmed.includes('/')) {
        return '';
    }
    try {
        let u = trimmed;
        if (!u.startsWith('http://') && !u.startsWith('https://')) {
            u = 'https://' + u;
        }
        const parsed = new URL(u);
        const path = parsed.pathname.replace(/^\/+|\/+$/g, '');
        const host = parsed.hostname.toLowerCase();

        if (host.includes('instagram.com') || host.includes('threads.net')) {
            const parts = path.split('/');
            if (parts.length > 0 && !['p', 'reel', 'stories', 'explore'].includes(parts[0])) {
                return parts[0].replace(/^@/, '');
            }
        }
        if (host.includes('twitter.com') || host.includes('x.com')) {
            const parts = path.split('/');
            if (parts.length > 0 && !['home', 'explore', 'i', 'search'].includes(parts[0])) {
                return parts[0].replace(/^@/, '');
            }
        }
        if (host.includes('github.com') || host.includes('gitlab.com')) {
            const parts = path.split('/');
            if (parts.length > 0 && !['orgs', 'settings', 'explore'].includes(parts[0])) {
                return parts[0];
            }
        }
        if (host.includes('linkedin.com')) {
            const parts = path.split('/');
            if (parts.length > 1 && parts[0] === 'in') return parts[1];
        }
        if (host.includes('reddit.com')) {
            const parts = path.split('/');
            if (parts.length > 1 && (parts[0] === 'user' || parts[0] === 'u')) return parts[1];
        }
        if (host.includes('youtube.com')) {
            const parts = path.split('/');
            if (parts.length > 0 && parts[0].startsWith('@')) return parts[0].slice(1);
        }
        if (host.includes('tiktok.com')) {
            const parts = path.split('/');
            if (parts.length > 0 && parts[0].startsWith('@')) return parts[0].slice(1);
        }
        if (host.includes('t.me') || host.includes('telegram.me')) {
            const parts = path.split('/');
            if (parts.length > 0) return parts[0];
        }
    } catch (_) {}
    return '';
}

function cleanSearchInput(inputEl) {
    if (!inputEl) return;
    const val = inputEl.value;
    if (selectedType === 'domain') return; // Don't strip domains in domain mode
    const handle = extractHandleFromUrl(val);
    if (handle) {
        inputEl.value = handle;
    }
}

// Attach cleaner listeners to queryInput
const queryInputEl = byId('queryInput');
if (queryInputEl) {
    queryInputEl.addEventListener('paste', () => setTimeout(() => cleanSearchInput(queryInputEl), 30));
    queryInputEl.addEventListener('blur', () => cleanSearchInput(queryInputEl));
}

// 1. Initial Health & Capabilities Check
fetch('/api/health').then((r) => r.json()).then((health) => {
    const c = health.capabilities || {};
    const modeLabel = byId('systemModeLabel');
    if (modeLabel) modeLabel.textContent = `${String(health.mode || 'LOCAL').replaceAll('-', ' ').toUpperCase()} · v${health.version || '4.2'}`;
    byId('coverageLabel').textContent = `Vectors: ${c.total_intelligence_vectors || 1610}+ · Collectors: ${c.free_osint_modules_total || 675}+ · Email: ${c.email_modules || 340}+ · Phone: ${c.phone_modules || 16}+`;
    const collectorLabel = byId('systemCollectorLabel');
    if (collectorLabel) collectorLabel.textContent = `${c.free_osint_modules_total || 0} COLLECTORS READY`;
}).catch(() => {
    byId('coverageLabel').textContent = 'KeryxOSINT Local Engine Online';
    const collectorLabel = byId('systemCollectorLabel');
    if (collectorLabel) collectorLabel.textContent = 'LOCAL ENGINE ONLINE';
    const modeLabel = byId('systemModeLabel');
    if (modeLabel) modeLabel.textContent = 'LOCAL ENGINE · CHECK CONFIG';
});

async function refreshDiagnostics() {
    const grid = byId('diagnosticsGrid');
    const details = byId('diagnosticsDetails');
    if (!grid || !details) return;
    grid.innerHTML = '<div class="col-span-full text-slate-500">Loading diagnostics...</div>';
    try {
        const [healthRes, cacheRes, limitsRes, metricsRes] = await Promise.all([
            fetch('/api/health'), fetch('/api/cache/stats'), fetch('/api/rate-limits'), fetch('/api/metrics')
        ]);
        const health = await healthRes.json();
        const cache = await cacheRes.json();
        const limits = await limitsRes.json();
        const metrics = await metricsRes.json();
        const deps = health.optional_dependencies || {};
        const ready = Object.entries(deps).filter(([key, value]) => key !== 'lmstudio_local' && value).length;
        const total = Object.keys(deps).filter((key) => key !== 'lmstudio_local').length;
        const tiles = [
            ['Runtime', health.status === 'healthy' ? 'Healthy' : 'Check', health.status === 'healthy'],
            ['Collectors', `${health.capabilities?.free_osint_modules_total || 0} active`, true],
            ['Dependencies', `${ready}/${total} available`, ready === total],
            ['Cache entries', String(cache.entries ?? cache.size ?? 0), true]
        ];
        grid.innerHTML = tiles.map(([label, value, ok]) => `<div class="diagnostic-tile"><div class="text-slate-500">${label}</div><div class="mt-1 font-bold ${ok ? 'diagnostic-ok' : 'diagnostic-warn'}">${value}</div></div>`).join('');
        const limited = limits.active_sources ?? limits.rate_limited_sources?.length ?? 0;
        details.textContent = `Rate-limit state: ${limited} active source(s) · Metrics: ${Object.keys(metrics || {}).length} field(s) · Data mode: ${health.runtime?.privacy || 'local-first'} · External sources remain individually traceable in scan telemetry.`;
    } catch (error) {
        grid.innerHTML = '<div class="col-span-full diagnostic-warn">Diagnostics unavailable.</div>';
        details.textContent = error.message || 'Could not load runtime diagnostics.';
    }
}
byId('openDiagnosticsBtn')?.addEventListener('click', () => {
    const panel = byId('diagnosticsPanel');
    panel?.classList.toggle('hidden');
    if (panel && !panel.classList.contains('hidden')) refreshDiagnostics();
});
byId('refreshDiagnosticsBtn')?.addEventListener('click', refreshDiagnostics);

// Check OPSEC Egress IP & Proxy Status
fetch('/api/proxy/status').then((r) => r.json()).then((data) => {
    const dot = byId('opsecDot');
    const text = byId('opsecText');
    if (!dot || !text) return;
    if (data.proxy_configured && data.status === 'active') {
        dot.className = 'w-2 h-2 rounded-full bg-emerald-400';
        text.textContent = `Proxy Active · IP: ${data.egress_ip || 'Hidden'}`;
    } else if (data.proxy_configured && data.status === 'error') {
        dot.className = 'w-2 h-2 rounded-full bg-rose-400';
        text.textContent = `Proxy Error: ${data.error || 'Down'}`;
    } else {
        dot.className = 'w-2 h-2 rounded-full bg-cyan-400';
        text.textContent = 'Direct Egress';
    }
}).catch(() => {
    const text = byId('opsecText');
    if (text) text.textContent = 'Egress: Local';
});

// Refresh vault list on initial load & bind Ctrl+K FTS5 Vault Quick Search
refreshVaultList();
bindVaultQuickSearch();

function bindVaultQuickSearch() {
    const input = byId('vaultQuickSearchInput');
    const resultsBox = byId('vaultQuickSearchResults');
    if (!input || !resultsBox) return;

    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            input.focus();
            input.select();
        } else if (e.key === 'Escape') {
            resultsBox.classList.add('hidden');
        }
    });

    let timer = null;
    input.addEventListener('input', () => {
        window.clearTimeout(timer);
        const q = input.value.trim();
        if (!q) {
            resultsBox.classList.add('hidden');
            resultsBox.replaceChildren();
            return;
        }
        timer = window.setTimeout(async () => {
            try {
                const res = await fetch(`/api/vault-search?q=${encodeURIComponent(q)}&limit=12`);
                const data = await res.json();
                const items = data.results || [];
                resultsBox.replaceChildren();
                if (!items.length) {
                    resultsBox.innerHTML = '<div class="text-[11px] text-slate-500 p-2 mono">No vault matches found.</div>';
                    resultsBox.classList.remove('hidden');
                    return;
                }
                items.forEach((item) => {
                    const row = document.createElement('button');
                    row.type = 'button';
                    row.className = 'w-full text-left px-2.5 py-2 rounded-lg hover:bg-slate-800/80 transition flex flex-col gap-0.5';
                    row.innerHTML = `
                        <div class="flex items-center justify-between gap-2">
                            <span class="font-bold text-emerald-300 text-xs truncate">${item.target_query || item.title || item.id}</span>
                            <span class="text-[10px] text-cyan-300 uppercase">${item.scan_type || ''} · ${item.total_found || 0} hits</span>
                        </div>
                        ${item.match_snippet ? `<span class="text-[10px] text-slate-400 truncate">${String(item.match_snippet).replace(/</g, '&lt;')}</span>` : ''}
                    `;
                    row.onclick = () => {
                        resultsBox.classList.add('hidden');
                        loadCaseDossier(item.id);
                    };
                    resultsBox.append(row);
                });
                resultsBox.classList.remove('hidden');
            } catch (err) {
                console.error('Vault FTS5 search error:', err);
            }
        }, 180);
    });
}

// 2. Navigation Switcher
function switchNav(view) {
    const reconSection = byId('viewRecon');
    const vaultSection = byId('viewVault');
    const tabRecon = byId('tabReconBtn');
    const tabVault = byId('tabVaultBtn');

    if (view === 'recon') {
        reconSection.classList.remove('hidden');
        vaultSection.classList.add('hidden');
        tabRecon.className = 'px-3.5 py-1.5 rounded-lg font-semibold bg-emerald-600 text-slate-950 transition flex items-center gap-1.5';
        tabVault.className = 'px-3.5 py-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-surface transition flex items-center gap-1.5';
    } else {
        reconSection.classList.add('hidden');
        vaultSection.classList.remove('hidden');
        tabVault.className = 'px-3.5 py-1.5 rounded-lg font-semibold bg-emerald-600 text-slate-950 transition flex items-center gap-1.5';
        tabRecon.className = 'px-3.5 py-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-surface transition flex items-center gap-1.5';
        refreshVaultList();
    }
}

// 3. Search Type Selector Tabs (Including Domain & Batch)
document.querySelectorAll('.type-btn').forEach((button) => {
    button.addEventListener('click', () => {
        document.querySelectorAll('.type-btn').forEach((item) => {
            item.className = 'type-btn bg-surface hover:bg-slate-800 text-slate-300 px-3.5 py-1.5 rounded-xl text-xs mono border border-surfaceBorder transition';
        });
        button.className = 'type-btn bg-emerald-600 text-slate-950 font-bold px-3.5 py-1.5 rounded-xl text-xs mono transition shadow';
        selectedType = button.dataset.type;

        const singleContainer = byId('singleInputContainer');
        const comboContainer = byId('comboInputContainer');
        const batchContainer = byId('batchInputContainer');
        const input = byId('queryInput');

        if (selectedType === 'combo') {
            singleContainer.classList.add('hidden');
            comboContainer.classList.remove('hidden');
            if (batchContainer) batchContainer.classList.add('hidden');
        } else if (selectedType === 'batch') {
            singleContainer.classList.add('hidden');
            comboContainer.classList.add('hidden');
            if (batchContainer) batchContainer.classList.remove('hidden');
        } else {
            singleContainer.classList.remove('hidden');
            comboContainer.classList.add('hidden');
            if (batchContainer) batchContainer.classList.add('hidden');
            const hints = {
                username: 'Enter handle or real name (e.g. torvalds, Alex Mercer)...',
                email: 'Enter email address (e.g. name@domain.com)...',
                phone: 'Enter phone with country code (e.g. +14155552671 or +919876543210)...',
                domain: 'Enter apex or root domain (e.g. example.com)...',
                auto: 'Enter handle, profile URL, email, phone (+code), or domain...'
            };
            input.placeholder = hints[selectedType] || hints.auto;
        }
        resetButtonToScan();
    });
});

// Category Filter Pills
document.querySelectorAll('.cat-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.cat-pill').forEach((p) => {
            p.className = 'cat-pill px-3 py-1.5 rounded-xl bg-surface hover:bg-slate-800 text-slate-300 border border-surfaceBorder transition';
        });
        btn.className = 'cat-pill px-3 py-1.5 rounded-xl font-bold bg-emerald-600 text-slate-950 transition shadow';
        currentCategory = btn.dataset.cat || 'all';
        if (latestDossierData) applyFiltersAndRender();
    });
});

// PDF document investigation workflow
const pdfToggle = byId('togglePdfInvestigation');
const pdfPanel = byId('pdfInvestigationPanel');
if (pdfToggle && pdfPanel) {
    pdfToggle.addEventListener('click', () => pdfPanel.classList.toggle('hidden'));
}

function parsePdfKeywords(value) {
    return String(value || '').split(',').map((item) => item.trim()).filter(Boolean).slice(0, 12);
}

const preparePdfBtn = byId('preparePdfBtn');
if (preparePdfBtn) {
    preparePdfBtn.addEventListener('click', async () => {
        const file = byId('pdfFileInput')?.files?.[0];
        if (!file) { window.alert('Choose a PDF file first.'); return; }
        const form = new FormData();
        form.append('file', file);
        preparePdfBtn.disabled = true;
        preparePdfBtn.textContent = 'Reading...';
        try {
            const response = await fetch('/api/pdf/prepare', { method: 'POST', body: form });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Could not read PDF.');
            currentPdfDocumentId = data.document_id;
            const suggestions = (data.keywords || []).slice(0, 12);
            ['pdfScanKeywords', 'pdfDeepKeywords', 'pdfDarkKeywords'].forEach((id) => { if (byId(id)) byId(id).value = suggestions.join(', '); });
            byId('pdfFileMeta').textContent = `${data.filename} · ${data.page_count} pages · ${data.character_count.toLocaleString()} extracted characters · SHA-256 ${data.sha256.slice(0, 16)}...`;
            byId('pdfFileMeta').classList.remove('hidden');
            byId('pdfKeywordFields').classList.remove('hidden');
            byId('pdfPreview').textContent = data.text_preview || 'No extractable text found. Image-only PDFs need OCR before scanning.';
            byId('pdfPreview').classList.remove('hidden');
            byId('startPdfScanBtn').classList.remove('hidden');
        } catch (error) {
            window.alert(error.message);
        } finally {
            preparePdfBtn.disabled = false;
            preparePdfBtn.textContent = 'Read PDF';
        }
    });
}

const startPdfBtn = byId('startPdfScanBtn');
if (startPdfBtn) {
    startPdfBtn.addEventListener('click', async () => {
        if (!currentPdfDocumentId) { window.alert('Read a PDF before starting.'); return; }
        if (!byId('authorizedUseCheck')?.checked) {
            byId('scanGuardMessage')?.classList.remove('hidden');
            byId('authorizedUseCheck')?.focus();
            return;
        }
        const stage_keywords = {
            scan: parsePdfKeywords(byId('pdfScanKeywords')?.value),
            deep: parsePdfKeywords(byId('pdfDeepKeywords')?.value),
            dark: parsePdfKeywords(byId('pdfDarkKeywords')?.value)
        };
        if (!stage_keywords.scan.length) { window.alert('Choose at least one SCAN keyword.'); return; }
        const status = byId('statusContainer');
        byId('statusText').textContent = 'Preparing PDF keyword investigation...';
        byId('statusSubtext').textContent = 'Selected terms will guide SCAN, DEEP SCAN, and ADVANCED stages.';
        status.classList.remove('hidden');
        byId('resultsContainer').classList.remove('hidden');
        startPdfBtn.disabled = true;
        try {
            const response = await fetch('/api/pdf/scan', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ document_id: currentPdfDocumentId, stage_keywords, consent_acknowledged: true })
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Could not start PDF investigation.');
            currentTaskId = data.task_id;
            byId('aboutBriefingSection').classList.remove('hidden');
            byId('aboutBriefingTitle').textContent = `PDF: ${data.document.filename}`;
            byId('aboutSourceBadge').textContent = 'PDF KEYWORD INVESTIGATION';
            await pollTask(data.task_id, 'SCAN');
        } catch (error) {
            window.alert(error.message);
            resetButtonToScan();
        } finally {
            status.classList.add('hidden');
            startPdfBtn.disabled = false;
            refreshVaultList();
        }
    });
}

// Local image evidence workflow: exact hashes, perceptual hashes, and EXIF summary.
const imageToggle = byId('toggleImageEvidence');
const imagePanel = byId('imageEvidencePanel');
if (imageToggle && imagePanel) imageToggle.addEventListener('click', () => imagePanel.classList.toggle('hidden'));

const analyzeImagesBtn = byId('analyzeImagesBtn');
if (analyzeImagesBtn) {
    analyzeImagesBtn.addEventListener('click', async () => {
        const profileFile = byId('profileImageInput')?.files?.[0];
        const imageUrlVal = (byId('imageUrlInput')?.value || '').trim();
        const photoFiles = Array.from(byId('photoImagesInput')?.files || []);
        const resultBox = byId('imageAnalysisResult');
        if (!profileFile && !imageUrlVal) { window.alert('Choose an image file or paste an image URL first.'); return; }
        if (photoFiles.length > 5) { window.alert('Choose up to five normal photos.'); return; }
        if (!byId('authorizedUseCheck')?.checked) {
            byId('scanGuardMessage')?.classList.remove('hidden');
            byId('authorizedUseCheck')?.focus();
            return;
        }
        analyzeImagesBtn.disabled = true;
        analyzeImagesBtn.textContent = 'Extracting metadata & searching internet...';
        resultBox.classList.remove('hidden');
        resultBox.innerHTML = '<div class="text-xs text-slate-500">Computing SHA-256, SHA-1, MD5, dHash, EXIF/GPS/timestamps & searching public indexes...</div>';
        try {
            let response;
            if (profileFile) {
                const form = new FormData();
                form.append('profile_image', profileFile);
                photoFiles.forEach((file) => form.append('photo_images', file));
                response = await fetch('/api/images/analyze', { method: 'POST', body: form });
            } else {
                response = await fetch('/api/images/analyze-url', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ image_url: imageUrlVal, search_web: true }),
                });
            }
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Image analysis failed.');
            const comparisons = data.comparisons || [];
            const f = data.forensics || {};
            const hashes = f.hashes || { sha256: data.profile.sha256, dhash: data.profile.dhash };
            const ts = f.timestamps || {};
            const cam = f.camera || {};
            const gps = f.gps || null;
            const search = data.internet_search || {};
            const shaMatches = search.sha256_matches || [];
            const webMatches = search.web_matches || [];
            const revLinks = search.reverse_search_links || {};
            const allMeta = f.all_metadata || data.profile.exif || {};
            const metaEntries = Object.entries(allMeta).filter(([k]) => k !== 'GPSInfo');

            resultBox.innerHTML = `
                <div class="rounded-lg bg-white border border-indigo-100 p-3 text-xs space-y-1.5">
                    <div class="font-bold text-slate-800">${escapeHtml(data.profile.filename)} · ${data.profile.width}×${data.profile.height} (${escapeHtml(data.profile.format || 'unknown')}, ${data.profile.bytes} bytes)</div>
                    <div class="text-[10px] text-slate-600 mono break-all">SHA-256: ${escapeHtml(hashes.sha256 || '')}</div>
                    ${hashes.sha1 ? `<div class="text-[10px] text-slate-500 mono break-all">SHA-1: ${escapeHtml(hashes.sha1)} · MD5: ${escapeHtml(hashes.md5 || '')}</div>` : ''}
                    ${hashes.dhash ? `<div class="text-[10px] text-slate-500 mono">dHash: ${escapeHtml(hashes.dhash)}</div>` : ''}
                    <div class="pt-1 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-2 gap-1 text-[11px] text-slate-700">
                        <div><span class="font-semibold">Date/Time Taken:</span> ${escapeHtml(ts.datetime_taken || 'Not present in file')} ${escapeHtml(ts.timezone_offset || '')}</div>
                        <div><span class="font-semibold">Camera / Software:</span> ${escapeHtml([cam.make, cam.model, cam.software].filter(Boolean).join(' · ') || 'Not present')}</div>
                        ${gps ? `<div class="sm:col-span-2"><span class="font-semibold text-emerald-700">GPS Location:</span> ${gps.latitude}, ${gps.longitude} <a href="${safeUrl(gps.maps_url)}" target="_blank" rel="noopener noreferrer" class="underline text-indigo-600 ml-1">Open in Google Maps</a></div>` : ''}
                    </div>
                </div>
                <div class="rounded-lg bg-white border border-slate-200 p-3 text-xs space-y-1.5">
                    <div class="font-bold text-slate-800">Internet &amp; Google SHA-256 Search</div>
                    <div class="flex flex-wrap gap-1.5">
                        ${revLinks.google_sha256 ? `<a href="${safeUrl(revLinks.google_sha256)}" target="_blank" rel="noopener noreferrer" class="px-2 py-1 rounded bg-blue-50 text-blue-700 text-[10px] font-bold hover:bg-blue-100">Google SHA-256</a>` : ''}
                        ${revLinks.google_lens ? `<a href="${safeUrl(revLinks.google_lens)}" target="_blank" rel="noopener noreferrer" class="px-2 py-1 rounded bg-indigo-50 text-indigo-700 text-[10px] font-bold hover:bg-indigo-100">Google Lens / Images</a>` : ''}
                        ${revLinks.yandex_images ? `<a href="${safeUrl(revLinks.yandex_images)}" target="_blank" rel="noopener noreferrer" class="px-2 py-1 rounded bg-amber-50 text-amber-700 text-[10px] font-bold hover:bg-amber-100">Yandex Images</a>` : ''}
                        ${revLinks.bing_visual ? `<a href="${safeUrl(revLinks.bing_visual)}" target="_blank" rel="noopener noreferrer" class="px-2 py-1 rounded bg-cyan-50 text-cyan-700 text-[10px] font-bold hover:bg-cyan-100">Bing Visual</a>` : ''}
                        ${revLinks.tineye ? `<a href="${safeUrl(revLinks.tineye)}" target="_blank" rel="noopener noreferrer" class="px-2 py-1 rounded bg-slate-100 text-slate-700 text-[10px] font-bold hover:bg-slate-200">TinEye</a>` : ''}
                    </div>
                    ${shaMatches.length ? `<div class="text-[11px] font-semibold text-emerald-700">SHA-256 Matches (${shaMatches.length}):</div>` + shaMatches.map((m) => `<div class="text-[10px]"><a href="${safeUrl(m.url)}" target="_blank" rel="noopener noreferrer" class="text-indigo-600 underline break-all">${escapeHtml(m.url)}</a></div>`).join('') : '<div class="text-[10px] text-slate-500">No direct indexed SHA-256 page matches returned.</div>'}
                    ${webMatches.length ? `<div class="text-[11px] font-semibold text-slate-700 pt-1">Web / Filename Matches (${webMatches.length}):</div>` + webMatches.map((m) => `<div class="text-[10px]"><a href="${safeUrl(m.url)}" target="_blank" rel="noopener noreferrer" class="text-indigo-600 underline break-all">${escapeHtml(m.title || m.url)}</a></div>`).join('') : ''}
                </div>
                ${metaEntries.length ? `<details class="rounded-lg bg-white border border-slate-200 p-3 text-xs"><summary class="font-bold text-slate-700 cursor-pointer">Full Extracted Metadata (${metaEntries.length} fields)</summary><div class="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-1 text-[10px] text-slate-600 mono">${metaEntries.map(([k, v]) => `<div><span class="font-bold">${escapeHtml(k)}:</span> ${escapeHtml(String(v))}</div>`).join('')}</div></details>` : ''}
                ${comparisons.map((item) => `<div class="rounded-lg bg-white border border-slate-200 p-3 text-xs flex items-center justify-between gap-3"><div><div class="font-semibold text-slate-700">${escapeHtml(item.photo)}</div><div class="text-[10px] text-slate-500 mono">dHash distance: ${item.hamming_distance} · visual similarity: ${item.visual_similarity_percent ?? 'n/a'}%</div></div><span class="px-2 py-1 rounded-full bg-indigo-50 text-indigo-700 text-[10px] font-bold">${escapeHtml(item.assessment.replaceAll('_', ' '))}</span></div>`).join('')}
                <div class="text-[10px] text-slate-500 leading-relaxed">${escapeHtml(data.notice)}</div>`;
        } catch (error) {
            resultBox.innerHTML = `<div class="text-xs text-rose-600">${escapeHtml(error.message)}</div>`;
        } finally {
            analyzeImagesBtn.disabled = false;
            analyzeImagesBtn.textContent = 'Analyze image, EXIF & search internet (SHA-256)';
        }
    });
}

// Has Bio / Avatar Toggle
const bioToggleBtn = byId('toggleHasBioAvatar');
if (bioToggleBtn) {
    bioToggleBtn.addEventListener('click', () => {
        hasBioAvatarOnly = !hasBioAvatarOnly;
        if (hasBioAvatarOnly) {
            bioToggleBtn.className = 'px-3 py-1.5 rounded-xl bg-emerald-600 text-slate-950 font-bold transition flex items-center gap-1.5 shadow';
        } else {
            bioToggleBtn.className = 'px-3 py-1.5 rounded-xl bg-surface hover:bg-slate-800 text-slate-300 border border-surfaceBorder transition flex items-center gap-1.5 font-semibold';
        }
        if (latestDossierData) applyFiltersAndRender();
    });
}

// Reset Button to Initial 'SCAN' state when query changes
function resetButtonToScan() {
    buttonState = 'SCAN';
    const submit = byId('submitBtn');
    submit.innerText = 'SCAN';
    submit.disabled = false;
    submit.className = 'bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-extrabold px-8 py-3.5 rounded-2xl text-sm transition flex items-center justify-center min-w-[160px] shadow-lg shadow-emerald-950/50 uppercase mono tracking-wider';
    byId('resetBtn').classList.add('hidden');
}

// Reset button on typing in any input field
['queryInput', 'comboUsername', 'comboEmail', 'comboPhone', 'batchQueryInput'].forEach((id) => {
    const el = byId(id);
    if (el) {
        el.addEventListener('input', () => {
            if (buttonState !== 'SCAN') {
                resetButtonToScan();
            }
        });
    }
});

function resetSearchUI() {
    byId('queryInput').value = '';
    byId('comboUsername').value = '';
    byId('comboEmail').value = '';
    byId('comboPhone').value = '';
    if (byId('batchQueryInput')) byId('batchQueryInput').value = '';
    currentTaskId = null;
    latestDossierData = null;
    rescanBaselineUrls = null;
    resetButtonToScan();
    byId('statusContainer').classList.add('hidden');
    byId('resultsContainer').classList.add('hidden');
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// 4. Form Submit Handler (Routes SCAN -> DEEP SCAN -> DARK SCAN, plus BATCH)
byId('searchForm').addEventListener('submit', (event) => {
    event.preventDefault();
    const authorization = byId('authorizedUseCheck');
    const guardMessage = byId('scanGuardMessage');
    if (authorization && !authorization.checked && buttonState !== 'COMPLETE') {
        if (guardMessage) guardMessage.classList.remove('hidden');
        authorization.focus();
        return;
    }
    if (guardMessage) guardMessage.classList.add('hidden');
    if (buttonState === 'DEEP') {
        launchDeepScan();
    } else if (buttonState === 'DARK') {
        launchDarkScan();
    } else if (buttonState === 'COMPLETE') {
        resetSearchUI();
    } else {
        if (selectedType === 'batch') {
            launchBatchSearch();
        } else if (selectedType === 'combo') {
            const username = byId('comboUsername').value.trim();
            const email = byId('comboEmail').value.trim();
            const phone = byId('comboPhone').value.trim();
            if (!username && !email && !phone) {
                window.alert('Please enter at least one target: Username, Email, or Phone number.');
                return;
            }
            launchComboSearch(username, email, phone);
        } else {
            cleanSearchInput(byId('queryInput'));
            const query = byId('queryInput').value.trim();
            if (query) launchSearch(query, selectedType);
        }
    }
});

byId('cancelBtn').addEventListener('click', async () => {
    if (!currentTaskId) return;
    const cancelingId = currentTaskId;
    currentTaskId = null; // Immediately terminate pollTask loop

    // Reset UI immediately
    byId('statusContainer').classList.add('hidden');
    resetButtonToScan();
    byId('statusText').innerText = 'Scan canceled by user.';

    try {
        await fetch(`/api/cancel/${encodeURIComponent(cancelingId)}`, { method: 'POST' });
    } catch (error) {
        console.error('Cancel request failed:', error);
    }
});

// Live Keyword Filter Input Handler
byId('filterInput').addEventListener('input', (event) => {
    liveSearchTerm = event.target.value.toLowerCase().trim();
    if (latestDossierData) applyFiltersAndRender();
    if (activeView === 'graph' && latestDossierData) renderMap(latestDossierData, liveSearchTerm);
});

// Pivot Clicks
byId('resultsGrid').addEventListener('click', (event) => {
    const pivotButton = event.target.closest('[data-pivot-value]');
    if (!pivotButton) return;
    const pVal = pivotButton.dataset.pivotValue;
    const pType = pivotButton.dataset.pivotType || 'auto';
    byId('queryInput').value = pVal;
    launchSearch(pVal, pType);
    window.scrollTo({ top: 0, behavior: 'smooth' });
});

// View Toggles
byId('cardsViewBtn').addEventListener('click', () => setView('cards'));
byId('graphViewBtn').addEventListener('click', () => setView('graph'));
if (byId('imagesViewBtn')) byId('imagesViewBtn').addEventListener('click', () => setView('images'));
byId('exportBtn').addEventListener('click', () => {
    if (latestDossierData) downloadFile(`keryxosint_${fileStem(latestDossierData.query)}.json`, JSON.stringify(latestDossierData, null, 2), 'application/json');
});
byId('printReportBtn').addEventListener('click', () => window.print());
byId('deepSearchBtn').addEventListener('click', runDeepSearch);

byId('exportMdBtn').addEventListener('click', () => {
    if (!latestDossierData) return;
    const data = latestDossierData;
    const lines = [
        `# KeryxOSINT Intelligence Dossier Report`,
        '',
        `- Target Query: ${data.query}`,
        `- Target Classification: ${data.scan_type}`,
        `- Current Stage: ${(data.current_stage || 'scan').toUpperCase()}`,
        `- Checks Recorded: ${data.total_checked}`,
        `- Candidate Matches: ${data.total_found}`,
        `- SHA-256 Integrity Hash: ${data.evidence_hash || 'N/A'}`,
        ''
    ];

    if (data.about_briefing && data.about_briefing.summary) {
        lines.push('## ABOUT TARGET', '');
        lines.push(data.about_briefing.summary);
        lines.push('');
    }

    if (data.identity_dossier && Object.keys(data.identity_dossier).length) {
        lines.push('## Entity Resolution Cluster', '');
        lines.push(`- Resolution Status: ${data.identity_dossier.status || 'Exploratory'}`);
        lines.push(`- Composite Confidence: ${data.identity_dossier.average_confidence || 0}%`);
        if (data.identity_dossier.associated_names?.length) {
            lines.push(`- Real Names: ${data.identity_dossier.associated_names.join(', ')}`);
        }
        if (data.identity_dossier.associated_emails?.length) {
            lines.push(`- Linked Emails: ${data.identity_dossier.associated_emails.join(', ')}`);
        }
        lines.push('');
    }

    if (data.git_forensics && data.git_forensics.has_data) {
        lines.push('## Git Commit Author Forensics', '');
        if (data.git_forensics.hidden_personal_emails?.length) {
            lines.push(`- Discovered Git Author Emails: ${data.git_forensics.hidden_personal_emails.join(', ')}`);
        }
        if (data.git_forensics.extracted_real_names?.length) {
            lines.push(`- Extracted Committer Names: ${data.git_forensics.extracted_real_names.join(', ')}`);
        }
        lines.push('');
    }

    if (data.temporal_footprint && data.temporal_footprint.has_data) {
        lines.push('## Temporal Activity & Timezone Footprint', '');
        lines.push(`- Estimated Region: ${data.temporal_footprint.estimated_timezone}`);
        lines.push(`- Sleep Window: ${data.temporal_footprint.sleep_window_utc}`);
        lines.push(`- Peak Hour: ${data.temporal_footprint.peak_hour_utc}`);
        lines.push('');
    }

    if (data.telecom_intelligence && Object.keys(data.telecom_intelligence).length) {
        lines.push('## Telecom & Line Type Intelligence', '');
        lines.push(`- Line Type: ${data.telecom_intelligence.line_type || 'Unknown'}`);
        lines.push(`- Carrier: ${data.telecom_intelligence.allocated_carrier || 'Unknown'}`);
        lines.push(`- Risk Assessment: ${data.telecom_intelligence.risk_level || 'Normal'}`);
        lines.push('');
    }

    lines.push('## Platform Matches', '');
    (data.matches || []).forEach((match) => {
        lines.push(`### ${match.platform}`);
        lines.push(`- Confidence: ${match.confidence?.score || 'N/A'}% (${match.confidence?.level || 'Match'})`);
        lines.push(`- Profile URL: ${match.url || 'Unavailable'}`);
        if (match.evidence_hash) lines.push(`- Evidence SHA-256: ${match.evidence_hash}`);
        if (match.ids_data && Object.keys(match.ids_data).length) {
            lines.push('- Discovered Attributes:');
            Object.entries(match.ids_data).forEach(([key, value]) => {
                if (value !== null && value !== undefined && String(value).trim()) {
                    lines.push(`  - ${key}: ${String(value).replace(/[\r\n]+/g, ' ')}`);
                }
            });
        }
        if (match.avatar) lines.push(`- Profile Picture: ${match.avatar}`);
        lines.push('');
    });
    downloadFile(`keryxosint_${fileStem(data.query)}.md`, lines.join('\n'), 'text/markdown');
});

// View Switcher: 'cards' | 'images' | 'graph'
function setView(view) {
    activeView = view;
    const isGraph = view === 'graph';
    const isImages = view === 'images';
    const isCards = view === 'cards';

    byId('resultsGrid').classList.toggle('hidden', !isCards);
    const pinnedSection = byId('pinnedSection');
    if (pinnedSection) {
        const hasPinned = byId('pinnedGrid') && byId('pinnedGrid').children.length > 0;
        pinnedSection.classList.toggle('hidden', !isCards || !hasPinned);
    }
    byId('graphContainer').classList.toggle('hidden', !isGraph);
    const imagesContainer = byId('imagesContainer');
    if (imagesContainer) imagesContainer.classList.toggle('hidden', !isImages);

    byId('cardsViewBtn').className = `${isCards ? 'bg-emerald-700 text-white font-semibold' : 'bg-surface hover:bg-slate-800 text-slate-200 border border-surfaceBorder'} text-xs px-3.5 py-2 rounded-xl mono transition`;
    if (byId('imagesViewBtn')) {
        byId('imagesViewBtn').className = `${isImages ? 'bg-emerald-700 text-white font-semibold' : 'bg-surface hover:bg-slate-800 text-slate-200 border border-surfaceBorder'} text-xs px-3.5 py-2 rounded-xl mono transition`;
    }
    byId('graphViewBtn').className = `${isGraph ? 'bg-emerald-700 text-white font-semibold' : 'bg-surface hover:bg-slate-800 text-slate-200 border border-surfaceBorder'} text-xs px-3.5 py-2 rounded-xl mono transition`;

    if (isGraph && latestDossierData) renderMap(latestDossierData, liveSearchTerm);
    if (isImages && latestDossierData) renderImagesTab(latestDossierData);
}

// 5. STAGE 1: Main Search Execution
async function launchSearch(query, type = 'auto') {
    switchNav('recon');
    const submit = byId('submitBtn');
    const status = byId('statusContainer');
    const results = byId('resultsContainer');
    submit.disabled = true;
    submit.innerText = 'SCANNING...';

    status.classList.remove('hidden');
    results.classList.remove('hidden');

    byId('aboutBriefingSection').classList.remove('hidden');
    byId('aboutBriefingTitle').textContent = `ABOUT: ${query.toUpperCase()}`;
    byId('aboutSourceBadge').textContent = 'KERYXOSINT GROUNDED BRIEFING';
    byId('aboutBriefingBody').innerHTML = `<p class="animate-pulse text-emerald-400 font-mono text-xs">Retrieving authoritative biographical briefing & profile sources for '${query}'...</p>`;
    byId('aboutCitationsBox').classList.add('hidden');

    resetDossierUI();

    try {
        const response = await fetch('/api/search', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ query, type, consent_acknowledged: Boolean(byId('authorizedUseCheck')?.checked) })
        });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error || 'Could not start search.');
        currentTaskId = payload.task_id;
        await pollTask(payload.task_id, 'SCAN');
    } catch (error) {
        window.alert(error.message);
        resetButtonToScan();
    } finally {
        status.classList.add('hidden');
        refreshVaultList();
    }
}

// Batch / Bulk Search Execution
async function launchBatchSearch() {
    const raw = (byId('batchQueryInput')?.value || '').trim();
    if (!raw) {
        window.alert('Please enter search targets into the batch input box (one per line, up to 20).');
        return;
    }
    const lines = raw.split(/[\r\n]+/).map(s => s.trim()).filter(Boolean);
    if (!lines.length) {
        window.alert('Please enter at least one valid search target.');
        return;
    }
    const targets = lines.slice(0, 20);

    switchNav('recon');
    const submit = byId('submitBtn');
    const status = byId('statusContainer');
    submit.disabled = true;
    submit.innerText = 'BATCH SCANNING...';
    status.classList.remove('hidden');
    byId('statusText').innerText = `Batch Search: Queuing ${targets.length} targets...`;

    try {
        const res = await fetch('/api/search/batch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ targets, type: 'auto', consent_acknowledged: Boolean(byId('authorizedUseCheck')?.checked) })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to dispatch batch search');

        const tasks = data.tasks || [];
        for (let i = 0; i < tasks.length; i++) {
            const t = tasks[i];
            if (!t.task_id) continue;
            byId('statusText').innerText = `Batch [${i + 1}/${tasks.length}]: Scanning target '${t.query}'...`;
            currentTaskId = t.task_id;
            await pollTask(t.task_id, 'SCAN');
        }
        byId('statusText').innerText = `Batch Scan Complete (${tasks.length} targets processed).`;
    } catch (err) {
        window.alert(err.message);
        resetButtonToScan();
    } finally {
        status.classList.add('hidden');
        refreshVaultList();
    }
}

// Combo Multi-Target Search (All-in-One: Username + Email + Phone)
async function launchComboSearch(username, email, phone) {
    switchNav('recon');
    const submit = byId('submitBtn');
    const status = byId('statusContainer');
    const results = byId('resultsContainer');
    submit.disabled = true;
    submit.innerText = 'SCANNING...';

    status.classList.remove('hidden');
    results.classList.remove('hidden');

    const displayTitle = [username ? `@${username}` : '', email, phone].filter(Boolean).join(' · ');
    byId('aboutBriefingSection').classList.remove('hidden');
    byId('aboutBriefingTitle').textContent = `ABOUT: ${displayTitle}`;
    byId('aboutSourceBadge').textContent = 'ALL-IN-ONE MULTI-VECTOR BRIEFING';
    byId('aboutBriefingBody').innerHTML = `<p class="animate-pulse text-emerald-400 font-mono text-xs">Cross-correlating across all 3 vectors (username, email, phone) simultaneously...</p>`;
    byId('aboutCitationsBox').classList.add('hidden');

    resetDossierUI();

    try {
        const response = await fetch('/api/search', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type: 'combo', username, email, phone, consent_acknowledged: Boolean(byId('authorizedUseCheck')?.checked) })
        });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error || 'Could not start All-in-One search.');
        currentTaskId = payload.task_id;
        await pollTask(payload.task_id, 'SCAN');
    } catch (error) {
        window.alert(error.message);
        resetButtonToScan();
    } finally {
        status.classList.add('hidden');
        refreshVaultList();
    }
}

// STAGE 2: Deep Scan Execution
async function launchDeepScan() {
    if (!currentTaskId) return;
    const submit = byId('submitBtn');
    const status = byId('statusContainer');
    submit.disabled = true;
    submit.innerText = 'DEEP SCANNING...';
    status.classList.remove('hidden');
    byId('statusText').innerText = 'Stage 2: Executing Deep Scan on entity pivots & bio keywords...';

    try {
        const res = await fetch(`/api/scan/${encodeURIComponent(currentTaskId)}/deep`, { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Could not initiate Deep Scan');
        await pollTask(currentTaskId, 'DEEP');
    } catch (e) {
        window.alert(e.message);
        updateButtonStateAfterComplete();
    } finally {
        status.classList.add('hidden');
        refreshVaultList();
    }
}

// STAGE 3: Dark Scan Execution
async function launchDarkScan() {
    if (!currentTaskId) return;
    const submit = byId('submitBtn');
    const status = byId('statusContainer');
    submit.disabled = true;
    submit.innerText = 'DARK SCANNING...';
    status.classList.remove('hidden');
    byId('statusText').innerText = 'Stage 3: Executing Dark Scan: Final dot-connection & deep correlation synthesis...';

    try {
        const res = await fetch(`/api/scan/${encodeURIComponent(currentTaskId)}/dark`, { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Could not initiate Dark Scan');
        await pollTask(currentTaskId, 'DARK');
    } catch (e) {
        window.alert(e.message);
        updateButtonStateAfterComplete();
    } finally {
        status.classList.add('hidden');
        refreshVaultList();
    }
}

function resetDossierUI() {
    byId('resultsGrid').innerHTML = '';
    byId('avatarGrid').innerHTML = '';
    byId('avatarSection').classList.add('hidden');
    byId('fingerprintSummarySection').classList.add('hidden');
    byId('entityResolutionSection').classList.add('hidden');
    if (byId('entityConflictAlert')) byId('entityConflictAlert').classList.add('hidden');
    byId('telecomSection').classList.add('hidden');
    byId('gitForensicsSection').classList.add('hidden');
    byId('temporalSection').classList.add('hidden');
    byId('certSection').classList.add('hidden');
    byId('visualAvatarSection').classList.add('hidden');
    byId('messagingSection').classList.add('hidden');
    byId('publicRecordsSection').classList.add('hidden');
    if (byId('webImagesSection')) {
        byId('webImagesSection').classList.add('hidden');
        byId('webImagesGrid').innerHTML = '';
    }
    if (byId('sourceTelemetrySection')) byId('sourceTelemetrySection').classList.add('hidden');
    if (byId('topKeywordsBar')) {
        byId('topKeywordsBar').classList.add('hidden');
        byId('topKeywordsList').innerHTML = '';
    }
    if (byId('discoveredPivotsBar')) {
        byId('discoveredPivotsBar').classList.add('hidden');
        byId('discoveredPivotsList').innerHTML = '';
    }
    if (byId('instagramMediaSection')) {
        byId('instagramMediaSection').classList.add('hidden');
        byId('igMediaGrid').innerHTML = '';
    }
    if (byId('pinnedSection')) {
        byId('pinnedSection').classList.add('hidden');
        byId('pinnedGrid').innerHTML = '';
    }
    if (byId('dismissedDrawer')) {
        byId('dismissedDrawer').classList.add('hidden');
        byId('dismissedList').innerHTML = '';
    }
    if (byId('rateLimitedNoiseSection')) {
        byId('rateLimitedNoiseSection').classList.add('hidden');
        byId('rateLimitedNoiseList').innerHTML = '';
    }
    if (byId('lmstudioAnalystSection')) {
        byId('lmstudioAnalystSection').classList.add('hidden');
        if (byId('lmstudioBriefBody')) byId('lmstudioBriefBody').innerHTML = '';
        if (byId('lmstudioChatHistory')) byId('lmstudioChatHistory').innerHTML = '';
    }
    if (byId('utcSleepClockBox')) byId('utcSleepClockBox').classList.add('hidden');
    latestAiChatState = null;
    if (byId('rescanDiffBanner')) byId('rescanDiffBanner').classList.add('hidden');
    if (byId('imagesContainer')) {
        byId('imagesContainer').classList.add('hidden');
        byId('imagesTabGrid').innerHTML = '';
    }
    byId('filterInput').value = '';
    byId('filterCount').textContent = '';
    liveSearchTerm = '';
    latestDossierData = null;
}

// Polling Task Status with State Transitions
async function pollTask(taskId, currentStageName = 'SCAN') {
    while (currentTaskId === taskId) {
        await new Promise((resolve) => window.setTimeout(resolve, 800));
        if (currentTaskId !== taskId) return;
        const response = await fetch(`/api/status/${encodeURIComponent(taskId)}`);
        const status = await response.json();
        if (!response.ok) throw new Error(status.error || 'Could not read search status.');
        if (status.result) {
            latestDossierData = status.result;
            renderResults(status.result);
        }
        byId('statusText').innerText = status.status || `Recon in progress... [${status.state}]`;
        const subEl = byId('statusSubtext');
        const spinEl = byId('statusSpinner');
        if (status.current_vectors !== undefined && subEl) {
            subEl.innerText = `${status.current_vectors} checks recorded`;
        }

        if (['SUCCESS', 'FAILURE', 'REVOKED'].includes(status.state)) {
            if (spinEl) spinEl.classList.add('hidden');
            if (status.state === 'REVOKED') {
                resetButtonToScan();
                byId('statusContainer').classList.add('hidden');
                byId('statusText').innerText = 'Scan canceled by user.';
                currentTaskId = null;
                return status;
            }
            if (status.state === 'FAILURE') {
                window.alert(`Scan failed: ${status.error || 'Unknown error'}`);
                resetButtonToScan();
                return status;
            }
            updateButtonStateAfterComplete(status.result?.next_stage || status.next_stage);
            return status;
        }
    }
}

// Update Action Button State Machine
function updateButtonStateAfterComplete(nextStage) {
    const submit = byId('submitBtn');
    const reset = byId('resetBtn');
    const badge = byId('pipelineStageBadge');

    if (nextStage === 'deep') {
        buttonState = 'DEEP';
        submit.innerText = 'DEEP SCAN';
        submit.disabled = false;
        submit.className = 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-extrabold px-8 py-3.5 rounded-2xl text-sm transition flex items-center justify-center min-w-[160px] shadow-lg shadow-cyan-950/50 uppercase mono tracking-wider glow-cyan';
        badge.textContent = 'STAGE 1: SCAN COMPLETE (DEEP SCAN READY)';
        badge.className = 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 text-xs px-3 py-1 rounded-full mono font-semibold uppercase';
        reset.classList.remove('hidden');
    } else if (nextStage === 'dark') {
        buttonState = 'DARK';
        submit.innerText = 'DARK SCAN';
        submit.disabled = false;
        submit.className = 'bg-purple-600 hover:bg-purple-500 text-white font-extrabold px-8 py-3.5 rounded-2xl text-sm transition flex items-center justify-center min-w-[160px] shadow-lg shadow-purple-950/50 uppercase mono tracking-wider glow-purple';
        badge.textContent = 'STAGE 2: DEEP SCAN COMPLETE (DARK SCAN READY)';
        badge.className = 'bg-purple-500/10 text-purple-400 border border-purple-500/20 text-xs px-3 py-1 rounded-full mono font-semibold uppercase';
        reset.classList.remove('hidden');
    } else if (nextStage === 'complete' || nextStage === null) {
        buttonState = 'COMPLETE';
        submit.innerText = 'SCAN COMPLETE';
        submit.disabled = true;
        submit.className = 'bg-emerald-800 text-slate-300 font-extrabold px-8 py-3.5 rounded-2xl text-sm uppercase mono tracking-wider opacity-80 cursor-default';
        badge.textContent = 'ALL STAGES COMPLETE (UNIFIED DOSSIER)';
        badge.className = 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-xs px-3 py-1 rounded-full mono font-semibold uppercase';
        reset.classList.remove('hidden');
    }
}

// Deep Pivot Functionality
async function runDeepSearch() {
    if (!latestDossierData || currentTaskId) return;
    const button = byId('deepSearchBtn');
    const original = JSON.parse(JSON.stringify(latestDossierData));
    const pivots = [];
    const seen = new Set([String(original.query).toLowerCase()]);
    for (const match of original.matches || []) {
        for (const pivot of match.pivots || []) {
            const value = String(pivot.value || '').trim();
            const key = value.toLowerCase();
            if (value && !seen.has(key) && pivots.length < 5) {
                seen.add(key);
                pivots.push({ value, type: pivot.type || 'username' });
            }
        }
        if (pivots.length >= 5) break;
    }
    if (!pivots.length) {
        window.alert('No new linked usernames or emails were returned to follow.');
        return;
    }

    button.disabled = true;
    deepSearchInProgress = true;
    const accumulated = {
        ...original,
        matches: (original.matches || []).map((match) => ({ ...match, searched_query: original.query })),
        avatars: [...(original.avatars || [])]
    };
    try {
        for (let index = 0; index < pivots.length; index += 1) {
            byId('statusContainer').classList.remove('hidden');
            byId('statusText').innerText = `Deep recursive pivot ${index + 1}/${pivots.length}: following linked ${pivots[index].type} '${pivots[index].value}'...`;
            const response = await fetch('/api/search', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query: pivots[index].value, type: pivots[index].type, consent_acknowledged: Boolean(byId('authorizedUseCheck')?.checked) })
            });
            const payload = await response.json();
            if (!response.ok) throw new Error(payload.error || 'Could not start a pivot search.');
            currentTaskId = payload.task_id;
            const finalStatus = await pollTask(payload.task_id);
            currentTaskId = null;
            if (finalStatus?.state === 'REVOKED' || finalStatus?.state === 'FAILURE') break;
            const result = latestDossierData;
            if (!result) continue;
            accumulated.total_checked += result.total_checked || 0;
            accumulated.matches.push(...(result.matches || []).map((match) => ({ ...match, searched_query: pivots[index].value })));
            accumulated.avatars.push(...(result.avatars || []));
            accumulated.matches = uniqueBy(accumulated.matches, (item) => item.normalized_url || normalizeProfileUrl(item.url));
            accumulated.avatars = uniqueBy(accumulated.avatars, (item) => item.avatar);
            accumulated.total_found = accumulated.matches.length;
            latestDossierData = accumulated;
            renderResults(accumulated);
        }
    } catch (error) {
        window.alert(error.message);
    } finally {
        currentTaskId = null;
        byId('statusContainer').classList.add('hidden');
        deepSearchInProgress = false;
        button.disabled = false;
        if (latestDossierData) renderResults(latestDossierData);
    }
}

// 6. Comprehensive Dossier Renderer
function renderResults(data) {
    byId('resultsContainer').classList.remove('hidden');
    byId('targetSubtitle').innerText = `Target: ${data.query} | Classification: ${(data.scan_type || '').toUpperCase()}`;
    const hasPivots = (data.matches || []).some((match) => (match.pivots || []).length > 0);
    byId('deepSearchBtn').disabled = deepSearchInProgress || !hasPivots;

    if (data.evidence_hash) {
        byId('evidenceHashVal').textContent = data.evidence_hash;
    }
    const qualityBox = byId('qualitySummaryBox');
    const quality = data.quality_summary || {};
    if (qualityBox && Object.keys(quality).length) {
        qualityBox.classList.remove('hidden');
        const qualityItems = [
            ['Observations', quality.observed_findings ?? 0],
            ['Avg confidence', `${quality.average_confidence ?? 0}%`],
            ['Sources', quality.sources_represented ?? 0],
            ['Checks', quality.checks_recorded ?? data.total_checked ?? 0],
            ['Inconclusive', quality.inconclusive_checks ?? 0],
            ['Errors', quality.source_errors ?? 0],
            ['Blocked', quality.blocked_sources ?? 0],
            ['Rate-limited', quality.rate_limited_sources ?? 0]
        ];
        qualityBox.innerHTML = qualityItems.map(([label, value]) => `<span class="quality-chip"><b>${label}</b> ${value}</span>`).join('');
    }

    // 1-Click Search Dork Links
    updateSearchDorks(data);

    // Re-Scan Baseline Diff Calculation
    if (rescanBaselineUrls) {
        let newDiscoveries = 0;
        (data.matches || []).forEach((m) => {
            const norm = m.normalized_url || normalizeProfileUrl(m.url);
            if (norm && !rescanBaselineUrls.has(norm)) {
                m.is_new_discovery = true;
                newDiscoveries++;
            }
        });

        const banner = byId('rescanDiffBanner');
        const textEl = byId('rescanDiffText');
        const badgeEl = byId('rescanNewCountBadge');
        if (banner) {
            banner.classList.remove('hidden');
            textEl.textContent = `Re-Scan completed against prior vault baseline for '${data.query}'.`;
            badgeEl.textContent = `${newDiscoveries} NEW IDENTITIES DISCOVERED`;
        }
    }

    // 0. Render ABOUT / AI Briefing
    const about = data.about_briefing || {};
    const aboutSection = byId('aboutBriefingSection');
    if (about.has_briefing && about.summary) {
        aboutSection.classList.remove('hidden');
        byId('aboutBriefingTitle').textContent = about.title ? `ABOUT: ${about.title.toUpperCase().replace('ABOUT ', '')}` : 'ABOUT TARGET';
        byId('aboutSourceBadge').textContent = (about.source || 'KERYXOSINT GROUNDED BRIEFING').toUpperCase();

        const confScore = about.confidence || 95;
        const confBadge = byId('aboutConfidenceBadge');
        if (confBadge) {
            confBadge.textContent = `CONFIDENCE: ${confScore}%`;
            confBadge.className = `text-[10px] px-2.5 py-0.5 rounded-full font-bold mono ${
                confScore >= 90 ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
            }`;
        }

        byId('aboutBriefingBody').innerHTML = formatMarkdownBriefing(about.summary);

        const citationsBox = byId('aboutCitationsBox');
        const citationsList = byId('aboutCitationsList');
        if (about.citations && about.citations.length) {
            citationsBox.classList.remove('hidden');
            citationsList.replaceChildren(...about.citations.map((c) => {
                const a = document.createElement('a');
                a.href = safeUrl(c.url) || '#';
                a.target = '_blank';
                a.rel = 'noopener noreferrer';
                a.className = 'bg-surface hover:bg-slate-800 text-cyan-300 border border-surfaceBorder px-2.5 py-1 rounded-lg transition';
                a.textContent = `🔗 ${c.label || 'Source'}`;
                return a;
            }));
        } else {
            citationsBox.classList.add('hidden');
        }
    }

    // 0B. Render Optional Local LM Studio Analyst Summary & Follow-Up Chat (strictly below About)
    renderLmStudioBrief(data);

    // 0C. Render 24-Hour UTC Sleep-Clock Behavioral Chart (Chart.js)
    renderUtcSleepClockChart(data);

    // 0. Render Top 20 Entity & Keyword Pivots Panel (Part 1 Feature 2)
    renderTopKeywords(data);

    // 1. Render Discovered Bio Emails & Links Harvester Bar
    renderDiscoveredPivots(data);

    // 2. Render Instagram Media & Highlights Strip
    renderInstagramMedia(data);

    // 3. Render Fingerprint Aggregation Bar
    renderFingerprintBar(data);

    // 4. Render Entity Resolution Cluster Summary
    const dossier = data.identity_dossier || {};
    const resSection = byId('entityResolutionSection');
    if (dossier.status) {
        resSection.classList.remove('hidden');
        const statusBadge = byId('resolutionStatusBadge');
        statusBadge.textContent = dossier.status;
        statusBadge.className = `text-xs px-3 py-1 rounded-lg font-semibold mono ${
            dossier.badge === 'emerald' ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' :
            dossier.badge === 'amber' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30' :
            'bg-slate-850 text-slate-300 border border-surfaceBorder'
        }`;

        byId('avgConfidenceBadge').textContent = `Confidence: ${dossier.average_confidence || 0}%`;
        byId('entityNames').textContent = (dossier.associated_names && dossier.associated_names.length) ? dossier.associated_names.join(', ') : 'None discovered';
        byId('entityEmails').textContent = (dossier.associated_emails && dossier.associated_emails.length) ? dossier.associated_emails.join(', ') : 'None discovered';
        byId('entityHandles').textContent = (dossier.associated_handles && dossier.associated_handles.length) ? dossier.associated_handles.join(', ') : 'None';
        byId('entityLocations').textContent = (dossier.associated_locations && dossier.associated_locations.length) ? dossier.associated_locations.join(', ') : 'Unknown';

        // Contradiction & Conflict Detection Alert
        const conflictAlert = byId('entityConflictAlert');
        const conflictDetails = byId('entityConflictDetails');
        if (conflictAlert && conflictDetails) {
            const conflicts = [];
            if (Array.isArray(dossier.conflicts)) conflicts.push(...dossier.conflicts);
            if (!conflicts.length && dossier.breakdown?.conflict_factors?.length) {
                conflicts.push(...dossier.breakdown.conflict_factors);
            }
            if (dossier.has_conflicts && conflicts.length > 0) {
                conflictAlert.classList.remove('hidden');
                conflictDetails.replaceChildren();
                conflicts.forEach((c) => {
                    const row = document.createElement('div');
                    row.className = 'flex items-start gap-2 text-rose-300';
                    row.innerHTML = `<span class="text-rose-400 font-bold">•</span><span>${c}</span>`;
                    conflictDetails.append(row);
                });
            } else {
                conflictAlert.classList.add('hidden');
            }
        }
    }

    // 5. Render Telecom Line Type & HLR Intelligence
    const telecom = data.telecom_intelligence || {};
    const telecomSection = byId('telecomSection');
    if (telecom.line_type) {
        telecomSection.classList.remove('hidden');
        byId('telecomLineType').textContent = telecom.line_type;
        byId('telecomCarrier').textContent = telecom.hlr?.current_network || telecom.allocated_carrier || 'Unknown';
        byId('telecomProvider').textContent = telecom.hlr?.provider || 'Offline ITU Allocation DB';
        byId('telecomRegion').textContent = telecom.region || 'Unknown';
        byId('telecomNotes').textContent = telecom.risk_notes || '';

        const riskBadge = byId('telecomRiskBadge');
        riskBadge.textContent = telecom.risk_level || 'ASSESSED';
        riskBadge.className = `text-[10px] px-2.5 py-0.5 rounded font-bold mono ${
            telecom.is_voip ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30' : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
        }`;
    }

    // 6. Render Git Commit Author Forensics
    const git = data.git_forensics || {};
    const gitSection = byId('gitForensicsSection');
    if (git.has_data) {
        gitSection.classList.remove('hidden');
        byId('gitEmails').textContent = (git.hidden_personal_emails && git.hidden_personal_emails.length) ? git.hidden_personal_emails.join(', ') : 'None (Privacy proxies used)';
        byId('gitNames').textContent = (git.extracted_real_names && git.extracted_real_names.length) ? git.extracted_real_names.join(', ') : 'None detected';
        byId('gitRepos').textContent = `Sampled active repositories: ${(git.active_public_repos || []).slice(0, 4).join(', ') || 'Public events'}`;
    }

    // 7. Render Temporal Footprint & Timezone Estimation
    const temp = data.temporal_footprint || {};
    const tempSection = byId('temporalSection');
    if (temp.has_data) {
        tempSection.classList.remove('hidden');
        byId('temporalTz').textContent = temp.estimated_timezone || 'UTC';
        byId('temporalSleep').textContent = temp.sleep_window_utc || 'Unknown';
        byId('temporalConfidence').textContent = `${temp.confidence_rating || 'MODERATE'} ACCURACY`;

        const chart = byId('temporalChart');
        chart.replaceChildren();
        const dist = temp.hourly_distribution || [0] * 24;
        const maxVal = Math.max(...dist, 1);
        dist.forEach((count, hour) => {
            const bar = document.createElement('div');
            const heightPct = Math.max(8, (count / maxVal) * 100);
            bar.className = 'flex-1 bg-amber-500/60 hover:bg-amber-400 rounded-t transition cursor-pointer';
            bar.style.height = `${heightPct}%`;
            bar.title = `${hour.toString().padStart(2, '0')}:00 UTC - ${count} activities`;
            chart.append(bar);
        });
    }

    // 8. Render Certificate Transparency
    const cert = data.cert_transparency || {};
    const certSection = byId('certSection');
    if (cert.has_data) {
        certSection.classList.remove('hidden');
        byId('certDomain').textContent = cert.target_domain || '';
        byId('certCountBadge').textContent = `${(cert.discovered_subdomains || []).length} SUBDOMAINS`;
        const subList = byId('certSubdomains');
        subList.replaceChildren();
        (cert.discovered_subdomains || []).forEach((sub) => {
            const row = document.createElement('div');
            row.className = 'text-cyan-300 font-medium select-all hover:text-white transition';
            row.textContent = sub;
            subList.append(row);
        });
    }

    // 9. Render Visual Avatar Fingerprints
    const visual = data.visual_fingerprints || {};
    const visualSection = byId('visualAvatarSection');
    const visualGrid = byId('visualCorrelationsGrid');
    visualGrid.replaceChildren();
    if (visual.visual_correlations && visual.visual_correlations.length > 0) {
        visualSection.classList.remove('hidden');
        visual.visual_correlations.forEach((pair) => {
            const card = document.createElement('div');
            card.className = 'bg-obsidian/70 border border-emerald-500/30 rounded-xl p-3 flex items-center justify-between gap-3';
            card.innerHTML = `
                <div class="flex items-center space-x-3">
                    <img src="${safeUrl(pair.avatar_a)}" class="w-10 h-10 rounded-full object-cover border border-slate-700" alt="">
                    <span class="text-emerald-400 font-bold text-xs">⟷</span>
                    <img src="${safeUrl(pair.avatar_b)}" class="w-10 h-10 rounded-full object-cover border border-slate-700" alt="">
                    <div>
                        <div class="text-xs text-slate-200 font-semibold">${pair.platform_a} ↔ ${pair.platform_b}</div>
                        <div class="text-[10px] text-slate-400 mono">Hamming Dist: ${pair.hamming_distance} / 64 (${pair.visual_similarity_percent}% match)</div>
                    </div>
                </div>
                <span class="text-[10px] px-2 py-0.5 rounded font-bold mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">${pair.confidence_level}</span>
            `;
            visualGrid.append(card);
        });
    }

    // 10. Render Live Messaging Platform Presence
    const messaging = data.messaging_presence || [];
    const messagingSection = byId('messagingSection');
    if (messaging.length > 0) {
        messagingSection.classList.remove('hidden');
        const msgGrid = byId('messagingGrid');
        msgGrid.replaceChildren(...messaging.map((item) => {
            const card = document.createElement('div');
            card.className = 'bg-obsidian/70 border border-surfaceBorder rounded-xl p-3 flex flex-col justify-between';
            card.innerHTML = `
                <div>
                    <div class="flex justify-between items-center mb-1">
                        <span class="font-bold text-slate-200 text-xs">${item.platform}</span>
                        <span class="text-[10px] bg-slate-800 text-cyan-400 px-2 py-0.5 rounded mono">${item.status}</span>
                    </div>
                    <p class="text-[11px] text-slate-400 mono mt-1">${item.details}</p>
                </div>
                <a href="${item.direct_url}" target="_blank" rel="noopener noreferrer"
                    class="mt-3 text-center text-xs bg-surface hover:bg-slate-800 text-slate-200 py-1 rounded-lg border border-surfaceBorder transition mono">
                    Launch / Verify Vector
                </a>
            `;
            return card;
        }));
    }

    // 11. Render Public Records & Watchlists
    const publicRec = data.public_records || {};
    const publicSection = byId('publicRecordsSection');
    const pubContent = byId('publicRecordsContent');
    pubContent.replaceChildren();
    let hasPublicRecords = false;

    if (publicRec.keybase) {
        hasPublicRecords = true;
        const kb = publicRec.keybase;
        const kbCard = document.createElement('div');
        kbCard.className = 'bg-obsidian/70 p-3.5 rounded-xl border border-surfaceBorder';
        kbCard.innerHTML = `
            <div class="flex justify-between items-center mb-1">
                <span class="font-bold text-emerald-400">Keybase Cryptographic Registry</span>
                <a href="${kb.keybase_url}" target="_blank" rel="noopener noreferrer" class="text-xs text-slate-400 underline">Keybase Profile</a>
            </div>
            <div class="text-slate-300">Name: <span class="text-white">${kb.full_name || 'N/A'}</span> | Location: ${kb.location || 'N/A'}</div>
            ${kb.pgp_fingerprint ? `<div class="text-slate-400 truncate mt-1">PGP Key Fingerprint: <span class="text-amber-400 select-all">${kb.pgp_fingerprint}</span></div>` : ''}
            <div class="mt-2 text-slate-400">Verified Social Proofs: ${(kb.verified_proofs || []).map(p => `<span class="bg-surface border border-surfaceBorder px-1.5 py-0.5 rounded mr-1 text-[11px] text-cyan-300">${p.type}: ${p.handle}</span>`).join(' ') || 'None'}</div>
        `;
        pubContent.append(kbCard);
    }

    if (publicRec.github_profile) {
        hasPublicRecords = true;
        const gh = publicRec.github_profile;
        const ghCard = document.createElement('div');
        ghCard.className = 'bg-obsidian/70 p-3.5 rounded-xl border border-surfaceBorder';
        ghCard.innerHTML = `
            <div class="flex justify-between items-center mb-1">
                <span class="font-bold text-emerald-400">GitHub Developer Identity</span>
                <a href="${gh.profile_url}" target="_blank" rel="noopener noreferrer" class="text-xs text-slate-400 underline">GitHub Source</a>
            </div>
            <div class="text-slate-300">Name: <span class="text-white">${gh.name || 'N/A'}</span> | Company: ${gh.company || 'N/A'} | Location: ${gh.location || 'N/A'}</div>
            <div class="text-slate-400 mt-1">Public Repos: ${gh.public_repos || 0} ${gh.email ? `| Public Email: <span class="text-emerald-400">${gh.email}</span>` : ''}</div>
        `;
        pubContent.append(ghCard);
    }

    if (publicRec.sanctions_and_pep && publicRec.sanctions_and_pep.length > 0) {
        hasPublicRecords = true;
        const pepList = publicRec.sanctions_and_pep;
        const pepCard = document.createElement('div');
        pepCard.className = 'bg-rose-950/20 p-3.5 rounded-xl border border-rose-500/40';
        pepCard.innerHTML = `
            <div class="flex items-center gap-2 mb-1.5">
                <span class="text-rose-400 font-bold uppercase text-xs">⚠️ PEP & Sanctions Watchlist Hits (${pepList.length})</span>
            </div>
            <div class="space-y-1.5">
                ${pepList.map(p => `
                    <div class="text-[11px] text-slate-300">
                        <span class="font-semibold text-rose-300">${p.caption}</span> (${p.schema}) - Datasets: ${(p.datasets || []).join(', ')}
                        <a href="${p.source_url}" target="_blank" rel="noopener noreferrer" class="ml-2 text-cyan-400 underline">View Record</a>
                    </div>
                `).join('')}
            </div>
        `;
        pubContent.append(pepCard);
    }

    if (publicRec.wikidata_entities && publicRec.wikidata_entities.length > 0) {
        hasPublicRecords = true;
        const wkList = publicRec.wikidata_entities;
        const wkCard = document.createElement('div');
        wkCard.className = 'bg-obsidian/70 p-3.5 rounded-xl border border-surfaceBorder';
        wkCard.innerHTML = `
            <div class="font-bold text-slate-300 mb-1">Wikidata Public Knowledge Graph Entities</div>
            <div class="space-y-1 text-slate-400">
                ${wkList.map(w => `
                    <div><a href="${w.url}" target="_blank" rel="noopener noreferrer" class="text-emerald-400 underline font-semibold">${w.label}</a>: ${w.description || 'Public Entity'}</div>
                `).join('')}
            </div>
        `;
        pubContent.append(wkCard);
    }

    publicSection.classList.toggle('hidden', !hasPublicRecords);

    // 12. Render Extracted Avatars Gallery
    const avatars = uniqueBy((data.avatars || []).filter((item) => safeUrl(item.avatar)), (item) => item.avatar);
    const avatarSection = byId('avatarSection');
    avatarSection.classList.toggle('hidden', avatars.length === 0);
    byId('avatarCount').innerText = avatars.length;
    byId('avatarGrid').replaceChildren(...avatars.map((item) => {
        const link = document.createElement('a');
        link.href = safeUrl(item.avatar);
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.className = 'group flex flex-col items-center bg-obsidian/80 border border-surfaceBorder hover:border-emerald-500 rounded-xl p-2.5 transition w-28';
        const image = document.createElement('img');
        image.src = safeUrl(item.avatar);
        image.alt = `${item.platform} avatar`;
        image.referrerPolicy = 'no-referrer';
        image.onerror = () => link.remove();
        image.className = 'w-16 h-16 rounded-full object-cover border border-surfaceBorder mb-2 group-hover:scale-105 transition';
        const label = document.createElement('span');
        label.className = 'text-[11px] text-slate-300 mono truncate w-full text-center';
        label.textContent = item.platform;
        link.append(image, label);
        return link;
    }));

    // 13. Render Web Images & Source Telemetry
    renderWebImages(data);
    renderSourceTelemetry(data);

    // 14. Apply Filters, Pinned, Dismissed and Render Result Cards Grid (15%–100%)
    applyFiltersAndRender();
}

// 1-Click Search Dorks Updater
function updateSearchDorks(data) {
    const q = data.query || '';
    const dExact = byId('dorkExact');
    const dLinkedIn = byId('dorkLinkedIn');
    const dGitHub = byId('dorkGitHub');
    const dPdf = byId('dorkPdf');
    if (dExact) dExact.href = `https://www.google.com/search?q=${encodeURIComponent('"' + q + '"')}`;
    if (dLinkedIn) dLinkedIn.href = `https://www.google.com/search?q=${encodeURIComponent('site:linkedin.com/in/ "' + q + '"')}`;
    if (dGitHub) dGitHub.href = `https://www.google.com/search?q=${encodeURIComponent('site:github.com "' + q + '"')}`;
    if (dPdf) dPdf.href = `https://www.google.com/search?q=${encodeURIComponent('"' + q + '" filetype:pdf')}`;
}

// Universal Safe HTML Escaper
function escapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Result Deletion & Junk Exclusion Across All Scan Stages (Part 1 Feature 1)
async function deleteScanItem(itemValue, itemType = 'url') {
    if (!currentTaskId) return;
    const cleanVal = String(itemValue).trim();

    // 1. Instant optimistic UI deletion from memory (0ms perceived latency)
    if (latestDossierData) {
        if (itemType === 'url' || itemType === 'match') {
            latestDossierData.matches = (latestDossierData.matches || []).filter(
                m => m.url !== cleanVal && m.normalized_url !== cleanVal && String(m.id || '') !== cleanVal
            );
            latestDossierData.total_found = latestDossierData.matches.length;
        } else if (itemType === 'email') {
            const p = latestDossierData.discovered_emails_and_links || {};
            p.emails = (p.emails || []).filter(e => e.toLowerCase() !== cleanVal.toLowerCase());
        } else if (itemType === 'link') {
            const p = latestDossierData.discovered_emails_and_links || {};
            p.links = (p.links || []).filter(l => l !== cleanVal);
        } else if (itemType === 'handle') {
            const p = latestDossierData.discovered_emails_and_links || {};
            const hClean = cleanVal.toLowerCase().replace(/^@/, '');
            p.handles = (p.handles || []).filter(h => h.toLowerCase().replace(/^@/, '') !== hClean);
        } else if (itemType === 'manual_keyword') {
            const p = latestDossierData.discovered_emails_and_links || {};
            p.manual_keywords = (p.manual_keywords || []).filter(
                k => (typeof k === 'string' ? k : k.value || '').toLowerCase() !== cleanVal.toLowerCase()
            );
        } else if (itemType === 'keyword') {
            latestDossierData.top_keywords = (latestDossierData.top_keywords || []).filter(
                k => (typeof k === 'string' ? k : k.keyword || '').toLowerCase() !== cleanVal.toLowerCase()
            );
        }
        applyFiltersAndRender();
        renderDiscoveredPivots(latestDossierData);
        renderTopKeywords(latestDossierData);
    }

    // 2. Persist deletion and add to excluded_items blacklist in SQLite / backend
    try {
        await fetch(`/api/scan/${encodeURIComponent(currentTaskId)}/item`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ value: cleanVal, type: itemType })
        });
    } catch (e) {
        console.error('Delete scan item error:', e);
    }
}

// Unified Parent-Scan Pivoting (Part 1 Feature 2 — Bounded with Failsafe Cleanup)
function cleanPivotSelector(raw) {
    return String(raw || '')
        .replace(/^(?:[⚡📧🔗🔑]\s*)*(?:Pivoting on\s+|Pivoted from\s+|Discovered Email:\s*|Discovered Domain:\s*|Manual Keyword:\s*)+/gi, '')
        .trim();
}

let pivotBannerTimer = null;

async function triggerParentPivot(targetQuery, scanType = 'auto', pivotLabel = '', extraPayload = {}, triggerBtn = null) {
    const cleanSelector = cleanPivotSelector(targetQuery || pivotLabel);
    if (!cleanSelector) return;

    const parentId = currentTaskId;
    if (!parentId) {
        byId('queryInput').value = cleanSelector;
        selectedType = scanType;
        launchSearch(cleanSelector, scanType);
        return;
    }

    const statusBox = byId('statusContainer');
    const statusText = byId('statusText');
    const statusSubtext = byId('statusSubtext');
    const statusSpinner = byId('statusSpinner');

    if (pivotBannerTimer) {
        window.clearTimeout(pivotBannerTimer);
        pivotBannerTimer = null;
    }

    const origBtnText = triggerBtn ? triggerBtn.textContent : '';
    if (triggerBtn) {
        triggerBtn.disabled = true;
        triggerBtn.textContent = '⏳ Pivoting...';
        triggerBtn.classList.add('opacity-60', 'cursor-not-allowed');
    }

    if (statusBox && statusText) {
        statusBox.classList.remove('hidden');
        if (statusSpinner) statusSpinner.classList.remove('hidden');
        statusText.innerText = `⚡ Pivoting on ${cleanSelector} (0/1629 vectors)...`;
        if (statusSubtext) statusSubtext.innerText = 'Dispatching full intelligence vector sweep...';
    }

    const _appendCardsToParentUI = (cards) => {
        if (!latestDossierData) return 0;
        const matches = Array.isArray(latestDossierData.matches) ? latestDossierData.matches : (latestDossierData.matches = []);
        const existingUrls = new Set(matches.map((m) => (m.normalized_url || normalizeProfileUrl(m.url) || '').toLowerCase()).filter(Boolean));
        const existingKeys = new Set(matches.map((m) => `${(m.platform || '').toLowerCase()}|${(m.url || '').toLowerCase()}`));

        let added = 0;
        (cards || []).forEach((c) => {
            if (!c || typeof c !== 'object') return;
            const normU = (c.normalized_url || normalizeProfileUrl(c.url) || '').toLowerCase();
            const key = `${(c.platform || '').toLowerCase()}|${(c.url || '').toLowerCase()}`;
            if ((normU && existingUrls.has(normU)) || existingKeys.has(key)) return;
            matches.push(c);
            if (normU) existingUrls.add(normU);
            existingKeys.add(key);
            added++;
        });
        latestDossierData.total_found = matches.length;
        if (typeof renderDiscoveredPivots === 'function') renderDiscoveredPivots(latestDossierData);
        if (typeof applyFiltersAndRender === 'function') applyFiltersAndRender();
        else renderResults(latestDossierData);
        return added;
    };

    let addedCount = 0;
    let completionMsg = '';

    try {
        const resp = await fetch(`/api/scan/${encodeURIComponent(parentId)}/pivot`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                query: cleanSelector,
                type: scanType,
                discovered_via: `Pivoted from ${cleanSelector}`,
                ...extraPayload
            })
        });

        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
            throw new Error(payload.error || `Pivot failed (HTTP ${resp.status})`);
        }

        const pivotTaskId = payload.pivot_task_id || payload.task_id;

        if (payload.status === 'completed' && !pivotTaskId) {
            addedCount = Number(payload.added_count || 0);
            const uiAdded = _appendCardsToParentUI(payload.cards || []);
            if (!addedCount && uiAdded > 0) addedCount = uiAdded;
            completionMsg = `Pivot complete for ${cleanSelector} (+${addedCount} new leads)`;
        } else if (pivotTaskId) {
            // Track the new pivot_task_id until full 1,610+ sweep completes
            while (true) {
                await new Promise((r) => window.setTimeout(r, 800));
                const stResp = await fetch(`/api/status/${encodeURIComponent(pivotTaskId)}`);
                if (!stResp.ok) throw new Error(`Status unavailable (HTTP ${stResp.status})`);
                const st = await stResp.json();
                const cur = Number(st.current ?? st.current_vectors ?? 0);
                if (statusText) statusText.innerText = `Pivoting on ${cleanSelector}`;
                if (statusSubtext) statusSubtext.innerText = `${cur} checks recorded`;
                if (st.state === 'FAILURE' || st.state === 'REVOKED') {
                    completionMsg = st.state === 'REVOKED' ? 'Pivot cancelled' : `Pivot failed: ${st.error || 'Unknown error'}`;
                    break;
                }
                if (st.status === 'completed' || st.state === 'SUCCESS') {
                    addedCount = Number(st.added_count || 0);
                    const uiAdded = _appendCardsToParentUI(st.cards || []);
                    if (!addedCount && uiAdded > 0) addedCount = uiAdded;
                    // Also sync parent state if needed
                    const pResp = await fetch(`/api/status/${encodeURIComponent(parentId)}`);
                    if (pResp.ok) {
                        const pData = await pResp.json();
                        if (pData.result) {
                            latestDossierData = pData.result;
                            renderResults(latestDossierData);
                        }
                    }
                    completionMsg = `Pivot complete for ${cleanSelector} (${cur} checks, ${addedCount} new leads)`;
                    break;
                }
            }
        }
    } catch (err) {
        console.error('Parent pivot error:', err);
        completionMsg = `⚠️ Pivot on ${cleanSelector} finished (${err.message || 'Pivot error'})`;
    } finally {
        if (triggerBtn) {
            triggerBtn.disabled = false;
            triggerBtn.textContent = origBtnText || '⚡ Scan This';
            triggerBtn.classList.remove('opacity-60', 'cursor-not-allowed');
        }
        if (statusSpinner) statusSpinner.classList.add('hidden');
        if (statusText) statusText.innerText = completionMsg || "Pivot status unavailable";
        if (statusSubtext) statusSubtext.innerText = '';
        pivotBannerTimer = window.setTimeout(() => {
            if (statusBox) statusBox.classList.add('hidden');
            if (statusSpinner) statusSpinner.classList.remove('hidden');
            if (statusSubtext) statusSubtext.innerText = 'Streaming real-time leads across intelligence vectors...';
        }, 4500);
    }
}

function classifyManualPivotInput(rawVal) {
    const val = String(rawVal || '').trim();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) {
        return { query: val.toLowerCase(), type: 'email' };
    }
    if (/^https?:\/\//i.test(val)) {
        try {
            const parsed = new URL(val);
            const pathClean = (parsed.pathname || '').replace(/^\/+|\/+$/g, '');
            if (pathClean && /(instagram\.com|twitter\.com|x\.com|github\.com|linkedin\.com|t\.me|youtube\.com|reddit\.com)/i.test(parsed.hostname)) {
                return { query: val, type: 'auto' };
            }
            return { query: parsed.hostname, type: 'domain' };
        } catch (_) {
            return { query: val, type: 'url' };
        }
    }
    if (/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(val) && !val.startsWith('@')) {
        return { query: val.toLowerCase(), type: 'domain' };
    }
    if (val.startsWith('@') && val.length > 1 && !/\s/.test(val)) {
        return { query: val.slice(1), type: 'username' };
    }
    return { query: val, type: 'keyword' };
}

async function submitManualPivotForm(event) {
    if (event) event.preventDefault();
    const inputEl = byId('manualPivotInput');
    if (!inputEl) return;
    const rawVal = inputEl.value.trim();
    if (!rawVal) return;

    const submitBtn = byId('manualPivotSubmitBtn');
    const cleanVal = cleanPivotSelector(rawVal);
    if (!cleanVal) return;

    const { query, type } = classifyManualPivotInput(cleanVal);

    if (latestDossierData) {
        const del = latestDossierData.discovered_emails_and_links || (latestDossierData.discovered_emails_and_links = { emails: [], links: [], handles: [], manual_keywords: [] });
        const manualList = Array.isArray(del.manual_keywords) ? del.manual_keywords : (del.manual_keywords = []);
        const exists = manualList.some(k => (typeof k === 'string' ? k : k.value || '').toLowerCase() === cleanVal.toLowerCase());
        if (!exists) {
            manualList.push({ value: cleanVal, type, tag: 'Manual Keyword' });
        }
        renderDiscoveredPivots(latestDossierData);
    }

    inputEl.value = '';
    await triggerParentPivot(query, type, cleanVal, {
        manual: true,
        raw_value: cleanVal
    }, submitBtn);
}

(function bindManualPivotForm() {
    const form = byId('manualPivotForm');
    if (form && !form.dataset.bound) {
        form.dataset.bound = '1';
        form.addEventListener('submit', submitManualPivotForm);
    }
})();

let latestAiChatState = null;

function appendAiChatMessage(role, content) {
    const historyEl = byId('lmstudioChatHistory');
    if (!historyEl) return;
    const bubble = document.createElement('div');
    const isUser = role === 'user';
    bubble.className = isUser
        ? 'bg-cyan-950/50 border border-cyan-500/30 text-cyan-100 rounded-xl px-3 py-2 ml-6'
        : 'bg-obsidian border border-surfaceBorder text-slate-200 rounded-xl px-3 py-2 mr-6 whitespace-pre-wrap';
    bubble.innerHTML = `<span class="text-[10px] font-bold uppercase mono block mb-0.5 ${isUser ? 'text-cyan-400' : 'text-emerald-400'}">${isUser ? 'Analyst' : 'Local AI'}</span>${escapeHtml(content)}`;
    historyEl.appendChild(bubble);
    historyEl.scrollTop = historyEl.scrollHeight;
}

function renderLmStudioBrief(data) {
    const section = byId('lmstudioAnalystSection');
    const bodyEl = byId('lmstudioBriefBody');
    const badgeEl = byId('lmstudioModelBadge');
    if (!section || !bodyEl) return;

    const ai = data && data.ai_brief;
    if (!ai || ai.available !== true || !Array.isArray(ai.paragraphs) || ai.paragraphs.length === 0) {
        section.classList.add('hidden');
        return;
    }

    section.classList.remove('hidden');
    if (badgeEl) badgeEl.textContent = ai.model || 'LM STUDIO';

    bodyEl.replaceChildren(...ai.paragraphs.map((para) => {
        const p = document.createElement('p');
        p.className = 'text-slate-200 leading-relaxed';
        p.textContent = para;
        return p;
    }));

    const observations = ai.context_summary?.observations || [];
    if (observations.length) {
        const sources = document.createElement('details');
        const heading = document.createElement('summary');
        heading.textContent = `Source records (${observations.length})`;
        sources.append(heading);
        for (const record of observations) {
            const url = safeUrl(record.url);
            if (!url) continue;
            const link = document.createElement('a');
            link.href = url;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            link.className = 'block text-cyan-300 hover:underline';
            link.textContent = [`[${record.id}] ${record.source}`, record.observed_at, record.collector, record.version].filter(Boolean).join(' / ');
            sources.append(link);
        }
        bodyEl.append(sources);
    }

    const target = data.query || '';
    const initialBrief = ai.paragraphs.join('\n\n');
    if (!latestAiChatState || latestAiChatState.target !== target || latestAiChatState.initial_brief !== initialBrief) {
        latestAiChatState = {
            target,
            scan_context: ai.context_summary || {},
            initial_brief: initialBrief,
            messages: []
        };
        const historyEl = byId('lmstudioChatHistory');
        if (historyEl) historyEl.innerHTML = '';
    }
}

async function submitLmStudioChat(event) {
    if (event) event.preventDefault();
    const inputEl = byId('lmstudioChatInput');
    const sendBtn = byId('lmstudioChatSendBtn');
    if (!inputEl || !latestAiChatState) return;
    const question = inputEl.value.trim();
    if (!question) return;

    inputEl.value = '';
    latestAiChatState.messages.push({ role: 'user', content: question });
    appendAiChatMessage('user', question);

    if (sendBtn) {
        sendBtn.disabled = true;
        sendBtn.textContent = 'Thinking...';
    }
    try {
        const resp = await fetch('/api/ai-chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                target: latestAiChatState.target,
                scan_context: latestAiChatState.scan_context,
                initial_brief: latestAiChatState.initial_brief,
                messages: latestAiChatState.messages
            })
        });
        const payload = await resp.json();
        const reply = payload.reply || 'No response from local LM Studio model.';
        if (payload.available) {
            latestAiChatState.messages.push({ role: 'assistant', content: reply });
        }
        appendAiChatMessage('assistant', reply);
    } catch (err) {
        appendAiChatMessage('assistant', `Error contacting /api/ai-chat: ${err.message || err}`);
    } finally {
        if (sendBtn) {
            sendBtn.disabled = false;
            sendBtn.textContent = 'Send';
        }
    }
}

(function bindLmStudioChatForm() {
    const form = byId('lmstudioChatForm');
    if (form && !form.dataset.bound) {
        form.dataset.bound = '1';
        form.addEventListener('submit', submitLmStudioChat);
    }
})();

// Discovered Bio Emails & Links Harvester Bar Renderer
function renderDiscoveredPivots(data) {
    const bar = byId('discoveredPivotsBar');
    const list = byId('discoveredPivotsList');
    const countEl = byId('discoveredPivotsCount');
    if (!bar || !list) return;

    const emails = new Set();
    const links = new Set();
    const handles = new Set();
    const manualItems = [];
    const seenManual = new Set();

    const p = data.discovered_emails_and_links || {};
    (p.emails || []).forEach(e => emails.add(e));
    (p.links || []).forEach(l => links.add(l));
    (p.handles || []).forEach(h => handles.add(h));
    (p.manual_keywords || []).forEach(mk => {
        const val = typeof mk === 'string' ? mk : (mk && mk.value) || '';
        const kType = typeof mk === 'string' ? classifyManualPivotInput(val).type : (mk.type || 'keyword');
        if (val && !seenManual.has(val.toLowerCase())) {
            seenManual.add(val.toLowerCase());
            manualItems.push({ value: val, type: kType, tag: (mk && mk.tag) || 'Manual Keyword' });
        }
    });

    (data.matches || []).forEach(m => {
        const ids = m.ids_data || {};
        const text = `${ids.bio || ''} ${ids.headline || ''} ${ids.about || ''} ${ids.details || ''}`;
        if (text) {
            const emailMatches = text.match(/[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+/g) || [];
            emailMatches.forEach(em => {
                if (!em.endsWith('.png') && !em.endsWith('.jpg') && !em.endsWith('.jpeg')) emails.add(em.toLowerCase());
            });
            const linkMatches = text.match(/https?:\/\/[^\s"'<>)]+/g) || [];
            linkMatches.forEach(lk => links.add(lk));
            const handleMatches = text.match(/@([a-zA-Z0-9_]{3,25})/g) || [];
            handleMatches.forEach(hm => handles.add(hm.slice(1)));
        }
    });

    const totalCount = emails.size + links.size + handles.size + manualItems.length;
    if (totalCount === 0 && !currentTaskId && !data.query) {
        bar.classList.add('hidden');
        return;
    }

    bar.classList.remove('hidden');
    if (countEl) countEl.textContent = totalCount;
    list.replaceChildren();

    manualItems.forEach(mk => {
        const cleanMk = cleanPivotSelector(mk.value);
        if (!cleanMk) return;
        const { query, type } = classifyManualPivotInput(cleanMk);
        const item = document.createElement('div');
        item.className = 'flex items-center gap-1.5 bg-obsidian px-2.5 py-1 rounded-lg border border-amber-500/40 text-amber-200';
        item.dataset.selector = cleanMk;
        item.innerHTML = `<span class="text-[9px] uppercase tracking-wider bg-amber-500/20 text-amber-300 border border-amber-500/30 px-1.5 py-0.5 rounded font-bold">${escapeHtml(mk.tag || 'Manual Keyword')}</span><span>${escapeHtml(cleanMk)}</span>`;

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'text-[10px] bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold px-2 py-0.5 rounded transition';
        btn.textContent = '⚡ Scan This';
        btn.dataset.selector = cleanMk;
        btn.title = 'Re-run targeted pivot and merge into parent report';
        btn.onclick = () => triggerParentPivot(btn.dataset.selector || query, mk.type || type, cleanMk, {}, btn);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'text-[10px] bg-surface hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 border border-surfaceBorder px-1.5 py-0.5 rounded transition mono';
        delBtn.textContent = '🗑️';
        delBtn.title = 'Remove this manual keyword';
        delBtn.onclick = () => deleteScanItem(cleanMk, 'manual_keyword');

        item.append(btn, delBtn);
        list.append(item);
    });

    emails.forEach(em => {
        const cleanEm = cleanPivotSelector(em);
        if (!cleanEm) return;
        const item = document.createElement('div');
        item.className = 'flex items-center gap-1.5 bg-obsidian px-2.5 py-1 rounded-lg border border-emerald-500/30 text-emerald-300';
        item.dataset.selector = cleanEm;
        item.innerHTML = `<span>📧 ${escapeHtml(cleanEm)}</span>`;

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'text-[10px] bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold px-2 py-0.5 rounded transition';
        btn.textContent = '⚡ Scan This';
        btn.dataset.selector = cleanEm;
        btn.title = 'Scan this email and merge into parent report';
        btn.onclick = () => triggerParentPivot(btn.dataset.selector, 'email', cleanEm, {}, btn);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'text-[10px] bg-surface hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 border border-surfaceBorder px-1.5 py-0.5 rounded transition mono';
        delBtn.textContent = '🗑️';
        delBtn.title = 'Delete and blacklist this email';
        delBtn.onclick = () => deleteScanItem(cleanEm, 'email');

        item.append(btn, delBtn);
        list.append(item);
    });

    links.forEach(lk => {
        const item = document.createElement('div');
        item.className = 'flex items-center gap-1.5 bg-obsidian px-2.5 py-1 rounded-lg border border-cyan-500/30 text-cyan-300';
        let displayLink = cleanPivotSelector(lk);
        try { displayLink = new URL(lk).hostname; } catch (_) {}
        item.dataset.selector = displayLink;
        item.innerHTML = `<a href="${safeUrl(lk)}" target="_blank" rel="noopener noreferrer" class="hover:underline">🔗 ${escapeHtml(displayLink)}</a>`;

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'text-[10px] bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold px-2 py-0.5 rounded transition';
        btn.textContent = '⚡ Scan Domain';
        btn.dataset.selector = displayLink;
        btn.title = 'Scan this domain and merge into parent report';
        btn.onclick = () => triggerParentPivot(btn.dataset.selector, 'domain', displayLink, {}, btn);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'text-[10px] bg-surface hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 border border-surfaceBorder px-1.5 py-0.5 rounded transition mono';
        delBtn.textContent = '🗑️';
        delBtn.title = 'Delete and blacklist this link';
        delBtn.onclick = () => deleteScanItem(lk, 'link');

        item.append(btn, delBtn);
        list.append(item);
    });

    handles.forEach(h => {
        const cleanHandle = cleanPivotSelector(h).replace(/^@+/, '');
        if (!cleanHandle || cleanHandle.toLowerCase() === String(data.query).toLowerCase()) return;
        const rawSelector = `@${cleanHandle}`;
        const item = document.createElement('div');
        item.className = 'flex items-center gap-1.5 bg-obsidian px-2.5 py-1 rounded-lg border border-purple-500/30 text-purple-300';
        item.dataset.selector = rawSelector;
        item.innerHTML = `<span>@${escapeHtml(cleanHandle)}</span>`;

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'text-[10px] bg-purple-600 hover:bg-purple-500 text-white font-bold px-2 py-0.5 rounded transition';
        btn.textContent = '⚡ Scan This';
        btn.dataset.selector = rawSelector;
        btn.title = 'Scan this handle and merge into parent report';
        btn.onclick = () => triggerParentPivot(btn.dataset.selector, 'username', rawSelector, {}, btn);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'text-[10px] bg-surface hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 border border-surfaceBorder px-1.5 py-0.5 rounded transition mono';
        delBtn.textContent = '🗑️';
        delBtn.title = 'Delete and blacklist this handle';
        delBtn.onclick = () => deleteScanItem(h, 'handle');

        item.append(btn, delBtn);
        list.append(item);
    });
}

// 20-Keyword Extractor & One-by-One Pivot Panel (Part 1 Feature 2)
function renderTopKeywords(data) {
    const bar = byId('topKeywordsBar');
    const list = byId('topKeywordsList');
    const countEl = byId('topKeywordsCount');
    if (!bar || !list) return;

    const keywords = (data.top_keywords || []).slice(0, 20);
    if (!keywords || keywords.length === 0) {
        bar.classList.add('hidden');
        return;
    }

    bar.classList.remove('hidden');
    if (countEl) countEl.textContent = keywords.length;
    list.replaceChildren();

    keywords.forEach(kw => {
        const kwVal = typeof kw === 'string' ? kw : kw.keyword;
        const kwType = typeof kw === 'string' ? 'keyword' : (kw.type || 'keyword');
        const kwScore = typeof kw === 'string' ? '' : (kw.score ? `· ${kw.score}` : '');

        const item = document.createElement('div');
        item.className = 'flex items-center gap-1.5 bg-obsidian px-2.5 py-1 rounded-lg border border-purple-500/30 text-purple-300';
        item.innerHTML = `<span>🔑 <b>#${escapeHtml(kwVal)}</b> <span class="text-[9px] text-slate-400 mono">(${escapeHtml(kwType)} ${kwScore})</span></span>`;

        const scanBtn = document.createElement('button');
        scanBtn.type = 'button';
        scanBtn.className = 'text-[10px] bg-purple-600 hover:bg-purple-500 text-white font-bold px-2 py-0.5 rounded transition';
        scanBtn.textContent = '⚡ Scan This';
        scanBtn.dataset.selector = cleanPivotSelector(kwVal);
        scanBtn.title = 'Trigger targeted pivot scan merging into parent report';
        scanBtn.onclick = () => {
            triggerParentPivot(scanBtn.dataset.selector, kwType === 'domain' ? 'domain' : 'auto', scanBtn.dataset.selector, {}, scanBtn);
        };

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'text-[10px] bg-surface hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 border border-surfaceBorder px-1.5 py-0.5 rounded transition mono';
        delBtn.textContent = '✕';
        delBtn.title = 'Dismiss and blacklist this keyword';
        delBtn.onclick = () => deleteScanItem(kwVal, 'keyword');

        item.append(scanBtn, delBtn);
        list.append(item);
    });
}

// Instagram Media & Highlights Strip Renderer
function renderInstagramMedia(data) {
    const section = byId('instagramMediaSection');
    const grid = byId('igMediaGrid');
    const statsRow = byId('igStatsRow');
    const badge = byId('igAccountBadge');
    if (!section || !grid) return;

    const ig = data.instagram_media;
    if (!ig || !ig.success) {
        section.classList.add('hidden');
        return;
    }

    section.classList.remove('hidden');
    if (badge) badge.textContent = `@${ig.handle || data.query}`;

    const stats = ig.stats || {};
    const statsArr = [];
    if (stats.followers) statsArr.push(`<span class="text-white font-bold">${stats.followers}</span> followers`);
    if (stats.following) statsArr.push(`<span>${stats.following}</span> following`);
    if (stats.posts) statsArr.push(`<span>${stats.posts}</span> posts`);
    if (ig.is_private) statsArr.push(`<span class="text-amber-400 font-bold bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/30">🔒 Private</span>`);
    if (statsRow) statsRow.innerHTML = statsArr.join(' · ');

    grid.replaceChildren();

    // Render avatar thumbnail if cached locally
    if (ig.profile_picture_url) {
        const avThumb = ig.local_profile_pic ? `/static/cache/${ig.local_profile_pic}` : safeUrl(ig.profile_picture_url);
        const card = document.createElement('div');
        card.className = 'relative group rounded-xl overflow-hidden bg-slate-900 border border-pink-500/40 p-1 flex flex-col items-center justify-center';
        card.innerHTML = `
            <img src="${avThumb}" class="w-16 h-16 rounded-full object-cover group-hover:scale-105 transition" onerror="this.remove()">
            <span class="text-[10px] text-pink-300 font-bold mt-1.5 mono">Avatar</span>
        `;
        grid.append(card);
    }

    // Render posts / reels / highlights
    const items = [...(ig.posts || []), ...(ig.reels || []), ...(ig.highlights || [])];
    if (items.length) {
        items.forEach((item) => {
            const thumb = item.local_thumbnail ? `/static/cache/${item.local_thumbnail}` : safeUrl(item.thumbnail_url || item.display_url);
            const card = document.createElement('div');
            card.className = 'relative group rounded-xl overflow-hidden bg-slate-900 border border-surfaceBorder hover:border-pink-500/50 transition cursor-pointer h-32 flex items-center justify-center';
            card.innerHTML = `
                <img src="${thumb}" class="w-full h-full object-cover group-hover:scale-105 transition" onerror="this.parentElement.remove()">
                <div class="absolute inset-0 bg-black/50 opacity-0 group-hover:opacity-100 transition flex items-center justify-center p-2 text-center">
                    <span class="text-[10px] text-white mono line-clamp-2">${item.caption || item.title || 'Instagram Media'}</span>
                </div>
                ${item.type ? `<span class="absolute top-1 left-1 bg-black/70 text-[9px] text-pink-300 px-1 rounded mono uppercase">${item.type}</span>` : ''}
            `;
            if (item.url) card.onclick = () => window.open(safeUrl(item.url), '_blank');
            grid.append(card);
        });
    } else if (!ig.profile_picture_url) {
        grid.innerHTML = '<div class="col-span-full text-slate-500 text-xs mono text-center py-4">No public media exposed (account may be private or restricted).</div>';
    }
}

// Fingerprint Aggregation Bar Renderer
function renderFingerprintBar(data) {
    const summarySection = byId('fingerprintSummarySection');
    const rawMatches = data.matches || [];
    const verifiedMatches = rawMatches.filter(m => (m.confidence?.score || 0) >= 15);
    const verifiedAvatars = [];
    const verifiedBanners = [];
    verifiedMatches.forEach(m => {
        if (m.avatar && safeUrl(m.avatar)) verifiedAvatars.push({ platform: m.platform, avatar: m.avatar });
        (m.avatars || []).forEach(av => { if (av && safeUrl(av)) verifiedAvatars.push({ platform: m.platform, avatar: av }); });
        if (m.banner && safeUrl(m.banner)) verifiedBanners.push({ platform: m.platform, banner: m.banner });
        (m.banners || []).forEach(bn => { if (bn && safeUrl(bn)) verifiedBanners.push({ platform: m.platform, banner: bn }); });
    });

    const avatars = uniqueBy((verifiedAvatars.length ? verifiedAvatars : (data.avatars || [])).filter((item) => safeUrl(item.avatar)), (item) => item.avatar);
    const banners = uniqueBy((verifiedBanners.length ? verifiedBanners : (data.banners || [])).filter((item) => safeUrl(item.banner)), (item) => item.banner);

    const emailSet = new Set(data.registered_emails || []);
    (data.identity_dossier?.associated_emails || []).forEach(e => emailSet.add(e));
    (data.git_forensics?.hidden_personal_emails || []).forEach(e => emailSet.add(e));
    const emails = Array.from(emailSet);

    const locSet = new Set(data.identity_dossier?.associated_locations || []);
    if (data.telecom_intelligence?.region) locSet.add(data.telecom_intelligence.region);
    const locations = Array.from(locSet);

    const userSet = new Set(data.identity_dossier?.associated_handles || [data.query]);
    const usernames = Array.from(userSet);

    const nameSet = new Set(data.identity_dossier?.associated_names || []);
    (data.git_forensics?.extracted_real_names || []).forEach(n => nameSet.add(n));
    const names = Array.from(nameSet);

    const hasAnySummary = avatars.length || banners.length || emails.length || locations.length;
    if (!hasAnySummary) {
        summarySection.classList.add('hidden');
        return;
    }
    summarySection.classList.remove('hidden');

    byId('fpAvatarCount').textContent = avatars.length;
    const fpAvatarRow = byId('fpAvatarRow');
    fpAvatarRow.replaceChildren(...avatars.map((a) => {
        const img = document.createElement('img');
        img.src = safeUrl(a.avatar);
        img.alt = a.platform;
        img.title = `${a.platform} Profile Picture`;
        img.className = 'w-9 h-9 rounded-full object-cover border border-slate-700 hover:border-emerald-400 hover:scale-110 transition cursor-pointer flex-shrink-0';
        img.onclick = () => window.open(safeUrl(a.avatar), '_blank');
        return img;
    }));

    byId('fpBannerCount').textContent = banners.length;
    const fpBannerRow = byId('fpBannerRow');
    if (banners.length) {
        fpBannerRow.replaceChildren(...banners.map((b) => {
            const wrap = document.createElement('div');
            wrap.className = 'relative flex-shrink-0 rounded-lg overflow-hidden border border-slate-800 hover:border-cyan-400 transition cursor-pointer w-32 h-12 bg-slate-900';
            wrap.innerHTML = `
                <img src="${safeUrl(b.banner)}" class="w-full h-full object-cover" alt="">
                <span class="absolute bottom-0 inset-x-0 bg-black/70 text-[9px] text-slate-300 px-1 truncate mono text-center">${b.platform}</span>
            `;
            wrap.onclick = () => window.open(safeUrl(b.banner), '_blank');
            return wrap;
        }));
    } else {
        fpBannerRow.innerHTML = '<span class="text-slate-500 text-[11px] py-1">No custom platform banners exposed</span>';
    }

    byId('fpEmailCount').textContent = emails.length;
    const fpEmailList = byId('fpEmailList');
    if (emails.length) {
        fpEmailList.replaceChildren(...emails.map((e) => {
            const div = document.createElement('div');
            div.className = 'text-emerald-400 font-semibold truncate hover:text-white transition flex items-center justify-between';
            div.innerHTML = `<span>${e}</span> <button type="button" onclick="navigator.clipboard.writeText('${e}')" class="text-[9px] text-slate-500 hover:text-slate-300 ml-1">copy</button>`;
            return div;
        }));
    } else {
        fpEmailList.innerHTML = '<span class="text-slate-500">None detected</span>';
    }

    byId('fpLocCount').textContent = locations.length;
    const fpLocList = byId('fpLocList');
    if (locations.length) {
        fpLocList.replaceChildren(...locations.map((l) => {
            const span = document.createElement('span');
            span.className = 'bg-obsidian px-2 py-0.5 rounded border border-surfaceBorder text-slate-300 text-[11px]';
            span.textContent = l;
            return span;
        }));
    } else {
        fpLocList.innerHTML = '<span class="text-slate-500">Unknown</span>';
    }

    byId('fpUserCount').textContent = usernames.length;
    const fpUserList = byId('fpUserList');
    if (usernames.length) {
        fpUserList.replaceChildren(...usernames.map((u) => {
            const span = document.createElement('span');
            span.className = 'bg-obsidian px-2 py-0.5 rounded border border-cyan-500/30 text-cyan-300 font-semibold text-[11px] cursor-pointer hover:bg-slate-800';
            span.textContent = `@${u}`;
            span.onclick = () => { byId('queryInput').value = u; launchSearch(u, 'username'); };
            return span;
        }));
    } else {
        fpUserList.innerHTML = '<span class="text-slate-500">None</span>';
    }

    byId('fpNameCount').textContent = names.length;
    const fpNameList = byId('fpNameList');
    if (names.length) {
        fpNameList.replaceChildren(...names.map((n) => {
            const span = document.createElement('span');
            span.className = 'bg-obsidian px-2 py-0.5 rounded border border-surfaceBorder text-slate-200 text-[11px]';
            span.textContent = n;
            return span;
        }));
    } else {
        fpNameList.innerHTML = '<span class="text-slate-500">None</span>';
    }
}

// Category Mapping Helper
function determineCategory(match) {
    if (match.category) return match.category.toLowerCase();
    const plat = (match.platform || '').toLowerCase();
    const url = (match.url || '').toLowerCase();

    if (plat.includes('github') || plat.includes('gitlab') || plat.includes('bitbucket') || plat.includes('npm') || plat.includes('pypi') || plat.includes('docker') || plat.includes('huggingface') || plat.includes('stack') || plat.includes('dev.to') || plat.includes('codepen') || plat.includes('replit') || plat.includes('kaggle')) {
        return 'developer';
    }
    if (plat.includes('instagram') || plat.includes('twitter') || plat.includes('x') || plat.includes('facebook') || plat.includes('tiktok') || plat.includes('reddit') || plat.includes('linkedin') || plat.includes('threads') || plat.includes('pinterest') || plat.includes('snapchat') || plat.includes('youtube') || plat.includes('twitch') || plat.includes('mastodon') || plat.includes('bluesky')) {
        return 'social';
    }
    if (plat.includes('email') || plat.includes('holehe') || plat.includes('google') || plat.includes('microsoft') || plat.includes('yahoo') || plat.includes('proton') || url.includes('mailto:')) {
        return 'email';
    }
    if (plat.includes('phone') || plat.includes('hlr') || plat.includes('carrier') || plat.includes('telecom') || plat.includes('whatsapp') || plat.includes('telegram') || plat.includes('viber')) {
        return 'phone';
    }
    if (plat.includes('domain') || plat.includes('dns') || plat.includes('crt.sh') || plat.includes('rdap') || plat.includes('whois')) {
        return 'domain';
    }
    return 'social';
}

function matchPassesFilters(match) {
    if (currentCategory !== 'all') {
        const cat = determineCategory(match);
        if (cat !== currentCategory) return false;
    }
    if (hasBioAvatarOnly) {
        const hasAv = Boolean(match.avatar && safeUrl(match.avatar));
        const hasBio = Boolean(match.ids_data?.bio || match.ids_data?.headline || match.ids_data?.about || match.ids_data?.details);
        if (!hasAv && !hasBio) return false;
    }
    if (liveSearchTerm) {
        const term = liveSearchTerm.toLowerCase();
        const text = `${match.platform || ''} ${match.url || ''} ${match.title || ''} ${match.handle || ''} ${JSON.stringify(match.ids_data || '')}`.toLowerCase();
        if (!text.includes(term)) return false;
    }
    return true;
}

// Separate Rate-Limited / 429 / 403 noise
function renderRateLimitedNoise(noiseMatches) {
    const sec = byId('rateLimitedNoiseSection');
    const countEl = byId('rateLimitedNoiseCount');
    const listEl = byId('rateLimitedNoiseList');
    if (!sec || !listEl) return;

    if (!noiseMatches.length) {
        sec.classList.add('hidden');
        return;
    }
    sec.classList.remove('hidden');
    if (countEl) countEl.textContent = noiseMatches.length;
    listEl.replaceChildren();

    noiseMatches.forEach(m => {
        const pill = document.createElement('span');
        pill.className = 'px-2 py-1 rounded border text-[11px] mono bg-amber-950/40 text-amber-300 border-amber-500/30';
        pill.textContent = `${m.platform || 'Engine'}: Rate-Limited (429/403)`;
        listEl.append(pill);
    });
}

// User Pin / Dismiss Actions
async function togglePinMatch(match) {
    if (!currentTaskId) return;
    match.is_pinned = !match.is_pinned;
    try {
        await fetch(`/api/investigations/${encodeURIComponent(currentTaskId)}/match_action`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: match.url, action: match.is_pinned ? 'pin' : 'unpin' })
        });
        if (latestDossierData) applyFiltersAndRender();
    } catch (e) {
        console.error('Failed to update pin action:', e);
    }
}

async function dismissMatch(match) {
    if (!currentTaskId) return;
    match.is_dismissed = true;
    try {
        await fetch(`/api/investigations/${encodeURIComponent(currentTaskId)}/match_action`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: match.url, action: 'dismiss' })
        });
        if (latestDossierData) applyFiltersAndRender();
    } catch (e) {
        console.error('Failed to dismiss match:', e);
    }
}

async function restoreMatch(match) {
    if (!currentTaskId) return;
    match.is_dismissed = false;
    try {
        await fetch(`/api/investigations/${encodeURIComponent(currentTaskId)}/match_action`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: match.url, action: 'undismiss' })
        });
        if (latestDossierData) applyFiltersAndRender();
    } catch (e) {
        console.error('Failed to restore match:', e);
    }
}

// Result Cards Filtering, Sorting & Separation (15%–100%)
function applyFiltersAndRender() {
    if (!latestDossierData) return;
    const data = latestDossierData;
    const rawMatches = data.matches || [];

    // Filter >= 15% confidence and sort descending
    const validMatches = rawMatches.filter((m) => (m.confidence?.score || 0) >= 15);
    validMatches.sort((a, b) => (b.confidence?.score || 0) - (a.confidence?.score || 0));

    // Separate rate-limited noise (403/429)
    const cleanMatches = [];
    const noiseMatches = [];
    validMatches.forEach((m) => {
        if (m.rate_limited || m.status_code === 429 || m.status_code === 403) {
            noiseMatches.push(m);
        } else {
            cleanMatches.push(m);
        }
    });

    renderRateLimitedNoise(noiseMatches);

    // Apply category, has-bio/avatar, and live search term
    const filtered = cleanMatches.filter(matchPassesFilters);

    // Separate Pinned, Normal, and Dismissed
    const pinned = [];
    const normal = [];
    const dismissed = [];

    filtered.forEach((m) => {
        if (m.is_dismissed) {
            dismissed.push(m);
        } else if (m.is_pinned) {
            pinned.push(m);
        } else {
            normal.push(m);
        }
    });

    // 1. Render Pinned Section
    const pinnedSection = byId('pinnedSection');
    const pinnedGrid = byId('pinnedGrid');
    const pinnedCount = byId('pinnedCount');
    if (pinnedSection && pinnedGrid) {
        pinnedGrid.replaceChildren();
        if (pinned.length > 0 && activeView === 'cards') {
            pinnedSection.classList.remove('hidden');
            if (pinnedCount) pinnedCount.textContent = pinned.length;
            pinned.forEach((m) => pinnedGrid.append(createResultCard(m)));
        } else {
            pinnedSection.classList.add('hidden');
        }
    }

    // 2. Render Main Results Grid
    const grid = byId('resultsGrid');
    grid.replaceChildren();

    const seenUrls = new Set();
    normal.forEach((match) => {
        const canonical = match.normalized_url || normalizeProfileUrl(match.url);
        if (canonical && seenUrls.has(canonical)) return;
        if (canonical) seenUrls.add(canonical);
        grid.append(createResultCard(match));
    });

    if (normal.length === 0 && pinned.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'col-span-full text-center py-12 text-slate-500 mono';
        empty.textContent = `No candidate profile matches (≥15%) returned for "${data.query}".`;
        grid.append(empty);
    }

    // 3. Render Dismissed Drawer
    const dismissedDrawer = byId('dismissedDrawer');
    const dismissedList = byId('dismissedList');
    const dismissedCount = byId('dismissedCount');
    if (dismissedDrawer && dismissedList) {
        dismissedList.replaceChildren();
        if (dismissed.length > 0) {
            dismissedDrawer.classList.remove('hidden');
            if (dismissedCount) dismissedCount.textContent = dismissed.length;
            dismissed.forEach((m) => {
                const row = document.createElement('div');
                row.className = 'flex items-center justify-between gap-2 bg-obsidian p-2 rounded-lg border border-surfaceBorder';
                const info = document.createElement('div');
                info.className = 'flex items-center gap-2 min-w-0';
                const icon = document.createElement('span');
                icon.className = 'text-rose-400 flex-shrink-0';
                icon.textContent = '✕';
                const plat = document.createElement('span');
                plat.className = 'font-bold text-slate-300 text-xs flex-shrink-0';
                plat.textContent = m.platform || 'Unknown';
                const urlSpan = document.createElement('span');
                urlSpan.className = 'text-slate-500 text-[11px] truncate';
                urlSpan.textContent = m.url || '';
                info.append(icon, plat, urlSpan);
                const restoreBtn = document.createElement('button');
                restoreBtn.type = 'button';
                restoreBtn.className = 'text-[10px] bg-surface hover:bg-slate-800 text-emerald-300 border border-emerald-500/30 px-2 py-0.5 rounded mono transition flex-shrink-0';
                restoreBtn.textContent = 'Undo / Restore';
                restoreBtn.onclick = () => restoreMatch(m);
                row.append(info, restoreBtn);
                dismissedList.append(row);
            });
        } else {
            dismissedDrawer.classList.add('hidden');
        }
    }

    const totalVisible = normal.length + pinned.length;
    byId('filterCount').textContent = (currentCategory !== 'all' || hasBioAvatarOnly || liveSearchTerm) ? `Showing ${totalVisible} matches` : '';
    byId('matchCount').innerText = `${validMatches.length} Candidate Matches (≥15%) / ${data.total_checked || 0} Checks Recorded`;

    if (activeView === 'images') renderImagesTab(data);
    if (activeView === 'graph') renderMap(data, liveSearchTerm);
}

// Result Card Builder with Pin, Dismiss and New Discovery Badges
function createResultCard(match) {
    const card = document.createElement('article');
    card.className = 'result-card glass-panel rounded-2xl overflow-hidden hover:border-emerald-500/50 transition flex flex-col justify-between border border-surfaceBorder shadow-lg';

    const cardContent = document.createElement('div');

    // 1. Embedded Banner (if exposed)
    const bannerUrl = safeUrl(match.banner);
    if (bannerUrl) {
        const bannerBox = document.createElement('div');
        bannerBox.className = 'w-full h-24 sm:h-28 overflow-hidden bg-slate-900 border-b border-surfaceBorder relative';
        bannerBox.innerHTML = `
            <img src="${bannerUrl}" class="w-full h-full object-cover" alt="" onerror="this.parentElement.remove()">
        `;
        cardContent.append(bannerBox);
    }

    const bodyPadding = document.createElement('div');
    bodyPadding.className = 'p-5 space-y-3';

    // 2. Platform Header with Pin / Dismiss & Re-Scan Diff
    const headerRow = document.createElement('div');
    headerRow.className = 'flex items-center justify-between gap-2';

    const platformBox = document.createElement('div');
    platformBox.className = 'flex items-center gap-1.5 flex-wrap';

    const platformLink = document.createElement('a');
    platformLink.href = safeUrl(match.url) || '#';
    platformLink.target = '_blank';
    platformLink.rel = 'noopener noreferrer';
    platformLink.className = 'text-xs font-extrabold uppercase tracking-wider text-cyan-400 hover:text-cyan-300 mono flex items-center gap-1';
    const platNameSpan = document.createElement('span');
    platNameSpan.textContent = match.platform || 'Account';
    const platArrowSpan = document.createElement('span');
    platArrowSpan.className = 'text-[10px]';
    platArrowSpan.textContent = '↗';
    platformLink.append(platNameSpan, platArrowSpan);
    platformBox.append(platformLink);

    if (match.source_engine) {
        const engBadge = document.createElement('span');
        engBadge.className = 'text-[9px] px-1.5 py-0.5 rounded mono font-semibold bg-cyan-950/80 text-cyan-300 border border-cyan-500/30';
        engBadge.textContent = match.source_engine;
        platformBox.append(engBadge);
    }

    if (match.discovered_via) {
        const viaBadge = document.createElement('span');
        viaBadge.className = 'text-[9px] px-1.5 py-0.5 rounded mono font-semibold bg-purple-950/80 text-purple-300 border border-purple-500/40';
        viaBadge.textContent = match.discovered_via;
        platformBox.append(viaBadge);
    }

    if (match.is_new_discovery) {
        const newBadge = document.createElement('span');
        newBadge.className = 'text-[9px] px-1.5 py-0.5 rounded mono font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 animate-pulse';
        newBadge.textContent = '✨ NEW';
        platformBox.append(newBadge);
    }

    // Right side: Confidence badge + Pin + Dismiss buttons
    const rightActions = document.createElement('div');
    rightActions.className = 'flex items-center gap-1.5 flex-shrink-0';

    const conf = match.confidence || {};
    const scoreVal = conf.score !== undefined ? conf.score : 50;
    const confBadge = document.createElement('span');
    let badgeClass = 'bg-surface text-slate-400 border-surfaceBorder';
    let levelLabel = conf.level || 'LEAD';

    if (scoreVal >= 85) {
        badgeClass = 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30';
    } else if (scoreVal >= 65) {
        badgeClass = 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20';
    } else if (scoreVal >= 40) {
        badgeClass = 'bg-amber-500/10 text-amber-300 border border-amber-500/30';
    } else {
        badgeClass = 'bg-slate-800 text-slate-400 border border-surfaceBorder';
    }

    confBadge.className = `text-[10px] px-2 py-0.5 rounded-full border mono font-bold ${badgeClass}`;
    confBadge.textContent = `${scoreVal}% · ${levelLabel}`;

    const pinBtn = document.createElement('button');
    pinBtn.type = 'button';
    pinBtn.title = match.is_pinned ? 'Unpin this profile' : 'Pin to top of results';
    pinBtn.className = `text-[10px] px-2 py-0.5 rounded border mono transition font-semibold ${match.is_pinned ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' : 'bg-surface hover:bg-slate-800 text-slate-400 hover:text-white border-surfaceBorder'}`;
    pinBtn.textContent = match.is_pinned ? '📌 Pinned' : '📌 Pin';
    pinBtn.onclick = () => togglePinMatch(match);

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.title = 'Dismiss as false positive';
    dismissBtn.className = 'text-[10px] bg-surface hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 border border-surfaceBorder hover:border-rose-500/30 px-2 py-0.5 rounded transition mono';
    dismissBtn.textContent = '✕';
    dismissBtn.onclick = () => dismissMatch(match);

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.title = 'Delete & Blacklist (Exclude from future sweeps)';
    delBtn.className = 'text-[10px] bg-surface hover:bg-rose-900/60 text-slate-400 hover:text-rose-200 border border-surfaceBorder hover:border-rose-500/40 px-1.5 py-0.5 rounded transition mono';
    delBtn.textContent = '🗑️';
    delBtn.onclick = (e) => {
        e.stopPropagation();
        deleteScanItem(match.url, 'url');
    };

    rightActions.append(confBadge, pinBtn, dismissBtn, delBtn);
    headerRow.append(platformBox, rightActions);
    bodyPadding.append(headerRow);

    // Evidence provenance: compact summary + keyboard-accessible expandable provenance drawer.
    const provenanceRow = document.createElement('div');
    provenanceRow.className = 'flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 text-[10px] text-slate-500 mono';
    const evidenceLabel = match.evidence_type || (match.found === false ? 'no_match' : 'direct_observation');
    const observedRaw = match.observed_at ? String(match.observed_at) : null;
    const observedLabel = observedRaw || 'Unknown';
    const evSpan = document.createElement('span');
    evSpan.textContent = 'Evidence: ';
    const evStrong = document.createElement('strong');
    evStrong.className = 'text-slate-600';
    evStrong.textContent = String(evidenceLabel).replaceAll('_', ' ');
    evSpan.append(evStrong);
    const obsSpan = document.createElement('span');
    obsSpan.className = 'break-all';
    obsSpan.textContent = `Observed: ${observedLabel}`;
    provenanceRow.append(evSpan, obsSpan);
    bodyPadding.append(provenanceRow);

    const provenanceDetails = document.createElement('details');
    provenanceDetails.className = 'provenance-details mono';

    const provenanceSummary = document.createElement('summary');
    provenanceSummary.className = 'provenance-summary';
    const summaryTitle = document.createElement('span');
    const summaryEvId = match.evidence_id ? String(match.evidence_id) : 'Unknown';
    summaryTitle.textContent = `Provenance details · ID: ${summaryEvId}`;
    const summaryChevron = document.createElement('span');
    summaryChevron.className = 'provenance-chevron';
    summaryChevron.setAttribute('aria-hidden', 'true');
    summaryChevron.textContent = '▼';
    provenanceSummary.append(summaryTitle, summaryChevron);

    const provenanceGrid = document.createElement('div');
    provenanceGrid.className = 'provenance-grid';

    const appendProvenanceField = (label, valueNodeOrText) => {
        const row = document.createElement('div');
        row.className = 'provenance-row';
        const labelEl = document.createElement('span');
        labelEl.className = 'provenance-label';
        labelEl.textContent = label;
        const valEl = document.createElement('span');
        valEl.className = 'provenance-value';
        if (valueNodeOrText instanceof Node) {
            valEl.append(valueNodeOrText);
        } else {
            valEl.textContent = valueNodeOrText;
        }
        row.append(labelEl, valEl);
        provenanceGrid.append(row);
    };

    const collectorName = match.module || match.source_engine || 'Unknown';
    const sourceEngine = match.source_engine || 'Unknown';
    const collectorVersion = match.collector_version || 'Unknown';
    const httpStatusText = (match.http_status !== null && match.http_status !== undefined && String(match.http_status).trim() !== '')
        ? String(match.http_status)
        : 'Unknown';
    const evidenceTypeText = match.evidence_type ? String(match.evidence_type) : 'Unknown';
    const evidenceHashText = match.evidence_hash ? String(match.evidence_hash) : 'Unknown';

    const originalUrlRaw = (match.url !== null && match.url !== undefined && String(match.url).trim() !== '')
        ? String(match.url)
        : null;
    const safeSourceHref = originalUrlRaw ? safeUrl(originalUrlRaw) : '';
    let urlNodeOrText = 'Unknown';
    if (originalUrlRaw && safeSourceHref) {
        const urlAnchor = document.createElement('a');
        urlAnchor.href = safeSourceHref;
        urlAnchor.target = '_blank';
        urlAnchor.rel = 'noopener noreferrer';
        urlAnchor.className = 'underline hover:opacity-80';
        urlAnchor.textContent = originalUrlRaw;
        urlNodeOrText = urlAnchor;
    } else if (originalUrlRaw) {
        urlNodeOrText = originalUrlRaw;
    }

    appendProvenanceField('Evidence ID', summaryEvId);
    appendProvenanceField('Collector', String(collectorName));
    appendProvenanceField('Source engine', String(sourceEngine));
    appendProvenanceField('Version', String(collectorVersion));
    appendProvenanceField('Observed at', observedLabel);
    appendProvenanceField('HTTP status', httpStatusText);
    appendProvenanceField('Evidence type', evidenceTypeText);
    appendProvenanceField('Source URL', urlNodeOrText);
    appendProvenanceField('Evidence hash', evidenceHashText);

    const provenanceNote = document.createElement('div');
    provenanceNote.className = 'provenance-note';
    provenanceNote.textContent = 'Evidence ID identifies a record; evidence hash describes recorded evidence. Neither establishes identity.';
    provenanceGrid.append(provenanceNote);

    provenanceDetails.append(provenanceSummary, provenanceGrid);
    bodyPadding.append(provenanceDetails);

    // 3. User Identity (Avatar + Display Name + Handle)
    const userRow = document.createElement('div');
    userRow.className = 'flex items-center gap-3 pt-1';

    if (safeUrl(match.avatar)) {
        const av = document.createElement('img');
        av.src = safeUrl(match.avatar);
        av.alt = '';
        av.className = 'w-11 h-11 rounded-full object-cover border border-slate-700 flex-shrink-0';
        av.onerror = () => av.remove();
        userRow.append(av);
    }

    const nameCol = document.createElement('div');
    nameCol.className = 'overflow-hidden';

    const displayName = document.createElement('h3');
    displayName.className = 'font-bold text-white text-base truncate';
    displayName.textContent = match.title || match.ids_data?.fullname || match.ids_data?.name || match.ids_data?.display_name || match.platform || 'Unknown';

    const handleLink = document.createElement('a');
    handleLink.href = safeUrl(match.url) || '#';
    handleLink.target = '_blank';
    handleLink.rel = 'noopener noreferrer';
    handleLink.className = 'text-xs text-slate-400 hover:text-emerald-300 mono truncate block';
    handleLink.textContent = match.handle || `@${String(match.platform || 'account').toLowerCase()}`;

    nameCol.append(displayName, handleLink);
    userRow.append(nameCol);
    bodyPadding.append(userRow);

    // 4. Bio / Description Text
    const bioText = match.ids_data?.bio || match.ids_data?.headline || match.ids_data?.about || match.ids_data?.details;
    if (bioText && String(bioText).trim()) {
        const bioP = document.createElement('p');
        bioP.className = 'text-xs text-slate-300 leading-relaxed line-clamp-3 bg-obsidian/40 p-2.5 rounded-lg border border-surfaceBorder/60';
        bioP.textContent = String(bioText).replace(/&amp;#39;/g, "'").replace(/&amp;/g, '&');
        bodyPadding.append(bioP);
    }

    // 5. Key Metrics Chips
    const statsChips = document.createElement('div');
    statsChips.className = 'flex flex-wrap gap-2 text-[11px] mono text-slate-400 pt-1';

    const appendChip = (text, cls = '') => {
        const sp = document.createElement('span');
        if (cls) sp.className = cls;
        sp.textContent = String(text);
        statsChips.append(sp);
    };

    const ids = match.ids_data || {};
    if (ids.followers) appendChip(ids.followers, 'text-slate-200 font-semibold');
    if (ids.following) appendChip(ids.following);
    if (ids.posts) appendChip(ids.posts);
    if (ids.joined) appendChip(`Joined: ${ids.joined}`, 'text-slate-500');
    if (ids.last_active) appendChip(`Last active: ${ids.last_active}`, 'text-slate-500');
    if (ids.location) appendChip(`📍 ${ids.location}`, 'text-slate-300');
    if (ids.timezone) appendChip(`🌐 ${ids.timezone}`, 'text-slate-400');
    if (ids.currency) appendChip(`💰 ${ids.currency}`, 'text-emerald-400');
    if (ids.verification) appendChip(`✓ ${ids.verification}`, 'text-cyan-400 font-semibold');
    if (ids.role) appendChip(`💼 ${ids.role}`, 'text-slate-400');
    if (ids.recovery_email || ids.emailrecovery) appendChip(`🔑 Recov Email: ${ids.recovery_email || ids.emailrecovery}`, 'text-emerald-300 font-semibold select-all');
    if (ids.recovery_phone || ids.phoneNumber) appendChip(`📱 Recov Phone: ${ids.recovery_phone || ids.phoneNumber}`, 'text-emerald-300 font-semibold select-all');
    if (match.depth !== undefined && match.depth > 0) appendChip(`Hop: Depth ${match.depth}`, 'text-slate-400');

    if (statsChips.childElementCount) {
        bodyPadding.append(statsChips);
    }

    // 6. Expandable "+N More Fields" dropdown
    const rawFields = Object.entries(ids).filter(([k, v]) =>
        !['followers', 'following', 'posts', 'joined', 'last_active', 'location', 'bio', 'headline', 'about', 'timezone', 'currency', 'verification', 'role'].includes(k) &&
        v !== null && v !== undefined && String(v).trim()
    );

    if (rawFields.length > 0) {
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.className = 'text-[11px] text-slate-400 hover:text-white flex items-center gap-1.5 mono pt-1 focus:outline-none';
        moreBtn.innerHTML = `<span>🔒 +${rawFields.length} more fields</span> <span class="text-[9px]">▼</span>`;

        const moreDrawer = document.createElement('div');
        moreDrawer.className = 'hidden space-y-1 bg-obsidian/80 p-2.5 rounded-lg border border-surfaceBorder text-[11px] mono text-slate-300 mt-2';
        rawFields.forEach(([k, v]) => {
            const row = document.createElement('div');
            row.className = 'flex justify-between gap-2';
            const kSpan = document.createElement('span');
            kSpan.className = 'text-slate-500';
            kSpan.textContent = `${k}:`;
            const vSpan = document.createElement('span');
            vSpan.className = 'text-slate-200 font-medium truncate select-all';
            vSpan.textContent = String(v).slice(0, 80);
            row.append(kSpan, vSpan);
            moreDrawer.append(row);
        });

        moreBtn.onclick = () => {
            const isHidden = moreDrawer.classList.toggle('hidden');
            moreBtn.querySelector('span:last-child').textContent = isHidden ? '▼' : '▲';
        };

        bodyPadding.append(moreBtn, moreDrawer);
    }

    // Full Dossier Card (Part 1 Feature 3)
    if (match.rich_profile) {
        const rp = match.rich_profile;
        const dossierBox = document.createElement('div');
        dossierBox.className = 'mt-2 pt-2 border-t border-surfaceBorder';

        const dossierToggle = document.createElement('button');
        dossierToggle.type = 'button';
        dossierToggle.className = 'text-[11px] font-bold text-emerald-400 hover:text-emerald-300 flex items-center justify-between w-full mono bg-emerald-950/20 px-2.5 py-1.5 rounded-lg border border-emerald-500/30';
        dossierToggle.innerHTML = `<span>📋 Full Dossier Card (${escapeHtml(rp.schema_detected || 'Structured')})</span> <span class="text-[9px]">▼</span>`;

        const dossierContent = document.createElement('div');
        dossierContent.className = 'hidden space-y-2 bg-obsidian p-3 rounded-lg border border-emerald-500/20 text-xs mt-1.5';

        let inner = '';
        if (rp.headline) inner += `<div class="font-semibold text-white">${escapeHtml(rp.headline)}</div>`;
        if (rp.location) inner += `<div class="text-slate-300">📍 ${escapeHtml(rp.location)}</div>`;

        if (rp.workplaces && rp.workplaces.length > 0) {
            inner += `<div class="font-bold text-slate-200 pt-1">💼 Work Experience:</div><ul class="list-disc pl-4 space-y-0.5 text-[11px] text-slate-300">`;
            rp.workplaces.forEach(w => {
                inner += `<li><b>${escapeHtml(w.company || '')}</b> ${w.role ? '- ' + escapeHtml(w.role) : ''} <span class="text-slate-500">${escapeHtml(w.dates || '')}</span></li>`;
            });
            inner += `</ul>`;
        }

        if (rp.education && rp.education.length > 0) {
            inner += `<div class="font-bold text-slate-200 pt-1">🎓 Education:</div><ul class="list-disc pl-4 space-y-0.5 text-[11px] text-slate-300">`;
            rp.education.forEach(ed => {
                inner += `<li><b>${escapeHtml(ed.school || '')}</b> ${ed.degree ? ': ' + escapeHtml(ed.degree) : ''} ${escapeHtml(ed.year || '')}</li>`;
            });
            inner += `</ul>`;
        }

        if (rp.contact?.emails && rp.contact.emails.length > 0) {
            inner += `<div class="text-emerald-400 pt-1">📧 ${rp.contact.emails.map(e => escapeHtml(e)).join(', ')}</div>`;
        }

        if (rp.avatar?.dhash) {
            inner += `<div class="text-[10px] text-slate-500 mono pt-1">64-bit dHash: <span class="text-amber-300">${rp.avatar.dhash}</span></div>`;
        }

        dossierContent.innerHTML = inner || '<div class="text-slate-500">Structured fields normalized</div>';

        dossierToggle.onclick = () => {
            const isHidden = dossierContent.classList.toggle('hidden');
            dossierToggle.querySelector('span:last-child').textContent = isHidden ? '▼' : '▲';
        };

        dossierBox.append(dossierToggle, dossierContent);
        bodyPadding.append(dossierBox);
    }

    // 7. Pivots
    const pivots = document.createElement('div');
    pivots.className = 'flex flex-wrap gap-1.5 pt-1';
    (match.pivots || []).forEach((pivot) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.dataset.pivotValue = pivot.value;
        button.dataset.pivotType = pivot.type;
        button.className = 'text-[10px] bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 px-2 py-0.5 rounded mono transition';
        button.textContent = `Follow vector: ${pivot.label}`;
        pivots.append(button);
    });
    if (pivots.childElementCount) bodyPadding.append(pivots);

    cardContent.append(bodyPadding);

    // 8. Card Footer Actions
    const footer = document.createElement('div');
    footer.className = 'px-5 py-3 border-t border-surfaceBorder bg-obsidian/40 flex justify-between items-center';

    const archiveBtn = document.createElement('button');
    archiveBtn.type = 'button';
    archiveBtn.title = 'Capture timestamped snapshot on Wayback Machine';
    archiveBtn.className = 'text-[10px] bg-surface hover:bg-slate-800 text-slate-400 hover:text-white px-2 py-1 rounded border border-surfaceBorder transition mono';
    archiveBtn.textContent = 'Archive Snapshot';
    archiveBtn.onclick = async () => {
        archiveBtn.innerText = 'Archiving...';
        try {
            const res = await fetch('/api/archive', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: match.url, investigation_id: currentTaskId || '' })
            });
            const payload = await res.json();
            if (payload.archived_url) {
                window.open(payload.archived_url, '_blank');
                archiveBtn.innerText = 'Archived ✓';
            } else {
                archiveBtn.innerText = 'Queued';
            }
        } catch {
            archiveBtn.innerText = 'Failed';
        }
    };

    const visit = document.createElement('a');
    visit.href = safeUrl(match.url) || '#';
    visit.target = '_blank';
    visit.rel = 'noopener noreferrer';
    visit.className = 'text-xs font-semibold bg-surface hover:bg-slate-800 text-slate-200 border border-surfaceBorder px-3 py-1 rounded-lg transition mono';
    visit.textContent = 'Open Profile';

    footer.append(archiveBtn, visit);
    card.append(cardContent, footer);
    return card;
}

function computeUtcSleepClockFromData(data) {
    const aiTz = data.ai_brief?.context_summary?.utc_activity_and_timezone;
    if (aiTz && Array.isArray(aiTz.hours_utc) && aiTz.timestamp_count > 0) {
        return aiTz;
    }
    const buckets = new Array(24).fill(0);
    let count = 0;
    const tsKeys = new Set(['created_at', 'updated_at', 'created_utc', 'createdat', 'timestamp', 'last_online', 'upload_date', 'publish_date', 'date']);
    const walk = (obj, depth = 0) => {
        if (!obj || depth > 3 || count > 200) return;
        if (Array.isArray(obj)) {
            obj.slice(0, 20).forEach((x) => walk(x, depth + 1));
            return;
        }
        if (typeof obj === 'object') {
            Object.entries(obj).forEach(([k, v]) => {
                if (tsKeys.has(k.toLowerCase()) && v) {
                    const ms = typeof v === 'number' ? (v > 1e12 ? v : v * 1000) : Date.parse(String(v));
                    if (!Number.isNaN(ms) && ms > 946684800000 && ms < 2524608000000) {
                        buckets[new Date(ms).getUTCHours()] += 1;
                        count += 1;
                    }
                } else if (typeof v === 'object') {
                    walk(v, depth + 1);
                }
            });
        }
    };
    walk(data.matches || []);
    if (!count) return null;
    let bestStart = 0;
    let minSum = Infinity;
    for (let s = 0; s < 24; s++) {
        let sum = 0;
        for (let off = 0; off < 6; off++) sum += buckets[(s + off) % 24];
        if (sum < minSum) {
            minSum = sum;
            bestStart = s;
        }
    }
    const sleepCenter = (bestStart + 3) % 24;
    let utcOff = Math.round(3.5 - sleepCenter);
    if (utcOff > 14) utcOff -= 24;
    if (utcOff < -12) utcOff += 24;
    return {
        timestamp_count: count,
        hours_utc: buckets,
        sleep_window_utc: `${String(bestStart).padStart(2, '0')}:00-${String((bestStart + 6) % 24).padStart(2, '0')}:00 UTC`,
        estimated_utc_offset: `UTC${utcOff >= 0 ? '+' : ''}${utcOff}`
    };
}

function renderUtcSleepClockChart(data) {
    const box = byId('utcSleepClockBox');
    const canvas = byId('utcSleepClockChart');
    const metaEl = byId('utcSleepClockMeta');
    if (!box || !canvas) return;
    const stats = computeUtcSleepClockFromData(data);
    if (!stats || !stats.timestamp_count) {
        box.classList.add('hidden');
        return;
    }
    box.classList.remove('hidden');
    if (byId('aboutBriefingSection')) byId('aboutBriefingSection').classList.remove('hidden');
    if (metaEl) {
        metaEl.textContent = `${stats.timestamp_count} timestamps · Sleep Window: ${stats.sleep_window_utc || 'N/A'} · Est: ${stats.estimated_utc_offset || 'UTC'}`;
    }
    if (typeof window.Chart !== 'function') return;
    if (utcSleepChartInstance) {
        utcSleepChartInstance.destroy();
        utcSleepChartInstance = null;
    }
    const isDark = getCurrentTheme() === 'dark';
    const tickColor = isDark ? '#cbd5e1' : '#334155';
    const gridColor = isDark ? 'rgba(51,65,85,0.6)' : 'rgba(148,163,184,0.35)';
    const zeroBarColor = isDark ? 'rgba(51,65,85,0.55)' : 'rgba(148,163,184,0.35)';
    const activeBarColor = isDark ? 'rgba(6,182,212,0.85)' : 'rgba(26,115,232,0.82)';

    const labels = Array.from({ length: 24 }, (_, h) => `${String(h).padStart(2, '0')}h`);
    utcSleepChartInstance = new window.Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'UTC Events',
                data: stats.hours_utc,
                backgroundColor: stats.hours_utc.map((v) => (v === 0 ? zeroBarColor : activeBarColor)),
                borderRadius: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { color: tickColor, font: { size: 9, family: 'monospace' } }, grid: { display: false } },
                y: { ticks: { color: tickColor, precision: 0, font: { size: 9, family: 'monospace' } }, grid: { color: gridColor } }
            }
        }
    });
}

// 7. Interactive Force-Directed Entity Graph (Cytoscape.js with SVG fallback)
function renderMap(data, filterTerm = '') {
    const cyEl = byId('cytoscapeGraph');
    const svg = byId('relationshipMap');
    const inspector = byId('cytoscapeInspector');
    const selLabel = byId('cySelectedNodeLabel');
    const pivotBtn = byId('cyPivotScanBtn');

    if (cyEl && typeof window.cytoscape === 'function') {
        cyEl.classList.remove('hidden');
        if (svg) svg.classList.add('hidden');
        if (cyEntityInstance) {
            cyEntityInstance.destroy();
            cyEntityInstance = null;
        }

        const elements = [];
        const seenIds = new Set();
        const addNode = (id, label, kind, pivotVal = '', pivotType = 'auto', color = '#38bdf8') => {
            if (!id || seenIds.has(id)) return id;
            seenIds.add(id);
            elements.push({ data: { id, label: String(label).slice(0, 28), kind, pivotVal, pivotType, color } });
            return id;
        };
        const addEdge = (source, target, label = '') => {
            if (!source || !target || source === target) return;
            elements.push({ data: { id: `e_${source}_${target}`, source, target, label } });
        };

        const rootId = addNode('root', data.query || 'Target', 'Target', data.query || '', data.scan_type || 'auto', '#10b981');

        (data.pinned_cards || []).concat((data.matches || []).filter((m) => m.is_pinned)).slice(0, 8).forEach((p, idx) => {
            const pVal = p.identifier || p.url || p.platform || `pin_${idx}`;
            const nid = addNode(`pin_${idx}_${p.platform}`, `📌 ${p.platform || 'Pinned'}`, 'Pinned Anchor', pVal, 'auto', '#f59e0b');
            addEdge(rootId, nid, 'pinned');
        });

        const emails = (data.discovered_emails_and_links?.emails || []).concat(data.registered_emails || []);
        Array.from(new Set(emails)).slice(0, 10).forEach((em) => {
            const nid = addNode(`em_${em}`, `📧 ${em}`, 'Email', em, 'email', '#34d399');
            addEdge(rootId, nid, 'email');
        });

        const domains = (data.discovered_emails_and_links?.links || []).slice(0, 10);
        domains.forEach((dom) => {
            const nid = addNode(`dom_${dom}`, `🌐 ${dom}`, 'Domain', dom, 'domain', '#06b6d4');
            addEdge(rootId, nid, 'domain');
        });

        (data.top_keywords || []).slice(0, 8).forEach((k) => {
            const kw = typeof k === 'string' ? k : k.keyword;
            if (!kw) return;
            const nid = addNode(`kw_${kw}`, `🔑 ${kw}`, k.type === 'company' ? 'Company' : 'Keyword', kw, k.type === 'company' ? 'company' : 'keyword', '#c084fc');
            addEdge(rootId, nid, 'keyword');
        });

        const filtered = (data.matches || []).filter((m) => !filterTerm || `${m.platform} ${m.url} ${m.category}`.toLowerCase().includes(filterTerm));
        filtered.slice(0, 28).forEach((m, i) => {
            const mId = `m_${i}_${m.platform || 'site'}`;
            const plat = String(m.platform || 'Profile');
            const isGh = plat.toLowerCase().includes('github');
            const col = m.is_pinned ? '#f59e0b' : (isGh ? '#a78bfa' : '#38bdf8');
            const pVal = m.handle || m.identifier || m.url || plat;
            addNode(mId, plat, m.category || 'Profile', pVal, m.url && !m.handle ? 'url' : 'auto', col);
            addEdge(rootId, mId, '');
        });

        const isDarkTheme = getCurrentTheme() === 'dark';
        cyEntityInstance = window.cytoscape({
            container: cyEl,
            elements,
            style: [
                {
                    selector: 'node',
                    style: {
                        'background-color': 'data(color)',
                        'label': 'data(label)',
                        'color': isDarkTheme ? '#e2e8f0' : '#0f172a',
                        'font-size': '10px',
                        'font-family': 'JetBrains Mono, monospace',
                        'text-valign': 'bottom',
                        'text-margin-y': 5,
                        'width': 28,
                        'height': 28,
                        'border-width': 2,
                        'border-color': isDarkTheme ? '#0f172a' : '#ffffff'
                    }
                },
                {
                    selector: 'edge',
                    style: {
                        'width': 1.5,
                        'line-color': isDarkTheme ? '#475569' : '#94a3b8',
                        'target-arrow-color': isDarkTheme ? '#64748b' : '#64748b',
                        'target-arrow-shape': 'triangle',
                        'curve-style': 'bezier'
                    }
                }
            ],
            layout: { name: 'cose', animate: false, nodeRepulsion: 5500, idealEdgeLength: 90 }
        });

        cyEntityInstance.on('tap', 'node', (evt) => {
            const nd = evt.target.data();
            if (!inspector || !selLabel || !pivotBtn) return;
            inspector.classList.remove('hidden');
            selLabel.textContent = `[${nd.kind}] ${nd.label}`;
            pivotBtn.onclick = () => {
                if (!nd.pivotVal) return;
                if (typeof triggerParentPivot === 'function' && currentTaskId) {
                    triggerParentPivot(nd.pivotVal, nd.pivotType || 'auto', `Entity Graph Pivot (${nd.kind})`);
                } else {
                    launchSearch(nd.pivotVal, nd.pivotType || 'auto');
                }
            };
        });
        return;
    }

    if (cyEl) cyEl.classList.add('hidden');
    if (!svg) return;
    svg.classList.remove('hidden');
    const width = Math.max(svg.clientWidth || 900, 640);
    const height = 550;
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.replaceChildren();

    const cx = width / 2;
    const cy = height / 2;

    const node = (tag, attrs, parent = svg) => {
        const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
        Object.entries(attrs).forEach(([key, value]) => el.setAttribute(key, value));
        parent.append(el);
        return el;
    };

    // Central Root Target Node
    node('circle', { cx, cy, r: 44, fill: '#064e3b', stroke: '#10b981', 'stroke-width': 2.5 });
    const centerLabel = node('text', { x: cx, y: cy + 4, fill: '#ecfdf5', 'text-anchor': 'middle', 'font-size': 11, 'font-weight': 'bold', 'font-family': 'monospace' });
    centerLabel.textContent = String(data.query || 'Target').slice(0, 16);

    // 1. Draw Pivoted Keywords / Secondary Handles (Purple inner orbit)
    const kws = (data.top_keywords || []).slice(0, 6);
    const kwNodes = [];
    const kwRadius = 110;
    kws.forEach((k, idx) => {
        const val = typeof k === 'string' ? k : k.keyword;
        const angle = (idx / Math.max(kws.length, 1)) * Math.PI * 2 - Math.PI / 2;
        const kx = cx + Math.cos(angle) * kwRadius;
        const ky = cy + Math.sin(angle) * kwRadius;

        node('line', { x1: cx, y1: cy, x2: kx, y2: ky, stroke: '#7e22ce', 'stroke-width': 1.5, 'stroke-dasharray': '3,3' });
        node('circle', { cx: kx, cy: ky, r: 18, fill: '#3b0764', stroke: '#c084fc', 'stroke-width': 1.5 });
        const kl = node('text', { x: kx, y: ky + 3, fill: '#f3e8ff', 'text-anchor': 'middle', 'font-size': 7, 'font-family': 'monospace' });
        kl.textContent = `#${val.slice(0, 8)}`;
        kwNodes.push({ x: kx, y: ky, val });
    });

    // 2. Draw Discovered Emails & Domains (Cyan & Emerald small satellites)
    const emails = (data.discovered_emails_and_links?.emails || []).slice(0, 4);
    emails.forEach((em, idx) => {
        const angle = (idx / Math.max(emails.length, 1)) * Math.PI + Math.PI / 4;
        const ex = cx + Math.cos(angle) * 165;
        const ey = cy + Math.sin(angle) * 165;
        node('line', { x1: cx, y1: cy, x2: ex, y2: ey, stroke: '#065f46', 'stroke-width': 1 });
        node('circle', { cx: ex, cy: ey, r: 12, fill: '#064e3b', stroke: '#34d399', 'stroke-width': 1 });
        const el = node('text', { x: ex, y: ey + 3, fill: '#d1fae5', 'text-anchor': 'middle', 'font-size': 6, 'font-family': 'monospace' });
        el.textContent = '📧';
    });

    // 3. Draw Profile Matches (Outer Orbit)
    const filtered = (data.matches || []).filter((m) => !filterTerm || `${m.platform} ${m.url} ${m.category}`.toLowerCase().includes(filterTerm));
    const matches = filtered.slice(0, 40);
    const matchPosMap = new Map();
    const matchRadius = Math.min(width * 0.42, 230);

    matches.forEach((match, index) => {
        const angle = (index / Math.max(matches.length, 1)) * Math.PI * 2 - Math.PI / 2;
        const x = cx + Math.cos(angle) * matchRadius;
        const y = cy + Math.sin(angle) * matchRadius;
        matchPosMap.set(match.url, { x, y });

        // Connect to root or keyword pivot if discovered_via matches
        let connectX = cx;
        let connectY = cy;
        let strokeCol = '#1e293b';

        if (match.discovered_via) {
            for (const kn of kwNodes) {
                if (match.discovered_via.toLowerCase().includes(kn.val.toLowerCase())) {
                    connectX = kn.x;
                    connectY = kn.y;
                    strokeCol = '#a855f7';
                    break;
                }
            }
        }

        node('line', { x1: connectX, y1: connectY, x2: x, y2: y, stroke: strokeCol, 'stroke-width': 1 });

        const group = node('g', { tabindex: 0, role: 'link', 'aria-label': `${match.platform || 'Profile'}: ${match.url || ''}`, style: 'cursor:pointer' });
        const confScore = match.confidence?.score || 50;
        const borderColor = confScore >= 80 ? '#10b981' : (confScore >= 60 ? '#38bdf8' : '#64748b');

        node('circle', { cx: x, cy: y, r: 20, fill: '#0f172a', stroke: borderColor, 'stroke-width': 1.5 }, group);
        const label = node('text', { x, y: y + 3, fill: '#e2e8f0', 'text-anchor': 'middle', 'font-size': 7.5, 'font-family': 'sans-serif' }, group);
        label.textContent = String(match.platform || 'Site').slice(0, 9);

        const link = safeUrl(match.url);
        if (link) {
            group.addEventListener('click', () => window.open(link, '_blank', 'noopener,noreferrer'));
        }
    });

    // 4. Draw Visually Verified Same Person (dHash Cluster) Links (Amber dashed lines)
    (data.dhash_clusters || []).forEach(cluster => {
        const profiles = cluster.profiles || [];
        for (let i = 0; i < profiles.length - 1; i++) {
            const p1 = matchPosMap.get(profiles[i].url);
            const p2 = matchPosMap.get(profiles[i + 1].url);
            if (p1 && p2) {
                node('line', {
                    x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y,
                    stroke: '#f59e0b', 'stroke-width': 2, 'stroke-dasharray': '4,4'
                });
            }
        }
    });

    // Legend
    const legendY = height - 20;
    const legendItems = [
        { label: 'Root Target', color: '#10b981' },
        { label: 'Keywords & Pivots', color: '#a855f7' },
        { label: 'Candidate Profiles', color: '#38bdf8' },
        { label: 'dHash Visual Cluster', color: '#f59e0b' }
    ];
    let legX = 14;
    legendItems.forEach(item => {
        node('circle', { cx: legX + 4, cy: legendY, r: 4, fill: item.color });
        const t = node('text', { x: legX + 12, y: legendY + 3, fill: '#94a3b8', 'font-size': 9, 'font-family': 'monospace' });
        t.textContent = item.label;
        legX += 130;
    });
}

// 8. Public Web Images Tab Gallery View
function renderImagesTab(data) {
    const grid = byId('imagesTabGrid');
    const countEl = byId('imagesTabCount');
    if (!grid) return;

    const allImages = [];
    (data.web_images || []).forEach(img => {
        const thumb = safeUrl(img.thumbnail_url) || safeUrl(img.image_url) || (img.local_path ? `/static/cache/${img.local_path}` : '');
        if (thumb) {
            allImages.push({
                url: thumb,
                source: img.source_url,
                title: img.title || 'Web Image',
                badge: img.dhash_match ? 'DHASH MATCH' : 'WEB IMAGE'
            });
        }
    });

    (data.avatars || []).forEach(av => {
        const thumb = safeUrl(av.avatar);
        if (thumb) {
            allImages.push({
                url: thumb,
                source: av.url,
                title: `${av.platform} Profile Picture`,
                badge: av.platform.toUpperCase()
            });
        }
    });

    const ig = data.instagram_media || {};
    if (ig.profile_picture_url) {
        const thumb = ig.local_profile_pic ? `/static/cache/${ig.local_profile_pic}` : safeUrl(ig.profile_picture_url);
        allImages.push({
            url: thumb,
            source: `https://www.instagram.com/${ig.handle}/`,
            title: `@${ig.handle} Instagram Avatar`,
            badge: 'INSTAGRAM'
        });
    }
    (ig.posts || []).forEach(p => {
        const thumb = p.local_thumbnail ? `/static/cache/${p.local_thumbnail}` : safeUrl(p.thumbnail_url);
        if (thumb) {
            allImages.push({
                url: thumb,
                source: p.url,
                title: p.caption || 'Instagram Post',
                badge: 'IG POST'
            });
        }
    });

    if (countEl) countEl.textContent = allImages.length;
    grid.replaceChildren();

    if (!allImages.length) {
        grid.innerHTML = '<div class="col-span-full text-slate-500 text-xs mono text-center py-8">No visual images or avatar photos discovered yet.</div>';
        return;
    }

    allImages.forEach(img => {
        const card = document.createElement('div');
        card.className = 'bg-obsidian/80 border border-surfaceBorder hover:border-cyan-500/50 rounded-xl p-2.5 flex flex-col justify-between transition group';
        card.innerHTML = `
            <div class="relative overflow-hidden rounded-lg bg-slate-900 h-28 flex items-center justify-center">
                <img src="${img.url}" alt="${img.title}" class="w-full h-full object-cover group-hover:scale-105 transition" onerror="this.parentElement.innerHTML='<div class=\\'text-slate-600 text-xs mono text-center p-2\\'>Image unavailable</div>';" />
                <span class="absolute top-1 right-1 bg-black/70 text-[9px] text-cyan-300 px-1.5 py-0.5 rounded mono shadow">${img.badge}</span>
            </div>
            <div class="mt-2 space-y-1">
                <p class="text-[10px] text-slate-300 mono truncate" title="${img.title}">${img.title}</p>
                ${img.source ? `<a href="${safeUrl(img.source)}" target="_blank" rel="noopener noreferrer" class="block text-[9px] text-cyan-400 hover:underline truncate mt-1">Source Link ↗</a>` : ''}
            </div>
        `;
        grid.append(card);
    });
}

// 9. Investigation Vault Database Operations
async function refreshVaultList() {
    try {
        const res = await fetch('/api/investigations');
        const data = await res.json();
        savedVaultCases = data.investigations || [];
        const countBadge = byId('vaultBadgeCount');
        if (countBadge) countBadge.textContent = savedVaultCases.length;
        renderVaultTable(savedVaultCases);
    } catch (e) {
        console.error('Could not load vault cases:', e);
    }
}

function renderVaultTable(cases) {
    const tbody = byId('vaultTableBody');
    const emptyMsg = byId('vaultEmptyMsg');
    if (!tbody) return;
    tbody.replaceChildren();

    if (!cases.length) {
        if (emptyMsg) emptyMsg.classList.remove('hidden');
        return;
    }
    if (emptyMsg) emptyMsg.classList.add('hidden');

    cases.forEach((c) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface/50 transition';

        const titleTd = document.createElement('td');
        titleTd.className = 'px-4 py-3 font-semibold text-slate-100 flex items-center gap-2';
        titleTd.innerHTML = `
            <span>📁</span>
            <div>
                <div class="hover:text-emerald-400 cursor-pointer" onclick="loadCaseDossier('${c.id}')">${c.title}</div>
                <div class="text-[10px] text-slate-500">${c.tags ? `Tags: ${c.tags}` : 'No tags'}</div>
            </div>
        `;

        const vectorTd = document.createElement('td');
        vectorTd.className = 'px-4 py-3';
        vectorTd.innerHTML = `<span class="bg-surface px-2 py-0.5 rounded border border-surfaceBorder text-[10px] text-cyan-300 uppercase">${c.scan_type}</span>`;

        const dateTd = document.createElement('td');
        dateTd.className = 'px-4 py-3 text-slate-400 text-[11px]';
        dateTd.textContent = c.created_at ? c.created_at.slice(0, 16).replace('T', ' ') : 'N/A';

        const matchesTd = document.createElement('td');
        matchesTd.className = 'px-4 py-3 text-emerald-400 font-semibold';
        matchesTd.textContent = `${c.total_found} hits`;

        const statusTd = document.createElement('td');
        statusTd.className = 'px-4 py-3';
        statusTd.innerHTML = `<span class="text-[10px] bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 px-2 py-0.5 rounded">${c.status}</span>`;

        const actionsTd = document.createElement('td');
        actionsTd.className = 'px-4 py-3 text-right space-x-2';
        actionsTd.innerHTML = `
            <button onclick="reScanCase('${c.id}')" class="px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded text-[10px] transition" title="Re-scan against prior baseline">Re-Scan</button>
            <button onclick="loadCaseDossier('${c.id}')" class="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold rounded text-[10px] transition">Open</button>
            <button onclick="openNotesModal('${c.id}', '${encodeURIComponent(c.notes || '')}', '${encodeURIComponent(c.tags || '')}', '${c.title}')" class="px-2.5 py-1 bg-surface hover:bg-slate-800 text-slate-300 border border-surfaceBorder rounded text-[10px] transition">Notes</button>
            <button onclick="deleteCase('${c.id}')" class="px-2 py-1 text-rose-400 hover:text-rose-300 text-[10px] transition">Delete</button>
        `;

        tr.append(titleTd, vectorTd, dateTd, matchesTd, statusTd, actionsTd);
        tbody.append(tr);
    });
}

// Vault Search Filter
const vSearch = byId('vaultSearchInput');
if (vSearch) {
    vSearch.addEventListener('input', (e) => {
        const q = e.target.value.toLowerCase();
        const filtered = savedVaultCases.filter((c) =>
            c.title.toLowerCase().includes(q) ||
            (c.target_query || '').toLowerCase().includes(q) ||
            (c.scan_type || '').toLowerCase().includes(q) ||
            (c.tags || '').toLowerCase().includes(q) ||
            (c.notes || '').toLowerCase().includes(q)
        );
        renderVaultTable(filtered);
    });
}

// Load Saved Investigation Dossier into Recon UI
async function loadCaseDossier(caseId) {
    try {
        const res = await fetch(`/api/investigations/${encodeURIComponent(caseId)}`);
        const data = await res.json();
        if (data.dossier) {
            latestDossierData = data.dossier;
            currentTaskId = caseId;
            rescanBaselineUrls = null;
            switchNav('recon');
            byId('queryInput').value = data.target_query;
            renderResults(data.dossier);
            updateButtonStateAfterComplete(data.dossier.next_stage || 'complete');
            window.scrollTo({ top: 0, behavior: 'smooth' });
        }
    } catch (e) {
        window.alert(`Could not load case dossier: ${e.message}`);
    }
}

// Re-Scan Case & Compute Discovery Diff
async function reScanCase(caseId) {
    try {
        const res = await fetch(`/api/investigations/${encodeURIComponent(caseId)}`);
        const data = await res.json();
        if (!data || !data.dossier) throw new Error('Could not load case baseline');

        const priorUrls = new Set();
        (data.dossier.matches || []).forEach(m => {
            const norm = m.normalized_url || normalizeProfileUrl(m.url);
            if (norm) priorUrls.add(norm);
        });
        rescanBaselineUrls = priorUrls;

        switchNav('recon');
        byId('queryInput').value = data.target_query;
        launchSearch(data.target_query, data.scan_type);
    } catch (e) {
        window.alert(`Re-Scan failed: ${e.message}`);
    }
}

// Delete Investigation Case
async function deleteCase(caseId) {
    if (!window.confirm('Permanently delete this investigation from your vault?')) return;
    try {
        await fetch(`/api/investigations/${encodeURIComponent(caseId)}`, { method: 'DELETE' });
        refreshVaultList();
    } catch (e) {
        window.alert(`Could not delete case: ${e.message}`);
    }
}

// Clear Entire Investigation Vault
async function clearEntireVault() {
    if (!window.confirm('⚠️ DANGER: Permanently delete ALL saved investigations, dossiers, and evidence logs from the Vault? This cannot be undone.')) return;
    try {
        const res = await fetch('/api/investigations/clear', { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to clear vault');
        refreshVaultList();
        window.alert('Investigation Vault cleared successfully.');
    } catch (e) {
        window.alert(`Could not clear vault: ${e.message}`);
    }
}

// Notes Modal Handling
function openNotesModal(caseId, encNotes, encTags, title) {
    currentModalCaseId = caseId;
    byId('modalCaseTitle').textContent = `Case: ${title}`;
    byId('modalNotesInput').value = decodeURIComponent(encNotes);
    byId('modalTagsInput').value = decodeURIComponent(encTags);
    byId('notesModal').classList.remove('hidden');
}

function closeNotesModal() {
    currentModalCaseId = null;
    byId('notesModal').classList.add('hidden');
}

async function saveCurrentCaseNotes() {
    if (!currentModalCaseId) return;
    const notes = byId('modalNotesInput').value;
    const tags = byId('modalTagsInput').value;
    try {
        await fetch(`/api/investigations/${encodeURIComponent(currentModalCaseId)}/notes`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ notes, tags })
        });
        closeNotesModal();
        refreshVaultList();
    } catch (e) {
        window.alert(`Could not save notes: ${e.message}`);
    }
}

// Contextual Public Web Images Gallery
function renderWebImages(data) {
    const webImages = data.web_images || [];
    const webSection = byId('webImagesSection');
    const webGrid = byId('webImagesGrid');
    if (!webSection || !webGrid) return;

    if (!webImages.length) {
        webSection.classList.add('hidden');
        return;
    }

    webSection.classList.remove('hidden');
    byId('webImagesCount').textContent = webImages.length;
    webGrid.replaceChildren();

    webImages.forEach((img) => {
        const card = document.createElement('div');
        card.className = 'bg-obsidian/80 border border-surfaceBorder hover:border-cyan-500/50 rounded-xl p-2.5 flex flex-col justify-between transition group';
        const isMatch = Boolean(img.dhash_match);
        const thumb = safeUrl(img.thumbnail_url) || safeUrl(img.image_url) || (img.local_path ? `/static/cache/${img.local_path}` : '');
        const title = img.title || 'Discovered Web Image';

        let host = 'Web';
        try {
            if (img.source_url) host = new URL(img.source_url).hostname.replace(/^www\./, '');
        } catch (_) {}

        card.innerHTML = `
            <div class="relative overflow-hidden rounded-lg bg-slate-900 h-28 flex items-center justify-center">
                <img src="${thumb}" alt="${title}" class="w-full h-full object-cover group-hover:scale-105 transition" onerror="this.parentElement.innerHTML='<div class=\\'text-slate-600 text-xs mono text-center p-2\\'>Image unavailable</div>';" />
                ${isMatch ? '<span class="absolute top-1 right-1 bg-emerald-500 text-slate-950 font-bold text-[9px] px-1.5 py-0.5 rounded mono shadow">DHASH MATCH</span>' : ''}
            </div>
            <div class="mt-2 space-y-1">
                <p class="text-[10px] text-slate-300 mono truncate" title="${title}">${title}</p>
                <div class="flex items-center justify-between text-[9px] text-slate-500 mono">
                    <span class="truncate" title="${host}">${host}</span>
                    ${img.hamming_distance !== undefined && img.hamming_distance !== null ? `<span>dist: ${img.hamming_distance}</span>` : ''}
                </div>
                ${img.source_url ? `<a href="${safeUrl(img.source_url)}" target="_blank" rel="noopener noreferrer" class="block text-[9px] text-cyan-400 hover:underline truncate mt-1">Source Link ↗</a>` : ''}
            </div>
        `;
        webGrid.append(card);
    });
}

// Source Telemetry & Noise Isolation
function renderSourceTelemetry(data) {
    const telem = data.source_telemetry || {};
    const telemSection = byId('sourceTelemetrySection');
    if (!telemSection) return;

    const totalChecked = telem.total_checked || data.total_checked || 0;
    byId('telemCheckedCount').textContent = totalChecked;

    const rateLimitedSources = telem.rate_limited_sources || [];
    const blockedSources = telem.blocked_sources || [];
    const rateLimitedCount = telem.rate_limited_checks || rateLimitedSources.length;
    const blockedCount = telem.blocked_checks || blockedSources.length;

    const rateBadge = byId('telemRateLimitedBadge');
    if (rateBadge) {
        if (rateLimitedCount > 0) {
            rateBadge.textContent = `${rateLimitedCount} Rate-Limited (429)`;
            rateBadge.classList.remove('hidden');
        } else {
            rateBadge.classList.add('hidden');
        }
    }

    const blockBadge = byId('telemBlockedBadge');
    if (blockBadge) {
        if (blockedCount > 0) {
            blockBadge.textContent = `${blockedCount} Blocked (403/WAF)`;
            blockBadge.classList.remove('hidden');
        } else {
            blockBadge.classList.add('hidden');
        }
    }

    const telemList = byId('telemList');
    if (telemList) {
        telemList.replaceChildren();
        const items = [];
        rateLimitedSources.forEach(s => items.push({ name: s, type: 'rate_limited', label: 'HTTP 429 Rate-Limited' }));
        blockedSources.forEach(s => items.push({ name: s, type: 'blocked', label: 'WAF / 403 Forbidden' }));

        if (items.length > 0) {
            items.forEach((item) => {
                const pill = document.createElement('span');
                pill.className = `px-2 py-1 rounded border text-[11px] mono ${
                    item.type === 'blocked'
                        ? 'bg-rose-950/40 text-rose-300 border-rose-500/30'
                        : 'bg-amber-950/40 text-amber-300 border-amber-500/30'
                }`;
                pill.textContent = `${item.name}: ${item.label}`;
                telemList.append(pill);
            });
        } else {
            const pill = document.createElement('span');
            pill.className = 'text-slate-500 text-xs italic mono';
            pill.textContent = 'All queried OSINT engines responded cleanly without rate-limits or IP bans.';
            telemList.append(pill);
        }
    }

    telemSection.classList.remove('hidden');
}

// Collapsible Panel Toggles
function toggleTelemetryPanel() {
    const body = byId('telemBody');
    const icon = byId('telemToggleIcon');
    if (!body) return;
    const isHidden = body.classList.toggle('hidden');
    if (icon) icon.textContent = isHidden ? '▼' : '▲';
}

function toggleDismissedPanel() {
    const list = byId('dismissedList');
    const icon = byId('dismissedToggleIcon');
    if (!list) return;
    const isHidden = list.classList.toggle('hidden');
    if (icon) icon.textContent = isHidden ? '▼' : '▲';
}

function toggleRateLimitedNoisePanel() {
    const body = byId('rateLimitedNoiseBody');
    const icon = byId('rateLimitedNoiseToggleIcon');
    if (!body) return;
    const isHidden = body.classList.toggle('hidden');
    if (icon) icon.textContent = isHidden ? '▼' : '▲';
}

// Export Handlers
function exportDossierCsv() {
    if (!currentTaskId) {
        window.alert('No active investigation loaded to export as CSV.');
        return;
    }
    window.open(`/api/investigations/${encodeURIComponent(currentTaskId)}/export/csv`, '_blank');
}

function exportDossierPdf() {
    if (!currentTaskId) {
        window.alert('No active investigation loaded to export as PDF.');
        return;
    }
    window.open(`/api/investigations/${encodeURIComponent(currentTaskId)}/export/pdf`, '_blank');
}

function exportHollowboatDossier() {
    if (!currentTaskId) {
        window.alert('No active investigation loaded for Hollowboat Dossier export.');
        return;
    }
    window.open(`/export/dossier/${encodeURIComponent(currentTaskId)}`, '_blank');
}

function exportStixBundle() {
    if (!currentTaskId) {
        window.alert('No active investigation loaded for STIX 2.1 export.');
        return;
    }
    window.open(`/export/stix/${encodeURIComponent(currentTaskId)}`, '_blank');
}

// Utilities
function safeUrl(value) {
    if (!value || typeof value !== 'string') return '';
    try {
        const url = new URL(value, window.location.origin);
        return ['http:', 'https:'].includes(url.protocol) ? url.href : '';
    } catch {
        return '';
    }
}

function uniqueBy(items, keyFn) {
    const seen = new Set();
    return items.filter((item) => {
        const key = keyFn(item);
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function downloadFile(name, contents, mimeType) {
    const url = URL.createObjectURL(new Blob([contents], { type: mimeType }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    anchor.click();
    URL.revokeObjectURL(url);
}

function fileStem(value) {
    return String(value || 'report').replace(/[^a-z0-9_-]+/gi, '_').slice(0, 80) || 'report';
}

function copyAboutBriefing() {
    const text = byId('aboutBriefingBody').innerText;
    navigator.clipboard.writeText(text).then(() => {
        window.alert('ABOUT briefing copied to clipboard!');
    });
}

function formatMarkdownBriefing(text) {
    if (!text) return '';
    let html = text
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
        .replace(/`\[([^\]]+)\]`/g, '<span class="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] px-1.5 py-0.5 rounded mono font-semibold">$1</span>')
        .replace(/\[\[(\d+)\]\((https?:\/\/[^\)]+)\)\]/g, '<a href="$2" target="_blank" rel="noopener noreferrer" class="text-emerald-400 font-bold underline">[$1]</a>')
        .replace(/\[([^\]]+)\]\((https?:\/\/[^\)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer" class="text-cyan-400 underline font-semibold">$1</a>')
        .replace(/\*\*([^*]+)\*\*/g, '<strong class="text-white font-bold">$1</strong>')
        .replace(/\n\n+/g, '</p><p class="mt-2.5">')
        .replace(/\n/g, '<br>');
    return `<p>${html}</p>`;
}

const THEME_STORAGE_KEY = 'keryx_theme';

function getCurrentTheme() {
    return document.documentElement.classList.contains('theme-dark') ? 'dark' : 'light';
}

function applyTheme(theme) {
    const resolved = theme === 'dark' ? 'dark' : 'light';
    const root = document.documentElement;
    root.classList.toggle('theme-dark', resolved === 'dark');
    root.classList.toggle('theme-light', resolved === 'light');
    root.classList.toggle('dark', resolved === 'dark');
    try {
        localStorage.setItem(THEME_STORAGE_KEY, resolved);
    } catch (_) {}

    const btn = byId('themeToggleBtn');
    const icon = byId('themeToggleIcon');
    const label = byId('themeToggleLabel');
    if (btn) btn.setAttribute('aria-pressed', resolved === 'dark' ? 'true' : 'false');
    if (icon) icon.textContent = resolved === 'dark' ? '☀️' : '🌙';
    if (label) label.textContent = resolved === 'dark' ? 'Light' : 'Dark';

    if (latestDossierData) {
        renderUtcSleepClockChart(latestDossierData);
        if (activeView === 'graph') renderMap(latestDossierData, liveSearchTerm);
    }
}

function toggleTheme() {
    const next = getCurrentTheme() === 'dark' ? 'light' : 'dark';
    applyTheme(next);
}

applyTheme(getCurrentTheme());

// Global functions exposed to window for inline HTML onclick attributes
window.switchNav = switchNav;
window.resetSearchUI = resetSearchUI;
window.exportDossierCsv = exportDossierCsv;
window.exportDossierPdf = exportDossierPdf;
window.copyAboutBriefing = copyAboutBriefing;
window.toggleTelemetryPanel = toggleTelemetryPanel;
window.toggleDismissedPanel = toggleDismissedPanel;
window.toggleRateLimitedNoisePanel = toggleRateLimitedNoisePanel;
window.toggleTheme = toggleTheme;
window.refreshVaultList = refreshVaultList;
window.loadCaseDossier = loadCaseDossier;
window.reScanCase = reScanCase;
window.clearEntireVault = clearEntireVault;
window.openNotesModal = openNotesModal;
window.closeNotesModal = closeNotesModal;
window.saveCurrentCaseNotes = saveCurrentCaseNotes;
window.deleteCase = deleteCase;
