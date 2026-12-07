(function () {
  const inventoryViews = ['clients', 'software', 'hardware'];
  const linuxInventoryViews = ['linuxServices'];
  // Views whose rendered content depends on state.linuxClients, so the 30s
  // poll keeps Linux data fresh while one of them is open. Deliberately a
  // separate list from linuxInventoryViews, which drives the search box and
  // the "Generated:" line and must stay limited to the Linux-only inventory
  // table - the Dashboard reads Linux data but is not an inventory view,
  // and the merged Clients/Hardware views are already covered for search
  // purposes by inventoryViews.
  const linuxDataViews = ['clients', 'linuxServices', 'dashboard', 'hardware'];
  const state = {
    clients: [], linuxClients: [], ...getInitialViewState(), installJobId: null, installPollTimer: null, installJobs: [],
    // Which job's per-target detail is currently shown in History & Logs >
    // Task History > Agent Push's shared #installHistoryJobDetail panel - up to three jobs
    // (install/uninstall, Windows update push, Linux update push) can be
    // polling concurrently, but only one is ever rendered at a time. Set
    // by clicking a row in the history table, or automatically when a new
    // job is started (see startClientActionJob/startMergedUpdatesPush/
    // trustHostKeyAndRetry).
    installHistorySelectedJobId: null,
    updateJobId: null, updatePollTimer: null,
    // Last cab-status payload rendered by renderWsusCabStatus, kept so
    // triggerWsusCabDownloadNow can tell "the attempt that just finished"
    // apart from whatever attempt was already recorded before this click -
    // comparing server-issued lastAttemptUtc values, never the browser's
    // own clock, which could be skewed relative to the server's.
    wsusCabStatus: null, wsusDownloadPollTimer: null,
    // Keyed "platform|target" (matches a row checkbox's own dataset), not
    // DOM checkbox state - renderMergedUpdatesTable rebuilds updatesBody's
    // innerHTML from scratch on every page change/sort/poll refresh, which
    // would otherwise silently drop a selection made on a page that isn't
    // the one currently rendered. Persists across pagination so "select all
    // N matching" can span every outdated client, not just the current page.
    selectedUpdates: new Set(),
    // Every "platform|target" key currently matching the Updates table's
    // filter/sort, refreshed on every renderMergedUpdatesTable call -
    // lets updateUpdatesSelectAllUi tell "all of this page selected" apart
    // from "all matching rows across every page selected" without needing
    // the full entries array threaded into a plain per-checkbox change
    // handler.
    updatesAllMatchingKeys: [],
    // Baselined from the first client-updates poll response, then compared
    // on every later one - lets an open dashboard tab pick up a scheduled
    // (server-initiated) push it never itself requested. null until baselined.
    knownScheduledJobId: undefined,
    packageStatus: null,
    clientUpdates: null,
    certificateStatus: null, certificateHistory: [],
    staleHours: 48,
    showUsbStorageIndicator: true,
    clientsLoadFailed: false,
    licenses: [], editingLicenseId: null, licenseFormComputers: [],
    licenseKeySources: [], editingLicenseKeySourceId: null,
    windowsUpdates: [], editingWindowsUpdateId: null,
    wsusMissingSummary: [],
    thirdPartySoftware: [], editingThirdPartySoftwareId: null,
    revealedLicenseKeys: {},
    // Rows checked in the Clients table for the bulk "Install Windows
    // updates on selected"/"Install third-party software on selected" and
    // "Rescan WSUS on selected" actions, keyed by client.computerName - same
    // raw value data-install-windows-updates-now/data-delete-client already
    // key on, not safeId()'s DOM-safe hash used elsewhere on the row purely
    // for expand/collapse wiring. Windows-only: the checkbox itself only
    // renders for Windows rows (see checkboxCell in renderClientsTable),
    // mirroring the per-row "Install Windows updates now"/"Install
    // third-party software now" buttons - forceImmediateWindowsUpdateCheck/
    // forceImmediateThirdPartySoftwareCheck are only ever read/cleared by
    // the Windows-facing ReceiveInventory/SendWindowsUpdateJobs/
    // SendThirdPartySoftwareJobs handlers on the server, never by
    // ReceiveLinuxInventory, so a Linux hostname must never end up in this
    // Set. Unlike selectedUpdates below, there is no
    // cross-page "select all matching" here - the header checkbox only ever
    // toggles the currently rendered page's rows, so a plain persistent Set
    // (surviving sort/filter/page changes, cleared in deleteClient - the
    // same cleanup call in deleteLinuxClient is now a permanent no-op, left
    // in place as a harmless safety net rather than removed) is all this
    // needs.
    selectedClients: new Set(),
    sort: {
      // 'name', not 'computerName': the Clients table is cross-platform
      // now, and its Computer column shows clientDisplayName() - Windows'
      // computerName or Linux' hostname. See allClientSortValue.
      clients: { key: 'name', dir: 1 },
      software: { key: 'name', dir: 1 },
      // Sorts the software list inside a Windows client's expanded detail
      // row (see nestedTable in renderClientsTable). Single shared key, not
      // per-client - same convention as software/licenses above (one sort
      // order for the whole logical table, not one per row/group).
      clientSoftware: { key: 'name', dir: 1 },
      // hwCpu/hwDisk/hwRam drive the single cross-platform Hardware view -
      // these were always per-table, never per-platform, so the merged view
      // reuses them and the former linuxHw* keys are gone.
      hwCpu: { key: 'name', dir: 1 },
      hwDisk: { key: 'model', dir: 1 },
      hwRam: { key: 'totalMb', dir: -1 },
      licenses: { key: 'name', dir: 1 },
      licenseKeySources: { key: 'product', dir: 1 },
      licensesKeys: { key: 'computer', dir: 1 },
      linuxServices: { key: 'name', dir: 1 },
      ingestionRejections: { key: 'timestampUtc', dir: -1 },
      // Sorts the merged Deploy > Updates table (Windows + Linux outdated
      // clients combined) - same per-view-key convention as every other
      // table above.
      updates: { key: 'computerName', dir: 1 },
      // Most-affected-first by default - the most actionable read of "which
      // missing update should I prioritize" without the admin sorting first.
      windowsUpdatesMissing: { key: 'machineCount', dir: -1 },
      windowsUpdatesCatalog: { key: 'name', dir: 1 }
    },
    page: { clients: 1, software: 1, hwCpu: 1, hwDisk: 1, hwRam: 1, linuxServices: 1, updates: 1, ingestionRejections: 1, licensesKeys: 1 },
    // clients/software start at a reasonable fallback and are corrected to
    // the real viewport-fitting value the first time their table becomes
    // visible (see computeLiveRowsPerPage/recalculateActivePagination).
    // hwCpu/hwDisk/hwRam are fixed (see HW_PAGE_SIZE) - the three Hardware
    // sub-tables render stacked in one view and are rarely large enough to
    // need viewport-adaptive sizing.
    pageSize: { clients: 20, software: 20, hwCpu: 20, hwDisk: 20, hwRam: 20, linuxServices: 20, updates: 20, ingestionRejections: 20, licensesKeys: 20 },
    // Prefixed keys ('client:'/'software:'/'hw:' + id) so the three
    // separate data-*-details attribute namespaces can't collide in one
    // Set. Drives each render function's initial hidden/visible class for
    // a details row, instead of every row always starting hidden - keeps
    // "expanded" state alive across any re-render (pager Next/Prev, a
    // live-resize page-size correction, or a background data poll), not
    // just the one that happened to be showing when the row was expanded.
    expandedDetails: new Set(),
    ingestionRejectionEntries: [],
    // Keyed per consuming view, same convention as state.sort/state.page/
    // state.pageSize. 'all' | 'windows' | 'linux'. The keys are literally
    // view names, so renderOsFilterActive can repaint the one shared pill
    // from state.osFilter[state.view] when the user switches pages.
    osFilter: { hardware: 'all', clients: 'all' }
  };

  const MIN_PAGE_SIZE = 5;
  const HW_PAGE_SIZE = 20;
  // Reserves room below a table's rows for its pager control plus a small
  // bottom margin, so the computed page size doesn't crowd the pager off
  // the bottom edge of the viewport.
  const PAGER_RESERVE_PX = 56;

  function byId(id) {
    return document.getElementById(id);
  }

  // Shows whether a write-only password field (AD password, Linux update
  // password, Windows Client updates password) currently has a saved
  // value, as classic dots - without ever revealing the value or its real
  // length (the dot count here is fixed, not derived from the actual
  // password). Only ever touches .placeholder, never .value, so there is
  // no path where this indicator could itself be submitted and overwrite
  // the real saved password. emptyPlaceholder is restored when a
  // previously-saved password is cleared without a full page reload (e.g.
  // "Delete saved credentials").
  function applyPasswordPlaceholder(inputId, hasPassword, emptyPlaceholder) {
    byId(inputId).placeholder = hasPassword ? '••••••••' : emptyPlaceholder;
  }

  function currentTheme() {
    const explicit = document.documentElement.getAttribute('data-theme');
    if (explicit === 'light' || explicit === 'dark') return explicit;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function updateThemeToggle() {
    const button = byId('themeToggle');
    if (!button) return;
    const isDark = currentTheme() === 'dark';
    // Icon shown is the theme a click switches TO, not the active one.
    button.innerHTML = isDark ? '&#9728;' : '&#9790;';
    button.title = isDark ? 'Switch to light theme' : 'Switch to dark theme';
    button.setAttribute('aria-label', button.title);
  }

  function toggleTheme() {
    const next = currentTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('wil-theme', next);
    updateThemeToggle();
  }

  // The session is now a real server-side record (see POST
  // /api/v1/server/logout) that gets removed immediately - no more
  // reliance on tricking the browser into dropping cached Basic Auth
  // credentials, and no more residual risk requiring a "close the tab"
  // hedge.
  function handleLogout() {
    if (!window.confirm('Log out of Windows Inventory Lite?')) return;
    stopPolling();
    fetch('/api/v1/server/logout', { method: 'POST', cache: 'no-store' }).catch(() => {}).then(() => {
      byId('logoutOverlay').classList.remove('hidden');
    });
  }

  // Returns { view, subview }. Settings remains a consolidated destination
  // (see docs/superpowers/specs/2026-08-12-dashboard-ui-redesign-design.md,
  // decision 7) - every hash that used to point at one of the 3 old
  // Settings pages now resolves to 'settings' plus a subview. The old
  // Deploy destination was later split into 3 standalone views, then
  // merged back into a single 'agentActions' view with an
  // actions/push/package subview once its Actions/Push & Schedule/Agent
  // updates buttons consolidated into the Operations dropdown's Agent
  // Actions destination. Old hashes are kept as aliases (matching this
  // function's existing #linux-hardware precedent) so bookmarks/links
  // still land correctly; settings-*/agent-actions-*/software-* are the
  // new canonical hashes setView itself produces going forward.
  function getInitialViewState() {
    const hash = window.location.hash.replace(/^#/, '').toLowerCase();
    if (hash === 'clients') return { view: 'clients', subview: null };
    if (hash === 'software') return { view: 'software', subview: null };
    if (hash === 'hardware' || hash === 'linux-hardware') return { view: 'hardware', subview: null };
    if (hash === 'licenses') return { view: 'licenses', subview: 'catalog' };
    if (hash === 'licensekeysources') return { view: 'licenses', subview: 'sources' };
    if (hash === 'licenses-keys') return { view: 'licenses', subview: 'keys' };
    if (hash === 'software-catalog-windows-missing' || hash === 'windowsupdates') return { view: 'softwareCatalog', subview: 'windowsUpdates-missing' };
    if (hash === 'software-catalog-windows-catalog' || hash === 'windowsupdates-catalog') return { view: 'softwareCatalog', subview: 'windowsUpdates-catalog' };
    if (hash === 'software-catalog-thirdparty' || hash === 'thirdpartysoftware') return { view: 'softwareCatalog', subview: 'thirdParty' };
    if (hash === 'task-history' || hash === 'software-history' || hash === 'softwarejobhistory') return { view: 'taskHistory', subview: 'software' };
    if (hash === 'task-history-agent-push' || hash === 'logging-installs') return { view: 'taskHistory', subview: 'agentPush' };
    if (hash === 'task-history-wsus-downloads' || hash === 'software-history-wsusdownloads' || hash === 'logging-wsusdownloads') return { view: 'taskHistory', subview: 'wsusDownloads' };
    if (hash === 'system-logs-debug' || hash === 'logging-debug') return { view: 'systemLogs', subview: 'debug' };
    if (hash === 'system-logs' || hash === 'logging') return { view: 'systemLogs', subview: 'ingestion' };
    // #linux-clients / #linux are kept as aliases of the merged Clients
    // page (same backward-compat pattern as #linux-hardware above and
    // #certificate below) - old bookmarks land on Clients, unfiltered.
    if (hash === 'linux-clients' || hash === 'linux') return { view: 'clients', subview: null };
    if (hash === 'linux-services') return { view: 'linuxServices', subview: null };
    if (hash === 'agent-actions' || hash === 'fleet-actions' || hash === 'deploy' || hash === 'deploy-actions' || hash === 'client-actions' || hash === 'actions' || hash === 'install' || hash === 'linux-client-actions') return { view: 'agentActions', subview: 'actions' };
    if (hash === 'agent-actions-push' || hash === 'software-push' || hash === 'deploy-updates' || hash === 'client-updates' || hash === 'updates' || hash === 'linux-client-updates') return { view: 'agentActions', subview: 'push' };
    if (hash === 'agent-actions-package' || hash === 'fleet-agent-updates' || hash === 'deploy-package' || hash === 'client-package' || hash === 'package') return { view: 'agentActions', subview: 'package' };
    // Old #settings/#settings-general/#general hashes land on Server (the
    // new first tab) rather than disappearing - same backward-compat
    // convention as every other retired hash in this function.
    if (hash === 'settings' || hash === 'settings-general' || hash === 'general' || hash === 'settings-server') return { view: 'settings', subview: 'server' };
    if (hash === 'settings-windows') return { view: 'settings', subview: 'windows' };
    if (hash === 'settings-linux') return { view: 'settings', subview: 'linux' };
    if (hash === 'settings-security' || hash === 'settings-certificate' || hash === 'certificate' || hash === 'settings-admin-password' || hash === 'admin-password' || hash === 'admin') return { view: 'settings', subview: 'security' };
    if (hash === 'settings-credentials') return { view: 'settings', subview: 'credentials' };
    return { view: 'dashboard', subview: null };
  }

  // View -> canonical hash. Settings maps through its subview; agentActions
  // (the former Deploy views) also maps through its subview; linuxServices
  // keeps its existing multi-word hash; everything else's hash equals its
  // view name unchanged (the merged Clients page falls through to the
  // default and produces 'clients').
  function computeHashForView(view, subview) {
    if (view === 'agentActions') return subview === 'push' ? 'agent-actions-push' : subview === 'package' ? 'agent-actions-package' : 'agent-actions';
    if (view === 'settings') {
      if (subview === 'security') return 'settings-security';
      if (subview === 'credentials') return 'settings-credentials';
      if (subview === 'windows') return 'settings-windows';
      if (subview === 'linux') return 'settings-linux';
      return 'settings-server';
    }
    if (view === 'licenses') return subview === 'sources' ? 'licensekeysources' : subview === 'keys' ? 'licenses-keys' : 'licenses';
    if (view === 'softwareCatalog') return subview === 'windowsUpdates-catalog' ? 'software-catalog-windows-catalog' : subview === 'thirdParty' ? 'software-catalog-thirdparty' : 'software-catalog-windows-missing';
    if (view === 'systemLogs') return subview === 'debug' ? 'system-logs-debug' : 'system-logs';
    if (view === 'taskHistory') return subview === 'agentPush' ? 'task-history-agent-push' : subview === 'wsusDownloads' ? 'task-history-wsus-downloads' : 'task-history';
    if (view === 'linuxServices') return 'linux-services';
    return view;
  }

  function loadSystemLogsSubviewData(subview) {
    if (subview === 'ingestion') loadIngestionRejectionLog();
    if (subview === 'debug') loadDebugLog();
  }

  function loadTaskHistorySubviewData(subview) {
    if (subview === 'software') loadSoftwareJobHistory();
    if (subview === 'agentPush') loadInstallHistory();
    if (subview === 'wsusDownloads') loadWsusDownloadLog();
  }

  function loadLicensesSubviewData(subview) {
    if (subview === 'catalog') loadLicenses();
    if (subview === 'sources') loadLicenseKeySources();
  }

  function loadSoftwareCatalogSubviewData(subview) {
    // The Missing-updates row template's "already in catalog" badge
    // (isKbAlreadyInCatalog) cross-references state.windowsUpdates, which
    // otherwise only gets loaded by visiting the Catalog subview - without
    // this, the badge would silently never appear on a fresh page load.
    if (subview === 'windowsUpdates-missing') { loadWsusMissingSummary(); loadWindowsUpdates(); }
    if (subview === 'windowsUpdates-catalog') { loadWindowsUpdates(); loadWindowsUpdateDiscovered(); loadWindowsUpdateAutoCreateSetting(); }
    if (subview === 'thirdParty') { loadThirdPartySoftware(); loadThirdPartySoftwareDiscovered(); }
  }

  function loadAgentActionsSubviewData(subview) {
    if (subview === 'actions') { loadInstallPreferredSubnet(); }
    if (subview === 'push') { loadClientUpdates(); loadClientUpdateCredentials(); loadClientUpdateSchedule(); loadLinuxClientUpdates(); loadLinuxUpdateSchedule(); }
    if (subview === 'package') { loadPackageStatus(); loadLinuxPackageStatus(); }
  }

  function loadSettingsSubviewData(subview) {
    if (subview === 'server') { loadServerSettings(); loadIngestionTokenStatus(); loadEnrollmentTokenStatus(); loadClientTokens(); loadOutboundProxySettings(); }
    if (subview === 'windows') { loadWindowsSettings(); loadWsusCabStatus(); loadWsusDownloadSchedule(); }
    if (subview === 'linux') { loadLinuxSettings(); }
    if (subview === 'credentials') { loadClientUpdateCredentials(); loadSoftwareRepositoryCredentials(); loadLinuxUpdateCredentials(); loadLinuxSshToolsStatus(); }
    if (subview === 'security') { loadCertificateStatus(); loadCertificateHistory(); loadAdminPasswordStatus(); loadLoginLockoutSettings(); }
  }

  function setView(view, subview) {
    state.view = view;
    state.subview = subview || null;
    const hash = computeHashForView(view, subview);
    if (window.location.hash.replace(/^#/, '') !== hash) {
      window.location.hash = hash;
      return;
    }
    render();
    if (view === 'agentActions') loadAgentActionsSubviewData(state.subview);
    if (view === 'settings') loadSettingsSubviewData(state.subview);
    if (view === 'licenses') loadLicensesSubviewData(state.subview);
    if (view === 'softwareCatalog') loadSoftwareCatalogSubviewData(state.subview);
    if (view === 'systemLogs') loadSystemLogsSubviewData(state.subview);
    if (view === 'taskHistory') loadTaskHistorySubviewData(state.subview);
    // 'clients' and 'hardware' are in this list because both merged views
    // read Linux data too - opening either tab re-fetches it rather than
    // waiting up to 30s for the next poll tick.
    if (view === 'clients' || view === 'linuxServices' || view === 'hardware') loadLinuxClients();
    // renderSoftwareTable's License-button column (findLicenseForSoftware)
    // depends on state.licenses, which otherwise only refreshes when the
    // Licenses tab itself is visited - without this, a license added or
    // renamed earlier in the session stays invisible to the Software
    // table's own matching until the admin happens to open Licenses again,
    // which can make a still-showing License button open "add" instead of
    // the actual record it looks like it should edit.
    if (view === 'software') loadLicenses();
  }

  function renderSubtabStrips() {
    byId('settingsSubtabs').classList.toggle('hidden', state.view !== 'settings');
    byId('settingsSubtabServer').classList.toggle('active', state.view === 'settings' && state.subview === 'server');
    byId('settingsSubtabServer').setAttribute('aria-selected', String(state.view === 'settings' && state.subview === 'server'));
    byId('settingsSubtabWindows').classList.toggle('active', state.view === 'settings' && state.subview === 'windows');
    byId('settingsSubtabWindows').setAttribute('aria-selected', String(state.view === 'settings' && state.subview === 'windows'));
    byId('settingsSubtabLinux').classList.toggle('active', state.view === 'settings' && state.subview === 'linux');
    byId('settingsSubtabLinux').setAttribute('aria-selected', String(state.view === 'settings' && state.subview === 'linux'));
    byId('settingsSubtabSecurity').classList.toggle('active', state.view === 'settings' && state.subview === 'security');
    byId('settingsSubtabSecurity').setAttribute('aria-selected', String(state.view === 'settings' && state.subview === 'security'));
    byId('settingsSubtabCredentials').classList.toggle('active', state.view === 'settings' && state.subview === 'credentials');
    byId('settingsSubtabCredentials').setAttribute('aria-selected', String(state.view === 'settings' && state.subview === 'credentials'));
    byId('licensesSubtabs').classList.toggle('hidden', state.view !== 'licenses');
    byId('licensesSubtabCatalog').classList.toggle('active', state.view === 'licenses' && state.subview === 'catalog');
    byId('licensesSubtabCatalog').setAttribute('aria-selected', String(state.view === 'licenses' && state.subview === 'catalog'));
    byId('licensesSubtabSources').classList.toggle('active', state.view === 'licenses' && state.subview === 'sources');
    byId('licensesSubtabSources').setAttribute('aria-selected', String(state.view === 'licenses' && state.subview === 'sources'));
    byId('licensesSubtabKeys').classList.toggle('active', state.view === 'licenses' && state.subview === 'keys');
    byId('licensesSubtabKeys').setAttribute('aria-selected', String(state.view === 'licenses' && state.subview === 'keys'));
    byId('softwareCatalogSubtabs').classList.toggle('hidden', state.view !== 'softwareCatalog');
    byId('softwareCatalogSubtabWindowsUpdates').classList.toggle('active', state.view === 'softwareCatalog' && state.subview.indexOf('windowsUpdates') === 0);
    byId('softwareCatalogSubtabWindowsUpdates').setAttribute('aria-selected', String(state.view === 'softwareCatalog' && state.subview.indexOf('windowsUpdates') === 0));
    byId('softwareCatalogSubtabThirdParty').classList.toggle('active', state.view === 'softwareCatalog' && state.subview === 'thirdParty');
    byId('softwareCatalogSubtabThirdParty').setAttribute('aria-selected', String(state.view === 'softwareCatalog' && state.subview === 'thirdParty'));
    byId('windowsUpdatesSubtabs').classList.toggle('hidden', !(state.view === 'softwareCatalog' && state.subview.indexOf('windowsUpdates') === 0));
    byId('windowsUpdatesSubtabMissing').classList.toggle('active', state.view === 'softwareCatalog' && state.subview === 'windowsUpdates-missing');
    byId('windowsUpdatesSubtabMissing').setAttribute('aria-selected', String(state.view === 'softwareCatalog' && state.subview === 'windowsUpdates-missing'));
    byId('windowsUpdatesSubtabCatalog').classList.toggle('active', state.view === 'softwareCatalog' && state.subview === 'windowsUpdates-catalog');
    byId('windowsUpdatesSubtabCatalog').setAttribute('aria-selected', String(state.view === 'softwareCatalog' && state.subview === 'windowsUpdates-catalog'));
    byId('agentActionsSubtabs').classList.toggle('hidden', state.view !== 'agentActions');
    byId('agentActionsSubtabActions').classList.toggle('active', state.view === 'agentActions' && state.subview === 'actions');
    byId('agentActionsSubtabActions').setAttribute('aria-selected', String(state.view === 'agentActions' && state.subview === 'actions'));
    byId('agentActionsSubtabPush').classList.toggle('active', state.view === 'agentActions' && state.subview === 'push');
    byId('agentActionsSubtabPush').setAttribute('aria-selected', String(state.view === 'agentActions' && state.subview === 'push'));
    byId('agentActionsSubtabPackage').classList.toggle('active', state.view === 'agentActions' && state.subview === 'package');
    byId('agentActionsSubtabPackage').setAttribute('aria-selected', String(state.view === 'agentActions' && state.subview === 'package'));
    byId('systemLogsSubtabs').classList.toggle('hidden', state.view !== 'systemLogs');
    byId('systemLogsSubtabIngestion').classList.toggle('active', state.view === 'systemLogs' && state.subview === 'ingestion');
    byId('systemLogsSubtabIngestion').setAttribute('aria-selected', String(state.view === 'systemLogs' && state.subview === 'ingestion'));
    byId('systemLogsSubtabDebug').classList.toggle('active', state.view === 'systemLogs' && state.subview === 'debug');
    byId('systemLogsSubtabDebug').setAttribute('aria-selected', String(state.view === 'systemLogs' && state.subview === 'debug'));
    byId('taskHistorySubtabs').classList.toggle('hidden', state.view !== 'taskHistory');
    byId('taskHistorySubtabSoftware').classList.toggle('active', state.view === 'taskHistory' && state.subview === 'software');
    byId('taskHistorySubtabSoftware').setAttribute('aria-selected', String(state.view === 'taskHistory' && state.subview === 'software'));
    byId('taskHistorySubtabAgentPush').classList.toggle('active', state.view === 'taskHistory' && state.subview === 'agentPush');
    byId('taskHistorySubtabAgentPush').setAttribute('aria-selected', String(state.view === 'taskHistory' && state.subview === 'agentPush'));
    byId('taskHistorySubtabWsusDownloads').classList.toggle('active', state.view === 'taskHistory' && state.subview === 'wsusDownloads');
    byId('taskHistorySubtabWsusDownloads').setAttribute('aria-selected', String(state.view === 'taskHistory' && state.subview === 'wsusDownloads'));
  }

  function text(value) {
    return value === undefined || value === null || value === '' ? 'Unknown' : String(value);
  }

  function activated(value) {
    return value ? 'Activated' : 'Not detected';
  }

  // Shared by activationBadge and setStatusDot - both draw the same
  // checkmark dot for an "on" state, reusing the mark from the project logo.
  const CHECK_DOT_SVG = '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 10.5 L8.5 14 L15 6.5"/></svg>';

  // Compact on/off indicator for the Clients table (Windows/Office
  // activation): a checkmark dot reusing the same mark as the app's own
  // logo, or a muted dash. Replaces two "Activated"/"Not detected" text
  // cells that wrapped awkwardly at typical column widths.
  function activationBadge(isActivated, label) {
    const text = `${label}: ${activated(isActivated)}`;
    const icon = isActivated ? CHECK_DOT_SVG : '';
    return `<span class="status-dot ${isActivated ? 'status-dot-on' : 'status-dot-off'}" role="img" aria-label="${escapeHtml(text)}" title="${escapeHtml(text)}">${icon}</span>`;
  }

  // Same on/off dot as activationBadge, but for a Linux service's own
  // active/inactive state (per the client's latest status report) rather
  // than Windows/Office activation - activationBadge's "Activated"/"Not
  // detected" wording doesn't fit a service. Previously this column only
  // rendered anything for the false case (an INACTIVE text badge), leaving
  // a confirmed-running service's cell blank under an "Active" header -
  // indistinguishable from "no data" at a glance.
  function serviceActiveDot(isActive) {
    const text = `Active: ${isActive ? 'Yes' : 'No'}`;
    const icon = isActive ? CHECK_DOT_SVG : '';
    return `<span class="status-dot ${isActive ? 'status-dot-on' : 'status-dot-off'}" role="img" aria-label="${escapeHtml(text)}" title="${escapeHtml(text)}">${icon}</span>`;
  }

  // AD Description column for the Clients table. `<small>` already renders
  // muted (see the site-wide `small { color: var(--muted) }` rule), so the
  // placeholder strings need no extra styling class.
  function formatAdDescription(client) {
    if (client.adSyncStatus === 'not-found') {
      return '<small>Not found in AD</small>';
    }
    if (client.adSyncStatus === 'error') {
      return '<small>AD unreachable</small>';
    }
    if (client.adDescription) {
      return escapeHtml(client.adDescription);
    }
    return '';
  }

  // Editable Description cell, used instead of formatAdDescription's
  // read-only text whenever state.adDescriptionSyncEnabled is false.
  // adSyncStatus ('not-found'/'error') is deliberately ignored here - once
  // sync is off, those statuses are frozen leftovers from whenever sync
  // last ran and are no longer meaningful. data-last-saved-value lets
  // saveClientDescription detect a no-op blur/Enter and skip the network
  // request.
  function formatDescriptionEditor(client, clientId) {
    // escapeHtml() runs every value through text(), which turns an empty
    // string into the literal word "Unknown" - correct for most cells, but
    // this editor's whole point is to show a genuinely blank input when
    // there's no Description yet, not a placeholder word. escapeHtmlOrEmpty
    // is the sibling helper built for exactly this case.
    const value = escapeHtmlOrEmpty(client.adDescription);
    return `<input type="text" class="description-edit-input" data-description-client="${clientId}" data-computer-name="${escapeHtml(client.computerName)}" data-last-saved-value="${value}" value="${value}" maxlength="1024">`;
  }

  // Linux-table counterparts of formatAdDescription/formatDescriptionEditor.
  // Separate functions (rather than branching the Windows ones) because the
  // Linux report shape keys off `hostname` instead of `computerName` and
  // needs data-platform="linux" so the shared saveClientDescription (and the
  // global keydown/blur listeners it's wired to) can tell the two tables apart.
  function formatLinuxDescriptionEditor(client, clientId) {
    // See formatDescriptionEditor's comment - escapeHtml() would turn a
    // genuinely blank Description into the literal word "Unknown" here.
    const value = escapeHtmlOrEmpty(client.adDescription);
    return `<input type="text" class="description-edit-input" data-description-client="${clientId}" data-computer-name="${escapeHtml(client.hostname)}" data-platform="linux" data-last-saved-value="${value}" value="${value}" maxlength="1024">`;
  }

  function formatLinuxAdDescription(client) {
    if (client.adSyncStatus === 'not-found') return 'Not found in AD';
    if (client.adSyncStatus === 'error') return 'AD unreachable';
    return escapeHtmlOrEmpty(client.adDescription);
  }

  function loadLinuxClients() {
    fetch('/api/v1/linux/clients', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.linuxClients = stampClientPlatform(data.clients || [], 'linux');
        state.adDescriptionSyncEnabled = !!data.adDescriptionSyncEnabled;
        renderFilteredClientsTable();
        renderLinuxServicesTable(state.linuxClients);
        // Both of these read Windows and Linux data together, so they have
        // to be redrawn whenever the Linux half lands - including on the
        // unconditional page-load call, which can resolve after render().
        renderFilteredHardwarePage();
        renderDashboardTiles();
      })
      .catch(() => {});
  }

  // Mirrors clientMatches (Windows) - haystack built from the fields a
  // Linux client actually reports (see linux-client/report.go): hostname,
  // client version, IP, OS pretty name, CPU model, service name+version,
  // disk model+type. No publisher/office/domain fields exist on this side.
  function linuxClientMatches(client, query) {
    if (!query) return true;
    const services = (client.services || []).map(item => `${item.name} ${item.version}`).join(' ');
    const disks = (client.disks || []).map(d => `${d.model} ${d.type}`).join(' ');
    const haystack = [
      client.hostname,
      client.clientVersion,
      formatIpAddresses(client),
      client.os && client.os.prettyName,
      client.cpu && client.cpu.model,
      services,
      disks
    ].join(' ').toLowerCase();
    return haystack.indexOf(query.toLowerCase()) !== -1;
  }

  function deleteLinuxClient(hostname) {
    if (!hostname) return;
    const confirmed = window.confirm(`Delete ${hostname} from the inventory dashboard?`);
    if (!confirmed) return;

    fetch(`/api/v1/linux/clients/${encodeURIComponent(hostname)}`, {
      method: 'DELETE',
      cache: 'no-store'
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        state.linuxClients = state.linuxClients.filter(client => client.hostname !== hostname);
        // The select checkbox is Windows-only (see checkboxCell in
        // renderClientsTable), so a Linux hostname can never actually be in
        // state.selectedClients - this delete() is a permanent no-op, kept
        // as a harmless defensive cleanup rather than removed.
        state.selectedClients.delete(hostname);
        // Every view that reads state.linuxClients has to be redrawn, not just the
        // Linux Clients table. Since the Dashboard/Hardware merge, the combined
        // tiles and the merged Hardware section both read getAllClients(), and
        // Linux Services reads state.linuxClients directly - all three kept
        // counting a deleted client until the next 30s poll, and only then if the
        // active view happened to be in linuxDataViews. This is the same set
        // loadLinuxClients re-renders after every fetch.
        renderFilteredClientsTable();
        renderLinuxServicesTable(state.linuxClients);
        renderFilteredHardwarePage();
        renderDashboardTiles();
        byId('generatedAt').textContent = `Updated: ${formatDateTime(new Date().toISOString())}`;
      })
      .catch(error => {
        window.alert(`Failed to delete ${hostname}: ${error.message}`);
      });
  }

  function formatDateTime(value) {
    if (!value) return 'Unknown';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return text(value);
    return date.toLocaleString();
  }

  // Older clients (not yet rebuilt/redeployed) still report installDate as the
  // raw 8-digit YYYYMMDD registry value instead of a formatted date. Reformat
  // it here too so existing reports display correctly without waiting for
  // every agent in the fleet to be updated. Anything that isn't exactly 8
  // digits (including an already-formatted dd.MM.yyyy value) passes through.
  function formatInstallDate(raw) {
    if (!raw || !/^\d{8}$/.test(raw)) return raw;
    const year = raw.slice(0, 4);
    const month = Number(raw.slice(4, 6));
    const day = Number(raw.slice(6, 8));
    if (month < 1 || month > 12 || day < 1 || day > 31) return raw;
    return `${String(day).padStart(2, '0')}.${String(month).padStart(2, '0')}.${year}`;
  }

  function formatIpAddresses(client) {
    const addresses = client.ipAddresses || [];
    if (!Array.isArray(addresses) || addresses.length === 0) return '';
    return addresses.join(', ');
  }

  function formatIpAddressesHtml(client) {
    const addresses = client.ipAddresses || [];
    if (!Array.isArray(addresses) || addresses.length === 0) return '';
    return addresses.map(escapeHtml).join('<br>');
  }

  function escapeHtml(value) {
    return text(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // Same escaping as escapeHtml, but empty/missing values stay empty instead
  // of becoming "Unknown". Used for free-form license fields where a blank
  // cell is the correct representation of "not entered".
  function escapeHtmlOrEmpty(value) {
    const str = value === undefined || value === null ? '' : String(value);
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function isStale(client) {
    // A client just pushed/updated server-side (lastInstalledAtUtc set,
    // see PatchClientReportVersionAfterInstall) genuinely has an old
    // stored report timestamp until its own next check-in - but that's
    // expected, not a problem, so it's deliberately excluded from
    // staleness everywhere this function is used (dashboard tile count,
    // CSV export, row highlighting). The field disappears on its own once
    // a real report lands, so this stops applying automatically too.
    if (client.lastInstalledAtUtc) return false;
    const date = new Date(client.collectedAt || client.sourceUpdatedAt || 0);
    return Number.isNaN(date.getTime()) || ((Date.now() - date.getTime()) / 36e5) > state.staleHours;
  }

  function clientMatches(client, query) {
    if (!query) return true;
    const software = (client.software || []).map(item => `${item.name} ${item.version}`).join(' ');
    const disks = (client.disks || []).map(d => `${d.model} ${d.type}`).join(' ');
    const haystack = [
      client.computerName,
      client.clientVersion,
      client.domain,
      formatIpAddresses(client),
      client.os && client.os.caption,
      client.os && client.os.version,
      client.office && client.office.name,
      client.office && client.office.version,
      client.cpu && client.cpu.name,
      software,
      disks
    ].join(' ').toLowerCase();
    return haystack.indexOf(query.toLowerCase()) !== -1;
  }

  // Matches a client against the merged Clients table's search box,
  // delegating to the existing per-platform matcher since each already
  // knows which fields that platform actually reports (Windows has
  // domain/office/publisher fields Linux has no equivalent for; Linux
  // searches service names where Windows searches software names).
  function allClientMatches(client, query) {
    return clientPlatformLabel(client) === 'Windows' ? clientMatches(client, query) : linuxClientMatches(client, query);
  }

  function safeId(value) {
    let hash = 0;
    const source = String(value);
    for (let index = 0; index < source.length; index += 1) {
      hash = ((hash << 5) - hash) + source.charCodeAt(index);
      hash |= 0;
    }
    return `id-${Math.abs(hash)}`;
  }

  // Pads each dot-separated numeric segment of a version string to a fixed
  // width so a plain lexicographic (string) comparison - all applySort
  // supports - sorts it the same way a true numeric comparison would.
  // Without this, "16.0.14334.20570" sorts BEFORE "16.0.4266.1001" (Office
  // 2021 before Office 2016) because '1' < '4' as the first differing
  // character, even though 14334 > 4266 numerically.
  function versionSortKey(version) {
    return String(version || '')
      .split('.')
      .map(part => /^\d+$/.test(part) ? part.padStart(8, '0') : part)
      .join('.');
  }

  function softwareKey(item) {
    return [item.name || '', item.version || '', item.publisher || ''].join('\u001f').toLowerCase();
  }

  function formatFileSize(bytes) {
    if (bytes == null) return '';
    return bytes >= 1024 * 1024
      ? `${(bytes / (1024 * 1024)).toFixed(1)} MB`
      : `${(bytes / 1024).toFixed(1)} KB`;
  }

  function applySort(arr, valueFn, dir) {
    return arr.slice().sort((a, b) => {
      const av = valueFn(a);
      const bv = valueFn(b);
      if (av == null && bv == null) return 0;
      if (av == null) return 1;
      if (bv == null) return -1;
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av).localeCompare(String(bv), undefined, { sensitivity: 'base' }) * dir;
    });
  }

  // Slices an already-filtered/sorted array to one page and returns
  // pagination metadata. page is clamped into [1, totalPages] so a stale
  // page number (e.g. after a search narrows the result set to fewer
  // pages than the user was previously on) always produces a valid slice
  // instead of an empty one.
  function paginate(arr, page, pageSize) {
    const totalPages = Math.max(1, Math.ceil(arr.length / pageSize));
    const clampedPage = Math.min(Math.max(1, page), totalPages);
    const start = (clampedPage - 1) * pageSize;
    return { items: arr.slice(start, start + pageSize), page: clampedPage, totalPages };
  }

  // Windowed page-number list with '…' gap markers: always keeps page 1,
  // the last page, the current page, and one neighbor on each side of it -
  // everything else collapses into a single '…' per gap so a table with
  // e.g. 40 pages renders a handful of buttons, not 40. Small totals (the
  // common case for most of this app's tables) come back with no gaps at
  // all, e.g. [1,2,3,4,5].
  function buildPagerPageNumbers(current, total) {
    const delta = 1;
    const kept = [];
    for (let i = 1; i <= total; i += 1) {
      if (i === 1 || i === total || (i >= current - delta && i <= current + delta)) {
        kept.push(i);
      }
    }
    const result = [];
    let previous = null;
    kept.forEach(i => {
      if (previous !== null && i - previous > 1) result.push('…');
      result.push(i);
      previous = i;
    });
    return result;
  }

  // Renders a "Prev  1 … 9 10 11 … 20  Next" control into containerId,
  // wiring click handlers that update state.page[tableKey] and invoke
  // onChange (the calling table's own render function) to redraw with the
  // new page. Renders nothing when there's only one page, so small result
  // sets (e.g. a handful of distinct CPU models) don't show a pager that
  // can never do anything.
  function renderPager(containerId, tableKey, page, totalPages, onChange) {
    const container = byId(containerId);
    if (!container) return;
    if (totalPages <= 1) {
      container.innerHTML = '';
      return;
    }
    const pagesHtml = buildPagerPageNumbers(page, totalPages).map(entry => entry === '…'
      ? '<span class="pager-ellipsis">…</span>'
      : `<button class="pager-page-button${entry === page ? ' active' : ''}" type="button" data-pager-page="${entry}"${entry === page ? ' disabled aria-current="page"' : ''} aria-label="Page ${entry}">${entry}</button>`
    ).join('');
    container.innerHTML = `
      <button class="export-button pager-button" type="button" data-pager-prev${page <= 1 ? ' disabled' : ''}>Prev</button>
      <div class="pager-pages">${pagesHtml}</div>
      <button class="export-button pager-button" type="button" data-pager-next${page >= totalPages ? ' disabled' : ''}>Next</button>
    `;
    const prevBtn = container.querySelector('[data-pager-prev]');
    const nextBtn = container.querySelector('[data-pager-next]');
    if (prevBtn) prevBtn.addEventListener('click', () => { state.page[tableKey] = page - 1; onChange(); });
    if (nextBtn) nextBtn.addEventListener('click', () => { state.page[tableKey] = page + 1; onChange(); });
    container.querySelectorAll('[data-pager-page]').forEach(button => {
      button.addEventListener('click', () => { state.page[tableKey] = Number(button.dataset.pagerPage); onChange(); });
    });
  }

  // Measures how many rows of the table rooted at tbodyId fit between its
  // current top position and the bottom of the viewport, reserving room
  // for its pager control. Returns null when the table isn't actually
  // visible yet (its first row has zero height - e.g. right after a tab
  // switch, before layout has settled) so callers can skip updating
  // rather than compute a bogus size from a zero-height row.
  function computeLiveRowsPerPage(tbodyId) {
    const tbody = byId(tbodyId);
    if (!tbody) return null;
    const firstRow = tbody.querySelector('tr:not(.details-row)');
    if (!firstRow) return null;
    const rowHeight = firstRow.offsetHeight;
    if (!rowHeight) return null;
    // Clamped to 0: getBoundingClientRect().top is viewport-relative and
    // goes negative once the page is scrolled past the table - e.g. the
    // user expanded a row's details (state.expandedDetails survives a
    // re-render, see renderFilteredClientsTable) and scrolled down to read
    // them. Left unclamped, a poll-triggered re-render firing at that
    // moment inflates "available" by however far the page is scrolled,
    // which can produce a page size large enough to fit the entire fleet
    // on one page until the user scrolls back near the top.
    const top = Math.max(0, tbody.getBoundingClientRect().top);
    const available = window.innerHeight - top - PAGER_RESERVE_PX;
    return Math.max(MIN_PAGE_SIZE, Math.floor(available / rowHeight));
  }

  function clientSortValue(client, key) {
    switch (key) {
      case 'computerName': return (client.computerName || '').toLowerCase();
      case 'clientVersion': return client.clientVersion || '';
      case 'os': return versionSortKey(client.os && client.os.version) + '\u001f' + ((client.os && client.os.caption) || '').toLowerCase();
      case 'office': return versionSortKey(client.office && client.office.version) + '\u001f' + ((client.office && client.office.name) || '').toLowerCase();
      case 'windowsActivated': return (client.activation && client.activation.windows && client.activation.windows.activated) ? 1 : 0;
      case 'officeActivated': return (client.activation && client.activation.office && client.activation.office.activated) ? 1 : 0;
      case 'wuServiceUnavailable': return client.wuServiceUnavailable ? 0 : 1;
      case 'softwareCount': return (client.software || []).length;
      case 'collectedAt': return new Date(client.collectedAt || client.sourceUpdatedAt || 0).getTime();
      default: return '';
    }
  }

  function linuxClientSortValue(client, key) {
    switch (key) {
      case 'hostname': return (client.hostname || '').toLowerCase();
      case 'clientVersion': return client.clientVersion || '';
      case 'os': return ((client.os && client.os.prettyName) || '').toLowerCase();
      case 'softwareCount': return Array.isArray(client.services) ? client.services.length : 0;
      case 'collectedAt': return new Date(client.collectedAt || client.sourceUpdatedAt || 0).getTime();
      default: return '';
    }
  }

  // Sort value for the merged Clients table. Delegates to the existing
  // per-platform sort-value functions (each already knows that platform's
  // field names), so platform-specific logic isn't duplicated. The keys
  // here are the data-sort-key values on #clientsView's headers and must
  // stay in sync with them. 'office' and 'activation' have no Linux concept
  // - returning null puts Linux rows at the end regardless of direction,
  // which applySort already does for null (see its av == null / bv == null
  // handling, no change needed there).
  function allClientSortValue(client, key) {
    const isWindows = clientPlatformLabel(client) === 'Windows';
    switch (key) {
      case 'name': return isWindows ? clientSortValue(client, 'computerName') : linuxClientSortValue(client, 'hostname');
      case 'clientVersion': return client.clientVersion || '';
      case 'os': return isWindows ? clientSortValue(client, 'os') : linuxClientSortValue(client, 'os');
      case 'office': return isWindows ? clientSortValue(client, 'office') : null;
      case 'activation': return isWindows ? clientSortValue(client, 'windowsActivated') : null;
      // Not exposed as its own clickable column header (the Activation
      // column shows both Windows and Office dots together, and splitting
      // it into two sortable columns is a bigger table-layout change than
      // this needs) - reachable only via the Dashboard's "Office activated"
      // tile setting state.sort.clients directly.
      case 'officeActivation': return isWindows ? clientSortValue(client, 'officeActivated') : null;
      // Not exposed as its own clickable column header either - reachable
      // only via the Dashboard's "WU disabled" tile setting state.sort.clients
      // directly, same as 'officeActivation' above. Linux has no Windows
      // Update service concept, so Linux rows sort to the end (null).
      case 'wuServiceUnavailable': return isWindows ? clientSortValue(client, 'wuServiceUnavailable') : null;
      case 'items': return isWindows ? clientSortValue(client, 'softwareCount') : linuxClientSortValue(client, 'softwareCount');
      case 'collectedAt': return new Date(client.collectedAt || client.sourceUpdatedAt || 0).getTime();
      default: return '';
    }
  }

  function softwareSortValue(group, key) {
    switch (key) {
      case 'name': return (group.name || '').toLowerCase();
      case 'version': return group.version || '';
      case 'publisher': return (group.publisher || '').toLowerCase();
      case 'count': return group.clients.length;
      default: return '';
    }
  }

  function linuxServicesSortValue(group, key) {
    switch (key) {
      case 'name': return (group.name || '').toLowerCase();
      case 'version': return group.version || '';
      case 'count': return group.clients.length;
      default: return '';
    }
  }

  // No 'clockMhz' case: clock is no longer a group-level field (see
  // getCpuGroups) and the merged CPU table has no Clock column to sort by.
  function cpuSortValue(g, key) {
    switch (key) {
      case 'name': return (g.name || '').toLowerCase();
      case 'count': return g.clients.length;
      default: return '';
    }
  }

  function diskSortValue(g, key) {
    switch (key) {
      case 'model': return (g.model || '').toLowerCase();
      case 'type': return (g.type || '').toLowerCase();
      case 'sizeGb': return g.sizeGb || 0;
      case 'count': return g.clients.length;
      default: return '';
    }
  }

  // No 'moduleCount' case: module count is no longer a group-level field
  // (see getRamGroups) and the merged RAM table has no Modules column.
  function ramSortValue(g, key) {
    switch (key) {
      case 'totalMb': return g.totalMb || 0;
      case 'count': return g.clients.length;
      default: return '';
    }
  }

  function licenseSortValue(license, key) {
    switch (key) {
      case 'name': return (license.name || '').toLowerCase();
      case 'version': return (license.version || '').toLowerCase();
      case 'license': return (license.license || '').toLowerCase();
      case 'comment': return (license.comment || '').toLowerCase();
      default: return '';
    }
  }

  function licenseKeySourceSortValue(source, key) {
    switch (key) {
      case 'product': return (source.product || '').toLowerCase();
      case 'registryHive': return (source.registryHive || '').toLowerCase();
      case 'registryPath': return (source.registryPath || '').toLowerCase();
      case 'valueName': return (source.valueName || '').toLowerCase();
      default: return '';
    }
  }

  // installDate is raw YYYYMMDD (see formatInstallDate) - zero-padded and
  // already chronologically sortable as a plain string, no Date parsing
  // needed.
  function clientSoftwareSortValue(item, key) {
    switch (key) {
      case 'name': return (item.name || '').toLowerCase();
      case 'version': return item.version || '';
      case 'publisher': return (item.publisher || '').toLowerCase();
      case 'installDate': return item.installDate || '';
      default: return '';
    }
  }

  function renderSortHeaders() {
    document.querySelectorAll('th[data-sort-key]').forEach(th => {
      const table = th.dataset.sortTable;
      const key = th.dataset.sortKey;
      const current = state.sort[table];
      th.classList.remove('sort-asc', 'sort-desc');
      if (current && current.key === key) {
        th.classList.add(current.dir === 1 ? 'sort-asc' : 'sort-desc');
      }
    });
  }

  // Exported fields (computer names, software titles, license comments, ...)
  // come from client-reported inventory or free-text admin input, not from a
  // fixed set of safe values. A cell starting with =, +, -, or @ is treated
  // as a formula by Excel/Sheets when the file is opened (the classic
  // CSV/formula injection class, CWE-1236). A leading single quote is the
  // standard mitigation: spreadsheet apps treat it as a "this is text" hint
  // and do not display it, so the visible value is unchanged.
  function sanitizeCsvCell(value) {
    return /^[=+\-@]/.test(value) ? "'" + value : value;
  }

  function downloadCsv(filename, rows) {
    const csv = rows.map(row =>
      row.map(cell => {
        const s = sanitizeCsvCell(String(cell == null ? '' : cell));
        return /[";,\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
      }).join(';')
    ).join('\r\n');
    const blob = new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function csvDate() {
    return new Date().toISOString().slice(0, 10);
  }

  // One CSV for the merged Clients table, replacing the former
  // exportClients/exportLinuxClients pair. Columns are the union of the two
  // old sets plus a Platform column (a mixed file without one is
  // ambiguous); a column with no counterpart on a row's platform exports as
  // an empty cell, this file's existing convention for "not applicable".
  // The OS filter is applied here as well as on screen - exporting the full
  // fleet while the table shows one platform would silently return
  // different data than what was asked for.
  function exportClients() {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.clients;
    const items = applySort(
      filterClientsByOs(getAllClients(), state.osFilter.clients).filter(c => allClientMatches(c, query)),
      c => allClientSortValue(c, sortKey), sortDir
    );
    const rows = [['Computer', 'Platform', 'Domain', 'IP Addresses', 'Client Version', 'OS', 'OS Version', 'Build', 'Office', 'Office Version', 'Windows Activated', 'Office Activated', 'Software/Services', 'Collected', 'Stale', 'CPU', 'RAM', 'Disks', 'USB Storage', 'AD Description']].concat(
      items.map(c => {
        const isWindows = clientPlatformLabel(c) === 'Windows';
        const os = c.os || {};
        const office = c.office || {};
        const activation = c.activation || {};
        const winAct = activation.windows || {};
        const officeAct = activation.office || {};
        const cpu = c.cpu || {};
        const ramText = c.ramTotalMb ? (c.ramTotalMb >= 1024 ? Math.round(c.ramTotalMb / 1024) + ' GB' : c.ramTotalMb + ' MB') : '';
        const disksText = (c.disks || []).map(d => (d.type || '') + ' ' + (d.sizeGb ? d.sizeGb + ' GB' : '') + ' ' + (d.model || '')).join(', ').trim();
        return [
          (isWindows ? c.computerName : c.hostname) || '', clientPlatformLabel(c),
          isWindows ? (c.domain || '') : '', formatIpAddresses(c),
          c.clientVersion ? 'v' + c.clientVersion : '',
          (isWindows ? os.caption : os.prettyName) || '',
          isWindows ? (os.version || '') : '',
          isWindows ? (os.buildNumber || '') : '',
          isWindows ? (office.name || '') : '',
          isWindows ? (office.version || '') : '',
          isWindows ? (winAct.activated ? 'Yes' : 'No') : '',
          isWindows ? (officeAct.activated ? 'Yes' : 'No') : '',
          isWindows ? (c.software || []).length : (Array.isArray(c.services) ? c.services.length : 0),
          formatDateTime(c.collectedAt || c.sourceUpdatedAt),
          isStale(c) ? 'Yes' : 'No',
          (isWindows ? cpu.name : cpu.model) || '', ramText, disksText,
          (isWindows && state.showUsbStorageIndicator) ? (c.hasUsbStorage ? 'Yes' : 'No') : '',
          state.adDescriptionSyncEnabled ? (c.adSyncStatus === 'not-found' ? 'Not found in AD' : c.adSyncStatus === 'error' ? 'AD unreachable' : (c.adDescription || '')) : (c.adDescription || '')
        ];
      })
    );
    downloadCsv('clients-' + csvDate() + '.csv', rows);
  }

  function exportLinuxServices() {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.linuxServices;
    const groups = applySort(getLinuxServicesGroups(state.linuxClients).filter(g => linuxServicesMatches(g, query)), g => linuxServicesSortValue(g, sortKey), sortDir);
    const rows = [['Service', 'Version', 'Installations', 'Computers']].concat(
      groups.map(g => [g.name, g.version, g.clients.length, g.clients.map(c => c.hostname + (c.active === false ? ' (inactive)' : '')).join(', ')])
    );
    downloadCsv('linux-services-' + csvDate() + '.csv', rows);
  }

  function exportSoftware() {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.software;
    const groups = applySort(getSoftwareGroups(state.clients).filter(g => softwareMatches(g, query)), g => softwareSortValue(g, sortKey), sortDir);
    const rows = [['Software', 'Version', 'Publisher', 'Installations', 'Computers']].concat(
      groups.map(g => [g.name, g.version, g.publisher, g.clients.length, g.clients.map(c => c.computerName).join(', ')])
    );
    downloadCsv('software-' + csvDate() + '.csv', rows);
  }

  // Computers are exported as "NAME (Platform)" now that one row can list
  // machines from both platforms - the Clock GHz / Modules columns are gone
  // because those fields are no longer group-level (see getCpuGroups /
  // getRamGroups); their per-computer values live in the expanded row on
  // screen and are deliberately not flattened into the CSV.
  function exportHardwareCpu() {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.hwCpu;
    const groups = applySort(
      getCpuGroups(filterClientsByOs(getAllClients(), state.osFilter.hardware)).filter(g => hwMatches([g.name].concat(g.clients.map(c => clientDisplayName(c))).join(' '), query)),
      g => cpuSortValue(g, sortKey), sortDir
    );
    const rows = [['Model', 'Machines', 'Computers']].concat(
      groups.map(g => [g.name, g.clients.length, g.clients.map(c => `${clientDisplayName(c)} (${clientPlatformLabel(c)})`).join(', ')])
    );
    downloadCsv('hardware-cpu-' + csvDate() + '.csv', rows);
  }

  function exportHardwareDisk() {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.hwDisk;
    const groups = applySort(
      getDiskGroups(filterClientsByOs(getAllClients(), state.osFilter.hardware)).filter(g => hwMatches([g.model, g.type].concat(g.clients.map(c => clientDisplayName(c))).join(' '), query)),
      g => diskSortValue(g, sortKey), sortDir
    );
    const rows = [['Model', 'Type', 'Size GB', 'USB', 'Machines', 'Computers']].concat(
      groups.map(g => [g.model, g.type, g.sizeGb || '', g.usb ? 'Yes' : 'No', g.clients.length, g.clients.map(c => `${clientDisplayName(c)} (${clientPlatformLabel(c)})`).join(', ')])
    );
    downloadCsv('hardware-storage-' + csvDate() + '.csv', rows);
  }

  function exportHardwareRam() {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.hwRam;
    const groups = applySort(
      getRamGroups(filterClientsByOs(getAllClients(), state.osFilter.hardware)).filter(g => hwMatches([g.totalGb].concat(g.clients.map(c => clientDisplayName(c))).join(' '), query)),
      g => ramSortValue(g, sortKey), sortDir
    );
    const rows = [['Total RAM', 'Machines', 'Computers']].concat(
      groups.map(g => [g.totalGb, g.clients.length, g.clients.map(c => `${clientDisplayName(c)} (${clientPlatformLabel(c)})`).join(', ')])
    );
    downloadCsv('hardware-ram-' + csvDate() + '.csv', rows);
  }

  function exportLicenses() {
    const { key: sortKey, dir: sortDir } = state.sort.licenses;
    const items = applySort(state.licenses, l => licenseSortValue(l, sortKey), sortDir);
    const rows = [['Name', 'Version', 'License', 'Comment', 'Computers']].concat(
      items.map(l => [l.name || '', l.version || '', l.license || '', l.comment || '', (l.computers || []).join(', ')])
    );
    downloadCsv('licenses-' + csvDate() + '.csv', rows);
  }

  function normalizeClientReport(client) {
    const result = { ...client };
    const normalizeText = item => {
      const copy = { ...item };
      for (const field of ['computerName', 'hostname', 'domain', 'clientVersion', 'name', 'version', 'publisher', 'model', 'type', 'manufacturer', 'partNumber', 'prettyName']) {
        if (copy[field] != null && typeof copy[field] !== 'string') copy[field] = '';
      }
      return copy;
    };
    for (const field of ['software', 'services', 'ramModules', 'disks', 'licenses', 'wsusMissingUpdates']) {
      result[field] = Array.isArray(client[field])
        ? client[field].filter(item => item && typeof item === 'object' && !Array.isArray(item)).map(normalizeText) : [];
    }
    result.ipAddresses = Array.isArray(client.ipAddresses) ? client.ipAddresses.filter(item => typeof item === 'string') : [];
    for (const field of ['os', 'cpu', 'office', 'activation']) {
      if (!result[field] || typeof result[field] !== 'object' || Array.isArray(result[field])) result[field] = {};
      result[field] = normalizeText(result[field]);
    }
    return normalizeText(result);
  }

  function getClientSoftware(client) {
    const seen = new Set();
    const result = [];
    (Array.isArray(client.software) ? client.software : []).filter(item => item && typeof item === 'object').forEach(item => {
      const key = softwareKey(item);
      if (!seen.has(key)) {
        seen.add(key);
        result.push(item);
      }
    });
    return result;
  }

  function deleteClient(computerName) {
    if (!computerName) return;
    const confirmed = window.confirm(`Delete ${computerName} from the inventory dashboard?`);
    if (!confirmed) return;

    fetch(`/api/v1/clients/${encodeURIComponent(computerName)}`, {
      method: 'DELETE',
      cache: 'no-store'
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        state.clients = state.clients.filter(client => client.computerName !== computerName);
        // Same reasoning as deleteLinuxClient's own cleanup above.
        state.selectedClients.delete(computerName);
        byId('generatedAt').textContent = `Updated: ${formatDateTime(new Date().toISOString())}`;
        render();
      })
      .catch(error => {
        window.alert(`Failed to delete ${computerName}: ${error.message}`);
      });
  }

  function renderAttemptRows(jobId, index, attempts) {
    if (!attempts || attempts.length === 0) return '';
    const key = 'attempt:' + jobId + ':' + index;
    const isHidden = state.expandedDetails.has(key) ? '' : 'hidden';
    const rows = attempts.map(attempt => `<tr>
        <td>${escapeHtml(attempt.protocol)}</td>
        <td>${escapeHtml(attempt.status)}</td>
        <td>${escapeHtml(attempt.message)}</td>
        <td><pre class="install-output">${escapeHtml((attempt.error || attempt.output || '').trim())}</pre></td>
      </tr>`).join('');
    return `<tr class="details-row ${isHidden}" data-attempt-details="${index}" data-attempt-job="${escapeHtml(jobId)}">
        <td colspan="4">
          <div class="details">
            <table class="nested-table install-results-table">
              <thead><tr><th>Protocol</th><th>Status</th><th>Message</th><th>Output</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </td>
      </tr>`;
  }

  function renderInstallJob(job) {
    const results = job.results || [];
    const rows = results.map((result, index) => {
      // Trust-and-retry reads the ssh attempt's host-key fields, which
      // mirror onto the summary result when ssh is the last attempt tried
      // (see RunUnifiedInstallTarget) - unchanged shape from before the
      // Windows/Linux merge, just now reachable from any mode. Gated to
      // the job Client Actions itself started: it submits Deploy >
      // Actions' own form fields (installSshAuthMode/installSshUsername/
      // installSshPassword/etc via trustHostKeyAndRetry), which don't
      // match whatever credentials Deploy > Updates' Linux push actually
      // used - showing it for an Updates-started job would silently
      // resubmit the wrong account. All jobs now share one detail panel
      // (installHistoryJobDetail), so this checks the job's own id
      // (state.installJobId, set only by startClientActionJob and
      // trustHostKeyAndRetry) instead of which panel it used to render into.
      let trustControl = '';
      if (job.id === state.installJobId) {
        if (result.hostKeyStatus && result.hostKeyFingerprint) {
          trustControl = `<button class="link-button trust-host-key-button" type="button"
             data-trust-host="${escapeHtml(result.target)}"
             data-trust-fingerprint="${escapeHtml(result.hostKeyFingerprint)}">Trust and retry</button>`;
        } else if (result.hostKeyStatus) {
          trustControl = `<span class="trust-host-key-manual">
             <input type="text" class="trust-fingerprint-input" placeholder="SHA256:..." data-trust-host-input="${escapeHtml(result.target)}">
             <button class="link-button trust-host-key-button" type="button" data-trust-host-manual="${escapeHtml(result.target)}">Trust and retry</button>
           </span>`;
        }
      }
      const hostKeyBadge = result.hostKeyStatus === 'changed'
        ? '<span class="usb-badge">HOST KEY CHANGED</span>'
        : (result.hostKeyStatus === 'unknown' ? '<span class="usb-badge">HOST KEY UNKNOWN</span>' : '');
      const credentialFallbackBadge = result.sshCredentialFallback
        ? `<span class="usb-badge">FELL BACK TO ${escapeHtml((result.sshCredentialFallbackFrom === 'key' ? 'PASSWORD' : 'SSH KEY'))}</span>`
        : '';
      const attempts = result.attempts || [];
      const hasMultipleAttempts = attempts.length > 1;
      const targetCell = hasMultipleAttempts
        ? `<button class="link-button" type="button" data-attempt-toggle="${index}" data-attempt-job="${escapeHtml(job.id)}">${escapeHtml(result.target)}</button>`
        : escapeHtml(result.target);
      const protocolNote = result.protocol ? ` (${escapeHtml(result.protocol)})` : '';
      return `<tr>
      <td>${targetCell}</td>
      <td>${escapeHtml(result.status)}${protocolNote}${hostKeyBadge}${credentialFallbackBadge}</td>
      <td>${escapeHtml(result.message)}</td>
      <td><pre class="install-output">${escapeHtml((result.error || result.output || '').trim())}</pre>${trustControl}</td>
    </tr>${renderAttemptRows(job.id, index, hasMultipleAttempts ? attempts : null)}`;
    }).join('');

    const statusElement = byId('installHistoryJobDetail');
    // innerHTML replacement below recreates .install-results from scratch,
    // which would silently reset its scroll position to the top on every
    // poll tick (every 3s while a job runs) - capture it first and restore
    // it after so a user reading further down a long target list doesn't
    // keep getting yanked back to the top.
    const previousResults = statusElement.querySelector('.install-results');
    const previousScrollTop = previousResults ? previousResults.scrollTop : 0;

    // Same innerHTML-replacement problem hits the manual host-key
    // fingerprint inputs (one per target still needing a host key trusted -
    // see trustControl above): a user mid-typing a SHA256 fingerprint when
    // a poll tick fires would otherwise have it silently wiped, and lose
    // focus/cursor position too. Capture every input's value keyed by its
    // target (there can be more than one), plus which one had focus and
    // where the cursor was, before the replacement destroys them all.
    const previousFingerprintValues = new Map();
    let focusedFingerprintTarget = null;
    let focusedSelectionStart = null;
    let focusedSelectionEnd = null;
    statusElement.querySelectorAll('.trust-fingerprint-input').forEach(input => {
      const target = input.dataset.trustHostInput;
      previousFingerprintValues.set(target, input.value);
      if (input === document.activeElement) {
        focusedFingerprintTarget = target;
        focusedSelectionStart = input.selectionStart;
        focusedSelectionEnd = input.selectionEnd;
      }
    });

    statusElement.classList.remove('empty');
    statusElement.innerHTML = `<div class="job-header">
        <strong>Job ${escapeHtml(job.id)}</strong>
        <span>${escapeHtml(job.action || 'install')}</span>
        <span>${escapeHtml(job.status)}</span>
      </div>
      <div class="install-results">
        <table class="nested-table install-results-table">
          <thead><tr><th>Target</th><th>Status</th><th>Message</th><th>Output</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="4" class="empty">Waiting for results.</td></tr>'}</tbody>
        </table>
      </div>`;

    const newResults = statusElement.querySelector('.install-results');
    if (newResults) newResults.scrollTop = previousScrollTop;

    statusElement.querySelectorAll('.trust-fingerprint-input').forEach(input => {
      const target = input.dataset.trustHostInput;
      if (previousFingerprintValues.has(target)) {
        input.value = previousFingerprintValues.get(target);
      }
      if (target === focusedFingerprintTarget) {
        input.focus();
        input.setSelectionRange(focusedSelectionStart, focusedSelectionEnd);
      }
    });

    statusElement.querySelectorAll('[data-trust-host]').forEach(button => {
      button.addEventListener('click', () => trustHostKeyAndRetry(button.dataset.trustHost, button.dataset.trustFingerprint));
    });
    statusElement.querySelectorAll('[data-trust-host-manual]').forEach(button => {
      button.addEventListener('click', () => {
        const host = button.dataset.trustHostManual;
        const input = statusElement.querySelector(`[data-trust-host-input="${CSS.escape(host)}"]`);
        const fingerprint = input ? input.value.trim() : '';
        if (!fingerprint) {
          window.alert('Enter the host key fingerprint (e.g. SHA256:...) before trusting it.');
          return;
        }
        trustHostKeyAndRetry(host, fingerprint);
      });
    });
  }

  // The single "Saved client action logs" card in History & Logs > Task History > Agent Push Jobs.
  // Every job (Windows, Linux, or mixed "auto" targets) now comes
  // from one list (state.installJobs, populated by loadInstallHistory) -
  // each job's own `mode` field labels its row, newest job first.
  function renderMergedInstallHistory() {
    // A job file saved before this phase shipped has no "mode" key at
    // all (GetStringValue returns "" for a missing key) - this directory
    // only ever held Windows/WinRM job files pre-merge, so a blank mode
    // unambiguously means a legacy Windows job, not "Auto".
    const platformLabel = job => job.mode === 'force-linux' ? 'Linux' : (job.mode === 'auto' ? 'Auto' : 'Windows');
    const entries = (state.installJobs || []).map(job => ({ job, platform: platformLabel(job) }))
      .sort((a, b) => new Date(b.job.createdAt) - new Date(a.job.createdAt));

    const loadError = state.installJobsError;

    if (entries.length === 0) {
      byId('installHistory').classList.add('empty');
      byId('installHistory').textContent = loadError
        ? `Saved client action logs are not available: ${loadError}`
        : 'No saved client action logs.';
      return;
    }

    const errorNotice = loadError
      ? `<p class="cert-hint">Client action logs unavailable: ${escapeHtml(loadError)}</p>`
      : '';

    const rows = entries.map(({ job, platform }) => `<tr>
      <td><small class="platform-tag">${escapeHtml(platform)}</small></td>
      <td><button class="link-button" type="button" data-action-job="${escapeHtml(job.id)}">${escapeHtml(job.id)}</button></td>
      <td>${escapeHtml(job.action || 'install')}</td>
      <td>${escapeHtml(job.status)}</td>
      <td>${escapeHtml(formatDateTime(job.createdAt))}</td>
      <td>${escapeHtml(formatDateTime(job.completedAt))}</td>
      <td>${escapeHtml(job.targetCount)}</td>
      <td>${escapeHtml(job.failedCount)}</td>
      <td>${escapeHtml(job.retentionDays)}</td>
    </tr>`).join('');

    // Rebuilding .install-history-results from scratch (its own
    // max-height/overflow scroll box) resets scroll to the top - now that
    // this runs on every poll tick (every 3s while a job runs), not just
    // on subview open, capture and restore it the same way renderInstallJob
    // already does for .install-results, so a user reading further down a
    // long job list doesn't keep getting yanked back to the top.
    const previousHistoryResults = byId('installHistory').querySelector('.install-history-results');
    const previousHistoryScrollTop = previousHistoryResults ? previousHistoryResults.scrollTop : 0;

    byId('installHistory').classList.remove('empty');
    byId('installHistory').innerHTML = `<h2 class="settings-block-title">Saved client action logs</h2>
      ${errorNotice}
      <div class="install-history-results">
        <table class="nested-table install-history-table">
          <thead><tr><th>Mode</th><th>Job</th><th>Action</th><th>Status</th><th>Started</th><th>Completed</th><th>Targets</th><th>Failed</th><th>Retention</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;

    const newHistoryResults = byId('installHistory').querySelector('.install-history-results');
    if (newHistoryResults) newHistoryResults.scrollTop = previousHistoryScrollTop;

    document.querySelectorAll('[data-action-job]').forEach(button => {
      button.addEventListener('click', () => {
        state.installHistorySelectedJobId = button.dataset.actionJob;
        // No timerKey of our own here - a history-table click just wants a
        // one-time render of whichever job was clicked. Passing the
        // default ('installPollTimer') would incorrectly clear a
        // DIFFERENT, still-running Client Actions job's timer the moment
        // this fetch resolves 'completed' for the CLICKED job -
        // state[timerKey] doesn't know which job it belongs to. null makes
        // state[null] (undefined) always falsy, so this call can never
        // touch any job's poll timer, only render the one snapshot.
        pollInstallJob(state.installHistorySelectedJobId, loadInstallHistory, null);
      });
    });
  }

  function loadInstallHistory() {
    fetch('/api/v1/client-install', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.installJobs = data.jobs || [];
        state.installJobsError = null;
        renderMergedInstallHistory();
      })
      .catch(error => {
        state.installJobsError = error.message;
        renderMergedInstallHistory();
      });
  }

  function clearInstallHistory() {
    if (!window.confirm('Clear the entire Installs log? This cannot be undone.')) return;
    byId('installHistoryClearButton').disabled = true;
    fetch('/api/v1/client-install', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Clear failed');
        loadInstallHistory();
      })
      .catch(error => {
        window.alert(`Clear failed: ${error.message}`);
      })
      .finally(() => {
        byId('installHistoryClearButton').disabled = false;
      });
  }

  function pollInstallJob(jobId, onComplete = loadInstallHistory, timerKey = 'installPollTimer', onProgress = null) {
    fetch(`/api/v1/client-install/${encodeURIComponent(jobId)}`, { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(job => {
        if (jobId === state.installHistorySelectedJobId) {
          renderInstallJob(job);
        }
        if (onProgress) onProgress(job);
        // Keeps the history table's row for this job (status/completedAt/
        // failedCount) current while it runs, regardless of which job (if
        // any) is currently selected in the detail panel above.
        loadInstallHistory();
        if (job.status === 'completed' && state[timerKey]) {
          window.clearInterval(state[timerKey]);
          state[timerKey] = null;
          onComplete();
        }
        // After any timer-clearing above, so a job's own completion is
        // reflected in the same tick it happens on.
        updateFleetActionsBadge();
        updateSoftwarePushBadge();
      })
      .catch(error => {
        if (jobId === state.installHistorySelectedJobId) {
          byId('installHistoryJobDetail').textContent = `Install job status is not available: ${error.message}`;
        }
      });
  }

  // Counts the currently-active install/uninstall poll timer (0 or 1) -
  // the only visible indicator that an Agent Actions > Actions job is
  // running once its own trigger button stopped showing inline progress
  // (see startClientActionJob). Matches the existing updatesBadge/
  // linuxUpdatesBadge look (.nav-badge).
  function updateFleetActionsBadge() {
    const badge = byId('fleetActionsBadge');
    if (state.installPollTimer) {
      badge.textContent = '1';
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }

  // Counts currently-active Windows/Linux update-push poll timers (0-2) -
  // the only visible indicator that an Agent Actions > Push & Schedule job
  // is running once its own trigger button stopped showing inline progress
  // (see startMergedUpdatesPush). Matches the existing updatesBadge/
  // linuxUpdatesBadge look (.nav-badge).
  function updateSoftwarePushBadge() {
    const count = [state.updatePollTimer, state.linuxUpdatesPollTimer].filter(Boolean).length;
    const badge = byId('softwarePushBadge');
    if (count > 0) {
      badge.textContent = String(count);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }

  // SSH credential source for Deploy > Updates - global hides both fields
  // (saved account, AD fallback), manual shows both, key shows only the
  // username. Same value set/behavior as Deploy > Actions' installSshAuthMode.
  function updateLinuxUpdatesAuthModeFieldsUi() {
    const mode = byId('linuxUpdatesAuthMode').value;
    byId('linuxUpdatesCredentialsField').classList.toggle('hidden', mode === 'global');
    byId('linuxUpdatesPasswordField').classList.toggle('hidden', mode !== 'manual');
  }

  function updateInstallTrustNewHostKeysUi() {
    const trustChecked = byId('installTrustNewHostKeys').checked;
    byId('installAcknowledgeHostKeyRiskField').classList.toggle('hidden', !trustChecked);
    if (!trustChecked) {
      byId('installAcknowledgeHostKeyRisk').checked = false;
    }
    const acknowledgeChecked = byId('installAcknowledgeHostKeyRisk').checked;
    byId('installButton').disabled = trustChecked && !acknowledgeChecked;
  }

  // The Preferred subnet field on this page and on Client updates both edit
  // the SAME saved server setting (see Settings > Linux > Linux client
  // targeting) - this only pre-fills the current value; saving goes through
  // saveInstallPreferredSubnet below.
  function loadInstallPreferredSubnet() {
    fetch('/api/v1/server/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('installPreferredSubnet').value = data.preferredLinuxSubnet || '';
        // Deploy > Actions has no install-path field of its own (removed in
        // v0.54.0 - the server already falls back to this same setting when
        // the request omits it) - shown read-only here so an uninstall's
        // actual target isn't a guess. Doesn't help if a specific client was
        // installed under a path this setting no longer matches (the server
        // has no per-client record of what path it was actually installed
        // under), only the hint text says so.
        byId('installEffectiveLinuxPath').textContent = data.linuxDefaultInstallPath || '/opt/windows-inventory-lite';
      })
      .catch(() => {});
  }

  function saveInstallPreferredSubnet() {
    const preferredLinuxSubnet = byId('installPreferredSubnet').value.trim();
    byId('installPreferredSubnetSaveButton').disabled = true;
    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preferredLinuxSubnet })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
      })
      .catch(error => {
        window.alert(`Failed to save preferred subnet: ${error.message}`);
      })
      .finally(() => {
        byId('installPreferredSubnetSaveButton').disabled = false;
      });
  }

  function trustHostKeyAndRetry(host, fingerprint) {
    fetch('/api/v1/linux-client-install/trust-host-key', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, port: 22, fingerprint })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, status: response.status, data })))
      .then(({ ok, status, data }) => {
        if (!ok) throw new Error(data.error || `HTTP ${status}`);

        const serverUrl = `${window.location.origin}/api/v1/inventory`;
        const intervalHours = Number(byId('installIntervalHours').value) || 6;
        const statusIntervalMinutes = Number(byId('installStatusIntervalMinutes').value) || 30;
        const sshAuthMode = byId('installSshAuthMode').value;
        const sshUsername = sshAuthMode === 'global' ? '' : byId('installSshUsername').value.trim();
        const sshPassword = sshAuthMode === 'manual' ? byId('installSshPassword').value : '';

        return fetch('/api/v1/client-install', {
          method: 'POST',
          cache: 'no-store',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targets: host, mode: 'force-linux', serverUrl, intervalHours, statusIntervalMinutes, sshAuthMode, sshUsername, sshPassword, trustNewHostKeys: false, acknowledgeHostKeyRisk: false })
        });
      })
      .then(response => response.json().then(data => ({ ok: response.ok, status: response.status, data })))
      .then(({ ok, status, data }) => {
        if (!ok) throw new Error(data.error || `HTTP ${status}`);
        state.installJobId = data.jobId;
        state.installHistorySelectedJobId = state.installJobId;
        if (state.installPollTimer) window.clearInterval(state.installPollTimer);
        pollInstallJob(state.installJobId);
        state.installPollTimer = window.setInterval(() => pollInstallJob(state.installJobId), 3000);
        updateFleetActionsBadge();
        updateSoftwarePushBadge();
      })
      .catch(error => {
        byId('installHistoryJobDetail').textContent = `Trust and retry failed: ${error.message}`;
      });
  }

  // Single source of truth for Deploy > Actions' field visibility - it
  // used to be two independent functions (one for the Install/Uninstall
  // action, one for the Auto/Force Windows/Force Linux mode), but 5
  // fields carry BOTH an .install-only class and a .mode-*-field class,
  // so whichever function ran last silently clobbered the other's
  // decision (found live during Phase 3's final review: the SSH
  // host-key-risk acknowledgement checkbox was visible on a fresh page
  // load, and toggling Action after picking Force Windows could resurrect
  // Linux-only fields and even leave the submit button permanently
  // disabled). One function, one pass, always both inputs.
  function updateInstallFieldVisibility() {
    const isInstall = byId('clientAction').value === 'install';
    const mode = byId('clientActionMode').value;
    document.querySelectorAll('#installView .install-only, #installView .mode-windows-field, #installView .mode-linux-field').forEach(element => {
      const hideByAction = element.classList.contains('install-only') && !isInstall;
      const hideByMode = (element.classList.contains('mode-windows-field') && mode === 'force-linux')
        || (element.classList.contains('mode-linux-field') && mode === 'force-windows');
      element.classList.toggle('hidden', hideByAction || hideByMode);
    });
    byId('installButton').textContent = isInstall ? 'Install client' : 'Uninstall client';
    // "Trust new host keys automatically" is Force Linux only, not Auto -
    // the server rejects the combination outright (bulk-auto-trusting an
    // SSH host key the operator never deliberately identified as Linux,
    // just because it happened to answer on port 22, is a real exposure
    // widening - see StartClientAction's own check). Hidden here on top
    // of the .mode-linux-field pass above, which only ever hides it for
    // Force Windows.
    byId('installTrustNewHostKeysField').classList.toggle('hidden', mode !== 'force-linux');
    // Also reset whenever the field above just got hidden (leaving
    // Install, or leaving Force Linux specifically - not just Force
    // Windows): these two checkboxes have no meaning once hidden, and
    // their .checked state otherwise survives a mode switch invisibly
    // (the checkbox itself being hidden doesn't uncheck it), which is
    // exactly what let a stale "trust new host keys" from a prior Force
    // Linux selection disable the submit button after switching away.
    if (!isInstall || mode !== 'force-linux') {
      byId('installTrustNewHostKeys').checked = false;
      byId('installAcknowledgeHostKeyRisk').checked = false;
    }
    // installWinRmUsernameField/installWinRmPasswordField carry their own
    // credential-source-based visibility rule on top of .mode-windows-field -
    // only re-derive it when the mode pass above didn't already hide them,
    // or a Force Linux selection would get silently re-shown regardless of
    // the (irrelevant) credential source.
    if (mode !== 'force-linux') {
      const winRmManual = byId('installWinRmAuthMode').value === 'manual';
      byId('installWinRmUsernameField').classList.toggle('hidden', !winRmManual);
      byId('installWinRmPasswordField').classList.toggle('hidden', !winRmManual);
    }
    // Same idea for installSshCredentialsField/installSshPasswordField,
    // now driven by the three-way Global/Manual/SSH key dropdown instead
    // of the old ad/credentials/key one - Global shows neither field,
    // Manual shows both, SSH key shows only the username.
    if (mode !== 'force-windows') {
      const sshMode = byId('installSshAuthMode').value;
      byId('installSshCredentialsField').classList.toggle('hidden', sshMode === 'global');
      byId('installSshPasswordField').classList.toggle('hidden', sshMode !== 'manual');
    }
    updateInstallTrustNewHostKeysUi();
  }

  // Global uses the saved Client Update account (or AD as a fallback);
  // Manual shows the username/password fields for a one-off override -
  // same show/hide convention Operations > Agent Actions > Actions'
  // installWinRmAuthMode uses. No Save/Delete here any more (moved to
  // Settings > Credentials > Windows Client update credentials, mirroring
  // Agent Actions' own credential block, which never had an in-page save
  // either) - Manual mode's fields are purely "what to send for this one
  // push," never persisted from here.
  function updateUpdatesCredentialFieldVisibility() {
    const manual = byId('updatesWinRmAuthMode').value === 'manual';
    byId('updatesWinRmUsernameField').classList.toggle('hidden', !manual);
    byId('updatesWinRmPasswordField').classList.toggle('hidden', !manual);
  }

  function loadLinuxUpdateCredentials() {
    fetch('/api/v1/linux-client-updates/credentials', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('linuxCredsUsername').value = data.username || '';
        applyPasswordPlaceholder('linuxCredsPassword', !!data.hasPassword, 'leave blank to keep the current one');
        byId('linuxSshKeyStatus').textContent = data.hasStoredKey
          ? `Key configured, uploaded ${formatDateTime(data.keyUploadedAtUtc)}`
          : 'No key configured.';
        byId('linuxSshKeyDeleteButton').disabled = !data.hasStoredKey;
        byId('linuxAuthPriority').value = data.authPriority || 'key-first';
      })
      .catch(error => {
        showSavedMessage(byId('linuxCredsMessage'), `Status unavailable: ${error.message}`, true);
        byId('linuxSshKeyStatus').textContent = 'Status unavailable.';
        byId('linuxSshKeyDeleteButton').disabled = true;
      });
  }

  function loadLinuxSshToolsStatus() {
    fetch('/api/v1/server/linux-ssh-tools-status', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        const statusElement = byId('linuxSshToolsStatus');
        if (data.plinkFound && data.pscpFound) {
          statusElement.textContent = 'plink.exe/pscp.exe found - both password- and key-based SSH push are available.';
        } else {
          statusElement.textContent = 'plink.exe/pscp.exe not found - both password- and key-based SSH push will fail. See deploy\\linux-client\\NOTICE for how to obtain them.';
        }
      })
      .catch(error => {
        byId('linuxSshToolsStatus').textContent = `SSH tools status unavailable: ${error.message}`;
      });
  }

  function saveLinuxUpdateCredentials() {
    const username = byId('linuxCredsUsername').value.trim();
    const password = byId('linuxCredsPassword').value;
    const authPriority = byId('linuxAuthPriority').value;

    byId('linuxCredsSaveButton').disabled = true;
    fetch('/api/v1/linux-client-updates/credentials', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, authPriority })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        byId('linuxCredsPassword').value = '';
        showSavedMessage(byId('linuxCredsMessage'), 'Saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('linuxCredsMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxCredsSaveButton').disabled = false;
      });
  }

  function clearLinuxUpdateCredentials() {
    const confirmed = window.confirm('Delete the saved Linux update username/password?');
    if (!confirmed) return;

    byId('linuxCredsClearButton').disabled = true;
    fetch('/api/v1/linux-client-updates/credentials', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clear: true })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Delete failed');
        byId('linuxCredsUsername').value = '';
        byId('linuxCredsPassword').value = '';
        showSavedMessage(byId('linuxCredsMessage'), 'Deleted.', false);
      })
      .catch(error => {
        showSavedMessage(byId('linuxCredsMessage'), `Delete failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxCredsClearButton').disabled = false;
      });
  }

  function uploadLinuxSshKey() {
    const fileInput = byId('linuxSshKeyFile');
    const file = fileInput.files && fileInput.files[0];

    if (!file) {
      window.alert('Choose a private key file.');
      return;
    }

    byId('linuxSshKeyUploadButton').disabled = true;
    byId('linuxSshKeyMessage').className = 'pkg-message hidden';

    fileToBase64(file)
      .then(keyBase64 => fetch('/api/v1/server/linux-ssh-key', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ keyBase64 })
      }))
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Upload failed');
        fileInput.value = '';
        loadLinuxUpdateCredentials();
        const risks = data.risks || [];
        const el = byId('linuxSshKeyMessage');
        el.textContent = risks.length
          ? `Key uploaded with ${risks.length} risk(s): ${risks.join(' ')}`
          : 'Key uploaded.';
        el.className = 'pkg-message' + (risks.length ? ' error' : '');
      })
      .catch(error => {
        const el = byId('linuxSshKeyMessage');
        el.textContent = `Upload failed: ${error.message}`;
        el.className = 'pkg-message error';
      })
      .finally(() => {
        byId('linuxSshKeyUploadButton').disabled = false;
      });
  }

  function deleteLinuxSshKey() {
    const confirmed = window.confirm('Delete the configured SSH key? Pushes using "SSH key" auth mode will fail until a new key is uploaded.');
    if (!confirmed) return;

    byId('linuxSshKeyDeleteButton').disabled = true;
    fetch('/api/v1/server/linux-ssh-key', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Delete failed');
        loadLinuxUpdateCredentials();
        const el = byId('linuxSshKeyMessage');
        el.textContent = 'Key deleted.';
        el.className = 'pkg-message';
      })
      .catch(error => {
        const el = byId('linuxSshKeyMessage');
        el.textContent = `Delete failed: ${error.message}`;
        el.className = 'pkg-message error';
      })
      .finally(() => {
        byId('linuxSshKeyDeleteButton').disabled = false;
      });
  }

  // onlyMissing=false: every AD computer in the configured scope.
  // onlyMissing=true: the same AD list, filtered (client-side, against the
  // already-loaded state.clients) down to computers with no reporting
  // client yet - no new server endpoint needed, both buttons share the
  // exact same GET /api/v1/ad/computers call and its warnings/error
  // handling.
  function loadTargetsFromAd(onlyMissing) {
    const messageElement = byId('installAdMessage');
    byId('installLoadAdAllButton').disabled = true;
    byId('installLoadAdMissingButton').disabled = true;

    fetch('/api/v1/ad/computers', { cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'AD search failed');

        let computers = data.computers || [];
        const warnings = data.warnings || [];
        const totalFound = computers.length;

        if (onlyMissing) {
          const known = new Set(getAllClients().map(c => (clientDisplayName(c) || '').toLowerCase()));
          computers = computers.filter(name => !known.has(name.toLowerCase()));
        }

        if (computers.length === 0) {
          const noneMessage = onlyMissing && totalFound > 0
            ? 'Every computer in the configured scope already has a reporting client.'
            : 'No computers found for the configured scope.';
          const lines = [noneMessage, ...warnings];
          showSavedMessage(messageElement, lines.join('\n'), false);
          return;
        }

        byId('installTargets').value = computers.join('\n');
        const loadedMessage = onlyMissing
          ? `Loaded ${computers.length} computer(s) without a reporting client (${totalFound} total in scope).`
          : `Loaded ${computers.length} computer(s) from AD.`;
        const lines = [loadedMessage, ...warnings];
        showSavedMessage(messageElement, lines.join('\n'), false);
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to load from AD: ${error.message}`, true);
      })
      .finally(() => {
        byId('installLoadAdAllButton').disabled = false;
        byId('installLoadAdMissingButton').disabled = false;
      });
  }

  function startClientActionJob() {
    const action = byId('clientAction').value;
    const mode = byId('clientActionMode').value;
    const targets = byId('installTargets').value.trim();
    // Server URL and Ingestion token are no longer editable fields (removed
    // 2026-08-21) - always the server's own live values. serverUrl is
    // computed the same way the old auto-fill init code always did; token
    // is simply omitted from the payload, and the server already treats a
    // missing/blank token as "use the current live one".
    const serverUrl = `${window.location.origin}/api/v1/inventory`;
    const winRmAuthMode = byId('installWinRmAuthMode').value;
    // Blank whenever the field is hidden too (mode === 'force-linux'),
    // not just when the credential-source dropdown itself says not to use
    // it - a typed value from an earlier mode/dropdown selection survives
    // a mode switch invisibly (the field being hidden doesn't clear it),
    // and would otherwise still ride along on the wire on a submit the
    // server discards it for anyway. Nothing is stored/logged server-side
    // either way, but there's no reason to send it.
    const username = (mode !== 'force-linux' && winRmAuthMode === 'manual') ? byId('installUsername').value.trim() : '';
    const password = (mode !== 'force-linux' && winRmAuthMode === 'manual') ? byId('installPassword').value : '';
    const force = byId('installForce').checked;
    const addToTrustedHosts = byId('installTrustedHosts').checked;
    const softwareCheckIntervalHours = Number(byId('installSoftwareCheckIntervalHours').value) || 6;
    const sshAuthMode = byId('installSshAuthMode').value;
    const sshUsername = (mode !== 'force-windows' && sshAuthMode !== 'global') ? byId('installSshUsername').value.trim() : '';
    const sshPassword = (mode !== 'force-windows' && sshAuthMode === 'manual') ? byId('installSshPassword').value : '';
    const intervalHours = Number(byId('installIntervalHours').value) || 6;
    const statusIntervalMinutes = Number(byId('installStatusIntervalMinutes').value) || 30;
    const trustNewHostKeys = action === 'install' && byId('installTrustNewHostKeys').checked;
    const acknowledgeHostKeyRisk = action === 'install' && byId('installAcknowledgeHostKeyRisk').checked;

    if (!targets) {
      window.alert('Enter at least one target.');
      return;
    }

    if (action === 'uninstall') {
      const confirmed = window.confirm('Uninstall the client service from the selected targets?');
      if (!confirmed) return;
    }

    byId('installButton').disabled = true;

    fetch(action === 'uninstall' ? '/api/v1/client-uninstall' : '/api/v1/client-install', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targets, mode, serverUrl, winRmAuthMode, username, password, force, addToTrustedHosts, softwareCheckIntervalHours, sshAuthMode, sshUsername, sshPassword, intervalHours, statusIntervalMinutes, trustNewHostKeys, acknowledgeHostKeyRisk })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, status: response.status, data })))
      .then(({ ok, status, data }) => {
        if (!ok) throw new Error(data.error || `HTTP ${status}`);
        return data;
      })
      .then(data => {
        state.installJobId = data.jobId;
        state.installHistorySelectedJobId = state.installJobId;
        if (state.installPollTimer) window.clearInterval(state.installPollTimer);
        pollInstallJob(state.installJobId);
        state.installPollTimer = window.setInterval(() => pollInstallJob(state.installJobId), 3000);
        updateFleetActionsBadge();
        updateSoftwarePushBadge();
      })
      .catch(error => {
        window.alert(`Failed to start ${action} job: ${error.message}`);
      })
      .finally(() => {
        byId('installButton').disabled = false;
        updateInstallTrustNewHostKeysUi();
      });
  }

  function loadClientUpdates() {
    fetch('/api/v1/client-updates', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.clientUpdates = data;
        renderMergedUpdatesTable();
        updateUpdatesBadge(data.packageAvailable ? data.outdatedCount : 0);
      })
      .catch(error => {
        byId('updatesPackageStatus').textContent = `Client update status unavailable: ${error.message}`;
      });
  }

  function formatAvailableVersion(data) {
    if (data.net35Version && data.net40Version && data.net35Version !== data.net40Version) {
      return `net35 v${escapeHtml(data.net35Version)} / net40 v${escapeHtml(data.net40Version)}`;
    }
    const version = data.net35Version || data.net40Version;
    return version ? `v${escapeHtml(version)}` : 'unknown';
  }

  // Merges state.clientUpdates (Windows) and state.linuxClientUpdates
  // (Linux) into one row set, each entry stamped with .platform the same
  // way stampClientPlatform does for state.clients/state.linuxClients -
  // the merged "Update selected" push (Task 3) reads this stamp to decide
  // which protocol/credentials a checked row needs, never inferring it
  // from row content (see clientPlatformLabel's own doc comment on why).
  function stampUpdatePlatform(entries, platform) {
    entries.forEach(entry => { entry.platform = platform; });
    return entries;
  }

  function updateSortValue(entry, key) {
    switch (key) {
      case 'computerName': return (entry.computerName || entry.hostname || '').toLowerCase();
      case 'domain': return (entry.domain || '').toLowerCase();
      case 'clientVersion': return (entry.clientVersion || '').toLowerCase();
      case 'collectedAt': return entry.collectedAt || entry.sourceUpdatedAt || '';
      default: return '';
    }
  }

  function renderMergedUpdatesTable() {
    renderSortHeaders();

    const windowsData = state.clientUpdates;
    const linuxData = state.linuxClientUpdates;
    const windowsAvailable = windowsData && windowsData.packageAvailable;
    const linuxAvailable = linuxData && linuxData.packageAvailable;

    if (!windowsData || !linuxData) {
      byId('updatesPackageStatus').textContent = 'Loading client update status...';
      return;
    }

    const statusParts = [];
    statusParts.push(windowsAvailable
      ? `Windows package: ${formatAvailableVersion(windowsData)} (${windowsData.outdatedCount} outdated)`
      : 'No Windows client package uploaded yet - build or deploy one on Agent Actions > Update Package.');
    statusParts.push(linuxAvailable
      ? `Linux package: v${escapeHtml(linuxData.currentVersion)} (${linuxData.outdatedCount} outdated)`
      : 'No Linux client package uploaded yet - build one on Agent Actions > Update Package.');
    byId('updatesPackageStatus').textContent = statusParts.join('. ') + '.';

    const entries = []
      .concat(windowsAvailable ? stampUpdatePlatform(windowsData.updates || [], 'windows') : [])
      .concat(linuxAvailable ? stampUpdatePlatform(linuxData.updates || [], 'linux') : []);

    if (entries.length === 0) {
      byId('updatesBody').innerHTML = '<tr><td colspan="6" class="empty">Every reporting client is up to date.</td></tr>';
      byId('updatesPager').innerHTML = '';
      // Nothing outdated left to select - clear rather than leave stale
      // keys around for a computer name that could reappear later once it
      // falls out of date again.
      state.selectedUpdates.clear();
      state.updatesAllMatchingKeys = [];
      updateUpdatesSelectAllUi();
      updateUpdatesSelectionState();
      return;
    }

    const { key: sortKey, dir: sortDir } = state.sort.updates;
    const sorted = applySort(entries, e => updateSortValue(e, sortKey), sortDir);
    const { items: pageItems, page, totalPages } = paginate(sorted, state.page.updates, state.pageSize.updates);
    state.page.updates = page;
    state.updatesAllMatchingKeys = sorted.map(entry => updateRowKey(entry.platform, entry.platform === 'windows' ? entry.computerName : (entry.target || entry.hostname)));

    byId('updatesBody').innerHTML = pageItems.map(entry => {
      const isWindows = entry.platform === 'windows';
      const target = isWindows ? entry.computerName : (entry.target || entry.hostname);
      const availableVersion = isWindows ? formatAvailableVersion(windowsData) : `v${escapeHtml(linuxData.currentVersion)}`;
      const collectedAt = isWindows ? entry.collectedAt : entry.sourceUpdatedAt;
      const checked = state.selectedUpdates.has(updateRowKey(entry.platform, target)) ? ' checked' : '';
      return `<tr>
        <td>${escapeHtml(entry.computerName || entry.hostname)}</td>
        <td>${isWindows ? escapeHtml(entry.domain) : '—'}</td>
        <td>${escapeHtml(entry.clientVersion || 'Unknown')}</td>
        <td>${availableVersion}</td>
        <td>${escapeHtml(formatDateTime(collectedAt))}</td>
        <td><input type="checkbox" class="updates-row-checkbox" data-platform="${entry.platform}" data-target="${escapeHtml(target)}"${checked}></td>
      </tr>`;
    }).join('');

    renderPager('updatesPager', 'updates', page, totalPages, renderMergedUpdatesTable);
    updateUpdatesSelectAllUi();
    updateUpdatesSelectionState();
  }

  // "platform|target" - the same identity a row checkbox's own dataset
  // carries, and the key state.selectedUpdates is keyed on. A plain "|" join
  // is safe here: platform is always the literal 'windows' or 'linux', never
  // attacker- or admin-influenced text that could itself contain "|".
  function updateRowKey(platform, target) {
    return `${platform}|${target}`;
  }

  function loadLinuxClientUpdates() {
    fetch('/api/v1/linux-client-updates', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.linuxClientUpdates = data;
        byId('linuxUpdatesPreferredSubnet').value = data.preferredLinuxSubnet || '';
        renderMergedUpdatesTable();
        updateLinuxUpdatesBadge(data.packageAvailable ? data.outdatedCount : 0);
      })
      .catch(error => {
        byId('updatesPackageStatus').textContent = `Client update status unavailable: ${error.message}`;
      });
  }

  // Saves the SAME server setting Client actions' own field and Settings >
  // Linux > Linux client targeting edit - reloading afterward re-resolves
  // every outdated client's push target (entry.target, the hidden checkbox
  // value in the table below) using the newly saved preference.
  function saveLinuxUpdatesPreferredSubnet() {
    const preferredLinuxSubnet = byId('linuxUpdatesPreferredSubnet').value.trim();
    byId('linuxUpdatesPreferredSubnetSaveButton').disabled = true;
    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preferredLinuxSubnet })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('linuxUpdatesPreferredSubnetMessage'), 'Saved.', false);
        loadLinuxClientUpdates();
      })
      .catch(error => {
        showSavedMessage(byId('linuxUpdatesPreferredSubnetMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxUpdatesPreferredSubnetSaveButton').disabled = false;
      });
  }

  function updateLinuxUpdatesBadge(count) {
    const badge = byId('linuxUpdatesBadge');
    if (count > 0) {
      badge.textContent = String(count);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }

  // Badge-only counterpart to handleClientUpdatesSummary (Windows), used by
  // the dedicated fetches in pollForUpdates() and the initial page load -
  // updates just the Manage dropdown count, without the full loadLinuxClientUpdates()/
  // renderMergedUpdatesTable() table rebuild.
  function handleLinuxClientUpdatesSummary(data) {
    updateLinuxUpdatesBadge(data.packageAvailable ? data.outdatedCount : 0);
  }

  function updateLinuxUpdatesTrustNewHostKeysUi() {
    const trustChecked = byId('linuxUpdatesTrustNewHostKeys').checked;
    byId('linuxUpdatesAcknowledgeHostKeyRiskField').classList.toggle('hidden', !trustChecked);
    if (!trustChecked) {
      byId('linuxUpdatesAcknowledgeHostKeyRisk').checked = false;
    }
    updateUpdatesSelectionState();
  }

  function updateLinuxUpdatesScheduleFieldVisibility() {
    const mode = byId('linuxUpdatesScheduleMode').value;
    byId('linuxUpdatesScheduleOnceField').classList.toggle('hidden', mode !== 'once');
    byId('linuxUpdatesScheduleIntervalField').classList.toggle('hidden', mode !== 'interval');
  }

  function loadLinuxUpdateSchedule() {
    fetch('/api/v1/linux-client-updates/schedule', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('linuxUpdatesScheduleMode').value = data.mode || 'off';
        if (data.onceAtUtc) byId('linuxUpdatesScheduleOnceAt').value = data.onceAtUtc.slice(0, 16);
        byId('linuxUpdatesScheduleIntervalHours').value = data.intervalHours || 24;
        updateLinuxUpdatesScheduleFieldVisibility();
      })
      .catch(error => {
        showSavedMessage(byId('linuxUpdatesScheduleMessage'), `Schedule status unavailable: ${error.message}`, true);
      });
  }

  function saveLinuxUpdateSchedule() {
    const mode = byId('linuxUpdatesScheduleMode').value;
    const body = { mode };
    if (mode === 'once') {
      body.onceAtUtc = byId('linuxUpdatesScheduleOnceAt').value;
    }
    if (mode === 'interval') {
      body.intervalHours = Number(byId('linuxUpdatesScheduleIntervalHours').value) || 24;
    }

    byId('linuxUpdatesScheduleSaveButton').disabled = true;
    fetch('/api/v1/linux-client-updates/schedule', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('linuxUpdatesScheduleMessage'), 'Saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('linuxUpdatesScheduleMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxUpdatesScheduleSaveButton').disabled = false;
      });
  }

  // Shared by the initial page-load badge fetch and pollForUpdates()'s own
  // badge fetch. A scheduled push runs entirely server-side (the timer
  // calls StartScheduledClientUpdatePush directly, no HTTP request from
  // any browser involved) - lastScheduledJobId is how an open dashboard
  // tab learns that happened at all. Only reacts if no other update push
  // is already being polled (a manually-started push in progress takes
  // priority - never hijack it) - not gated on which view/subview is
  // active any more, since the live detail for this job now renders in
  // History & Logs > Task History > Agent Push Jobs regardless of where
  // the admin happens to be.
  function handleClientUpdatesSummary(data) {
    updateUpdatesBadge(data.packageAvailable ? data.outdatedCount : 0);

    const scheduledJobId = data.lastScheduledJobId || null;
    if (state.knownScheduledJobId === undefined) {
      state.knownScheduledJobId = scheduledJobId;
      return;
    }
    if (scheduledJobId && scheduledJobId !== state.knownScheduledJobId) {
      state.knownScheduledJobId = scheduledJobId;
      if (!state.updatePollTimer) {
        state.updateJobId = scheduledJobId;
        state.installHistorySelectedJobId = state.updateJobId;
        pollInstallJob(state.updateJobId, () => loadClientUpdates(), 'updatePollTimer', job => pruneCompletedUpdateTargets(job, 'windows'));
        state.updatePollTimer = window.setInterval(() => pollInstallJob(state.updateJobId, () => loadClientUpdates(), 'updatePollTimer', job => pruneCompletedUpdateTargets(job, 'windows')), 3000);
        updateFleetActionsBadge();
        updateSoftwarePushBadge();
      }
    }
  }

  function updateUpdatesBadge(outdatedCount) {
    const badge = byId('updatesBadge');
    if (outdatedCount > 0) {
      badge.textContent = String(outdatedCount);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }

  // Every settings panel's "Save" success message used to stay visible
  // forever once shown - only a subsequent save action overwrote it. Error
  // messages are left alone (they should stay until the underlying problem
  // is addressed); a success message auto-hides after 30s. Tracks its own
  // pending timer per element so repeated saves don't stack timers.
  const savedMessageTimers = new WeakMap();

  function showSavedMessage(el, msg, isError) {
    const existingTimer = savedMessageTimers.get(el);
    if (existingTimer) {
      window.clearTimeout(existingTimer);
      savedMessageTimers.delete(el);
    }
    el.textContent = msg;
    el.className = 'pkg-message' + (isError ? ' error' : '');
    if (!isError) {
      savedMessageTimers.set(el, window.setTimeout(() => {
        el.classList.add('hidden');
        savedMessageTimers.delete(el);
      }, 30000));
    }
  }

  // Failed Description saves show a short inline error next to the input,
  // matching the dashboard's existing showSavedMessage pattern - but a
  // table cell's input has no pre-existing message element to reuse (unlike
  // Settings forms), so one is created on demand, right after the input.
  function showDescriptionSaveError(input, message) {
    let errorEl = input.nextElementSibling;
    if (!errorEl || !errorEl.classList.contains('description-save-error')) {
      errorEl = document.createElement('small');
      errorEl.className = 'description-save-error';
      input.insertAdjacentElement('afterend', errorEl);
    }
    const existingTimer = savedMessageTimers.get(errorEl);
    if (existingTimer) {
      window.clearTimeout(existingTimer);
      savedMessageTimers.delete(errorEl);
    }
    errorEl.textContent = message;
    savedMessageTimers.set(errorEl, window.setTimeout(() => {
      errorEl.remove();
      savedMessageTimers.delete(errorEl);
    }, 30000));
  }

  // Saves an inline Description edit. Only fires on an actual change
  // (skips a no-op save when a field loses focus unmodified). Reverts the
  // input to the last known-good value on failure, since a stale client-
  // side value (e.g. after AD Description Sync was re-enabled in another
  // tab between render and save) would otherwise silently diverge from
  // what the server actually has.
  function saveClientDescription(input) {
    const computerName = input.dataset.computerName;
    const newValue = input.value;
    if (newValue === input.dataset.lastSavedValue) return;

    const isLinux = input.dataset.platform === 'linux';
    const endpoint = isLinux
      ? `/api/v1/linux/clients/${encodeURIComponent(computerName)}/description`
      : `/api/v1/clients/${encodeURIComponent(computerName)}/description`;

    input.disabled = true;
    fetch(endpoint, {
      method: 'PUT',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ description: newValue })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        input.dataset.lastSavedValue = data.description;
        const list = isLinux ? (state.linuxClients || []) : (state.clients || []);
        const key = isLinux ? 'hostname' : 'computerName';
        const client = list.find(c => c[key] === computerName);
        if (client) client.adDescription = data.description;
      })
      .catch(error => {
        input.value = input.dataset.lastSavedValue || '';
        showDescriptionSaveError(input, error.message);
      })
      .finally(() => {
        input.disabled = false;
      });
  }

  // Shared by Operations > Agent Actions > Push & Schedule's read-only
  // "Saved account:" hint and Settings > Credentials > Windows Client
  // update credentials' editable fields - one GET serves both. Settings
  // pre-fills the username directly (a management context, like every
  // other settings form); Push & Schedule's own Manual-mode fields are a
  // separate, never-pre-filled pair (see
  // updateUpdatesCredentialFieldVisibility) - typing there sends a
  // one-off override, it never reads or writes the saved account.
  function loadClientUpdateCredentials() {
    const hint = byId('updatesSavedAccountHint');
    fetch('/api/v1/client-updates/credentials', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        if (data.username) {
          hint.textContent = `Saved account: ${data.username}`;
          hint.classList.remove('hidden');
        } else {
          hint.classList.add('hidden');
        }
        byId('windowsCredsUsername').value = data.username || '';
        applyPasswordPlaceholder('windowsCredsPassword', !!data.hasPassword, 'leave blank to keep the current one');
      })
      .catch(() => {});
  }

  function saveClientUpdateCredentials() {
    const username = byId('windowsCredsUsername').value.trim();
    const password = byId('windowsCredsPassword').value;
    const messageElement = byId('windowsCredsMessage');

    byId('windowsCredsSaveButton').disabled = true;
    fetch('/api/v1/client-updates/credentials', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => {
        byId('windowsCredsPassword').value = '';
        showSavedMessage(messageElement, 'Saved.', false);
        loadClientUpdateCredentials();
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to save: ${error.message}`, true);
      })
      .finally(() => {
        byId('windowsCredsSaveButton').disabled = false;
      });
  }

  function clearClientUpdateCredentials() {
    const messageElement = byId('windowsCredsMessage');

    byId('windowsCredsClearButton').disabled = true;
    fetch('/api/v1/client-updates/credentials', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clear: true })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => {
        byId('windowsCredsUsername').value = '';
        byId('windowsCredsPassword').value = '';
        byId('updatesSavedAccountHint').classList.add('hidden');
        showSavedMessage(messageElement, 'Saved credentials deleted.', false);
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to delete: ${error.message}`, true);
      })
      .finally(() => {
        byId('windowsCredsClearButton').disabled = false;
      });
  }

  function loadSoftwareRepositoryCredentials() {
    fetch('/api/v1/software-repository/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('softwareRepoPath').value = data.path || '';
        byId('softwareRepoUsername').value = data.username || '';
        byId('softwareRepoScanInterval').value = data.scanIntervalMinutes || 60;
        applyPasswordPlaceholder('softwareRepoPassword', !!data.hasPassword, 'leave blank to keep the current one');
      })
      .catch(() => {});
  }

  function saveSoftwareRepositoryCredentials() {
    const path = byId('softwareRepoPath').value.trim();
    const username = byId('softwareRepoUsername').value.trim();
    const password = byId('softwareRepoPassword').value;
    const scanIntervalMinutes = Number(byId('softwareRepoScanInterval').value) || 60;
    const messageElement = byId('softwareRepoMessage');

    byId('softwareRepoSaveButton').disabled = true;
    fetch('/api/v1/software-repository/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path, username, password, scanIntervalMinutes })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => {
        byId('softwareRepoPassword').value = '';
        showSavedMessage(messageElement, 'Saved.', false);
        loadSoftwareRepositoryCredentials();
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to save: ${error.message}`, true);
      })
      .finally(() => {
        byId('softwareRepoSaveButton').disabled = false;
      });
  }

  function clearSoftwareRepositoryCredentials() {
    if (!window.confirm('Delete the saved software repository credentials?')) return;
    fetch('/api/v1/software-repository/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clear: true })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => loadSoftwareRepositoryCredentials())
      .catch(error => window.alert(`Failed to clear: ${error.message}`));
  }

  function loadOutboundProxySettings() {
    fetch('/api/v1/outbound-proxy', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('outboundProxyHost').value = data.host || '';
        byId('outboundProxyPort').value = data.port || '';
        byId('outboundProxyUsername').value = data.username || '';
        applyPasswordPlaceholder('outboundProxyPassword', !!data.hasPassword, 'leave blank to keep the current one');
      })
      .catch(() => {});
  }

  function saveOutboundProxySettings() {
    const host = byId('outboundProxyHost').value.trim();
    const port = Number(byId('outboundProxyPort').value) || 0;
    const username = byId('outboundProxyUsername').value.trim();
    const password = byId('outboundProxyPassword').value;
    const messageElement = byId('outboundProxyMessage');

    byId('outboundProxySaveButton').disabled = true;
    fetch('/api/v1/outbound-proxy', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, port, username, password })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => {
        byId('outboundProxyPassword').value = '';
        showSavedMessage(messageElement, 'Saved.', false);
        loadOutboundProxySettings();
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to save: ${error.message}`, true);
      })
      .finally(() => {
        byId('outboundProxySaveButton').disabled = false;
      });
  }

  function clearOutboundProxySettings() {
    if (!window.confirm('Clear the saved outbound proxy settings?')) return;
    fetch('/api/v1/outbound-proxy', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clear: true })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => loadOutboundProxySettings())
      .catch(error => window.alert(`Failed to clear: ${error.message}`));
  }

  // pollInstallJob's onComplete only fires once the whole job finishes -
  // for a batch push to many machines, the merged table previously stayed
  // unchanged until every target was done, even though job.results already
  // grows one entry per target as each one finishes (RunClientActionJob
  // appends and saves after each target, run sequentially). This removes a
  // completed target from the underlying data (not just the current
  // page's DOM - a page-scoped removal could show a false "every client is
  // up to date" while a later page still had outdated rows) and re-renders
  // through the normal pipeline, so pagination/OS-filter/sort/selection-
  // state/outdated counts all stay correct. A failed target is
  // deliberately left in - it's still outdated and may need a retry.
  // platform scopes the removal to the sub-job that just progressed
  // (Windows and Linux poll independently, see startMergedUpdatesPush), so
  // a Windows job completing a target never touches a same-named Linux row
  // and vice versa.
  function pruneCompletedUpdateTargets(job, platform) {
    const results = job.results || [];
    const completedTargets = new Set(results.filter(result => result.status === 'completed').map(result => result.target));
    if (completedTargets.size === 0) return;

    const data = platform === 'windows' ? state.clientUpdates : state.linuxClientUpdates;
    if (!data || !data.updates) return;
    const remaining = data.updates.filter(entry => {
      const target = platform === 'windows' ? entry.computerName : (entry.target || entry.hostname);
      return !completedTargets.has(target);
    });
    if (remaining.length === data.updates.length) return;
    completedTargets.forEach(target => state.selectedUpdates.delete(updateRowKey(platform, target)));
    data.updates = remaining;
    data.outdatedCount = remaining.length;
    renderMergedUpdatesTable();
  }

  // Reflects state.selectedUpdates onto the header checkbox and the
  // "select all matching" hint below the pager. Reads the current page's
  // keys straight from the live checkboxes (not from a captured pageItems
  // array) and the full matching set from state.updatesAllMatchingKeys
  // (refreshed on every full render, see renderMergedUpdatesTable) so this
  // can also run after a single checkbox's own change - without forcing a
  // full table re-render just to keep the header/hint in sync, which would
  // otherwise steal focus from the checkbox the user just clicked.
  function updateUpdatesSelectAllUi() {
    const pageKeys = Array.from(document.querySelectorAll('.updates-row-checkbox')).map(cb => updateRowKey(cb.dataset.platform, cb.dataset.target));
    const allKeys = state.updatesAllMatchingKeys || [];
    const selectAllCheckbox = byId('updatesSelectAll');
    const pageSelectedCount = pageKeys.filter(key => state.selectedUpdates.has(key)).length;
    selectAllCheckbox.checked = pageKeys.length > 0 && pageSelectedCount === pageKeys.length;
    selectAllCheckbox.indeterminate = pageSelectedCount > 0 && pageSelectedCount < pageKeys.length;

    const hint = byId('updatesSelectAllMatchingHint');
    const totalSelectedCount = allKeys.filter(key => state.selectedUpdates.has(key)).length;
    if (allKeys.length <= pageKeys.length) {
      // Everything fits on one page - the per-page "select all" checkbox
      // already covers "select all matching", nothing more to offer.
      hint.classList.add('hidden');
    } else if (totalSelectedCount === allKeys.length) {
      hint.innerHTML = `All ${allKeys.length} matching selected. <button class="link-button" type="button" id="updatesClearSelectionButton">Clear selection</button>`;
      hint.classList.remove('hidden');
      byId('updatesClearSelectionButton').addEventListener('click', clearUpdatesSelection);
    } else if (selectAllCheckbox.checked) {
      hint.innerHTML = `All ${pageKeys.length} on this page selected. <button class="link-button" type="button" id="updatesSelectAllMatchingButton">Select all ${allKeys.length} matching</button>`;
      hint.classList.remove('hidden');
      byId('updatesSelectAllMatchingButton').addEventListener('click', selectAllMatchingUpdates);
    } else {
      hint.classList.add('hidden');
    }
  }

  function selectAllMatchingUpdates() {
    (state.updatesAllMatchingKeys || []).forEach(key => state.selectedUpdates.add(key));
    renderMergedUpdatesTable();
  }

  function clearUpdatesSelection() {
    state.selectedUpdates.clear();
    renderMergedUpdatesTable();
  }

  // Single gate for the merged "Update selected" button: at least one row
  // checked (either platform), AND - only relevant when a Linux row is
  // checked - "trust new host keys" isn't left checked without its
  // acknowledgement checkbox (mirrors Deploy > Actions' own pairing rule).
  function updateUpdatesSelectionState() {
    // state.selectedUpdates, not a DOM query - the whole point of this
    // feature is a selection that can span pages the current render
    // doesn't have checkboxes for at all.
    const anyChecked = state.selectedUpdates.size > 0;
    const trustChecked = byId('linuxUpdatesTrustNewHostKeys').checked;
    const acknowledgeChecked = byId('linuxUpdatesAcknowledgeHostKeyRisk').checked;
    byId('updatesPushButton').disabled = !anyChecked || (trustChecked && !acknowledgeChecked);
  }

  // Splits the checked rows by their already-known platform (stamped at
  // render time - never inferred from row content, see
  // clientPlatformLabel's doc comment) and fires up to two independent
  // requests against the same unified /api/v1/client-install endpoint
  // Deploy > Actions uses, each with that platform's own credential
  // source and its own status/poll target - so a mixed selection needs no
  // extra UI, just two ordinary pushes running side by side.
  function startMergedUpdatesPush() {
    // state.selectedUpdates so a "select all N matching" selection spanning
    // pages this render never put a checkbox on the page for is included -
    // a plain DOM query here would silently drop everything except whatever
    // happens to be the currently-rendered page.
    const selected = Array.from(state.selectedUpdates).map(key => {
      const separatorIndex = key.indexOf('|');
      return { platform: key.slice(0, separatorIndex), target: key.slice(separatorIndex + 1) };
    });
    const windowsTargets = selected.filter(entry => entry.platform === 'windows').map(entry => entry.target);
    const linuxTargets = selected.filter(entry => entry.platform === 'linux').map(entry => entry.target);
    if (windowsTargets.length === 0 && linuxTargets.length === 0) return;

    byId('updatesPushButton').disabled = true;
    const serverUrl = `${window.location.origin}/api/v1/inventory`;

    if (windowsTargets.length > 0) {
      const winRmAuthMode = byId('updatesWinRmAuthMode').value;
      const username = winRmAuthMode === 'manual' ? byId('updatesUsername').value.trim() : '';
      const password = winRmAuthMode === 'manual' ? byId('updatesPassword').value : '';
      fetch('/api/v1/client-install', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets: windowsTargets.join('\n'), mode: 'force-windows', serverUrl, winRmAuthMode, username, password, force: false, addToTrustedHosts: false })
      })
        .then(response => response.json().then(data => ({ ok: response.ok, status: response.status, data })))
        .then(({ ok, status, data }) => {
          if (!ok) throw new Error(data.error || `HTTP ${status}`);
          state.updateJobId = data.jobId;
          state.installHistorySelectedJobId = state.updateJobId;
          if (state.updatePollTimer) window.clearInterval(state.updatePollTimer);
          pollInstallJob(state.updateJobId, () => loadClientUpdates(), 'updatePollTimer', job => pruneCompletedUpdateTargets(job, 'windows'));
          state.updatePollTimer = window.setInterval(() => pollInstallJob(state.updateJobId, () => loadClientUpdates(), 'updatePollTimer', job => pruneCompletedUpdateTargets(job, 'windows')), 3000);
          updateFleetActionsBadge();
          updateSoftwarePushBadge();
        })
        .catch(error => {
          window.alert(`Failed to start update job: ${error.message}`);
        })
        .finally(updateUpdatesSelectionState);
    }

    if (linuxTargets.length > 0) {
      const sshAuthMode = byId('linuxUpdatesAuthMode').value;
      const sshUsername = sshAuthMode === 'global' ? '' : byId('linuxUpdatesUsername').value.trim();
      const sshPassword = sshAuthMode === 'manual' ? byId('linuxUpdatesPassword').value : '';
      const trustNewHostKeys = byId('linuxUpdatesTrustNewHostKeys').checked;
      const acknowledgeHostKeyRisk = byId('linuxUpdatesAcknowledgeHostKeyRisk').checked;
      fetch('/api/v1/client-install', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets: linuxTargets.join('\n'), mode: 'force-linux', sshAuthMode, sshUsername, sshPassword, trustNewHostKeys, acknowledgeHostKeyRisk })
      })
        .then(response => response.json().then(data => ({ ok: response.ok, status: response.status, data })))
        .then(({ ok, status, data }) => {
          if (!ok) throw new Error(data.error || `HTTP ${status}`);
          state.linuxUpdatesJobId = data.jobId;
          state.installHistorySelectedJobId = state.linuxUpdatesJobId;
          if (state.linuxUpdatesPollTimer) window.clearInterval(state.linuxUpdatesPollTimer);
          pollInstallJob(state.linuxUpdatesJobId, () => loadLinuxClientUpdates(), 'linuxUpdatesPollTimer', job => pruneCompletedUpdateTargets(job, 'linux'));
          state.linuxUpdatesPollTimer = window.setInterval(() => pollInstallJob(state.linuxUpdatesJobId, () => loadLinuxClientUpdates(), 'linuxUpdatesPollTimer', job => pruneCompletedUpdateTargets(job, 'linux')), 3000);
          updateFleetActionsBadge();
          updateSoftwarePushBadge();
        })
        .catch(error => {
          window.alert(`Failed to start update job: ${error.message}`);
        })
        .finally(updateUpdatesSelectionState);
    }
  }

  function loadPackageStatus() {
    fetch('/api/v1/client-package', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.packageStatus = data;
        renderPackageStatus(data);
        if (data.cmdServerUrl) byId('pkgServerUrl').value = data.cmdServerUrl;
        if (data.cmdIntervalHours) byId('pkgIntervalHours').value = data.cmdIntervalHours;
        byId('pkgSharePath').value = data.cmdPackageSharePath || '';
        applyPackageTokenModeToForm(data);
      })
      .catch(error => {
        byId('pkgStatus').textContent = `Package status unavailable: ${error.message}`;
      });
  }

  // Shared by loadPackageStatus (initial page load) and savePackageConfig's
  // own success handler (POST /api/v1/client-package/configure returns this
  // same status shape) - both need the checkbox/hint to reflect whichever
  // token mode the package actually ended up in, not just the summary line
  // renderPackageStatus already covers.
  function applyPackageTokenModeToForm(data) {
    byId('pkgUseEnrollmentToken').checked = !!data.cmdUsesEnrollmentToken;
    byId('pkgUseEnrollmentToken').disabled = !data.enrollmentTokenConfigured && !data.cmdUsesEnrollmentToken;
    // Fixed, hardcoded strings only (no server-supplied data interpolated) -
    // innerHTML is safe here and needed to keep the <code> styling the
    // static markup originally had.
    byId('pkgTokenModeHint').innerHTML = data.cmdUsesEnrollmentToken
      ? 'This package uses the Enrollment Token - the deployed client calls the server once to obtain its own real per-machine token, instead of the shared ingestion token ever being embedded here. The client installs to <code>%ProgramData%\\WindowsInventoryLite\\client-data</code>.'
      : data.enrollmentTokenConfigured
        ? 'This package embeds the server\'s current shared ingestion token in plaintext - readable by every domain computer if deployed via SYSVOL. Check "Use Enrollment Token" above for a narrower, revocable alternative. The client installs to <code>%ProgramData%\\WindowsInventoryLite\\client-data</code>.'
        : 'This package embeds the server\'s current shared ingestion token in plaintext - readable by every domain computer if deployed via SYSVOL. Set an Enrollment Token (Settings > Server) for a narrower, revocable alternative. The client installs to <code>%ProgramData%\\WindowsInventoryLite\\client-data</code>.';
  }

  function loadLinuxPackageStatus() {
    fetch('/api/v1/linux-client-package', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        const statusText = data.binaryPresent
          ? `Linux client binary present (v${escapeHtml(data.binaryVersion || 'unknown')}).`
          : 'No Linux client binary found - run Build-LinuxClient.ps1 and place the output in the Linux client package directory first.';
        byId('linuxPkgStatus').textContent = statusText;
        // Only overwrite the auto-filled default (see the init-time
        // window.location.origin assignment) when the server actually has
        // a saved value - an unconditional assignment here would blank the
        // field with '' on every page load until something is saved once,
        // same guard as loadPackageStatus's Windows pkgServerUrl above.
        if (data.serverUrl) byId('linuxPkgServerUrl').value = data.serverUrl;
        byId('linuxPkgIntervalHours').value = data.intervalHours || 6;
        byId('linuxPkgStatusIntervalMinutes').value = data.statusIntervalMinutes || 30;
      })
      .catch(error => {
        byId('linuxPkgStatus').textContent = `Linux package status unavailable: ${error.message}`;
      });
  }

  function saveLinuxPackageConfig() {
    const serverUrl = byId('linuxPkgServerUrl').value.trim();
    const intervalHours = Number(byId('linuxPkgIntervalHours').value) || 6;
    const statusIntervalMinutes = Number(byId('linuxPkgStatusIntervalMinutes').value) || 30;

    if (!serverUrl) {
      window.alert('Enter server URL.');
      return;
    }

    byId('linuxPkgSaveButton').disabled = true;
    fetch('/api/v1/linux-client-package/configure', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ serverUrl, intervalHours, statusIntervalMinutes })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('linuxPkgMessage'), 'Saved.', false);
        loadLinuxPackageStatus();
      })
      .catch(error => {
        showSavedMessage(byId('linuxPkgMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxPkgSaveButton').disabled = false;
      });
  }

  function renderPackageStatus(data) {
    const parts = [];
    const versionPart = (label, present, version) => {
      if (!present) return null;
      return `${label}: v${escapeHtml(version || 'unknown')}`;
    };
    const net35Part = versionPart('Net 3.5', data.net35Present, data.net35Version);
    const net40Part = versionPart('Net 4.0', data.net40Present, data.net40Version);
    if (net35Part) parts.push(net35Part);
    if (net40Part) parts.push(net40Part);
    if (!data.net35Present && !data.net40Present) parts.push('No client executables in package');
    if (!data.deployScriptPresent) parts.push('Deploy script missing');
    if (data.cmdServerUrl) parts.push('URL: ' + escapeHtml(data.cmdServerUrl));
    if (data.cmdPackageSharePath) parts.push('Share: ' + escapeHtml(data.cmdPackageSharePath));
    byId('pkgStatus').innerHTML = parts.join(' &nbsp;&middot;&nbsp; ');
  }

  function savePackageConfig() {
    const serverUrl = byId('pkgServerUrl').value.trim();
    const intervalHours = parseInt(byId('pkgIntervalHours').value, 10) || 6;
    const packageSharePath = byId('pkgSharePath').value.trim();
    const useEnrollmentToken = byId('pkgUseEnrollmentToken').checked;
    if (!serverUrl) { window.alert('Enter server URL.'); return; }

    byId('pkgSaveButton').disabled = true;
    byId('pkgMessage').className = 'pkg-message hidden';

    fetch('/api/v1/client-package/configure', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ serverUrl, intervalHours, packageSharePath, useEnrollmentToken })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.packageStatus = data;
        renderPackageStatus(data);
        applyPackageTokenModeToForm(data);
        showPkgMessage('Configuration saved.', false);
      })
      .catch(error => {
        showPkgMessage(`Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('pkgSaveButton').disabled = false;
      });
  }

  function showPkgMessage(msg, isError) {
    showSavedMessage(byId('pkgMessage'), msg, isError);
  }

  function loadCertificateStatus() {
    fetch('/api/v1/server/certificate', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.certificateStatus = data;
        renderCertificateStatus(data);
      })
      .catch(error => {
        byId('certStatus').textContent = `Certificate status unavailable: ${error.message}`;
      });
  }

  function renderCertificateStatus(data) {
    byId('certDeleteButton').classList.toggle('hidden', !data.certificatePresent);
    if (!data.certificatePresent) {
      byId('certStatus').textContent = 'No certificate configured yet.';
      return;
    }
    const risks = data.risks || [];
    const parts = [
      data.useHttps ? 'HTTPS: enabled' : 'HTTPS: disabled (configured but not active - turn on in Settings > Server)',
      'Subject: ' + escapeHtml(data.subject || 'Unknown'),
      'Expires: ' + escapeHtml(formatDateTime(data.notAfter)),
      data.isExpired ? '<span class="usb-badge">EXPIRED</span>' : '',
      risks.length ? `<span class="usb-badge">${risks.length} RISK${risks.length > 1 ? 'S' : ''}</span>` : ''
    ].filter(Boolean);
    byId('certStatus').innerHTML = parts.join(' &nbsp;&middot;&nbsp; ');
  }

  function loadWsusCabStatus() {
    fetch('/api/v1/windows-updates/cab-status', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => renderWsusCabStatus(data))
      .catch(error => {
        byId('wsusCabStatus').textContent = `WSUS cab status unavailable: ${error.message}`;
      });
  }

  function renderWsusCabStatus(data) {
    state.wsusCabStatus = data;
    if (!data.present) {
      byId('wsusCabStatus').textContent = 'No wsusscn2.cab file placed yet.';
    } else {
      const sizeText = formatFileSize(data.sizeBytes || 0);
      const parts = [
        'Size: ' + sizeText,
        'Modified: ' + escapeHtml(formatDateTime(data.modifiedUtc)),
        'Hash: ' + escapeHtml((data.hash || '').substring(0, 12)) + '...'
      ];
      byId('wsusCabStatus').innerHTML = parts.join(' &nbsp;&middot;&nbsp; ');
    }

    // renderWsusCabStatus can run again on a later poll of this settings
    // subview - remove any previously-inserted attempt line first so
    // repeated polls update it in place instead of stacking duplicates.
    const existingAttemptLine = document.getElementById('wsusLastAttempt');
    if (existingAttemptLine) existingAttemptLine.remove();

    if (data.lastAttemptUtc) {
      const resultText = data.lastAttemptResult === 'success'
        ? 'succeeded'
        : `failed (${data.lastAttemptErrorCategory || 'unknown'}: ${data.lastAttemptErrorMessage || ''})`;
      const attemptLine = document.createElement('p');
      attemptLine.id = 'wsusLastAttempt';
      attemptLine.className = 'cert-hint';
      attemptLine.textContent = `Last download attempt (${data.lastAttemptSource}): ${formatDateTime(data.lastAttemptUtc)} - ${resultText}`;
      byId('wsusCabStatus').insertAdjacentElement('afterend', attemptLine);
    }
  }

  function loadWsusDownloadSchedule() {
    fetch('/api/v1/windows-updates/download-schedule', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('wsusScheduleMode').value = data.mode || 'off';
        byId('wsusScheduleDayOfWeek').value = String(data.dayOfWeek != null ? data.dayOfWeek : 2);
        byId('wsusScheduleDayOfMonth').value = data.dayOfMonth || 1;
        byId('wsusScheduleTimeUtc').value = data.timeUtc || '03:00';
        updateWsusScheduleFieldVisibility();
      })
      .catch(() => {});
  }

  function updateWsusScheduleFieldVisibility() {
    const mode = byId('wsusScheduleMode').value;
    byId('wsusScheduleDayOfWeekField').classList.toggle('hidden', mode !== 'weekly');
    byId('wsusScheduleDayOfMonthField').classList.toggle('hidden', mode !== 'monthly');
  }

  function saveWsusDownloadSchedule() {
    const mode = byId('wsusScheduleMode').value;
    const dayOfWeek = Number(byId('wsusScheduleDayOfWeek').value);
    const dayOfMonth = Number(byId('wsusScheduleDayOfMonth').value);
    const timeUtc = byId('wsusScheduleTimeUtc').value.trim();
    const messageElement = byId('wsusScheduleMessage');

    byId('wsusScheduleSaveButton').disabled = true;
    fetch('/api/v1/windows-updates/download-schedule', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode, dayOfWeek, dayOfMonth, timeUtc })
    })
      .then(r => r.json().then(data => ({ ok: r.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Failed to save.');
        showSavedMessage(messageElement, 'Schedule saved.', false);
        loadWsusDownloadSchedule();
      })
      .catch(error => {
        showSavedMessage(messageElement, error.message, true);
      })
      .finally(() => {
        byId('wsusScheduleSaveButton').disabled = false;
      });
  }

  // A trigger click only starts the download - the real work runs on a
  // background thread and the POST response ("started") arrives almost
  // instantly, well before a 600+ MB transfer finishes. Previously the
  // button re-enabled and the message froze on "started" immediately
  // after that POST, with nothing telling the admin whether it was still
  // running, had already failed, or had already succeeded - reported
  // live: an admin who saw no change assumed the first click had done
  // nothing and clicked again, producing two real, correctly-logged but
  // confusingly-experienced attempts. This now keeps the button disabled
  // and actively polls cab-status until a genuinely new attempt (by
  // server-issued timestamp, not a guessed duration) shows up.
  const wsusDownloadPollIntervalMs = 3000;
  const wsusDownloadPollMaxMs = 10 * 60 * 1000;

  function triggerWsusCabDownloadNow() {
    const messageElement = byId('wsusScheduleMessage');
    const button = byId('wsusDownloadNowButton');
    const previousAttemptUtc = state.wsusCabStatus ? (state.wsusCabStatus.lastAttemptUtc || '') : '';

    button.disabled = true;
    messageElement.className = 'pkg-message';
    messageElement.textContent = 'Starting download...';
    messageElement.classList.remove('hidden');

    fetch('/api/v1/windows-updates/cab-download-now', { method: 'POST', cache: 'no-store' })
      .then(r => r.json().then(data => ({ ok: r.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Failed to start download.');
        messageElement.textContent = 'Download in progress - this can take a few minutes for a large file...';
        pollWsusCabDownloadCompletion(previousAttemptUtc, Date.now());
      })
      .catch(error => {
        showSavedMessage(messageElement, error.message, true);
        button.disabled = false;
      });
  }

  function pollWsusCabDownloadCompletion(previousAttemptUtc, startedAtMs) {
    const messageElement = byId('wsusScheduleMessage');
    const button = byId('wsusDownloadNowButton');

    if (state.wsusDownloadPollTimer) {
      window.clearInterval(state.wsusDownloadPollTimer);
    }

    state.wsusDownloadPollTimer = window.setInterval(() => {
      fetch('/api/v1/windows-updates/cab-status', { cache: 'no-store' })
        .then(response => {
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          return response.json();
        })
        .then(data => {
          const attemptCompleted = data.lastAttemptUtc && data.lastAttemptUtc !== previousAttemptUtc;
          const timedOut = Date.now() - startedAtMs > wsusDownloadPollMaxMs;
          if (!attemptCompleted && !timedOut) {
            if (typeof data.downloadBytesReceived === 'number') {
              messageElement.textContent = `Download in progress - ${formatDownloadProgressText(data.downloadBytesReceived, data.downloadTotalBytes)}`;
            }
            return;
          }
          window.clearInterval(state.wsusDownloadPollTimer);
          state.wsusDownloadPollTimer = null;
          button.disabled = false;
          renderWsusCabStatus(data);
          if (attemptCompleted) {
            messageElement.classList.add('hidden');
          } else {
            showSavedMessage(messageElement, 'Still running after 10 minutes - check the status above once it finishes.', false);
          }
        })
        .catch(() => {
          // Transient poll failure - keep trying on the next tick rather
          // than giving up on one dropped request; wsusDownloadPollMaxMs
          // above still bounds how long this can go on for.
        });
    }, wsusDownloadPollIntervalMs);
  }

  function deleteCertificate() {
    const data = state.certificateStatus || {};
    const warning = data.useHttps
      ? 'Delete the installed certificate? HTTPS is currently using it and will be turned off immediately.'
      : 'Delete the installed certificate from the local machine store?';
    if (!window.confirm(warning)) return;

    byId('certDeleteButton').disabled = true;
    fetch('/api/v1/server/certificate', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(responseData => ({ ok: response.ok, data: responseData })))
      .then(({ ok, data: responseData }) => {
        if (!ok) throw new Error(responseData.error || 'Delete failed');
        state.certificateStatus = responseData;
        renderCertificateStatus(responseData);
        showCertMessage('Certificate deleted.', false);
      })
      .catch(error => {
        showCertMessage(`Delete failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('certDeleteButton').disabled = false;
      });
  }

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = reader.result;
        const commaIndex = result.indexOf(',');
        resolve(commaIndex >= 0 ? result.slice(commaIndex + 1) : result);
      };
      reader.onerror = () => reject(reader.error || new Error('Failed to read file'));
      reader.readAsDataURL(file);
    });
  }

  function showCertMessage(msg, isError) {
    const el = byId('certMessage');
    el.textContent = msg;
    el.className = 'pkg-message' + (isError ? ' error' : '');
  }

  function uploadCertificate() {
    const fileInput = byId('certFile');
    const file = fileInput.files && fileInput.files[0];
    const password = byId('certPassword').value;

    if (!file) {
      window.alert('Choose a .pfx or .p12 file.');
      return;
    }

    byId('certUploadButton').disabled = true;
    byId('certMessage').className = 'pkg-message hidden';

    fileToBase64(file)
      .then(pfxBase64 => fetch('/api/v1/server/certificate', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pfxBase64, password })
      }))
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Upload failed');
        state.certificateStatus = data;
        renderCertificateStatus(data);
        loadCertificateHistory();
        fileInput.value = '';
        byId('certPassword').value = '';
        const risks = data.risks || [];
        showCertMessage(
          risks.length
            ? `Certificate uploaded with ${risks.length} risk(s): ${risks.join(' ')} Enable HTTPS from Settings > Server when ready.`
            : 'Certificate uploaded. Enable HTTPS from Settings > Server when ready.',
          risks.length > 0
        );
      })
      .catch(error => {
        showCertMessage(`Upload failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('certUploadButton').disabled = false;
      });
  }

  function loadCertificateHistory() {
    fetch('/api/v1/server/certificate/history', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.certificateHistory = data.history || [];
        renderCertificateHistory();
      })
      .catch(error => {
        byId('certHistoryBody').innerHTML = `<tr><td colspan="6" class="empty">History unavailable: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function renderCertificateHistory() {
    const rows = state.certificateHistory.map(entry => {
      const risks = entry.risks || [];
      // Entries logged before the delete endpoint existed have no id and
      // cannot be targeted individually.
      const deleteCell = entry.id
        ? `<button class="danger-button-ghost" type="button" data-delete-cert-history="${escapeHtml(entry.id)}">Delete</button>`
        : '—';
      return `<tr>
        <td>${escapeHtml(formatDateTime(entry.uploadedAt))}</td>
        <td>${escapeHtml(entry.subject)}</td>
        <td>${escapeHtml(formatDateTime(entry.notAfter))}</td>
        <td class="mono">${escapeHtml(entry.thumbprint)}</td>
        <td>${risks.length ? escapeHtml(risks.join(' ')) : '—'}</td>
        <td>${deleteCell}</td>
      </tr>`;
    });
    byId('certHistoryBody').innerHTML = rows.join('') || '<tr><td colspan="6" class="empty">No certificates uploaded yet.</td></tr>';

    document.querySelectorAll('[data-delete-cert-history]').forEach(button => {
      button.addEventListener('click', () => removeCertificateHistoryEntry(button.dataset.deleteCertHistory));
    });
  }

  function removeCertificateHistoryEntry(id) {
    if (!window.confirm('Delete this entry from the certificate history log? This does not affect the certificate itself.')) return;

    fetch(`/api/v1/server/certificate/history/${encodeURIComponent(id)}`, { method: 'DELETE', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        state.certificateHistory = state.certificateHistory.filter(entry => entry.id !== id);
        renderCertificateHistory();
      })
      .catch(error => {
        window.alert(`Failed to delete history entry: ${error.message}`);
      });
  }

  function updateAdIdentityFields() {
    const useServiceIdentity = byId('generalAdUseServiceIdentity').checked;
    [byId('generalAdUsernameField'), byId('generalAdPasswordField')].forEach(field => {
      field.classList.toggle('hidden', useServiceIdentity);
    });
  }

  function updateWindowsUpdateInstallWindowFieldVisibility() {
    const enabled = byId('windowsUpdateInstallWindowEnabled').checked;
    byId('windowsUpdateInstallWindowFields').classList.toggle('hidden', !enabled);
  }

  function updateThirdPartySoftwareInstallWindowFieldVisibility() {
    const enabled = byId('thirdPartySoftwareInstallWindowEnabled').checked;
    byId('thirdPartySoftwareInstallWindowFields').classList.toggle('hidden', !enabled);
  }

  function updateAdSyncIntervalField() {
    const isTimerMode = byId('generalAdSyncMode').value === 'timer';
    byId('generalAdSyncIntervalField').classList.toggle('hidden', !isTimerMode);
  }

  function updateScheduleFieldVisibility() {
    const mode = byId('updatesScheduleMode').value;
    byId('updatesScheduleOnceField').classList.toggle('hidden', mode !== 'once');
    byId('updatesScheduleIntervalField').classList.toggle('hidden', mode !== 'interval');
  }

  // datetime-local inputs work in the browser's local time with no
  // timezone in the string - Date's own constructor/toISOString correctly
  // round-trip that local-time string against the server's UTC storage, so
  // no manual timezone math is needed here.
  function toDatetimeLocalValue(date) {
    const pad = n => String(n).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function loadClientUpdateSchedule() {
    fetch('/api/v1/client-updates/schedule', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('updatesScheduleMode').value = data.mode || 'off';
        byId('updatesScheduleOnceAt').value = data.onceAtUtc ? toDatetimeLocalValue(new Date(data.onceAtUtc)) : '';
        byId('updatesScheduleIntervalHours').value = data.intervalHours || 24;
        byId('updatesScheduleCredentialWarning').classList.toggle('hidden', !!data.hasSavedCredentials);
        updateScheduleFieldVisibility();
      })
      .catch(() => {});
  }

  function saveClientUpdateSchedule() {
    const mode = byId('updatesScheduleMode').value;
    const messageElement = byId('updatesScheduleMessage');
    const body = { mode };

    if (mode === 'once') {
      const localValue = byId('updatesScheduleOnceAt').value;
      if (!localValue) {
        showSavedMessage(messageElement, 'Pick a date and time first.', true);
        return;
      }
      body.onceAtUtc = new Date(localValue).toISOString();
    } else if (mode === 'interval') {
      body.intervalHours = Number.parseInt(byId('updatesScheduleIntervalHours').value, 10) || 24;
    }

    byId('updatesScheduleSaveButton').disabled = true;
    fetch('/api/v1/client-updates/schedule', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(() => {
        showSavedMessage(messageElement, 'Saved.', false);
        loadClientUpdateSchedule();
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to save: ${error.message}`, true);
      })
      .finally(() => {
        byId('updatesScheduleSaveButton').disabled = false;
      });
  }

  function loadServerSettings() {
    fetch('/api/v1/server/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('generalStaleHours').value = data.staleHours || 48;
        byId('generalShowUsbStorageIndicator').checked = data.showUsbStorageIndicator !== false;
        state.showUsbStorageIndicator = data.showUsbStorageIndicator !== false;
        byId('generalIngestionRejectionLogRetentionDays').value = data.ingestionRejectionLogRetentionDays || 30;
        byId('generalIngestionRejectionLogMaxEntries').value = data.ingestionRejectionLogMaxEntries || 5000;
        byId('generalTokenOverlapHours').value = data.tokenOverlapHours || 24;
        byId('generalInstallLogRetentionDays').value = data.installLogRetentionDays || 30;
        byId('generalSoftwareJobAttemptLogRetentionDays').value = data.softwareJobAttemptLogRetentionDays || 90;
        byId('generalSoftwareJobAttemptLogMaxEntries').value = data.softwareJobAttemptLogMaxEntries || 5000;
        byId('generalPort').value = data.port || 8080;
        byId('generalEnableHttp').checked = data.enableHttp !== false;
        byId('generalHttpsPort').value = data.httpsPort || 8443;
        byId('generalUseHttps').checked = !!data.useHttps;
        byId('generalHstsEnabled').checked = !!data.hstsEnabled;
        byId('generalHstsMaxAgeHours').value = data.hstsMaxAgeHours || 24;
        // Compared against on save to decide whether the "this will disconnect
        // you" confirmation is actually needed - staleHours/useHttps changes
        // alone don't move the port this browser is talking to.
        state.generalLoadedPort = data.port || 8080;
        state.generalLoadedEnableHttp = data.enableHttp !== false;
        const hint = byId('generalCertHint');
        if (!data.certificatePresent) {
          hint.textContent = 'No certificate uploaded yet. Upload one on the Certificate page before enabling HTTPS.';
          hint.classList.remove('hidden');
        } else if ((data.risks || []).length) {
          hint.textContent = `Configured certificate has risks: ${data.risks.join(' ')}`;
          hint.classList.remove('hidden');
        } else {
          hint.classList.add('hidden');
        }
        byId('generalDebugLogEnabled').checked = !!data.debugLogEnabled;
        byId('generalDebugLogPath').textContent = data.debugLogPath || '-';
        byId('generalDebugLogRetentionDays').value = data.debugLogRetentionDays || 7;
        byId('generalDebugLogMaxSizeMb').value = data.debugLogMaxSizeMb || 10;
        renderConnectionStatus(data);
      })
      .catch(error => {
        showSavedMessage(byId('inventorySettingsMessage'), `Settings unavailable: ${error.message}`, true);
      });
  }

  function loadWindowsSettings() {
    fetch('/api/v1/server/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('generalAdSyncEnabled').checked = !!data.adSyncEnabled;
        byId('generalAdDescriptionSyncEnabled').checked = !!data.adDescriptionSyncEnabled;
        state.adDescriptionSyncEnabled = !!data.adDescriptionSyncEnabled;
        byId('generalAdSyncMode').value = data.adSyncMode || 'on-report';
        byId('generalAdSyncIntervalHours').value = data.adSyncIntervalHours || 24;
        updateAdSyncIntervalField();
        byId('generalAdDomain').value = data.adDomain || '';
        byId('generalAdUseServiceIdentity').checked = data.adUseServiceIdentity !== false;
        byId('generalAdUsername').value = data.adUsername || '';
        byId('generalAdPassword').value = '';
        applyPasswordPlaceholder('generalAdPassword', !!data.adPasswordConfigured, 'leave blank to keep the current password');
        byId('generalAdComputerImportOUs').value = data.adComputerImportOUs || '';
        updateAdIdentityFields();
        byId('windowsDefaultIntervalHours').value = data.windowsDefaultIntervalHours || 6;
        byId('windowsUpdateCheckIntervalHours').value = data.windowsUpdateCheckIntervalHours || 6;
        byId('thirdPartySoftwareCheckIntervalHours').value = data.thirdPartySoftwareCheckIntervalHours || 6;
        byId('windowsEnableClientSelfUpdate').checked = !!data.enableWindowsClientSelfUpdate;
        byId('windowsUpdateInstallWindowEnabled').checked = !!data.windowsUpdateInstallWindowEnabled;
        byId('windowsUpdateInstallWindowStartUtc').value = data.windowsUpdateInstallWindowStartUtc || '02:00';
        byId('windowsUpdateInstallWindowEndUtc').value = data.windowsUpdateInstallWindowEndUtc || '04:00';
        byId('windowsUpdateInstallWindowJitterMinutes').value = data.windowsUpdateInstallWindowJitterMinutes != null ? data.windowsUpdateInstallWindowJitterMinutes : 30;
        byId('thirdPartySoftwareInstallWindowEnabled').checked = !!data.thirdPartySoftwareInstallWindowEnabled;
        byId('thirdPartySoftwareInstallWindowStartUtc').value = data.thirdPartySoftwareInstallWindowStartUtc || '02:00';
        byId('thirdPartySoftwareInstallWindowEndUtc').value = data.thirdPartySoftwareInstallWindowEndUtc || '04:00';
        byId('thirdPartySoftwareInstallWindowJitterMinutes').value = data.thirdPartySoftwareInstallWindowJitterMinutes != null ? data.thirdPartySoftwareInstallWindowJitterMinutes : 30;
        updateWindowsUpdateInstallWindowFieldVisibility();
        updateThirdPartySoftwareInstallWindowFieldVisibility();
      })
      .catch(error => {
        showSavedMessage(byId('adSettingsMessage'), `Settings unavailable: ${error.message}`, true);
      });
  }

  function loadLinuxSettings() {
    fetch('/api/v1/server/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('generalPreferredLinuxSubnet').value = data.preferredLinuxSubnet || '';
        byId('linuxDefaultIntervalHours').value = data.linuxDefaultIntervalHours || 6;
        byId('linuxDefaultStatusIntervalMinutes').value = data.linuxDefaultStatusIntervalMinutes || 30;
        byId('linuxDefaultInstallPath').value = data.linuxDefaultInstallPath || '/opt/windows-inventory-lite';
        byId('linuxEnableClientSelfUpdate').checked = !!data.enableLinuxClientSelfUpdate;
      })
      .catch(error => {
        showSavedMessage(byId('linuxTargetingMessage'), `Settings unavailable: ${error.message}`, true);
      });
  }

  // General settings previously left most of the page empty below the form -
  // this reuses the same settings response to show something an admin
  // actually can't see anywhere else at a glance: is HTTP/HTTPS actually
  // reachable right now, and is the certificate backing HTTPS still good.
  function setStatusDot(dotId, detailId, isOn, detailText) {
    const dot = byId(dotId);
    dot.className = 'status-dot ' + (isOn ? 'status-dot-on' : 'status-dot-off');
    dot.innerHTML = isOn ? CHECK_DOT_SVG : '';
    byId(detailId).textContent = detailText;
  }

  function renderConnectionStatus(data) {
    const httpOn = data.enableHttp !== false;
    setStatusDot('statusHttpDot', 'statusHttpDetail', httpOn, httpOn ? `Port ${data.port}` : 'Disabled');

    const httpsOn = !!data.useHttps;
    setStatusDot('statusHttpsDot', 'statusHttpsDetail', httpsOn, httpsOn ? `Port ${data.httpsPort}` : 'Disabled');

    let certOn = false;
    let certDetail = 'Not configured';
    if (data.certificatePresent) {
      if (data.isExpired) {
        certDetail = 'Expired';
      } else if ((data.risks || []).length) {
        certDetail = `${data.risks.length} risk${data.risks.length === 1 ? '' : 's'} found`;
      } else {
        certOn = true;
        certDetail = data.notAfter ? `Valid until ${formatDateTime(data.notAfter)}` : 'Valid';
      }
    }
    setStatusDot('statusCertDot', 'statusCertDetail', certOn, certDetail);

    // Both reachable at once means the dashboard and its credentials are
    // still servable unencrypted on the HTTP port - deliberate and
    // supported (see docs/threat-model.md's HTTP-recovery guidance), but an
    // admin who turned HTTPS on expecting HTTP to now be moot should see
    // that it is not.
    byId('statusHttpCleartextWarning').classList.toggle('hidden', !(httpOn && httpsOn));
    if (httpOn && httpsOn) {
      byId('statusHttpCleartextPort').textContent = data.port;
    }
  }

  function saveInventorySettings() {
    const staleHours = Number.parseInt(byId('generalStaleHours').value, 10) || 48;
    const showUsbStorageIndicator = byId('generalShowUsbStorageIndicator').checked;

    byId('inventorySettingsSaveButton').disabled = true;
    byId('inventorySettingsMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ staleHours, showUsbStorageIndicator })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        state.staleHours = data.staleHours || 48;
        state.showUsbStorageIndicator = data.showUsbStorageIndicator !== false;
        renderDashboardTiles();
        showSavedMessage(byId('inventorySettingsMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('inventorySettingsMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('inventorySettingsSaveButton').disabled = false;
      });
  }

  function saveNetworkSettings(confirmedDisruption, acknowledgeRisks) {
    const port = Number.parseInt(byId('generalPort').value, 10) || 8080;
    const enableHttp = byId('generalEnableHttp').checked;
    const httpsPort = Number.parseInt(byId('generalHttpsPort').value, 10) || 8443;
    const useHttps = byId('generalUseHttps').checked;
    const hstsEnabled = byId('generalHstsEnabled').checked;
    const hstsMaxAgeHours = Number.parseInt(byId('generalHstsMaxAgeHours').value, 10) || 24;

    // Only the HTTP port and the Enable HTTP switch can actually move this
    // browser's own connection out from under it.
    const networkChanged = port !== state.generalLoadedPort || enableHttp !== state.generalLoadedEnableHttp;
    if (networkChanged && !confirmedDisruption) {
      const confirmed = window.confirm(
        'Changing the HTTP port or the "Enable HTTP" setting will disconnect this browser session immediately. '
          + 'You will need to reload the dashboard at the new address afterward. Continue?'
      );
      if (!confirmed) return;
      confirmedDisruption = true;
    }

    byId('networkSettingsSaveButton').disabled = true;
    byId('networkSettingsMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ port, enableHttp, httpsPort, useHttps, hstsEnabled, hstsMaxAgeHours, acknowledgeRisks: !!acknowledgeRisks })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, status: response.status, data })))
      .then(({ ok, status, data }) => {
        if (!ok) {
          if (status === 409 && (data.risks || []).length) {
            const confirmed = window.confirm(
              `${data.error}\n\n${data.risks.join('\n')}\n\nEnable HTTPS anyway?`
            );
            if (confirmed) {
              saveNetworkSettings(true, true);
              return;
            }
            byId('generalUseHttps').checked = false;
            throw new Error('HTTPS was not enabled.');
          }
          throw new Error(data.error || 'Save failed');
        }
        state.generalLoadedPort = data.port || 8080;
        state.generalLoadedEnableHttp = data.enableHttp !== false;
        renderConnectionStatus(data);
        showSavedMessage(byId('networkSettingsMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('networkSettingsMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('networkSettingsSaveButton').disabled = false;
      });
  }

  function saveIngestionTokenSettings(acknowledgeIngestionTokenRisk) {
    const requireIngestionToken = byId('generalRequireIngestionToken').checked;
    const tokenOverlapHours = Number.parseInt(byId('generalTokenOverlapHours').value, 10) || 24;

    const disablingIngestionToken = state.generalLoadedRequireIngestionToken && !requireIngestionToken;
    if (disablingIngestionToken && !acknowledgeIngestionTokenRisk) {
      const confirmed = window.confirm(
        "Turning this off means anyone who can reach this server's port can submit inventory reports with no token at all - "
          + 'both /api/v1/inventory and /api/v1/linux/inventory will accept any request, unauthenticated. '
          + 'It does not affect the software-distribution endpoints (share connection info, job assignments, job results): '
          + 'those always require a matching token, whatever this setting says. Continue?'
      );
      if (!confirmed) return;
      acknowledgeIngestionTokenRisk = true;
    }

    byId('ingestionTokenSaveButton').disabled = true;
    byId('ingestionTokenMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ requireIngestionToken, tokenOverlapHours, acknowledgeIngestionTokenRisk: !!acknowledgeIngestionTokenRisk })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('ingestionTokenMessage'), 'Settings saved.', false);
        loadIngestionTokenStatus();
      })
      .catch(error => {
        showSavedMessage(byId('ingestionTokenMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('ingestionTokenSaveButton').disabled = false;
      });
  }

  function saveLogRetentionSettings() {
    const ingestionRejectionLogRetentionDays = Number.parseInt(byId('generalIngestionRejectionLogRetentionDays').value, 10) || 30;
    const ingestionRejectionLogMaxEntries = Number.parseInt(byId('generalIngestionRejectionLogMaxEntries').value, 10) || 5000;
    const installLogRetentionDays = Number.parseInt(byId('generalInstallLogRetentionDays').value, 10) || 30;
    const softwareJobAttemptLogRetentionDays = Number.parseInt(byId('generalSoftwareJobAttemptLogRetentionDays').value, 10) || 90;
    const softwareJobAttemptLogMaxEntries = Number.parseInt(byId('generalSoftwareJobAttemptLogMaxEntries').value, 10) || 5000;
    const debugLogEnabled = byId('generalDebugLogEnabled').checked;
    const debugLogRetentionDays = Number.parseInt(byId('generalDebugLogRetentionDays').value, 10) || 7;
    const debugLogMaxSizeMb = Number.parseFloat(byId('generalDebugLogMaxSizeMb').value) || 10;

    byId('logRetentionSaveButton').disabled = true;
    byId('logRetentionMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ installLogRetentionDays, ingestionRejectionLogRetentionDays, ingestionRejectionLogMaxEntries, softwareJobAttemptLogRetentionDays, softwareJobAttemptLogMaxEntries, debugLogEnabled, debugLogRetentionDays, debugLogMaxSizeMb })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('logRetentionMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('logRetentionMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('logRetentionSaveButton').disabled = false;
      });
  }

  function saveAdSettings() {
    byId('adSettingsSaveButton').disabled = true;
    byId('adSettingsMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        adSyncEnabled: byId('generalAdSyncEnabled').checked,
        adDescriptionSyncEnabled: byId('generalAdDescriptionSyncEnabled').checked,
        adSyncMode: byId('generalAdSyncMode').value,
        adSyncIntervalHours: Number.parseInt(byId('generalAdSyncIntervalHours').value, 10) || 24,
        adDomain: byId('generalAdDomain').value.trim(),
        adUseServiceIdentity: byId('generalAdUseServiceIdentity').checked,
        adUsername: byId('generalAdUsername').value.trim(),
        adPassword: byId('generalAdPassword').value,
        adComputerImportOUs: byId('generalAdComputerImportOUs').value
      })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        state.adDescriptionSyncEnabled = byId('generalAdDescriptionSyncEnabled').checked;
        byId('generalAdPassword').value = '';
        showSavedMessage(byId('adSettingsMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('adSettingsMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('adSettingsSaveButton').disabled = false;
      });
  }

  function saveWindowsInstallDefaults() {
    byId('windowsInstallDefaultsSaveButton').disabled = true;
    byId('windowsInstallDefaultsMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        windowsDefaultIntervalHours: Number.parseInt(byId('windowsDefaultIntervalHours').value, 10) || 6,
        windowsUpdateCheckIntervalHours: Number.parseInt(byId('windowsUpdateCheckIntervalHours').value, 10) || 6,
        thirdPartySoftwareCheckIntervalHours: Number.parseInt(byId('thirdPartySoftwareCheckIntervalHours').value, 10) || 6
      })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('windowsInstallDefaultsMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('windowsInstallDefaultsMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('windowsInstallDefaultsSaveButton').disabled = false;
      });
  }

  function saveWindowsUpdateInstallWindow() {
    byId('windowsUpdateInstallWindowSaveButton').disabled = true;
    byId('windowsUpdateInstallWindowMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        windowsUpdateInstallWindowEnabled: byId('windowsUpdateInstallWindowEnabled').checked,
        windowsUpdateInstallWindowStartUtc: byId('windowsUpdateInstallWindowStartUtc').value,
        windowsUpdateInstallWindowEndUtc: byId('windowsUpdateInstallWindowEndUtc').value,
        windowsUpdateInstallWindowJitterMinutes: Number.parseInt(byId('windowsUpdateInstallWindowJitterMinutes').value, 10) || 0
      })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('windowsUpdateInstallWindowMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('windowsUpdateInstallWindowMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('windowsUpdateInstallWindowSaveButton').disabled = false;
      });
  }

  function saveThirdPartySoftwareInstallWindow() {
    byId('thirdPartySoftwareInstallWindowSaveButton').disabled = true;
    byId('thirdPartySoftwareInstallWindowMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        thirdPartySoftwareInstallWindowEnabled: byId('thirdPartySoftwareInstallWindowEnabled').checked,
        thirdPartySoftwareInstallWindowStartUtc: byId('thirdPartySoftwareInstallWindowStartUtc').value,
        thirdPartySoftwareInstallWindowEndUtc: byId('thirdPartySoftwareInstallWindowEndUtc').value,
        thirdPartySoftwareInstallWindowJitterMinutes: Number.parseInt(byId('thirdPartySoftwareInstallWindowJitterMinutes').value, 10) || 0
      })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('thirdPartySoftwareInstallWindowMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('thirdPartySoftwareInstallWindowMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('thirdPartySoftwareInstallWindowSaveButton').disabled = false;
      });
  }

  function saveWindowsSelfUpdate() {
    byId('windowsSelfUpdateSaveButton').disabled = true;
    byId('windowsSelfUpdateMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enableWindowsClientSelfUpdate: byId('windowsEnableClientSelfUpdate').checked })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('windowsSelfUpdateMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('windowsSelfUpdateMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('windowsSelfUpdateSaveButton').disabled = false;
      });
  }

  function saveLinuxTargeting() {
    byId('linuxTargetingSaveButton').disabled = true;
    byId('linuxTargetingMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preferredLinuxSubnet: byId('generalPreferredLinuxSubnet').value.trim() })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('linuxTargetingMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('linuxTargetingMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxTargetingSaveButton').disabled = false;
      });
  }

  function saveLinuxInstallDefaults() {
    byId('linuxInstallDefaultsSaveButton').disabled = true;
    byId('linuxInstallDefaultsMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        linuxDefaultIntervalHours: Number.parseInt(byId('linuxDefaultIntervalHours').value, 10) || 6,
        linuxDefaultStatusIntervalMinutes: Number.parseInt(byId('linuxDefaultStatusIntervalMinutes').value, 10) || 30,
        linuxDefaultInstallPath: byId('linuxDefaultInstallPath').value.trim()
      })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('linuxInstallDefaultsMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('linuxInstallDefaultsMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxInstallDefaultsSaveButton').disabled = false;
      });
  }

  function saveLinuxSelfUpdate() {
    byId('linuxSelfUpdateSaveButton').disabled = true;
    byId('linuxSelfUpdateMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enableLinuxClientSelfUpdate: byId('linuxEnableClientSelfUpdate').checked })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('linuxSelfUpdateMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('linuxSelfUpdateMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('linuxSelfUpdateSaveButton').disabled = false;
      });
  }

  function showAdminPasswordMessage(msg, isError) {
    showSavedMessage(byId('adminPasswordMessage'), msg, isError);
  }

  function loadAdminPasswordStatus() {
    fetch('/api/v1/server/admin-password', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.adminPasswordConfigured = !!data.configured;
        byId('adminCurrentPasswordField').classList.toggle('hidden', !data.configured);
        byId('adminUsername').value = data.username || '';
        byId('adminPasswordSaveButton').textContent = data.configured ? 'Change password' : 'Set up Basic Auth';
        byId('adminPasswordStatusText').textContent = data.configured
          ? `Basic Auth is configured for user "${data.username}".`
          : 'Basic Auth is not configured yet. Set a username and password below to turn it on.';
      })
      .catch(error => {
        showAdminPasswordMessage(`Status unavailable: ${error.message}`, true);
      });
  }

  function loadIngestionTokenStatus() {
    fetch('/api/v1/server/ingestion-token', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        if (!data.configured && data.requireIngestionToken) {
          // Reachable only via a hand-edited config (RequireIngestionToken
          // explicitly set to true with no Token key) - the server's own
          // guard fails closed in this state (see IsIngestionTokenRejected),
          // so ingestion is rejecting every request, not merely
          // unauthenticated. Worth its own message: an admin debugging
          // "all my clients stopped reporting" needs the opposite of what
          // the token-presence-only message below would tell them.
          byId('ingestionTokenStatusText').textContent = 'No token configured, but enforcement is on - inventory ingestion is currently rejecting every request. Regenerate to set a token.';
        } else if (!data.configured) {
          // The software-distribution endpoints always require a matching
          // token (they are not governed by RequireIngestionToken), so with
          // no token configured at all they reject every client - worth
          // saying here, since it is otherwise a silent fleet-wide stall.
          byId('ingestionTokenStatusText').textContent = 'No token configured - inventory ingestion is unauthenticated, and software distribution is rejecting every client request. Regenerate to set one.';
        } else if (!data.requireIngestionToken) {
          byId('ingestionTokenStatusText').textContent = 'A token is configured, but enforcement is off - inventory ingestion currently accepts requests with no token. Software distribution still requires this token.';
        } else {
          byId('ingestionTokenStatusText').textContent = 'A token is configured and required for inventory ingestion.';
        }
        byId('ingestionTokenValue').value = data.token || '';
        byId('generalRequireIngestionToken').checked = !!data.requireIngestionToken;
        state.generalLoadedRequireIngestionToken = !!data.requireIngestionToken;
      })
      .catch(error => {
        // Deliberately writes to the status line, not ingestionTokenMessage -
        // this is also called right after a successful regenerate to refresh
        // the "configured" state, and ingestionTokenMessage may still be
        // showing the one-time token reveal at that point. A failed status
        // fetch here must not clobber the admin's only copy of the token.
        byId('ingestionTokenStatusText').textContent = `Status unavailable: ${error.message}`;
      });
  }

  // Deliberately does NOT use showSavedMessage - that helper auto-hides
  // success messages after 30s, but this one shows the only copy of a
  // freshly generated secret the admin will ever get from this page.
  // isError styling (red) would also be semantically wrong for a
  // successful generation, so this sets the message classes directly.
  function regenerateIngestionToken() {
    const warningText = state.generalLoadedRequireIngestionToken !== false
      ? 'Regenerate the ingestion token? Every already-installed client will stop reporting until it is reconfigured with the new token - and any not-yet-deployed GPO package still has the OLD token baked in, so it must be rebuilt from Agent Actions > Update Package, not just redeployed. This cannot be undone.'
      : "Regenerate the ingestion token? Already-installed clients are unaffected right now since 'Require ingestion token' is off - but any package rebuilt after this uses the new value, and turning enforcement back on later will require every client to have this value. Continue?";
    const confirmed = window.confirm(warningText);
    if (!confirmed) return;

    byId('ingestionTokenRegenerateButton').disabled = true;

    fetch('/api/v1/server/ingestion-token/regenerate', {
      method: 'POST',
      cache: 'no-store'
    })
      .then(response => {
        if (response.ok) {
          return response.json().then(data => ({ ok: true, data }));
        }
        // The generic server error handler returns a text/plain body, not
        // JSON (e.g. on a failed config save) - parse defensively so that
        // case falls back to a generic message instead of surfacing a raw
        // "Unexpected token..." JSON-parse error to the admin.
        return response.json()
          .catch(() => null)
          .then(data => ({ ok: false, data, statusText: response.statusText }));
      })
      .then(({ ok, data, statusText }) => {
        if (!ok) throw new Error((data && data.error) || statusText || 'Regenerate failed');
        const messageEl = byId('ingestionTokenMessage');
        // The token is now always visible in the "Current token" field above
        // (populated by loadIngestionTokenStatus below), so this message no
        // longer needs to be the one-and-only place to see it - it just
        // confirms the regenerate happened and shows the new value inline.
        messageEl.textContent = `Token regenerated: ${data.token}`;
        messageEl.className = 'pkg-message';
        loadIngestionTokenStatus();
      })
      .catch(error => {
        showSavedMessage(byId('ingestionTokenMessage'), `Regenerate failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('ingestionTokenRegenerateButton').disabled = false;
      });
  }

  function loadEnrollmentTokenStatus() {
    fetch('/api/v1/server/enrollment-token', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('enrollmentTokenStatusText').textContent = data.configured
          ? 'A token is configured - a GPO-deployed client with no ingestion token yet can enroll with it.'
          : 'No token configured - GPO enrollment is unavailable until one is set via Regenerate.';
        byId('enrollmentTokenValue').value = data.token || '';
      })
      .catch(error => {
        byId('enrollmentTokenStatusText').textContent = `Status unavailable: ${error.message}`;
      });
  }

  // Deliberately does NOT use showSavedMessage - same reasoning as
  // regenerateIngestionToken: showSavedMessage auto-hides after 30s and its
  // isError (red) styling would be semantically wrong for a successful
  // generation, so this sets the message classes directly instead. The
  // value is also visible in the "Current token" field above (populated by
  // loadEnrollmentTokenStatus below) for as long as the admin stays on
  // this page.
  function regenerateEnrollmentToken() {
    const confirmed = window.confirm('Regenerate the enrollment token? Any not-yet-enrolled GPO package still has the OLD value baked in and must be rebuilt (New-ClientGpoPackage.ps1 -EnrollmentToken) before it can enroll. Already-enrolled clients are unaffected - they already have their own real per-machine token. This cannot be undone.');
    if (!confirmed) return;

    byId('enrollmentTokenRegenerateButton').disabled = true;

    fetch('/api/v1/server/enrollment-token/regenerate', { method: 'POST', cache: 'no-store' })
      .then(response => {
        if (response.ok) {
          return response.json().then(data => ({ ok: true, data }));
        }
        return response.json()
          .catch(() => null)
          .then(data => ({ ok: false, data, statusText: response.statusText }));
      })
      .then(({ ok, data, statusText }) => {
        if (!ok) throw new Error((data && data.error) || statusText || 'Regenerate failed');
        const messageEl = byId('enrollmentTokenMessage');
        messageEl.textContent = `Token regenerated: ${data.token}`;
        messageEl.className = 'pkg-message';
        loadEnrollmentTokenStatus();
      })
      .catch(error => {
        showSavedMessage(byId('enrollmentTokenMessage'), `Regenerate failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('enrollmentTokenRegenerateButton').disabled = false;
      });
  }

  function loadClientTokens() {
    fetch('/api/v1/client-tokens', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.clientTokens = data.tokens || [];
        renderClientTokens();
      })
      .catch(error => {
        byId('clientTokensBody').innerHTML = `<tr><td colspan="3" class="empty">Per-machine tokens are not available: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function renderClientTokens() {
    const items = state.clientTokens || [];
    const rows = items.map(entry => `<tr>
      <td>${escapeHtml(entry.computerName)}</td>
      <td>${escapeHtmlOrEmpty(entry.issuedAtUtc)}</td>
      <td><button class="danger-button-ghost" type="button" data-revoke-client-token="${escapeHtml(entry.computerName)}">Revoke</button></td>
    </tr>`);

    byId('clientTokensBody').innerHTML = rows.join('') || '<tr><td colspan="3" class="empty">No machine has enrolled yet.</td></tr>';

    document.querySelectorAll('[data-revoke-client-token]').forEach(button => {
      button.addEventListener('click', () => revokeClientToken(button.dataset.revokeClientToken));
    });
  }

  function revokeClientToken(computerName) {
    const confirmed = window.confirm(`Revoke the per-machine token for ${computerName}? It will stop authenticating immediately. The machine can re-enroll and receive a fresh token as long as the enrollment token is still configured.`);
    if (!confirmed) return;

    fetch(`/api/v1/client-tokens/${encodeURIComponent(computerName)}`, { method: 'DELETE', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        state.clientTokens = (state.clientTokens || []).filter(entry => entry.computerName !== computerName);
        renderClientTokens();
      })
      .catch(error => {
        window.alert(`Failed to revoke token: ${error.message}`);
      });
  }

  // Deliberately reads/writes the general settings endpoint, not
  // /api/v1/server/admin-password - that endpoint's Save (changeAdminPassword
  // below) unconditionally requires re-entering the current password and a
  // new password >= 8 characters, which would be wrong UX for saving an
  // unrelated numeric setting. This mirrors the "Windows/Linux Client update
  // credentials" blocks elsewhere in Settings: an independently-saved
  // .settings-block living on a tab that also has its own main Save button.
  function loadLoginLockoutSettings() {
    fetch('/api/v1/server/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('loginLockoutThreshold').value = data.loginLockoutThreshold != null ? data.loginLockoutThreshold : 10;
        byId('loginLockoutWindowMinutes').value = data.loginLockoutWindowMinutes || 15;
        byId('loginLockoutDurationMinutes').value = data.loginLockoutDurationMinutes || 15;
        byId('sessionLifetimeHours').value = data.sessionLifetimeHours || 12;
      })
      .catch(error => {
        showSavedMessage(byId('loginLockoutMessage'), `Settings unavailable: ${error.message}`, true);
      });
  }

  function saveLoginLockoutSettings() {
    byId('loginLockoutSaveButton').disabled = true;
    byId('loginLockoutMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        loginLockoutThreshold: Number.parseInt(byId('loginLockoutThreshold').value, 10) || 0,
        loginLockoutWindowMinutes: Number.parseInt(byId('loginLockoutWindowMinutes').value, 10) || 15,
        loginLockoutDurationMinutes: Number.parseInt(byId('loginLockoutDurationMinutes').value, 10) || 15,
        sessionLifetimeHours: Number.parseInt(byId('sessionLifetimeHours').value, 10) || 12
      })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        showSavedMessage(byId('loginLockoutMessage'), 'Settings saved.', false);
      })
      .catch(error => {
        showSavedMessage(byId('loginLockoutMessage'), `Save failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('loginLockoutSaveButton').disabled = false;
      });
  }

  function changeAdminPassword() {
    const configured = !!state.adminPasswordConfigured;
    const newUsername = byId('adminUsername').value.trim();
    const currentPassword = byId('adminCurrentPassword').value;
    const newPassword = byId('adminNewPassword').value;
    const confirmPassword = byId('adminConfirmPassword').value;

    if (!newUsername) {
      window.alert('Enter a username.');
      return;
    }
    if (configured && !currentPassword) {
      window.alert('Enter the current password.');
      return;
    }
    if (newPassword.length < 8) {
      window.alert('New password must be at least 8 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      window.alert('New password and confirmation do not match.');
      return;
    }

    byId('adminPasswordSaveButton').disabled = true;
    byId('adminPasswordMessage').className = 'pkg-message hidden';

    fetch('/api/v1/server/admin-password', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ newUsername, currentPassword, newPassword })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Change failed');
        byId('adminCurrentPassword').value = '';
        byId('adminNewPassword').value = '';
        byId('adminConfirmPassword').value = '';
        showAdminPasswordMessage('Saved. Your session was refreshed automatically - no need to log in again.', false);
        loadAdminPasswordStatus();
      })
      .catch(error => {
        showAdminPasswordMessage(`Change failed: ${error.message}`, true);
      })
      .finally(() => {
        byId('adminPasswordSaveButton').disabled = false;
      });
  }

  function populateSoftwareDatalists() {
    const names = new Set();
    const versionsByName = new Map();
    const allVersions = new Set();
    state.clients.forEach(client => {
      (client.software || []).forEach(item => {
        if (!item.name) return;
        names.add(item.name);
        if (item.version) {
          allVersions.add(item.version);
          const key = item.name.toLowerCase();
          if (!versionsByName.has(key)) versionsByName.set(key, new Set());
          versionsByName.get(key).add(item.version);
        }
      });
    });

    const nameList = byId('softwareNameOptions');
    nameList.innerHTML = Array.from(names).sort((a, b) => a.localeCompare(b))
      .map(name => `<option value="${escapeHtml(name)}"></option>`).join('');

    state.softwareVersionsByName = versionsByName;
    state.softwareAllVersions = allVersions;
    updateVersionDatalist();
  }

  // Chromium-based browsers (and others) refuse to reopen a <datalist>'s
  // suggestion dropdown once the input's value already exactly matches one
  // of its options - clicking back into a filled licenseName/licenseVersion
  // field to pick something else does nothing until the field is manually
  // cleared or typed into. Clearing on focus forces the browser to treat it
  // as an empty field again (which always shows the full list); restoring
  // on blur - but only if the user left it empty without picking or typing
  // anything - avoids silently wiping out the value on a stray click.
  function handleDatalistFieldFocus(event) {
    const input = event.target;
    input.dataset.preFocusValue = input.value;
    input.value = '';
    if (input.id === 'licenseName') updateVersionDatalist();
  }

  function handleDatalistFieldBlur(event) {
    const input = event.target;
    const preFocusValue = input.dataset.preFocusValue || '';
    delete input.dataset.preFocusValue;
    if (input.value === '' && preFocusValue !== '') {
      input.value = preFocusValue;
      if (input.id === 'licenseName') updateVersionDatalist();
    }
  }

  function updateVersionDatalist() {
    const nameField = byId('licenseName');
    const versionList = byId('softwareVersionOptions');
    if (!nameField || !versionList) return;
    const key = nameField.value.trim().toLowerCase();
    const versions = (state.softwareVersionsByName && state.softwareVersionsByName.get(key)) || state.softwareAllVersions || new Set();
    versionList.innerHTML = Array.from(versions).sort((a, b) => a.localeCompare(b))
      .map(version => `<option value="${escapeHtml(version)}"></option>`).join('');
  }

  function loadLicenses() {
    fetch('/api/v1/licenses', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.licenses = data.licenses || [];
        renderLicenses();
        renderSoftwareTable(state.clients);
        renderDashboardTiles();
      })
      .catch(error => {
        byId('licensesBody').innerHTML = `<tr><td colspan="8" class="empty">Licenses are not available: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function renderLicenses() {
    const { key: sortKey, dir: sortDir } = state.sort.licenses;
    const items = applySort(state.licenses, l => licenseSortValue(l, sortKey), sortDir);
    const rows = items.map(license => {
      const computers = license.computers || [];
      const detectedComputers = license.detectedComputers || [];
      const licenseId = safeId(license.id);

      return `<tr>
      <td><button class="link-button" type="button" data-license-computers="${licenseId}">${escapeHtml(license.name)}</button></td>
      <td>${escapeHtmlOrEmpty(license.version)}</td>
      <td>${escapeHtmlOrEmpty(license.license)}</td>
      <td>${escapeHtmlOrEmpty(license.comment)}</td>
      <td>${computers.length}</td>
      <td><button class="link-button" type="button" data-license-detected="${licenseId}">${detectedComputers.length}</button></td>
      <td><button class="edit-button" type="button" data-edit-license="${escapeHtml(license.id)}">Edit</button></td>
      <td><button class="danger-button-ghost" type="button" data-delete-license="${escapeHtml(license.id)}">Delete</button></td>
    </tr>
    <tr class="details-row hidden" data-license-computers-details="${licenseId}">
      <td colspan="8"><div class="details"><ul class="computer-list">${computers.map(c => `<li>${escapeHtml(c)}</li>`).join('') || '<li class="empty">No computers linked.</li>'}</ul></div></td>
    </tr>
    <tr class="details-row hidden" data-license-detected-details="${licenseId}">
      <td colspan="8"><div class="details"><ul class="computer-list">${detectedComputers.map(c => `<li>${escapeHtml(c)}</li>`).join('') || '<li class="empty">No client currently reports this exact name + key.</li>'}</ul></div></td>
    </tr>`;
    });

    byId('licensesBody').innerHTML = rows.join('') || '<tr><td colspan="8" class="empty">No license records.</td></tr>';

    document.querySelectorAll('[data-edit-license]').forEach(button => {
      button.addEventListener('click', () => openLicenseForm(button.dataset.editLicense));
    });
    document.querySelectorAll('[data-delete-license]').forEach(button => {
      button.addEventListener('click', () => removeLicense(button.dataset.deleteLicense));
    });
    document.querySelectorAll('[data-license-computers]').forEach(button => {
      button.addEventListener('click', () => {
        const row = document.querySelector(`[data-license-computers-details="${button.dataset.licenseComputers}"]`);
        if (row) row.classList.toggle('hidden');
      });
    });
    document.querySelectorAll('[data-license-detected]').forEach(button => {
      button.addEventListener('click', () => {
        const row = document.querySelector(`[data-license-detected-details="${button.dataset.licenseDetected}"]`);
        if (row) row.classList.toggle('hidden');
      });
    });
  }

  function openLicenseForm(licenseId, prefill) {
    state.editingLicenseId = licenseId || null;
    const license = licenseId ? state.licenses.find(l => l.id === licenseId) : null;
    byId('licenseName').value = license ? license.name || '' : (prefill && prefill.name) || '';
    byId('licenseVersion').value = license ? license.version || '' : (prefill && prefill.version) || '';
    byId('licenseKey').value = license ? license.license || '' : (prefill && prefill.license) || '';
    byId('licenseComment').value = license ? license.comment || '' : '';
    byId('licenseComputerInput').value = '';
    // When editing an existing record found via a License-Keys match
    // (addLicenseKeyToCatalog), prefill.computers is the CURRENT live list of
    // every machine reporting this exact key - union it into the record's own
    // saved list instead of discarding it, so re-clicking "Add to licenses"
    // after a new machine starts reporting the same key actually picks up
    // that machine instead of silently doing nothing. Never removes a
    // computer the admin added by hand that isn't currently auto-detected.
    // openLicenseForSoftware never passes prefill.computers, so this is a
    // no-op for that entry point.
    const existingComputers = license ? (license.computers || []) : [];
    const prefillComputers = (prefill && prefill.computers) || [];
    state.licenseFormComputers = license
      ? existingComputers.concat(prefillComputers.filter(c => !existingComputers.includes(c)))
      : prefillComputers.slice();
    byId('licenseMessage').className = 'pkg-message hidden';
    updateVersionDatalist();
    renderLicenseComputerChips();
    byId('licenseForm').classList.remove('hidden');
    // Only autofocus Name when it's actually empty (a brand-new blank
    // entry). Name is a datalist-backed field whose own focus handler
    // (handleDatalistFieldFocus, above) clears the visible value to work
    // around Chromium refusing to reopen a datalist once it already
    // matches an option - calling .focus() right after setting a real
    // value here (editing, or prefill from Software/Licenses > Keys)
    // would immediately clear what was just filled in, visible until the
    // field is blurred.
    if (!byId('licenseName').value) {
      byId('licenseName').focus();
    }
  }

  // Matched by name only: one license record commonly covers several
  // installed versions of the same software (e.g. a volume license), so
  // requiring the version to match too would miss those on purpose.
  function findLicenseForSoftware(name) {
    const key = value => (value || '').trim().toLowerCase();
    return state.licenses.find(l => key(l.name) === key(name)) || null;
  }

  // Matched by name AND key, unlike findLicenseForSoftware - a Licenses >
  // Keys product name (e.g. "Microsoft Windows 10 Pro") commonly has several
  // DIFFERENT real keys across different machine groups (one per volume
  // license / retail key / KMS host), so matching by name alone would open
  // an unrelated existing record for editing and silently discard the new
  // key and computer list instead of creating a new catalog entry for it.
  function findLicenseForProductAndKey(name, licenseKey) {
    const norm = value => (value || '').trim().toLowerCase();
    return state.licenses.find(l => norm(l.name) === norm(name) && norm(l.license) === norm(licenseKey)) || null;
  }

  // Entry point from the Software table: jump to Licenses and open the
  // matching record for editing. Only reachable when a match already exists -
  // renderSoftwareTable only shows the License button in that case.
  function openLicenseForSoftware(name, version) {
    setView('licenses', 'catalog');
    fetch('/api/v1/licenses', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.licenses = data.licenses || [];
        renderLicenses();
        const existing = findLicenseForSoftware(name);
        openLicenseForm(existing ? existing.id : null, { name, version });
      })
      .catch(error => {
        window.alert(`Could not load licenses: ${error.message}`);
      });
  }

  function closeLicenseForm() {
    state.editingLicenseId = null;
    state.licenseFormComputers = [];
    byId('licenseForm').classList.add('hidden');
  }

  function renderLicenseComputerChips() {
    const list = byId('licenseComputersList');
    list.innerHTML = state.licenseFormComputers.map(name => `<li class="chip">
      ${escapeHtml(name)}
      <button type="button" data-remove-computer="${escapeHtml(name)}" aria-label="Remove ${escapeHtml(name)}">&times;</button>
    </li>`).join('');

    list.querySelectorAll('[data-remove-computer]').forEach(button => {
      button.addEventListener('click', () => removeLicenseComputer(button.dataset.removeComputer));
    });
  }

  function addLicenseComputer(name) {
    const trimmed = (name || '').trim();
    if (!trimmed) return;
    const exists = state.licenseFormComputers.some(c => c.toLowerCase() === trimmed.toLowerCase());
    if (!exists) {
      state.licenseFormComputers.push(trimmed);
      renderLicenseComputerChips();
    }
  }

  function addLicenseComputerFromInput() {
    const input = byId('licenseComputerInput');
    addLicenseComputer(input.value);
    input.value = '';
    input.focus();
  }

  function removeLicenseComputer(name) {
    state.licenseFormComputers = state.licenseFormComputers.filter(c => c !== name);
    renderLicenseComputerChips();
  }

  function getComputersForSoftwareName(name) {
    const key = (name || '').trim().toLowerCase();
    if (!key) return [];
    const computers = [];
    const seen = new Set();
    state.clients.forEach(client => {
      const matches = (client.software || []).some(item => (item.name || '').toLowerCase() === key);
      const computerKey = (client.computerName || '').toLowerCase();
      if (matches && client.computerName && !seen.has(computerKey)) {
        seen.add(computerKey);
        computers.push(client.computerName);
      }
    });
    return computers;
  }

  function applySoftwareComputers() {
    const name = byId('licenseName').value;
    getComputersForSoftwareName(name).forEach(addLicenseComputer);
  }

  function saveLicense() {
    const name = byId('licenseName').value.trim();
    const version = byId('licenseVersion').value.trim();
    const license = byId('licenseKey').value.trim();
    const comment = byId('licenseComment').value.trim();
    const computers = state.licenseFormComputers;

    if (!name) {
      window.alert('Enter a name.');
      return;
    }

    const editingId = state.editingLicenseId;
    const url = editingId ? `/api/v1/licenses/${encodeURIComponent(editingId)}` : '/api/v1/licenses';
    const method = editingId ? 'PUT' : 'POST';

    byId('licenseSaveButton').disabled = true;

    fetch(url, {
      method,
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, version, license, comment, computers })
    })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Save failed');
        closeLicenseForm();
        loadLicenses();
      })
      .catch(error => {
        const el = byId('licenseMessage');
        el.textContent = `Save failed: ${error.message}`;
        el.className = 'pkg-message error';
      })
      .finally(() => {
        byId('licenseSaveButton').disabled = false;
      });
  }

  function removeLicense(licenseId) {
    const license = state.licenses.find(l => l.id === licenseId);
    const confirmed = window.confirm(`Delete license record for ${license ? license.name : 'this item'}?`);
    if (!confirmed) return;

    fetch(`/api/v1/licenses/${encodeURIComponent(licenseId)}`, { method: 'DELETE', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        state.licenses = state.licenses.filter(l => l.id !== licenseId);
        renderLicenses();
        renderSoftwareTable(state.clients);
        renderDashboardTiles();
      })
      .catch(error => {
        window.alert(`Failed to delete license: ${error.message}`);
      });
  }

  function loadLicenseKeySources() {
    fetch('/api/v1/license-key-sources', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.licenseKeySources = data.licenseKeySources || [];
        renderLicenseKeySources();
      })
      .catch(error => {
        byId('licenseKeySourcesBody').innerHTML = `<tr><td colspan="6" class="empty">License key sources are not available: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function renderLicenseKeySources() {
    const tbody = byId('licenseKeySourcesBody');
    const { key: sortKey, dir: sortDir } = state.sort.licenseKeySources;
    const items = applySort(state.licenseKeySources, s => licenseKeySourceSortValue(s, sortKey), sortDir);
    tbody.innerHTML = items.map(source => `
      <tr>
        <td>${escapeHtml(source.product)}</td>
        <td>${escapeHtml(source.registryHive)}</td>
        <td class="mono">${escapeHtml(source.registryPath)}</td>
        <td class="mono">${escapeHtml(source.valueName)}</td>
        <td><button data-edit-license-key-source="${escapeHtml(source.id)}" class="export-button" type="button">Edit</button></td>
        <td><button data-delete-license-key-source="${escapeHtml(source.id)}" class="export-button" type="button">Delete</button></td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="empty">No license key sources configured.</td></tr>';

    tbody.querySelectorAll('[data-edit-license-key-source]').forEach(button => {
      button.addEventListener('click', () => openLicenseKeySourceForm(button.dataset.editLicenseKeySource));
    });
    tbody.querySelectorAll('[data-delete-license-key-source]').forEach(button => {
      button.addEventListener('click', () => removeLicenseKeySource(button.dataset.deleteLicenseKeySource));
    });
  }

  function openLicenseKeySourceForm(sourceId) {
    state.editingLicenseKeySourceId = sourceId || null;
    const source = sourceId ? state.licenseKeySources.find(s => s.id === sourceId) : null;
    byId('licenseKeySourceProduct').value = source ? source.product : '';
    byId('licenseKeySourceRegistryHive').value = source ? source.registryHive : 'HKEY_LOCAL_MACHINE';
    byId('licenseKeySourceRegistryPath').value = source ? source.registryPath : '';
    byId('licenseKeySourceValueName').value = source ? source.valueName : '';
    byId('licenseKeySourceMessage').className = 'pkg-message hidden';
    byId('licenseKeySourceForm').classList.remove('hidden');
  }

  function closeLicenseKeySourceForm() {
    state.editingLicenseKeySourceId = null;
    byId('licenseKeySourceForm').classList.add('hidden');
  }

  function saveLicenseKeySource() {
    const product = byId('licenseKeySourceProduct').value.trim();
    const registryHive = byId('licenseKeySourceRegistryHive').value;
    const registryPath = byId('licenseKeySourceRegistryPath').value.trim();
    const valueName = byId('licenseKeySourceValueName').value.trim();
    const editingId = state.editingLicenseKeySourceId;
    const url = editingId ? `/api/v1/license-key-sources/${encodeURIComponent(editingId)}` : '/api/v1/license-key-sources';
    const method = editingId ? 'PUT' : 'POST';

    fetch(url, {
      method,
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ product, registryHive, registryPath, valueName })
    })
      .then(r => r.json().then(data => ({ ok: r.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Failed to save.');
        closeLicenseKeySourceForm();
        loadLicenseKeySources();
      })
      .catch(error => {
        const messageEl = byId('licenseKeySourceMessage');
        messageEl.textContent = error.message;
        messageEl.className = 'pkg-message error';
      });
  }

  function removeLicenseKeySource(sourceId) {
    const source = state.licenseKeySources.find(s => s.id === sourceId);
    const confirmed = window.confirm(`Delete license key source for ${source ? source.product : 'this item'}?`);
    if (!confirmed) return;

    fetch(`/api/v1/license-key-sources/${encodeURIComponent(sourceId)}`, { method: 'DELETE', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        loadLicenseKeySources();
      })
      .catch(error => {
        window.alert(`Failed to delete license key source: ${error.message}`);
      });
  }

  function loadWsusMissingSummary() {
    fetch('/api/v1/windows-updates/missing-summary', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.wsusMissingSummary = data.missingUpdates || [];
        populateWsusMissingMachineFilterOptions();
        renderWsusMissingSummary();
      })
      .catch(error => {
        byId('windowsUpdatesMissingBody').innerHTML = `<tr><td colspan="5" class="empty">Missing-update summary unavailable: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  // Options come from the live data (computerNames, already sent by the
  // server alongside machineCount but unused until now) rather than a
  // fixed list - there is no separate "list of all Windows clients" this
  // view would otherwise draw from without a second request. Keeps the
  // admin's current selection across a reload as long as that machine is
  // still present in the new data.
  function populateWsusMissingMachineFilterOptions() {
    const select = byId('windowsUpdatesMissingMachineFilter');
    const previousValue = select.value;
    const machines = new Set();
    (state.wsusMissingSummary || []).forEach(entry => {
      (entry.computerNames || []).forEach(name => machines.add(name));
    });
    const sortedMachines = Array.from(machines).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
    select.innerHTML = '<option value="">All machines</option>' +
      sortedMachines.map(name => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`).join('');
    if (sortedMachines.indexOf(previousValue) !== -1) {
      select.value = previousValue;
    }
  }

  function wsusMissingSortValue(entry, key) {
    switch (key) {
      case 'kbId': return (entry.kbId || '').toLowerCase();
      case 'title': return (entry.title || '').toLowerCase();
      case 'severity': return (entry.severity || '').toLowerCase();
      case 'machineCount': return entry.machineCount || 0;
      default: return '';
    }
  }

  // severityFilter '__none__' means "no MsrcSeverity reported" (WUA leaves
  // this blank for some updates) - kept distinct from '' ("no filter
  // applied"), since both would otherwise collapse to the same empty-string
  // comparison and make "Unspecified" impossible to select on its own.
  function wsusMissingMatchesFilters(entry, query, severityFilter, machineFilter) {
    if (query) {
      const haystack = `${entry.kbId || ''} ${entry.title || ''}`.toLowerCase();
      if (haystack.indexOf(query) === -1) return false;
    }
    if (severityFilter) {
      if (severityFilter === '__none__') {
        if (entry.severity) return false;
      } else if ((entry.severity || '') !== severityFilter) {
        return false;
      }
    }
    if (machineFilter && (entry.computerNames || []).indexOf(machineFilter) === -1) {
      return false;
    }
    return true;
  }

  // Mirrors the server's own NormalizeKbId (WindowsInventoryLiteServer.cs) -
  // strips a leading "KB"/"kb" so a bare-digit kbId (an older catalog entry,
  // saved before the 0.76.2 normalization fix) still compares equal to the
  // "KB"+digits format every real client report always uses.
  function normalizeKbIdForComparison(kbId) {
    return (kbId || '').replace(/^kb/i, '');
  }

  function isKbAlreadyInCatalog(kbId) {
    const normalized = normalizeKbIdForComparison(kbId);
    return state.windowsUpdates.some(entry => entry.targetMode === 'missingKb' && normalizeKbIdForComparison(entry.kbId) === normalized);
  }

  function renderWsusMissingSummary() {
    renderSortHeaders();
    const tbody = byId('windowsUpdatesMissingBody');
    const allRows = state.wsusMissingSummary || [];
    const query = byId('windowsUpdatesMissingSearch').value.trim().toLowerCase();
    const severityFilter = byId('windowsUpdatesMissingSeverityFilter').value;
    const machineFilter = byId('windowsUpdatesMissingMachineFilter').value;
    const { key: sortKey, dir: sortDir } = state.sort.windowsUpdatesMissing;

    const filtered = allRows.filter(entry => wsusMissingMatchesFilters(entry, query, severityFilter, machineFilter));
    const rows = applySort(filtered, entry => wsusMissingSortValue(entry, sortKey), sortDir);
    const emptyMessage = allRows.length === 0
      ? 'No missing updates reported by any client yet.'
      : 'No missing updates match the current filters.';

    tbody.innerHTML = rows.map(entry => `
      <tr>
        <td class="mono">${escapeHtml(entry.kbId)}</td>
        <td>${escapeHtml(entry.title || '')}</td>
        <td>${escapeHtml(entry.severity || '')}</td>
        <td title="${escapeHtml((entry.computerNames || []).slice().sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' })).join('\n'))}">${entry.machineCount}</td>
        <td>${isKbAlreadyInCatalog(entry.kbId)
          ? '<span class="platform-tag">✓ In catalog</span>'
          : `<button data-add-catalog-for-kb="${escapeHtml(entry.kbId)}" class="export-button" type="button">+ Add catalog entry</button>`}</td>
      </tr>
    `).join('') || `<tr><td colspan="5" class="empty">${emptyMessage}</td></tr>`;

    tbody.querySelectorAll('[data-add-catalog-for-kb]').forEach(button => {
      button.addEventListener('click', () => {
        const kbId = button.dataset.addCatalogForKb;
        const missingEntry = allRows.find(e => e.kbId === kbId);
        openWindowsUpdateForm(null, {
          targetMode: 'missingKb',
          kbId,
          name: (missingEntry && missingEntry.title) || kbId,
          relativePath: `windows-updates\\${kbId}`
        });
        setView('softwareCatalog', 'windowsUpdates-catalog');
      });
    });
  }

  function loadWindowsUpdates() {
    fetch('/api/v1/windows-updates', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.windowsUpdates = data.windowsUpdates || [];
        renderWindowsUpdates();
        // Also refresh Missing updates' "already in catalog" badges - this
        // fetch and loadWsusMissingSummary's are independent and can finish
        // in either order (loadSoftwareCatalogSubviewData fires both when the
        // Missing-updates subview loads), so whichever finishes last must
        // still leave both tables correct.
        renderWsusMissingSummary();
      })
      .catch(error => {
        byId('windowsUpdatesBody').innerHTML = `<tr><td colspan="9" class="empty">Windows updates are not available: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function excludedComputerCount(excludedComputersText) {
    return excludedComputersText.split(/[,;\n]+/).map(s => s.trim()).filter(Boolean).length;
  }

  function windowsUpdatesCatalogTargetingText(entry) {
    if (entry.targetMode !== 'missingKb') return entry.targets || '';
    const parts = [`${(entry.targetedComputerNames || []).length} targeted`];
    if (entry.excludedComputers) parts.push(`${excludedComputerCount(entry.excludedComputers)} excluded`);
    return `Auto: ${entry.kbId} (${parts.join(', ')})`;
  }

  // Hover-only detail (matches the Missing updates page's own machine-count
  // tooltip convention) - the visible cell text is just a count, the actual
  // names are one hover away rather than crowding the table.
  function windowsUpdatesCatalogTargetedTitle(entry) {
    if (entry.targetMode !== 'missingKb') return '';
    return (entry.targetedComputerNames || []).slice().sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' })).join('\n');
  }

  function windowsUpdatesCatalogSortValue(entry, key) {
    switch (key) {
      case 'name': return (entry.name || '').toLowerCase();
      case 'relativePath': return (entry.relativePath || '').toLowerCase();
      case 'fileSizeBytes': return entry.fileSizeBytes;
      case 'severity': return (entry.severity || '').toLowerCase();
      case 'targeting': return windowsUpdatesCatalogTargetingText(entry).toLowerCase();
      case 'enabled': return entry.enabled ? 1 : 0;
      default: return '';
    }
  }

  function windowsUpdatesCatalogMatchesFilters(entry, query) {
    if (!query) return true;
    const haystack = `${entry.name || ''} ${entry.relativePath || ''}`.toLowerCase();
    return haystack.indexOf(query) !== -1;
  }

  function renderWindowsUpdates() {
    renderSortHeaders();
    const tbody = byId('windowsUpdatesBody');
    const allRows = state.windowsUpdates;
    const query = byId('windowsUpdatesCatalogSearch').value.trim().toLowerCase();
    const { key: sortKey, dir: sortDir } = state.sort.windowsUpdatesCatalog;

    const filtered = allRows.filter(entry => windowsUpdatesCatalogMatchesFilters(entry, query));
    const rows = applySort(filtered, entry => windowsUpdatesCatalogSortValue(entry, sortKey), sortDir);
    const emptyMessage = allRows.length === 0 ? 'No Windows updates configured yet.' : 'No entries match the current filter.';

    tbody.innerHTML = rows.map(entry => `
      <tr>
        <td>${escapeHtml(entry.name)}</td>
        <td class="mono">${escapeHtml(entry.relativePath)}</td>
        <td>${escapeHtml(formatFileSize(entry.fileSizeBytes))}</td>
        <td>${entry.targetMode === 'missingKb' ? escapeHtml(entry.severity || '') : ''}</td>
        <td class="mono" title="${escapeHtml(windowsUpdatesCatalogTargetedTitle(entry))}">${escapeHtml(windowsUpdatesCatalogTargetingText(entry))}</td>
        <td>${entry.enabled ? 'Yes' : 'No'}</td>
        <td>${windowsUpdatesCatalogDownloadButtonHtml(entry)}</td>
        <td><button data-edit-windows-update="${escapeHtml(entry.id)}" class="export-button" type="button">Edit</button></td>
        <td><button data-delete-windows-update="${escapeHtml(entry.id)}" class="export-button" type="button">Delete</button></td>
      </tr>
    `).join('') || `<tr><td colspan="9" class="empty">${emptyMessage}</td></tr>`;

    tbody.querySelectorAll('[data-edit-windows-update]').forEach(button => {
      button.addEventListener('click', () => openWindowsUpdateForm(button.dataset.editWindowsUpdate));
    });
    tbody.querySelectorAll('[data-delete-windows-update]').forEach(button => {
      button.addEventListener('click', () => removeWindowsUpdate(button.dataset.deleteWindowsUpdate));
    });
    tbody.querySelectorAll('[data-download-windows-update]').forEach(button => {
      button.addEventListener('click', () => downloadWindowsUpdateKb(button.dataset.downloadWindowsUpdate));
    });
  }

  function windowsUpdatesCatalogDownloadButtonHtml(entry) {
    if (entry.targetMode !== 'missingKb') return '';
    const disabled = !entry.downloadUrl;
    const title = disabled ? 'No client has reported a download URL for this update yet.' : '';
    return `<button data-download-windows-update="${escapeHtml(entry.id)}" class="export-button" type="button" ${disabled ? 'disabled' : ''} title="${escapeHtmlOrEmpty(title)}">Download</button>`;
  }

  const windowsUpdateKbDownloadPollMaxMs = 120000;

  function downloadWindowsUpdateKb(id) {
    const entry = state.windowsUpdates.find(e => e.id === id);
    if (!entry) return;
    const previousRelativePath = entry.relativePath || '';
    const button = document.querySelector(`[data-download-windows-update="${id}"]`);
    if (button) {
      button.disabled = true;
      button.textContent = 'Downloading...';
    }

    fetch(`/api/v1/windows-updates/${encodeURIComponent(id)}/download-now`, { method: 'POST', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Failed to start download.');
        pollWindowsUpdateKbDownloadCompletion(id, previousRelativePath, Date.now());
      })
      .catch(error => {
        window.alert(`Failed to start download: ${error.message}`);
        loadWindowsUpdates();
      });
  }

  function formatDownloadProgressText(bytesReceived, totalBytes) {
    const receivedMb = (bytesReceived / (1024 * 1024)).toFixed(1);
    if (!totalBytes || totalBytes <= 0) {
      return `${receivedMb} MB downloaded`;
    }
    const totalMb = (totalBytes / (1024 * 1024)).toFixed(1);
    const percent = Math.round((bytesReceived / totalBytes) * 100);
    return `${receivedMb} / ${totalMb} MB (${percent}%)`;
  }

  function pollWindowsUpdateKbDownloadCompletion(id, previousRelativePath, startedAtMs) {
    const timer = window.setInterval(() => {
      fetch('/api/v1/windows-updates', { cache: 'no-store' })
        .then(response => {
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          return response.json();
        })
        .then(data => {
          const windowsUpdates = data.windowsUpdates || [];
          const entry = windowsUpdates.find(e => e.id === id);
          const changed = entry && (entry.relativePath || '') !== previousRelativePath;
          const timedOut = Date.now() - startedAtMs > windowsUpdateKbDownloadPollMaxMs;
          if (!changed && !timedOut) {
            if (entry && typeof entry.downloadBytesReceived === 'number') {
              const button = document.querySelector(`[data-download-windows-update="${id}"]`);
              if (button) {
                button.textContent = formatDownloadProgressText(entry.downloadBytesReceived, entry.downloadTotalBytes);
              }
            }
            return;
          }
          window.clearInterval(timer);
          state.windowsUpdates = windowsUpdates;
          renderWindowsUpdates();
        })
        .catch(() => {
          // Transient poll failure - keep trying on the next tick rather
          // than giving up on one dropped request; windowsUpdateKbDownloadPollMaxMs
          // above still bounds how long this can go on for.
        });
    }, 3000);
  }

  function openWindowsUpdateForm(entryId, prefill) {
    state.editingWindowsUpdateId = entryId || null;
    const entry = entryId ? state.windowsUpdates.find(e => e.id === entryId) : null;
    const targetMode = entry ? (entry.targetMode || 'static') : (prefill ? prefill.targetMode : 'static') || 'static';
    byId('windowsUpdateName').value = entry ? entry.name : (prefill ? prefill.name : '') || '';
    byId('windowsUpdateRelativePath').value = entry ? entry.relativePath : (prefill ? prefill.relativePath : '') || '';
    byId('windowsUpdateArguments').value = entry ? entry.arguments : '';
    byId('windowsUpdateTargets').value = entry ? entry.targets : '';
    byId('windowsUpdateTargetMode').value = targetMode;
    byId('windowsUpdateKbId').value = entry ? (entry.kbId || '') : (prefill ? prefill.kbId : '') || '';
    byId('windowsUpdateExcludedComputers').value = entry ? (entry.excludedComputers || '') : '';
    byId('windowsUpdateTargetsField').classList.toggle('hidden', targetMode !== 'static');
    byId('windowsUpdateKbIdField').classList.toggle('hidden', targetMode !== 'missingKb');
    byId('windowsUpdateExcludedComputersField').classList.toggle('hidden', targetMode !== 'missingKb');
    byId('windowsUpdateRequiresReboot').checked = entry ? !!entry.requiresReboot : false;
    byId('windowsUpdateEnabled').checked = entry ? !!entry.enabled : true;
    byId('windowsUpdateMessage').className = 'pkg-message hidden';
    byId('windowsUpdateForm').classList.remove('hidden');
  }

  function closeWindowsUpdateForm() {
    state.editingWindowsUpdateId = null;
    byId('windowsUpdateForm').classList.add('hidden');
  }

  function saveWindowsUpdate() {
    const name = byId('windowsUpdateName').value.trim();
    const relativePath = byId('windowsUpdateRelativePath').value.trim();
    const argumentsValue = byId('windowsUpdateArguments').value.trim();
    const targets = byId('windowsUpdateTargets').value.trim();
    const targetMode = byId('windowsUpdateTargetMode').value;
    const kbId = byId('windowsUpdateKbId').value.trim();
    const excludedComputers = byId('windowsUpdateExcludedComputers').value.trim();
    const requiresReboot = byId('windowsUpdateRequiresReboot').checked;
    const enabled = byId('windowsUpdateEnabled').checked;
    const editingId = state.editingWindowsUpdateId;
    const url = editingId ? `/api/v1/windows-updates/${encodeURIComponent(editingId)}` : '/api/v1/windows-updates';
    const method = editingId ? 'PUT' : 'POST';

    fetch(url, {
      method,
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, relativePath, arguments: argumentsValue, targets, targetMode, kbId, excludedComputers, requiresReboot, enabled })
    })
      .then(r => r.json().then(data => ({ ok: r.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Failed to save.');
        closeWindowsUpdateForm();
        loadWindowsUpdates();
      })
      .catch(error => {
        const messageEl = byId('windowsUpdateMessage');
        messageEl.textContent = error.message;
        messageEl.className = 'pkg-message error';
      });
  }

  function removeWindowsUpdate(entryId) {
    const entry = state.windowsUpdates.find(e => e.id === entryId);
    const confirmed = window.confirm(`Delete Windows update entry "${entry ? entry.name : 'this item'}"?`);
    if (!confirmed) return;

    fetch(`/api/v1/windows-updates/${encodeURIComponent(entryId)}`, { method: 'DELETE', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        loadWindowsUpdates();
      })
      .catch(error => {
        window.alert(`Failed to delete Windows update entry: ${error.message}`);
      });
  }

  function loadWindowsUpdateAutoCreateSetting() {
    fetch('/api/v1/server/settings', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('windowsUpdateAutoCreateEnabled').checked = !!data.autoCreateWindowsUpdateCatalogEntries;
        byId('windowsUpdateAutoCreateCriticalOnlyEnabled').checked = !!data.autoCreateOnlyCriticalKbs;
      })
      .catch(() => {});
  }

  function saveWindowsUpdateAutoCreateSetting() {
    const messageElement = byId('windowsUpdateAutoCreateMessage');
    const enabled = byId('windowsUpdateAutoCreateEnabled').checked;
    const criticalOnly = byId('windowsUpdateAutoCreateCriticalOnlyEnabled').checked;
    byId('windowsUpdateAutoCreateSaveButton').disabled = true;
    fetch('/api/v1/server/settings', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ autoCreateWindowsUpdateCatalogEntries: enabled, autoCreateOnlyCriticalKbs: criticalOnly })
    })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        showSavedMessage(messageElement, 'Saved.', false);
      })
      .catch(error => {
        showSavedMessage(messageElement, `Failed to save: ${error.message}`, true);
      })
      .finally(() => {
        byId('windowsUpdateAutoCreateSaveButton').disabled = false;
      });
  }

  function loadWindowsUpdateDiscovered() {
    fetch('/api/v1/software-repository/scan-status', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        const tbody = byId('windowsUpdateDiscoveredBody');
        const candidates = data.windowsUpdateCandidates || [];
        tbody.innerHTML = candidates.map(candidate => {
          const kbText = candidate.hasConflict
            ? `<span class="usb-badge" title="Another discovered file also resolves to this same KB - resolve manually, neither will auto-create">CONFLICT: ${escapeHtml(candidate.detectedKbId)}</span>`
            : (candidate.detectedKbId ? escapeHtml(candidate.detectedKbId) : '&mdash;');
          return `
          <tr>
            <td class="mono">${escapeHtml(candidate.relativePath)}</td>
            <td>${kbText}</td>
            <td><button data-promote-windows-update="${escapeHtml(candidate.relativePath)}" data-promote-kb-id="${escapeHtml(candidate.detectedKbId || '')}" class="export-button" type="button">Add to catalog</button></td>
          </tr>
        `;
        }).join('') || '<tr><td colspan="3" class="empty">No new files discovered.</td></tr>';

        tbody.querySelectorAll('[data-promote-windows-update]').forEach(button => {
          button.addEventListener('click', () => promoteWindowsUpdateCandidate(button.dataset.promoteWindowsUpdate, button.dataset.promoteKbId));
        });

        const messageElement = byId('windowsUpdateDiscoveredMessage');
        if (!data.success) {
          messageElement.className = 'pkg-message error';
          const lastGood = data.lastSuccessfulScanAt ? ` (showing results from the last successful scan: ${formatDateTime(data.lastSuccessfulScanAt)})` : '';
          messageElement.textContent = `Last scan attempt failed: ${data.errorMessage || 'unknown error'}${lastGood}`;
          messageElement.classList.remove('hidden');
        } else {
          messageElement.classList.add('hidden');
        }
      })
      .catch(() => {});
  }

  function promoteWindowsUpdateCandidate(relativePath, detectedKbId) {
    openWindowsUpdateForm(null, detectedKbId ? { targetMode: 'missingKb', kbId: detectedKbId } : null);
    byId('windowsUpdateRelativePath').value = relativePath;
    const extension = relativePath.split('.').pop().toLowerCase();
    const defaultArguments = extension === 'msi' ? '/qn /norestart' : extension === 'msu' ? '/quiet /norestart' : extension === 'exe' ? '/S' : '';
    byId('windowsUpdateArguments').value = defaultArguments;
  }

  function refreshWindowsUpdateScan() {
    byId('windowsUpdateScanButton').disabled = true;
    fetch('/api/v1/software-repository/scan', { method: 'POST', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        loadWindowsUpdates();
        return loadWindowsUpdateDiscovered();
      })
      .catch(error => window.alert(`Failed to start scan: ${error.message}`))
      .finally(() => { byId('windowsUpdateScanButton').disabled = false; });
  }

  function loadThirdPartySoftware() {
    fetch('/api/v1/third-party-software', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.thirdPartySoftware = data.thirdPartySoftware || [];
        renderThirdPartySoftware();
      })
      .catch(error => {
        byId('thirdPartySoftwareBody').innerHTML = `<tr><td colspan="6" class="empty">Third-party software entries are not available: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function renderThirdPartySoftware() {
    const tbody = byId('thirdPartySoftwareBody');
    tbody.innerHTML = state.thirdPartySoftware.map(entry => `
      <tr>
        <td>${escapeHtml(entry.name)}</td>
        <td class="mono">${escapeHtml(entry.relativePath)}</td>
        <td class="mono">${escapeHtml(entry.targets)}</td>
        <td>${entry.enabled ? 'Yes' : 'No'}</td>
        <td><button data-edit-third-party-software="${escapeHtml(entry.id)}" class="export-button" type="button">Edit</button></td>
        <td><button data-delete-third-party-software="${escapeHtml(entry.id)}" class="export-button" type="button">Delete</button></td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="empty">No third-party software configured.</td></tr>';

    tbody.querySelectorAll('[data-edit-third-party-software]').forEach(button => {
      button.addEventListener('click', () => openThirdPartySoftwareForm(button.dataset.editThirdPartySoftware));
    });
    tbody.querySelectorAll('[data-delete-third-party-software]').forEach(button => {
      button.addEventListener('click', () => removeThirdPartySoftware(button.dataset.deleteThirdPartySoftware));
    });
  }

  function openThirdPartySoftwareForm(entryId) {
    state.editingThirdPartySoftwareId = entryId || null;
    const entry = entryId ? state.thirdPartySoftware.find(e => e.id === entryId) : null;
    byId('thirdPartySoftwareName').value = entry ? entry.name : '';
    byId('thirdPartySoftwareRelativePath').value = entry ? entry.relativePath : '';
    byId('thirdPartySoftwareArguments').value = entry ? entry.arguments : '';
    byId('thirdPartySoftwareTargets').value = entry ? entry.targets : '';
    byId('thirdPartySoftwareRequiresReboot').checked = entry ? !!entry.requiresReboot : false;
    byId('thirdPartySoftwareEnabled').checked = entry ? !!entry.enabled : true;
    byId('thirdPartySoftwareMessage').className = 'pkg-message hidden';
    byId('thirdPartySoftwareForm').classList.remove('hidden');
  }

  function closeThirdPartySoftwareForm() {
    state.editingThirdPartySoftwareId = null;
    byId('thirdPartySoftwareForm').classList.add('hidden');
  }

  function saveThirdPartySoftware() {
    const name = byId('thirdPartySoftwareName').value.trim();
    const relativePath = byId('thirdPartySoftwareRelativePath').value.trim();
    const argumentsValue = byId('thirdPartySoftwareArguments').value.trim();
    const targets = byId('thirdPartySoftwareTargets').value.trim();
    const requiresReboot = byId('thirdPartySoftwareRequiresReboot').checked;
    const enabled = byId('thirdPartySoftwareEnabled').checked;
    const editingId = state.editingThirdPartySoftwareId;
    const url = editingId ? `/api/v1/third-party-software/${encodeURIComponent(editingId)}` : '/api/v1/third-party-software';
    const method = editingId ? 'PUT' : 'POST';

    fetch(url, {
      method,
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, relativePath, arguments: argumentsValue, targets, requiresReboot, enabled })
    })
      .then(r => r.json().then(data => ({ ok: r.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Failed to save.');
        closeThirdPartySoftwareForm();
        loadThirdPartySoftware();
      })
      .catch(error => {
        const messageEl = byId('thirdPartySoftwareMessage');
        messageEl.textContent = error.message;
        messageEl.className = 'pkg-message error';
      });
  }

  function removeThirdPartySoftware(entryId) {
    const entry = state.thirdPartySoftware.find(e => e.id === entryId);
    const confirmed = window.confirm(`Delete third-party software entry "${entry ? entry.name : 'this item'}"?`);
    if (!confirmed) return;

    fetch(`/api/v1/third-party-software/${encodeURIComponent(entryId)}`, { method: 'DELETE', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        loadThirdPartySoftware();
      })
      .catch(error => {
        window.alert(`Failed to delete third-party software entry: ${error.message}`);
      });
  }

  function loadThirdPartySoftwareDiscovered() {
    fetch('/api/v1/software-repository/scan-status', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        const tbody = byId('thirdPartySoftwareDiscoveredBody');
        const candidates = data.thirdPartySoftwareCandidates || [];
        tbody.innerHTML = candidates.map(path => `
          <tr>
            <td class="mono">${escapeHtml(path)}</td>
            <td><button data-promote-third-party-software="${escapeHtml(path)}" class="export-button" type="button">Add to catalog</button></td>
          </tr>
        `).join('') || '<tr><td colspan="2" class="empty">No new files discovered.</td></tr>';

        tbody.querySelectorAll('[data-promote-third-party-software]').forEach(button => {
          button.addEventListener('click', () => promoteThirdPartySoftwareCandidate(button.dataset.promoteThirdPartySoftware));
        });

        const messageElement = byId('thirdPartySoftwareDiscoveredMessage');
        if (!data.success) {
          messageElement.className = 'pkg-message error';
          const lastGood = data.lastSuccessfulScanAt ? ` (showing results from the last successful scan: ${formatDateTime(data.lastSuccessfulScanAt)})` : '';
          messageElement.textContent = `Last scan attempt failed: ${data.errorMessage || 'unknown error'}${lastGood}`;
          messageElement.classList.remove('hidden');
        } else {
          messageElement.classList.add('hidden');
        }
      })
      .catch(() => {});
  }

  // Merges a "running" record with its later "success"/"failed" record into
  // one displayed row when they share an attemptId - the server storage
  // stays append-only (both records are still on disk, unmodified); this is
  // purely a render-time view. A record with no attemptId (a legacy
  // pre-feature entry, or a not-yet-updated client) never merges - it
  // renders standalone exactly as it always has.
  function mergeSoftwareJobAttempts(attempts) {
    const byAttemptId = new Map();
    const standalone = [];
    attempts.forEach(a => {
      if (!a.attemptId) {
        standalone.push(a);
        return;
      }
      const existing = byAttemptId.get(a.attemptId);
      if (!existing) {
        byAttemptId.set(a.attemptId, a);
        return;
      }
      // Whichever of the pair is NOT "running" is the more complete record -
      // keep it, but carry the running record's own timestamp forward as
      // "startedAt" so the merged row can still show when the job actually
      // started, not just when it finished.
      const runningOne = existing.status === 'running' ? existing : a;
      const finalOne = existing.status === 'running' ? a : existing;
      byAttemptId.set(a.attemptId, Object.assign({}, finalOne, { startedAt: runningOne.timestampUtc }));
    });
    return standalone.concat(Array.from(byAttemptId.values()));
  }

  function softwareJobHistoryResultText(a) {
    if (a.status === 'running') return 'Running' + (a.timestampUtc ? ` (since ${escapeHtml(a.timestampUtc)})` : '');
    return a.success ? 'Success' : 'Failed';
  }

  function loadSoftwareJobHistory() {
    fetch('/api/v1/software-repository/attempt-history', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        const attempts = data.attempts || [];
        const merged = mergeSoftwareJobAttempts(attempts);
        const sorted = merged.slice().sort((x, y) => String(y.timestampUtc).localeCompare(String(x.timestampUtc)));
        byId('softwareJobHistoryBody').innerHTML = sorted.map((a, index) => {
          const rowKey = a.attemptId || `standalone-${index}`;
          const hasEventLog = Array.isArray(a.eventLogEntries) && a.eventLogEntries.length > 0;
          const detailsHidden = state.expandedDetails.has('software-job:' + rowKey) ? '' : 'hidden';
          const toggleCell = hasEventLog ? `<button class="link-button" type="button" data-software-job-toggle="${escapeHtml(rowKey)}">Details</button>` : '';
          const detailRow = hasEventLog ? `
          <tr class="details-row ${detailsHidden}" data-software-job-details="${escapeHtml(rowKey)}">
            <td colspan="8">
              <div class="details">
                ${a.eventLogEntries.map(e => `<div>${escapeHtml(e.source)} #${escapeHtml(String(e.eventId))} (${escapeHtml(e.timeCreatedUtc)}): ${escapeHtml(e.message)}</div>`).join('')}
              </div>
            </td>
          </tr>` : '';
          const timeText = a.startedAt ? `${escapeHtml(a.timestampUtc)} (started ${escapeHtml(a.startedAt)})` : escapeHtml(a.timestampUtc);
          return `
          <tr>
            <td>${timeText}</td>
            <td>${escapeHtml(a.computerName)}</td>
            <td>${escapeHtml(a.catalogType)}</td>
            <td>${escapeHtml(a.entryName || a.entryId)}</td>
            <td>${softwareJobHistoryResultText(a)}</td>
            <td>${a.status === 'running' ? '' : escapeHtml(String(a.exitCode))}</td>
            <td>${escapeHtmlOrEmpty(a.errorMessage)}${a.exitCodeMeaning ? ` <span class="exit-code-meaning-note" title="${escapeHtml(a.exitCodeMeaning)}">ℹ</span>` : ''}${a.diagnosticHint ? ` <span class="stuck-lock-badge" title="${escapeHtml(a.diagnosticHint)}">⚠ possible stuck lock</span>` : ''}</td>
            <td>${toggleCell}</td>
          </tr>${detailRow}`;
        }).join('') || '<tr><td colspan="8" class="empty">No attempts recorded yet.</td></tr>';
      })
      .catch(() => {});
  }

  function clearSoftwareJobHistory() {
    if (!window.confirm('Clear the entire Software job attempt log? This cannot be undone.')) return;
    byId('softwareJobHistoryClearButton').disabled = true;
    fetch('/api/v1/software-repository/attempt-history', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Clear failed');
        loadSoftwareJobHistory();
      })
      .catch(error => {
        window.alert(`Clear failed: ${error.message}`);
      })
      .finally(() => {
        byId('softwareJobHistoryClearButton').disabled = false;
      });
  }

  function promoteThirdPartySoftwareCandidate(relativePath) {
    openThirdPartySoftwareForm(null);
    byId('thirdPartySoftwareRelativePath').value = relativePath;
    const extension = relativePath.split('.').pop().toLowerCase();
    const defaultArguments = extension === 'msi' ? '/qn /norestart' : extension === 'exe' ? '/S' : '';
    byId('thirdPartySoftwareArguments').value = defaultArguments;
  }

  function refreshThirdPartySoftwareScan() {
    byId('thirdPartySoftwareScanButton').disabled = true;
    fetch('/api/v1/software-repository/scan', { method: 'POST', cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return loadThirdPartySoftwareDiscovered();
      })
      .catch(error => window.alert(`Failed to start scan: ${error.message}`))
      .finally(() => { byId('thirdPartySoftwareScanButton').disabled = false; });
  }

  function getSoftwareGroups(clients) {
    const groups = new Map();
    clients.forEach(client => {
      getClientSoftware(client).forEach(item => {
        const key = softwareKey(item);
        if (!groups.has(key)) {
          groups.set(key, {
            name: item.name || '',
            version: item.version || '',
            publisher: item.publisher || '',
            clients: [],
            clientKeys: new Set()
          });
        }
        const group = groups.get(key);
        const clientKey = String(client.computerName || '').toLowerCase();
        if (!group.clientKeys.has(clientKey)) {
          group.clientKeys.add(clientKey);
          group.clients.push(client);
        }
      });
    });

    return Array.from(groups.values()).sort((a, b) => {
      const nameCompare = a.name.localeCompare(b.name);
      return nameCompare || a.version.localeCompare(b.version);
    });
  }

  // Mirrors getSoftwareGroups (Windows) - groups by name+version only.
  // Linux ServiceInfo (linux-client/collect/services.go) has no publisher
  // field, unlike Windows software entries.
  function getLinuxServicesGroups(clients) {
    const groups = new Map();
    clients.forEach(client => {
      (client.services || []).forEach(item => {
        if (!item.name) return;
        const key = [item.name, item.version || ''].join('\u001f').toLowerCase();
        if (!groups.has(key)) {
          groups.set(key, { name: item.name, version: item.version || '', clients: [], clientKeys: new Set() });
        }
        const group = groups.get(key);
        const clientKey = String(client.hostname || '').toLowerCase();
        if (!group.clientKeys.has(clientKey)) {
          group.clientKeys.add(clientKey);
          // Only hostname + this client's own active status for THIS
          // service are kept (not the whole client object) - per the
          // client's latest report, per L33.
          group.clients.push({ hostname: client.hostname, active: item.active !== false });
        }
      });
    });

    return Array.from(groups.values()).sort((a, b) => {
      const nameCompare = a.name.localeCompare(b.name);
      return nameCompare || a.version.localeCompare(b.version);
    });
  }

  // Display name for a client from either platform: Windows clients report
  // computerName, Linux clients report hostname. Used everywhere merged
  // cross-platform code needs a computer's name.
  function clientDisplayName(client) {
    return client.computerName || client.hostname || 'Unknown';
  }

  // Which platform a client came from. Reads client.platform, a field this
  // dashboard stamps itself at load time (see stampClientPlatform below,
  // called at every state.clients/state.linuxClients assignment) - never
  // inferred from the client's own report body. Both Windows and Linux
  // reports round-trip through an untyped dictionary server-side (see
  // ReceiveInventory/ReceiveLinuxInventory in WindowsInventoryLiteServer.cs)
  // with optional field validation, so a self-reported computerName is not a
  // safe platform discriminator: this label decides which REST endpoint a
  // row's Delete button and Description editor target
  // (renderClientsTable), so inferring it from attacker-controllable data
  // would let a spoofed Linux report's computerName field redirect an
  // admin's Delete click at an unrelated Windows client's record.
  function clientPlatformLabel(client) {
    return client.platform === 'linux' ? 'Linux' : 'Windows';
  }

  // Stamps every client in a freshly-fetched array with which endpoint it
  // came from, overwriting any same-named key the report body itself might
  // already carry (see clientPlatformLabel's comment for why that matters).
  // Called at every state.clients/state.linuxClients assignment site so
  // clientPlatformLabel never has to guess from client-reported fields.
  function stampClientPlatform(clients, platform) {
    return (Array.isArray(clients) ? clients : [])
      .filter(client => client && typeof client === 'object' && !Array.isArray(client))
      .map(client => Object.assign(normalizeClientReport(client), { platform }));
  }

  // Per-client dedupe key inside a hardware group. Platform-prefixed so a
  // Windows machine and a Linux machine that happen to share a name still
  // count as two distinct computers in a merged group.
  function clientGroupKey(client) {
    return clientPlatformLabel(client) + ':' + String(clientDisplayName(client)).toLowerCase();
  }

  // Every client from both platforms in one array. The merged Hardware view
  // and the combined Dashboard tiles/charts read this instead of
  // state.clients.
  function getAllClients() {
    return state.clients.concat(state.linuxClients);
  }

  // Backs the .os-filter segmented-pill component: 'all' is a no-op
  // passthrough, otherwise keeps only clients matching that platform.
  // Consumers filter *before* any cross-platform grouping (e.g.
  // getCpuGroups) so a group with zero remaining members after the filter
  // never appears, with no changes needed inside the grouping functions.
  function filterClientsByOs(clients, filter) {
    if (filter === 'all') return clients;
    const wantWindows = filter === 'windows';
    return clients.filter(c => (clientPlatformLabel(c) === 'Windows') === wantWindows);
  }

  // Cross-platform CPU grouping. Windows reports the model as cpu.name,
  // Linux as cpu.model - the same underlying concept, so both feed one key.
  // The key is name+cores only: Windows' cpu.clockMhz has no Linux
  // counterpart, so keying on it would split otherwise-identical
  // configurations, and it could not honestly be a group-level column
  // either (a merged group's members would disagree). Clock is rendered
  // per-computer in the expanded row instead.
  // Grouped by model name only - core count is dropped from the key.
  // Virtualized fleets routinely allocate different vCPU counts to VMs
  // sharing the same underlying physical/model CPU, so keying on cores
  // fragmented "the same processor" into multiple rows. Core count is
  // shown per-computer in the expanded row instead (see hardwareComputerItem
  // call sites), matching the clockMhz/moduleCount treatment already used
  // here for the other platform/instance-specific hardware fields.
  function getCpuGroups(clients) {
    const groups = new Map();
    clients.forEach(client => {
      const cpu = client.cpu || {};
      const name = cpu.name || cpu.model;
      if (!name) return;
      const key = String(name).toLowerCase();
      if (!groups.has(key)) {
        groups.set(key, { name, clients: [], clientKeys: new Set() });
      }
      const group = groups.get(key);
      const clientKey = clientGroupKey(client);
      if (!group.clientKeys.has(clientKey)) {
        group.clientKeys.add(clientKey);
        group.clients.push(client);
      }
    });
    return Array.from(groups.values()).sort((a, b) => a.name.localeCompare(b.name));
  }

  // Cross-platform disk grouping. The key (model+type+sizeGb) is already
  // identical on both platforms, so it needs no normalization. usb is the
  // one asymmetric field - only Windows disks ever set it - and is computed
  // here as "any member disk in this group is a USB disk", which keeps the
  // existing USB badge and USB-last sort order behaving exactly as before
  // for Windows-only groups.
  function getDiskGroups(clients) {
    const groups = new Map();
    clients.forEach(client => {
      (client.disks || []).forEach(disk => {
        if (!disk.model) return;
        const key = [disk.model, disk.type, disk.sizeGb].join('\x1f').toLowerCase();
        if (!groups.has(key)) {
          groups.set(key, { model: disk.model, type: disk.type || 'HDD', sizeGb: disk.sizeGb || 0, usb: false, clients: [], clientKeys: new Set() });
        }
        const group = groups.get(key);
        if (disk.usb === true) group.usb = true;
        const clientKey = clientGroupKey(client);
        if (!group.clientKeys.has(clientKey)) {
          group.clientKeys.add(clientKey);
          group.clients.push(client);
        }
      });
    });
    return Array.from(groups.values()).sort((a, b) => {
      if (a.usb !== b.usb) return a.usb ? 1 : -1;
      return a.model.localeCompare(b.model);
    });
  }

  // Cross-platform RAM grouping, keyed on total size only. Windows'
  // per-module breakdown (ramModules) has no Linux counterpart, so keeping
  // module count in the key would prevent any cross-platform merge at all.
  // Module count is rendered per-computer in the expanded row instead, and
  // the group-level "Modules" column is gone.
  function getRamGroups(clients) {
    const groups = new Map();
    clients.forEach(client => {
      const totalMb = client.ramTotalMb || 0;
      const key = String(totalMb);
      if (!groups.has(key)) {
        const totalGb = totalMb >= 1024 ? `${Math.round(totalMb / 1024)} GB` : `${totalMb} MB`;
        groups.set(key, { totalMb, totalGb, clients: [], clientKeys: new Set() });
      }
      const group = groups.get(key);
      const clientKey = clientGroupKey(client);
      if (!group.clientKeys.has(clientKey)) {
        group.clientKeys.add(clientKey);
        group.clients.push(client);
      }
    });
    return Array.from(groups.values()).sort((a, b) => b.totalMb - a.totalMb);
  }

  // Top N CPU models by client count, with the rest folded into "Other" so the
  // chart stays readable on fleets with many distinct models.
  function getTopCpuModels(clients, limit) {
    const groups = getCpuGroups(clients)
      .map(g => ({ label: g.name, count: g.clients.length }))
      .sort((a, b) => b.count - a.count);
    if (groups.length <= limit) return groups;
    const top = groups.slice(0, limit);
    const otherCount = groups.slice(limit).reduce((sum, g) => sum + g.count, 0);
    top.push({ label: 'Other', count: otherCount });
    return top;
  }

  // Bucketed at the RAM sizes actually seen in the field (4/8/16 GB); anything
  // above 16 GB is rare enough to lump into one "32 GB+" catch-all rather than
  // spread thin across more bars.
  function getRamBuckets(clients) {
    const buckets = [
      { label: '4 GB', max: 4 * 1024, count: 0 },
      { label: '8 GB', max: 8 * 1024, count: 0 },
      { label: '16 GB', max: 16 * 1024, count: 0 },
      { label: '32 GB+', max: Infinity, count: 0 }
    ];
    clients.forEach(client => {
      const totalMb = client.ramTotalMb || 0;
      if (!totalMb) return;
      const bucket = buckets.find(b => totalMb <= b.max) || buckets[buckets.length - 1];
      bucket.count++;
    });
    return buckets;
  }

  // Counts disks, not clients - a machine with one SSD and one HDD counts in
  // both bars, which matches what the Hardware > Storage table already shows.
  // Disks with no recognizable type are left out entirely rather than shown
  // as a third "Unknown" bar.
  function getStorageTypeBreakdown(clients) {
    const counts = { SSD: 0, HDD: 0 };
    clients.forEach(client => {
      (client.disks || []).forEach(disk => {
        const type = String(disk.type || '').toUpperCase();
        if (type === 'SSD') counts.SSD++;
        else if (type === 'HDD') counts.HDD++;
      });
    });
    return Object.keys(counts)
      .map(label => ({ label, count: counts[label] }))
      .filter(item => item.count > 0);
  }

  // One bar per distinct OS release across both platforms: Windows reports
  // it as os.caption, Linux as os.prettyName (collect.OSInfo). Same
  // [{label, count}] shape as getTopCpuModels/getRamBuckets so it can go
  // straight into renderBarChart. Grouped case-insensitively but displayed
  // with the first-seen casing.
  function getOsVersionBreakdown(clients, limit) {
    const counts = new Map();
    clients.forEach(client => {
      const os = client.os || {};
      const label = String(os.caption || os.prettyName || '').trim();
      if (!label) return;
      const key = label.toLowerCase();
      if (!counts.has(key)) counts.set(key, { label, count: 0 });
      counts.get(key).count++;
    });
    return Array.from(counts.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, limit);
  }

  // Both helpers below are Windows-only: wsusMissingUpdates only ever gets
  // written by a Windows client's own WSUS offline scan (WsusScanner.cs on
  // the client, ReceiveWsusScanResults on the server) - Linux reports never
  // carry the field. /api/v1/clients already returns it unredacted on every
  // client object (unlike license keys), so this needs no new endpoint.

  // One bar per client with at least one missing update, not bucketed/
  // "Other"-summarized like getTopCpuModels - a named machine, not a
  // category, so lumping the tail into "Other" would just hide which
  // specific clients those are without saving much chart space.
  function getTopClientsByMissingUpdates(clients, limit) {
    return clients
      .filter(client => clientPlatformLabel(client) === 'Windows')
      .map(client => ({ label: clientDisplayName(client), count: (client.wsusMissingUpdates || []).length }))
      .filter(item => item.count > 0)
      .sort((a, b) => b.count - a.count)
      .slice(0, limit);
  }

  // Counts DISTINCT missing KBs per severity bucket fleet-wide (a KB missing
  // on 10 machines counts once), matching how Operations > Software Catalog
  // > Windows updates > Missing updates already presents one row per KB -
  // not a count of every (client, KB) pair, which would just be dominated
  // by whichever single KB happens to be missing on the most machines.
  // Canonical MSRC order, not alphabetical or by count, so Critical is
  // always the first/top bar regardless of which severity currently has
  // the most KBs. Empty/unrecognized severity (a KB WUA didn't classify)
  // still counts, as "Unspecified", rather than silently vanishing from
  // the total.
  function getMissingUpdatesBySeverity(clients) {
    const order = ['Critical', 'Important', 'Moderate', 'Low', 'Unspecified'];
    const seenKbIds = new Set();
    const counts = new Map(order.map(label => [label, 0]));
    clients
      .filter(client => clientPlatformLabel(client) === 'Windows')
      .forEach(client => {
        (client.wsusMissingUpdates || []).forEach(update => {
          const kbId = (update.kbId || '').toLowerCase();
          if (!kbId || seenKbIds.has(kbId)) return;
          seenKbIds.add(kbId);
          const label = order.includes(update.msrcSeverity) ? update.msrcSeverity : 'Unspecified';
          counts.set(label, counts.get(label) + 1);
        });
      });
    return order.map(label => ({ label, count: counts.get(label) })).filter(item => item.count > 0);
  }

  function renderBarChart(containerId, items) {
    const container = byId(containerId);
    if (!items.length) {
      container.innerHTML = '<p class="empty">No data yet.</p>';
      return;
    }
    const max = Math.max(1, ...items.map(item => item.count));
    container.innerHTML = items.map(item => {
      const pct = Math.round((item.count / max) * 100);
      return `<div class="bar-row">
        <span class="bar-label" title="${escapeHtml(item.label)}">${escapeHtml(item.label)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        <span class="bar-value">${item.count}</span>
      </div>`;
    }).join('');
  }

  function hwMatches(haystack, query) {
    if (!query) return true;
    return haystack.toLowerCase().indexOf(query.toLowerCase()) !== -1;
  }

  function softwareMatches(group, query) {
    if (!query) return true;
    const computers = group.clients.map(client => client.computerName).join(' ');
    const haystack = [group.name, group.version, group.publisher, computers].join(' ').toLowerCase();
    return haystack.indexOf(query.toLowerCase()) !== -1;
  }

  function linuxServicesMatches(group, query) {
    if (!query) return true;
    const computers = group.clients.map(client => client.hostname).join(' ');
    const haystack = [group.name, group.version, computers].join(' ').toLowerCase();
    return haystack.indexOf(query.toLowerCase()) !== -1;
  }

  function renderDashboardTiles() {
    const clients = state.clients;
    const allClients = getAllClients();
    byId('dashClientCount').textContent = allClients.length;
    // Windows-only by design, not an oversight: neither Windows activation
    // nor Office activation has any Linux equivalent, so these two tiles
    // stay state.clients-only while Clients/Stale go fleet-wide.
    const windowsActivatedCount = clients.filter(client => client.activation && client.activation.windows && client.activation.windows.activated).length;
    const officeActivatedCount = clients.filter(client => client.activation && client.activation.office && client.activation.office.activated).length;
    byId('dashWindowsActivated').textContent = windowsActivatedCount;
    byId('dashOfficeActivated').textContent = officeActivatedCount;
    // Green only at 100% of the same Windows-only denominator the counts
    // above use - and only when there's at least one Windows client to be
    // activated, so an empty fleet doesn't render as a false "fully
    // activated" success state.
    byId('dashWindowsActivatedTile').classList.toggle('tile-success', clients.length > 0 && windowsActivatedCount === clients.length);
    byId('dashOfficeActivatedTile').classList.toggle('tile-success', clients.length > 0 && officeActivatedCount === clients.length);
    // isStale needs no platform handling - it reads collectedAt ||
    // sourceUpdatedAt, both of which Linux client reports also carry.
    const dashStaleCount = allClients.filter(isStale).length;
    byId('dashStaleCount').textContent = dashStaleCount;
    byId('dashStaleLabel').textContent = `Stale >${state.staleHours}h`;
    byId('dashStaleTile').classList.toggle('tile-alert', dashStaleCount > 0);
    // wuServiceUnavailable is a Windows-only field (same one the Clients
    // table's "WU SERVICE UNAVAILABLE" badge reads), but fleet-wide over
    // allClients matches the Stale tile's own convention - Linux clients
    // never carry the field so they can't inflate the count.
    const dashWuDisabledCount = allClients.filter(client => client.wuServiceUnavailable).length;
    byId('dashWuDisabledCount').textContent = dashWuDisabledCount;
    byId('dashWuDisabledTile').classList.toggle('tile-alert', dashWuDisabledCount > 0);
    byId('dashLicenseCount').textContent = state.licenses.length;
    byId('dashUsbTile').classList.toggle('hidden', !state.showUsbStorageIndicator);
    byId('dashUsbCount').textContent = allClients.filter(client => client.hasUsbStorage).length;
    renderBarChart('dashOsChart', getOsVersionBreakdown(allClients, 5));
    renderBarChart('dashCpuChart', getTopCpuModels(allClients, 4));
    renderBarChart('dashRamChart', getRamBuckets(allClients));
    renderBarChart('dashStorageChart', getStorageTypeBreakdown(allClients));
    byId('dashCriticalKbClientCount').textContent = allClients.filter(client =>
      clientPlatformLabel(client) === 'Windows' && (client.wsusMissingUpdates || []).some(update => update.msrcSeverity === 'Critical')
    ).length;
    renderBarChart('dashTopMissingUpdatesChart', getTopClientsByMissingUpdates(allClients, 4));
    renderBarChart('dashMissingUpdatesSeverityChart', getMissingUpdatesBySeverity(allClients));
  }

  // Each module renders as its own grid cell (2 columns) instead of one
  // long comma-joined line - hard to read for machines with 4+ sticks.
  // Matches the same "one item per line" direction already used for
  // disksSummary a few lines below, just laid out in a 2-up grid since RAM
  // module strings are short and a fleet with many sticks would otherwise
  // need many full-width lines.
  function formatRamModulesHtml(modules) {
    if (!modules || modules.length === 0) return null;
    const items = modules.map(m => {
      const cap = m.capacityMb >= 1024 ? `${Math.round(m.capacityMb / 1024)} GB` : `${Number(m.capacityMb) || 0} MB`;
      const mfr = m.manufacturer ? ` ${escapeHtml(m.manufacturer)}` : '';
      const spd = m.speedMhz ? ` ${Number(m.speedMhz) || 0} MHz` : '';
      return `<span>${cap}${mfr}${spd}</span>`;
    });
    return `<span class="ram-modules-grid">${items.join('')}</span>`;
  }

  // The single cross-platform Clients table, replacing the former
  // renderTable (Windows) / renderLinuxClientsTable (Linux) pair. Callers
  // pass the merged, OS-filtered list (see renderFilteredClientsTable) and
  // each row branches on its own client's platform for the cells whose
  // shape genuinely differs: which expand/delete data-* attribute the row
  // carries, whether a domain is shown, the OS sub-line, Office,
  // Activation, the installed-software vs running-services count, which
  // Description formatter applies, and which nested table the expanded row
  // shows. Every per-platform data attribute each old table emitted is
  // emitted here unchanged, so the existing delegated click handlers for
  // [data-client]/[data-linux-client]/[data-delete-client]/
  // [data-delete-linux-client] keep working with no changes at all.
  function renderClientsTable(clients) {
    const activeElement = document.activeElement;
    const editingClientId = activeElement && activeElement.matches('.description-edit-input') ? activeElement.dataset.descriptionClient : null;
    // Both platforms' Description inputs can now be in the same table, and
    // safeId() of a Windows computerName equal to a Linux hostname yields
    // the same id - so the platform is part of the restore lookup below,
    // not just the id.
    const editingIsLinux = editingClientId ? activeElement.dataset.platform === 'linux' : false;
    const editingValue = editingClientId ? activeElement.value : null;
    const editingSelectionStart = editingClientId ? activeElement.selectionStart : null;

    // Also called by render(), but this table is now re-rendered outside
    // the render() pipeline too (loadLinuxClients' poll path, the pager,
    // the OS filter) - same reason the retired renderLinuxClientsTable
    // called it.
    renderSortHeaders();
    byId('descriptionColumnHeader').textContent = state.adDescriptionSyncEnabled ? 'AD Description' : 'Description';

    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.clients;
    const filtered = applySort(clients.filter(client => allClientMatches(client, query)), c => allClientSortValue(c, sortKey), sortDir);
    const { items: pageItems, page, totalPages } = paginate(filtered, state.page.clients, state.pageSize.clients);
    state.page.clients = page;

    const rows = pageItems.map(client => {
      try {
      const isWindows = clientPlatformLabel(client) === 'Windows';
      // Real identifier (not safeId()'s DOM-safe hash just below) - the
      // same raw value data-install-windows-updates-now/
      // data-install-third-party-software-now/data-delete-client already
      // key on, and what POST /api/v1/clients/install-windows-updates-now
      // and /api/v1/clients/install-third-party-software-now both expect as
      // their computerName query parameter.
      const rowKey = isWindows ? client.computerName : client.hostname;
      const clientId = safeId(rowKey || '');
      // Windows-only, same gating as the per-row "Install Windows updates
      // now"/"Install third-party software now" buttons inside nestedTable
      // below: the bulk actions this checkbox feeds into POST those same two
      // endpoints, which only have a real effect through the Windows-facing
      // ReceiveInventory/SendWindowsUpdateJobs/SendThirdPartySoftwareJobs
      // handlers - ReceiveLinuxInventory never reads
      // forceImmediateWindowsUpdateCheck/forceImmediateThirdPartySoftwareCheck
      // at all. A Linux row gets an empty cell instead of a non-functional
      // checkbox that would silently "succeed" and leave the flag stuck
      // server-side forever.
      const checkboxCell = isWindows
        ? `<td><input type="checkbox" class="client-select-checkbox" data-client-select="${escapeHtml(rowKey)}"${state.selectedClients.has(rowKey) ? ' checked' : ''}></td>`
        : '<td></td>';
      const stale = isStale(client);
      const awaitingReport = !!client.lastInstalledAtUtc;
      const staleClass = stale ? ' stale' : '';
      const staleBadge = awaitingReport
        ? ` <span class="usb-badge" title="Pushed at ${escapeHtml(formatDateTime(client.lastInstalledAtUtc))}, waiting for this client to report in">AWAITING REPORT</span>`
        : (stale ? ' <span class="usb-badge">STALE</span>' : '');
      // hasUsbStorage / isStale / lastInstalledAtUtc are all platform-
      // agnostic (the Dashboard's USB and Stale tiles already read them off
      // getAllClients()), so these two badges need no platform branch.
      const usbBadge = (state.showUsbStorageIndicator && client.hasUsbStorage) ? ' <span class="usb-badge">USB</span>' : '';
      const tokenBadge = client.tokenIssue
        ? ` <span class="usb-badge" title="A recent request from this client's last known address ${client.tokenIssue === 'missing' ? 'had no ingestion token' : 'had a wrong ingestion token'}">${client.tokenIssue === 'missing' ? 'TOKEN MISSING' : 'TOKEN MISMATCH'}</span>`
        : '';
      const wuBadge = client.wuServiceUnavailable
        ? ' <span class="usb-badge" title="The Windows Update service (wuauserv) was not running the last time this client tried to scan for missing updates">WU SERVICE UNAVAILABLE</span>'
        : '';
      // Every status indicator for this row lives in one dedicated column
      // (usbBadge/staleBadge used to sit in the Computer cell, tokenBadge/
      // wuBadge in the Client cell) - consolidated per a direct user ask,
      // so an admin has one predictable place to scan regardless of which
      // underlying field a given indicator is about. A row can show several
      // at once (e.g. both a token issue and WU unavailable), so this is a
      // wrapped list, not a single value - .usb-badge's own white-space:
      // nowrap keeps each individual badge from breaking mid-text while the
      // cell itself wraps between badges.
      const statusBadges = `${usbBadge}${staleBadge}${tokenBadge}${wuBadge}`;
      // Windows only, and only when actually reported - piping an absent
      // domain through escapeHtml would print the literal word "Unknown"
      // under every Linux row (same reasoning as hardwareComputerItem).
      const domainHtml = client.domain ? `<small>${escapeHtml(client.domain)}</small>` : '';
      const ipAddressesHtml = formatIpAddressesHtml(client);
      const expandAttr = isWindows ? `data-client="${clientId}"` : `data-linux-client="${clientId}"`;

      const os = client.os || {};
      const osCell = isWindows
        ? `${escapeHtml(os.caption)}<small class="mono">${escapeHtml(os.version)} build ${escapeHtml(os.buildNumber)}</small>`
        : escapeHtml(os.prettyName);

      const office = client.office || {};
      const activation = client.activation || {};
      const windowsActivation = activation.windows || {};
      const officeActivation = activation.office || {};
      // Office licensing and Windows/Office activation have no Linux
      // counterpart at all. An em dash marks "not applicable on this
      // platform" - the same placeholder renderCertificateHistory already
      // uses for a cell that cannot exist.
      const officeCell = isWindows ? `${escapeHtml(office.name)}<small>${escapeHtml(office.version)}</small>` : '—';
      const activationCell = isWindows
        ? `${activationBadge(windowsActivation.activated, 'Windows')} ${activationBadge(officeActivation.activated, 'Office')}`
        : '—';

      const clientSoftware = isWindows ? getClientSoftware(client) : [];
      const services = Array.isArray(client.services) ? client.services : [];
      const itemCount = isWindows ? clientSoftware.length : services.length;

      const descriptionCell = state.adDescriptionSyncEnabled
        ? (isWindows ? formatAdDescription(client) : formatLinuxAdDescription(client))
        : (isWindows ? formatDescriptionEditor(client, clientId) : formatLinuxDescriptionEditor(client, clientId));

      const cpu = client.cpu || {};
      const cpuName = isWindows ? cpu.name : cpu.model;
      const cpuText = cpuName
        ? `${escapeHtml(cpuName)}${cpu.cores ? `, ${Number(cpu.cores) || 0} cores` : ''}${isWindows && cpu.clockMhz ? `, ${(cpu.clockMhz / 1000).toFixed(2)} GHz` : ''}`
        : 'Unknown';
      const ramGb = client.ramTotalMb
        ? (client.ramTotalMb >= 1024 ? `${Math.round(client.ramTotalMb / 1024)} GB` : `${Number(client.ramTotalMb) || 0} MB`)
        : 'Unknown';
      // ramModules is a Windows-only field (no Linux counterpart in the
      // Go client's report), so the per-module grid only ever renders for
      // Windows rows.
      const ramModulesHtml = isWindows ? formatRamModulesHtml(client.ramModules) : null;
      const disksSummary = (client.disks || []).map(d => {
        const size = d.sizeGb ? ` ${d.sizeGb} GB` : '';
        const badge = d.usb ? ' <span class="usb-badge">USB</span>' : '';
        return `${escapeHtml(d.type)}${escapeHtml(size)}${badge} <small>${escapeHtml(d.model)}</small>`;
      }).join('<br>') || 'Unknown';

      const { key: clientSoftwareSortKey, dir: clientSoftwareSortDir } = state.sort.clientSoftware;
      const sortedClientSoftware = applySort(clientSoftware, item => clientSoftwareSortValue(item, clientSoftwareSortKey), clientSoftwareSortDir);

      const nestedTable = isWindows
        ? `<h2>${escapeHtml(client.computerName)} software <button type="button" class="export-button rescan-wsus-now-button" data-rescan-wsus-now="${escapeHtml(client.computerName)}">Rescan WSUS now</button><span class="rescan-wsus-now-status" data-rescan-wsus-now-status="${escapeHtml(client.computerName)}"></span> <button type="button" class="export-button install-windows-updates-now-button" data-install-windows-updates-now="${escapeHtml(client.computerName)}">Install Windows updates now</button><span class="install-windows-updates-now-status" data-install-windows-updates-now-status="${escapeHtml(client.computerName)}"></span> <button type="button" class="export-button install-third-party-software-now-button" data-install-third-party-software-now="${escapeHtml(client.computerName)}">Install third-party software now</button><span class="install-third-party-software-now-status" data-install-third-party-software-now-status="${escapeHtml(client.computerName)}"></span></h2>
            <table class="nested-table">
              <thead><tr>
                <th data-sort-table="clientSoftware" data-sort-key="name" class="sortable">Name</th>
                <th data-sort-table="clientSoftware" data-sort-key="version" class="sortable">Version</th>
                <th data-sort-table="clientSoftware" data-sort-key="publisher" class="sortable">Publisher</th>
                <th data-sort-table="clientSoftware" data-sort-key="installDate" class="sortable">Install date</th>
              </tr></thead>
              <tbody>${sortedClientSoftware.map(item => `<tr>
                <td>${escapeHtml(item.name)}</td>
                <td>${escapeHtml(item.version)}</td>
                <td>${escapeHtml(item.publisher)}</td>
                <td>${escapeHtml(formatInstallDate(item.installDate))}</td>
              </tr>`).join('') || '<tr><td colspan="4" class="empty">No software records.</td></tr>'}</tbody>
            </table>`
        : `<h2>${escapeHtml(client.hostname)} services</h2>
            <table class="nested-table">
              <thead><tr><th>Name</th><th>Unit</th><th>Version</th><th>Active</th></tr></thead>
              <tbody>${services.map(item => `<tr>
                <td>${escapeHtml(item.name)}</td>
                <td>${escapeHtml(item.unit || '')}</td>
                <td>${escapeHtml(item.version)}</td>
                <td>${serviceActiveDot(item.active !== false)}</td>
              </tr>`).join('') || '<tr><td colspan="4" class="empty">No service records.</td></tr>'}</tbody>
            </table>`;

      // Windows-only: client.licenses is already redacted to {product, source}
      // by the server (LoadClientReports, Task 4) - the real key value is
      // fetched on demand from GET .../license-keys (Task 5) only when a row's
      // "show" button is clicked, and cached in state.revealedLicenseKeys so a
      // second click that re-masks the value never re-fetches. The API's real
      // client identifier is client.computerName (see SendClientLicenseKeys in
      // WindowsInventoryLiteServer.cs), not the safeId()-hashed `clientId`
      // used elsewhere on this row purely for DOM wiring (expand/collapse) -
      // data-client-id below carries computerName, same convention as
      // formatDescriptionEditor's separate data-computer-name attribute.
      const clientLicenseKeys = isWindows ? (client.licenses || []) : [];
      // "No sources configured at all" and "sources configured but this
      // client found none" used to render identically - nothing - making
      // "the feature never ran," "it ran and found nothing," and "it's
      // broken" indistinguishable to an admin. Now: no sources anywhere ->
      // stay silent (nothing to show, avoid clutter on every row); at
      // least one source configured but this client's own report has none
      // -> say so explicitly instead of omitting the section.
      const licenseKeysTable = clientLicenseKeys.length
        ? `<h2>${escapeHtml(client.computerName)} license keys</h2>
            <table class="nested-table">
              <thead><tr><th>Product</th><th>Source</th><th>Key</th></tr></thead>
              <tbody>${clientLicenseKeys.map((item, index) => `<tr>
                <td>${escapeHtml(item.product)}</td>
                <td class="mono">${escapeHtml(item.source)}</td>
                <td><button class="link-button" type="button" data-reveal-license-key data-client-id="${escapeHtml(client.computerName)}" data-license-key-index="${index}">•••••• (show)</button></td>
              </tr>`).join('')}</tbody>
            </table>`
        : (isWindows && state.licenseKeySources.length > 0
            ? `<h2>${escapeHtml(client.computerName)} license keys</h2><p class="cert-hint">No license keys found for this client.</p>`
            : '');

      const detailsHidden = state.expandedDetails.has((isWindows ? 'client:' : 'linux-client:') + clientId) ? '' : 'hidden';
      const detailsAttr = isWindows ? `data-client-details="${clientId}"` : `data-linux-client-details="${clientId}"`;
      const deleteAttr = isWindows
        ? `data-delete-client="${escapeHtml(client.computerName)}"`
        : `data-delete-linux-client="${escapeHtml(client.hostname)}"`;

      return `<tr class="${staleClass}">
        ${checkboxCell}
        <td><button class="link-button" type="button" ${expandAttr}>${escapeHtml(clientDisplayName(client))}</button> <small class="platform-tag">${escapeHtml(clientPlatformLabel(client))}</small>${domainHtml}${ipAddressesHtml ? `<small class="mono">${ipAddressesHtml}</small>` : ''}</td>
        <td>${statusBadges}</td>
        <td>${escapeHtml(client.clientVersion)}</td>
        <td>${osCell}</td>
        <td>${officeCell}</td>
        <td>${activationCell}</td>
        <td>${itemCount}</td>
        <td>${descriptionCell}</td>
        <td>${escapeHtml(formatDateTime(client.collectedAt || client.sourceUpdatedAt))}${client.servicesStatusCollectedAt ? `<small>Services checked: ${escapeHtml(formatDateTime(client.servicesStatusCollectedAt))}</small>` : ''}</td>
        <td><button class="danger-button-ghost" type="button" ${deleteAttr}>Delete</button></td>
      </tr>
      <tr class="details-row ${detailsHidden}" ${detailsAttr}>
        <td colspan="11">
          <div class="details">
            <div class="hw-summary">
              <div><strong>CPU</strong><span>${cpuText}</span></div>
              <div><strong>RAM</strong><span>${ramGb}${ramModulesHtml ? `<br>${ramModulesHtml}` : ''}</span></div>
              <div><strong>Storage</strong><span>${disksSummary}</span></div>
            </div>
            ${nestedTable}
            ${licenseKeysTable}
          </div>
        </td>
      </tr>`;
      } catch (err) {
        // One client's report having an unexpected shape (missing/wrong-typed
        // field) must not take down every other row - without this, a single
        // malformed report throws inside Array.prototype.map and aborts the
        // whole table (and, since render() calls this synchronously with no
        // isolation of its own, every other dashboard section too).
        console.error('Failed to render a client row - its report may have an unexpected shape', client, err);
        const label = escapeHtml((client && (client.computerName || client.hostname)) || 'unknown');
        return `<tr><td colspan="11" class="empty">Could not render ${label} - its report has an unexpected shape. See the browser console for details.</td></tr>`;
      }
    });

    byId('inventoryBody').innerHTML = rows.join('') || '<tr><td colspan="11" class="empty">No matching inventory records.</td></tr>';
    // The clientSoftware <th> elements above are rebuilt from scratch on
    // every call (they live inside inventoryBody's innerHTML, unlike the
    // Clients/Software/Hardware/Licenses <thead>s, which are static in
    // index.html and persist across renders) - the earlier renderSortHeaders()
    // call above ran before they existed, so re-run it now that they're in
    // the DOM to give the active clientSoftware sort column its arrow.
    renderSortHeaders();
    if (editingClientId) {
      const platformSelector = editingIsLinux ? '[data-platform="linux"]' : ':not([data-platform])';
      const restoredInput = document.querySelector(`.description-edit-input[data-description-client="${editingClientId}"]${platformSelector}`);
      if (restoredInput) {
        restoredInput.value = editingValue;
        restoredInput.focus();
        restoredInput.setSelectionRange(editingSelectionStart, editingSelectionStart);
      }
    }
    renderPager('clientsPager', 'clients', page, totalPages, () => renderFilteredClientsTable());
    updateClientsSelectAllUi();
    updateClientsBulkActionBar();
  }

  // Reflects state.selectedClients onto the Clients table's header "select
  // all" checkbox: checked when every currently rendered SELECTABLE row is
  // selected, indeterminate when some (but not all) are. Reads the live
  // .client-select-checkbox nodes (not pageItems, which is local to
  // renderClientsTable) so this also stays correct after a single row's own
  // checkbox change, mirroring updateUpdatesSelectAllUi's "state, not a
  // captured array" approach - minus that function's cross-page "select all
  // matching" hint, which this simpler feature has no equivalent of (see
  // state.selectedClients' doc comment). Linux rows render no checkbox at
  // all (see checkboxCell above), so pageKeys here already excludes them
  // without any extra filtering - a page of 2 Windows + 1 Linux row with
  // both Windows rows checked reports checked=true (2 of 2 selectable),
  // never indeterminate, because the Linux row was never counted.
  function updateClientsSelectAllUi() {
    const selectAllCheckbox = byId('clientsSelectAll');
    if (!selectAllCheckbox) return;
    const pageKeys = Array.from(document.querySelectorAll('.client-select-checkbox')).map(cb => cb.dataset.clientSelect);
    const selectedCount = pageKeys.filter(key => state.selectedClients.has(key)).length;
    selectAllCheckbox.checked = pageKeys.length > 0 && selectedCount === pageKeys.length;
    selectAllCheckbox.indeterminate = selectedCount > 0 && selectedCount < pageKeys.length;
  }

  // Shows/hides the Clients table's bulk action bar and keeps its live
  // count in sync with state.selectedClients - the single source of truth,
  // not a DOM count, so a selection made before a filter/page change is
  // still reflected once that change hides the checkbox that set it.
  function updateClientsBulkActionBar() {
    const bar = byId('clientsBulkActionBar');
    if (!bar) return;
    bar.classList.toggle('hidden', state.selectedClients.size === 0);
    const countEl = byId('clientsBulkActionCount');
    if (countEl) countEl.textContent = `${state.selectedClients.size} selected`;
  }

  // Fires the same per-machine POST /api/v1/clients/install-windows-updates-now
  // the per-row "Install Windows updates now" button (see the delegated
  // [data-install-windows-updates-now] handler below) already uses, once per
  // selected computer, and reports how many of the selection actually
  // succeeded. Promise.all (not allSettled) is fine here - a network
  // failure is already caught inline and a non-ok response is already
  // treated as "didn't count" without the promise ever rejecting.
  function installSelectedClientsWindowsUpdatesNow() {
    const names = Array.from(state.selectedClients);
    if (names.length === 0) return;
    const button = byId('clientsBulkInstallWindowsUpdatesButton');
    const statusEl = byId('clientsBulkInstallWindowsUpdatesStatus');
    button.disabled = true;
    if (statusEl) statusEl.textContent = 'Requesting...';
    let succeeded = 0;
    Promise.all(names.map(name =>
      fetch(`/api/v1/clients/install-windows-updates-now?computerName=${encodeURIComponent(name)}`, { method: 'POST' })
        .then(res => { if (res.ok) succeeded += 1; })
        .catch(() => {})
    )).then(() => {
      if (statusEl) statusEl.textContent = `Requested for ${succeeded} of ${names.length} machine(s).`;
      button.disabled = false;
    });
  }

  // Bulk sibling of the per-row "Install third-party software now" button -
  // fires the same POST /api/v1/clients/install-third-party-software-now
  // once per selected computer. Same Promise.all/success-counting shape as
  // installSelectedClientsWindowsUpdatesNow just above.
  function installSelectedClientsThirdPartySoftwareNow() {
    const names = Array.from(state.selectedClients);
    if (names.length === 0) return;
    const button = byId('clientsBulkInstallThirdPartySoftwareButton');
    const statusEl = byId('clientsBulkInstallThirdPartySoftwareStatus');
    button.disabled = true;
    if (statusEl) statusEl.textContent = 'Requesting...';
    let succeeded = 0;
    Promise.all(names.map(name =>
      fetch(`/api/v1/clients/install-third-party-software-now?computerName=${encodeURIComponent(name)}`, { method: 'POST' })
        .then(res => { if (res.ok) succeeded += 1; })
        .catch(() => {})
    )).then(() => {
      if (statusEl) statusEl.textContent = `Requested for ${succeeded} of ${names.length} machine(s).`;
      button.disabled = false;
    });
  }

  // Bulk sibling of the per-row "Rescan WSUS now" button - fires the same
  // POST /api/v1/windows-updates/rescan-now once per selected computer.
  // Same Promise.all/success-counting shape as
  // installSelectedClientsWindowsUpdatesNow above.
  function rescanSelectedClientsWsusNow() {
    const names = Array.from(state.selectedClients);
    if (names.length === 0) return;
    const button = byId('clientsBulkRescanWsusButton');
    const statusEl = byId('clientsBulkRescanWsusStatus');
    button.disabled = true;
    if (statusEl) statusEl.textContent = 'Requesting...';
    let succeeded = 0;
    Promise.all(names.map(name =>
      fetch(`/api/v1/windows-updates/rescan-now?computerName=${encodeURIComponent(name)}`, { method: 'POST' })
        .then(res => { if (res.ok) succeeded += 1; })
        .catch(() => {})
    )).then(() => {
      if (statusEl) statusEl.textContent = `Requested for ${succeeded} of ${names.length} machine(s).`;
      button.disabled = false;
    });
  }

  // Applies the .os-filter's current Clients selection before delegating to
  // renderClientsTable - the single place that combines the two, so every
  // call site stays filter-aware without repeating the filter call. Exact
  // mirror of renderFilteredHardwarePage.
  function renderFilteredClientsTable() {
    renderClientsTable(filterClientsByOs(getAllClients(), state.osFilter.clients));
  }

  document.addEventListener('keydown', event => {
    if (!event.target.matches('.description-edit-input')) return;
    if (event.key === 'Enter') {
      event.target.blur();
    } else if (event.key === 'Escape') {
      event.target.value = event.target.dataset.lastSavedValue || '';
      event.target.blur();
    }
  });

  document.addEventListener('blur', event => {
    if (!event.target.matches || !event.target.matches('.description-edit-input')) return;
    saveClientDescription(event.target);
  }, true);

  function renderSoftwareTable(clients) {
    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.software;
    const filtered = applySort(getSoftwareGroups(clients).filter(group => softwareMatches(group, query)), g => softwareSortValue(g, sortKey), sortDir);
    const { items: pageItems, page, totalPages } = paginate(filtered, state.page.software, state.pageSize.software);
    state.page.software = page;
    const rows = pageItems.map(group => {
      const computers = group.clients
        .map(client => `<li>${escapeHtml(client.computerName)}<small>${escapeHtml(client.domain)}</small></li>`)
        .join('');

      const groupId = safeId(softwareKey(group));
      const detailsHidden = state.expandedDetails.has('software:' + groupId) ? '' : 'hidden';

      return `<tr>
        <td><button class="link-button" type="button" data-software="${groupId}">${escapeHtml(group.name)}</button></td>
        <td>${escapeHtml(group.version)}</td>
        <td>${escapeHtml(group.publisher)}</td>
        <td class="hw-num">${group.clients.length}</td>
        <td>${findLicenseForSoftware(group.name) ? `<button class="edit-button" type="button" data-software-license-name="${escapeHtml(group.name)}" data-software-license-version="${escapeHtml(group.version)}">License</button>` : ''}</td>
      </tr>
      <tr class="details-row ${detailsHidden}" data-software-details="${groupId}">
        <td colspan="5">
          <div class="details">
            <h2>${escapeHtml(group.name)}</h2>
            <ul class="computer-list">${computers}</ul>
          </div>
        </td>
      </tr>`;
    });

    byId('softwareBody').innerHTML = rows.join('') || '<tr><td colspan="5" class="empty">No matching software records.</td></tr>';
    renderPager('softwarePager', 'software', page, totalPages, () => renderSoftwareTable(state.clients));

    document.querySelectorAll('[data-software-license-name]').forEach(button => {
      button.addEventListener('click', () => {
        openLicenseForSoftware(button.dataset.softwareLicenseName, button.dataset.softwareLicenseVersion);
      });
    });
  }

  // Mirrors renderSoftwareTable (Windows) - row-expand shows which
  // computers have this service (no License column, no publisher - this
  // project has no Linux licensing concept and ServiceInfo has no
  // publisher field).
  function renderLinuxServicesTable(clients) {
    const tbody = byId('linuxServicesBody');
    if (!tbody) return;

    const query = byId('searchInput').value.trim();
    const { key: sortKey, dir: sortDir } = state.sort.linuxServices;
    const filtered = applySort(getLinuxServicesGroups(clients).filter(g => linuxServicesMatches(g, query)), g => linuxServicesSortValue(g, sortKey), sortDir);
    const { items: pageItems, page, totalPages } = paginate(filtered, state.page.linuxServices, state.pageSize.linuxServices);
    state.page.linuxServices = page;

    const rows = pageItems.map(group => {
      const computers = group.clients.map(client => {
        const badge = client.active === false ? ' <span class="usb-badge">INACTIVE</span>' : '';
        return `<li>${escapeHtml(client.hostname)}${badge}</li>`;
      }).join('');
      const groupId = safeId('linux:' + group.name + '\u001f' + group.version);
      const detailsHidden = state.expandedDetails.has('linux-services:' + groupId) ? '' : 'hidden';

      return `<tr>
        <td><button class="link-button" type="button" data-linux-services="${groupId}">${escapeHtml(group.name)}</button></td>
        <td>${escapeHtml(group.version)}</td>
        <td class="hw-num">${group.clients.length}</td>
      </tr>
      <tr class="details-row ${detailsHidden}" data-linux-services-details="${groupId}">
        <td colspan="3">
          <div class="details">
            <h2>${escapeHtml(group.name)}</h2>
            <ul class="computer-list">${computers}</ul>
          </div>
        </td>
      </tr>`;
    });

    tbody.innerHTML = rows.join('') || '<tr><td colspan="3" class="empty">No matching service records.</td></tr>';
    renderPager('linuxServicesPager', 'linuxServices', page, totalPages, () => renderLinuxServicesTable(state.linuxClients));
  }

  function loadIngestionRejectionLog() {
    fetch('/api/v1/server/ingestion-rejections', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.ingestionRejectionEntries = data.entries || [];
        renderIngestionRejectionsTable();
      })
      .catch(error => {
        byId('ingestionRejectionsBody').innerHTML = `<tr><td colspan="6" class="empty">Log unavailable: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function clearIngestionRejectionLog() {
    if (!window.confirm('Clear the entire Ingestion Rejections log? This cannot be undone.')) return;
    byId('ingestionRejectionsClearButton').disabled = true;
    fetch('/api/v1/server/ingestion-rejections', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Clear failed');
        loadIngestionRejectionLog();
      })
      .catch(error => {
        window.alert(`Clear failed: ${error.message}`);
      })
      .finally(() => {
        byId('ingestionRejectionsClearButton').disabled = false;
      });
  }

  function loadDebugLog() {
    fetch('/api/v1/server/debug-log', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        byId('debugLogContent').textContent = data.content || '(empty)';
        const sizeText = formatFileSize(data.sizeBytes || 0);
        const capMb = Number.parseFloat(byId('generalDebugLogMaxSizeMb').value) || 10;
        byId('debugLogMeta').textContent = `${sizeText} / ${capMb} MB cap - ${data.path || ''}`;
      })
      .catch(error => {
        byId('debugLogContent').textContent = `Log unavailable: ${error.message}`;
        byId('debugLogMeta').textContent = '';
      });
  }

  function clearDebugLog() {
    if (!window.confirm('Clear the entire Debug log? This cannot be undone.')) return;
    byId('debugLogClearButton').disabled = true;
    fetch('/api/v1/server/debug-log', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Clear failed');
        loadDebugLog();
      })
      .catch(error => {
        window.alert(`Clear failed: ${error.message}`);
      })
      .finally(() => {
        byId('debugLogClearButton').disabled = false;
      });
  }

  function loadWsusDownloadLog() {
    fetch('/api/v1/windows-updates/download-log', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => renderWsusDownloadLog(data.entries || []))
      .catch(error => {
        byId('wsusDownloadLogBody').innerHTML = `<tr><td colspan="5" class="empty">Log unavailable: ${escapeHtml(error.message)}</td></tr>`;
      });
  }

  function renderWsusDownloadLog(entries) {
    const tbody = byId('wsusDownloadLogBody');
    tbody.innerHTML = entries.map(entry => {
      const resultText = entry.success
        ? 'Success'
        : `Failed (${escapeHtml(entry.errorCategory || 'unknown')})`;
      const detailsText = entry.success
        ? `${escapeHtml((entry.sha256Hash || '').substring(0, 12))}... - ${entry.sizeBytes || 0} bytes`
        : escapeHtml(entry.errorMessage || '');
      const itemText = entry.kind === 'kb' ? escapeHtml(entry.kbId || '') : 'wsusscn2.cab';
      return `
        <tr>
          <td>${escapeHtml(formatDateTime(entry.timestampUtc))}</td>
          <td>${escapeHtml(entry.source)}</td>
          <td>${itemText}</td>
          <td>${resultText}</td>
          <td>${detailsText}</td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="5" class="empty">No WSUS download attempts recorded yet.</td></tr>';
  }

  function clearWsusDownloadLog() {
    if (!window.confirm('Clear the entire WSUS download attempt log? This cannot be undone.')) return;
    byId('wsusDownloadLogClearButton').disabled = true;
    fetch('/api/v1/windows-updates/download-log', { method: 'DELETE', cache: 'no-store' })
      .then(response => response.json().then(data => ({ ok: response.ok, data })))
      .then(({ ok, data }) => {
        if (!ok) throw new Error(data.error || 'Clear failed');
        loadWsusDownloadLog();
      })
      .catch(error => window.alert(`Failed to clear: ${error.message}`))
      .finally(() => {
        byId('wsusDownloadLogClearButton').disabled = false;
      });
  }

  // Fleet-wide row list for the Licenses > Keys subtab. `index` is this
  // license's position inside THIS client's own `licenses` array - the
  // reveal button needs it to pick the right entry out of
  // GET /api/v1/clients/{computerName}/license-keys's own `licenses` array,
  // which is the same array, so the indices always line up (matching by
  // product name instead would break if one client has two entries with
  // the same product string).
  function flattenClientLicenseKeys(clients) {
    const rows = [];
    clients.forEach(client => {
      (client.licenses || []).forEach((item, index) => {
        rows.push({ computer: client.computerName, product: item.product, source: item.source, isKms: !!item.isKms, sharedWith: item.sharedWith || [], index });
      });
    });
    return rows;
  }

  // Collapses the flattened per-client rows into one row per distinct key:
  // every row sharing the same (product, sharedWith set) is the same key by
  // construction (the server only populates sharedWith - and keeps it
  // identical across every member - for rows whose decrypted key and
  // product both match, see BuildSharedActivationKeyGroups). A row with no
  // sharedWith (key unique to that one client) becomes its own one-member
  // group, keyed by computer+index so it never collides with another
  // unshared row for a different product on the same client.
  function groupLicenseKeyRows(rows) {
    const groups = new Map();
    rows.forEach(row => {
      const shared = row.sharedWith.length > 1;
      const groupKey = shared
        ? 'shared\u001f' + row.product + '\u001f' + row.sharedWith.slice().sort().join('\u001f')
        : 'single\u001f' + row.computer + '\u001f' + row.index;
      if (!groups.has(groupKey)) {
        groups.set(groupKey, { product: row.product, isKms: row.isKms, members: [] });
      }
      groups.get(groupKey).members.push({ computer: row.computer, source: row.source, index: row.index });
    });
    const result = Array.from(groups.values());
    result.forEach(group => group.members.sort((a, b) => a.computer.localeCompare(b.computer)));
    return result;
  }

  function licensesKeySortValue(group, key) {
    switch (key) {
      case 'computer': return (group.members[0] && group.members[0].computer || '').toLowerCase();
      case 'product': return (group.product || '').toLowerCase();
      default: return '';
    }
  }

  function ingestionRejectionSortValue(entry, key) {
    switch (key) {
      case 'timestampUtc': return new Date(entry.timestampUtc || 0).getTime();
      case 'sourceIp': return (entry.sourceIp || '').toLowerCase();
      case 'endpoint': return (entry.endpoint || '').toLowerCase();
      case 'reason': return (entry.reason || '').toLowerCase();
      default: return '';
    }
  }

  function renderLicensesKeysTable() {
    const rows = flattenClientLicenseKeys(state.clients);
    const groups = groupLicenseKeyRows(rows);
    const { key: sortKey, dir: sortDir } = state.sort.licensesKeys;
    const sorted = applySort(groups, group => licensesKeySortValue(group, sortKey), sortDir);
    const { items: pageItems, page, totalPages } = paginate(sorted, state.page.licensesKeys, state.pageSize.licensesKeys);
    state.page.licensesKeys = page;

    const tableRows = pageItems.map(group => {
      const kmsBadge = group.isKms ? ' <span class="usb-badge" title="This key matches a known Microsoft Generic Volume License Key (GVLK), not a unique retail/MAK key">KMS</span>' : '';
      const primary = group.members[0];
      // Plain list, no per-row action - matches how Inventory > Hardware/
      // Software present a grouped row's member machines. Deleting is a
      // whole-group action (the button below), not a per-machine one.
      const clientItems = group.members.map(member => `<li>
          ${escapeHtml(member.computer)} <small class="mono">${escapeHtml(member.source)}</small>
        </li>`).join('');
      const membersJson = escapeHtml(JSON.stringify(group.members.map(member => ({ computer: member.computer, index: member.index }))));
      return `<tr>
        <td>${escapeHtml(group.product)}${kmsBadge}</td>
        <td>
          <button class="link-button" type="button" data-reveal-license-key data-client-id="${escapeHtml(primary.computer)}" data-license-key-index="${primary.index}">•••••• (show)</button>
        </td>
        <td><ul class="license-key-clients">${clientItems}</ul></td>
        <td>
          <button class="export-button" type="button" data-add-license-key data-client-id="${escapeHtml(primary.computer)}" data-license-key-index="${primary.index}">Add to licenses</button>
          <button class="danger-button-ghost" type="button" data-delete-license-key-group data-product="${escapeHtml(group.product)}" data-members="${membersJson}">Delete</button>
        </td>
      </tr>`;
    });

    byId('licensesKeysBody').innerHTML = tableRows.join('') || (state.clientsLoadFailed
      ? '<tr><td colspan="4" class="empty">License keys are not available: the fleet inventory failed to load.</td></tr>'
      : '<tr><td colspan="4" class="empty">No license keys collected yet.</td></tr>');
    renderPager('licensesKeysPager', 'licensesKeys', page, totalPages, () => renderLicensesKeysTable());
  }

  // Deletes the whole key-group's record in one action - every member
  // machine's own collected entry for this exact key - rather than one
  // machine at a time, matching how Add to licenses already treats the
  // group as a single unit. Each member is a different computer, so
  // deleting by (computer, index) for every member in parallel is safe:
  // no two members ever share a computer, so one delete can never shift
  // the index another in-flight delete in this same batch depends on.
  function deleteLicenseKeyGroup(members, product) {
    if (!members || !members.length) return;
    const names = members.map(member => member.computer).join(', ');
    const confirmed = window.confirm(`Delete this collected license key (${product}) from all ${members.length} machine(s) that report it - ${names}? Any machine that can still detect it will collect it again on its next report.`);
    if (!confirmed) return;

    Promise.all(members.map(member =>
      fetch(`/api/v1/clients/${encodeURIComponent(member.computer)}/license-keys/${member.index}`, {
        method: 'DELETE',
        cache: 'no-store'
      }).then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status} for ${member.computer}`);
        const client = state.clients.find(c => c.computerName === member.computer);
        if (client && Array.isArray(client.licenses)) {
          client.licenses.splice(member.index, 1);
        }
        // Same reasoning as the single-delete case this replaces: the
        // revealed-key cache is keyed by position in this client's own
        // licenses array, so a deletion anywhere in it invalidates the
        // whole cached array for that computer, not just this one entry.
        delete state.revealedLicenseKeys[member.computer];
      })
    ))
      .then(() => {
        renderLicensesKeysTable();
      })
      .catch(error => {
        // Some deletes in the batch may have already succeeded (and were
        // already spliced into state.clients above) before one failed -
        // re-render so the table reflects that partial result instead of
        // silently showing stale rows for machines that were in fact removed.
        window.alert(`Failed to delete one or more license keys: ${error.message}`);
        renderLicensesKeysTable();
      });
  }

  // Jumps to Licenses > Catalog and opens the Add/Edit form prefilled with
  // a detected key's product/key/client list - same navigate-then-open
  // shape as openLicenseForSoftware (Software table's own "License"
  // button), but matched by product name AND key (findLicenseForProductAndKey)
  // rather than name alone - two different real keys commonly share the
  // same product name here (one per volume license / retail key / KMS
  // host), and matching by name alone would silently reopen an unrelated
  // existing record instead of creating a new one for this key.
  function addLicenseKeyToCatalog(product, key, computers) {
    setView('licenses', 'catalog');
    fetch('/api/v1/licenses', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.licenses = data.licenses || [];
        renderLicenses();
        const existing = findLicenseForProductAndKey(product, key);
        openLicenseForm(existing ? existing.id : null, { name: product, license: key, computers });
      })
      .catch(error => {
        window.alert(`Could not load licenses: ${error.message}`);
      });
  }

  // The key is only ever decrypted on request (same as the "show" reveal
  // button) - reuses the cached value from a prior reveal when present,
  // otherwise fetches it from the same endpoint the reveal button uses.
  function addGroupLicenseKeyToCatalog(computerId, index, product, computers) {
    if (state.revealedLicenseKeys[computerId] && state.revealedLicenseKeys[computerId][index] !== undefined) {
      addLicenseKeyToCatalog(product, state.revealedLicenseKeys[computerId][index], computers);
      return;
    }

    fetch(`/api/v1/clients/${encodeURIComponent(computerId)}/license-keys`, { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        const keys = (data.licenses || []).map(item => item.key);
        if (keys[index] === undefined) throw new Error('Key missing from response.');
        state.revealedLicenseKeys[computerId] = keys;
        addLicenseKeyToCatalog(product, keys[index], computers);
      })
      .catch(error => {
        window.alert(`Failed to load the license key: ${error.message}`);
      });
  }

  function renderIngestionRejectionsTable() {
    const entries = state.ingestionRejectionEntries || [];
    const { key: sortKey, dir: sortDir } = state.sort.ingestionRejections;
    const sorted = applySort(entries, entry => ingestionRejectionSortValue(entry, sortKey), sortDir);
    const { items: pageItems, page, totalPages } = paginate(sorted, state.page.ingestionRejections, state.pageSize.ingestionRejections);
    state.page.ingestionRejections = page;

    const rows = pageItems.map(entry => `<tr>
        <td class="mono">${escapeHtml(formatDateTime(entry.timestampUtc))}</td>
        <td class="mono">${escapeHtml(entry.sourceIp)}</td>
        <td>${entry.hostname ? escapeHtml(entry.hostname) : '—'}</td>
        <td>${escapeHtml(entry.endpoint)}</td>
        <td>${entry.reason === 'missing' ? 'Token missing' : (entry.reason === 'mismatched' ? 'Token mismatch' : escapeHtml(entry.reason))}</td>
        <td>${entry.matchedClient ? escapeHtml(entry.matchedClient) : '—'}</td>
      </tr>`);

    byId('ingestionRejectionsBody').innerHTML = rows.join('') || '<tr><td colspan="6" class="empty">No rejected ingestion attempts recorded.</td></tr>';
    renderPager('ingestionRejectionsPager', 'ingestionRejections', page, totalPages, () => renderIngestionRejectionsTable());
  }

  // One <li> per computer inside an expanded hardware group. Cross-platform:
  // the display name falls back to hostname for Linux clients, the platform
  // tag is derived from which name field is present, and domain (Windows
  // only) is rendered only when the client actually reports one - piping an
  // absent domain through escapeHtml would print the literal word "Unknown"
  // under every Linux entry. extraHtml carries the per-computer,
  // instance-specific detail a merged group can no longer show as a table
  // column (CPU cores/clock - VMs sharing a model often have different
  // vCPU allocations, RAM module count).
  function hardwareComputerItem(client, extraHtml) {
    const domain = client.domain ? `<small>${escapeHtml(client.domain)}</small>` : '';
    return `<li>${escapeHtml(clientDisplayName(client))} <small class="platform-tag">${escapeHtml(clientPlatformLabel(client))}</small>${extraHtml || ''}${domain}</li>`;
  }

  // The single cross-platform Hardware page: three stacked group-by tables
  // (CPU/Storage/RAM) built from state.clients and state.linuxClients
  // together (callers pass getAllClients()). Replaces the former
  // renderHardwarePage/renderLinuxHardwarePage pair and reuses the Windows
  // side's DOM ids and hwCpu/hwDisk/hwRam sort+page state, which were always
  // per-table rather than per-platform.
  function renderHardwarePage(clients) {
    const query = byId('searchInput').value.trim();

    const { key: cpuSortKey, dir: cpuSortDir } = state.sort.hwCpu;
    const cpuFiltered = applySort(getCpuGroups(clients).filter(g => hwMatches([g.name, ...g.clients.map(c => clientDisplayName(c))].join(' '), query)), g => cpuSortValue(g, cpuSortKey), cpuSortDir);
    const { items: cpuPageItems, page: cpuPage, totalPages: cpuTotalPages } = paginate(cpuFiltered, state.page.hwCpu, state.pageSize.hwCpu);
    state.page.hwCpu = cpuPage;
    const cpuRows = cpuPageItems.map(g => {
        const id = safeId('cpu:' + g.name);
        const detailsHidden = state.expandedDetails.has('hw:' + id) ? '' : 'hidden';
        const computers = g.clients.map(c => {
          const cpu = c.cpu || {};
          const coresText = cpu.cores != null ? `${Number(cpu.cores) || 0} cores` : '';
          const clockText = cpu.clockMhz ? `${(Number(cpu.clockMhz) / 1000).toFixed(2)} GHz` : '';
          const extra = [coresText, clockText].filter(Boolean).join(', ');
          return hardwareComputerItem(c, extra ? `<small>${extra}</small>` : '');
        }).join('');
        return `<tr>
          <td><button class="link-button" type="button" data-hw="${id}">${escapeHtml(g.name)}</button></td>
          <td class="hw-num">${g.clients.length}</td>
        </tr>
        <tr class="details-row ${detailsHidden}" data-hw-details="${id}">
          <td colspan="2"><div class="details"><ul class="computer-list">${computers}</ul></div></td>
        </tr>`;
      });
    byId('hwCpuBody').innerHTML = cpuRows.join('') || '<tr><td colspan="2" class="empty">No CPU data.</td></tr>';
    renderPager('hwCpuPager', 'hwCpu', cpuPage, cpuTotalPages, () => renderFilteredHardwarePage());

    const { key: diskSortKey, dir: diskSortDir } = state.sort.hwDisk;
    const diskFiltered = applySort(getDiskGroups(clients).filter(g => hwMatches([g.model, g.type, ...g.clients.map(c => clientDisplayName(c))].join(' '), query)), g => diskSortValue(g, diskSortKey), diskSortDir);
    const { items: diskPageItems, page: diskPage, totalPages: diskTotalPages } = paginate(diskFiltered, state.page.hwDisk, state.pageSize.hwDisk);
    state.page.hwDisk = diskPage;
    const diskRows = diskPageItems.map(g => {
        const id = safeId('disk:' + g.model + g.type + g.sizeGb);
        const detailsHidden = state.expandedDetails.has('hw:' + id) ? '' : 'hidden';
        const computers = g.clients.map(c => hardwareComputerItem(c, '')).join('');
        const usbBadge = g.usb ? ' <span class="usb-badge">USB</span>' : '';
        const size = g.sizeGb ? `${g.sizeGb} GB` : 'Unknown';
        return `<tr${g.usb ? ' class="usb-row"' : ''}>
          <td><button class="link-button" type="button" data-hw="${id}">${escapeHtml(g.model)}</button>${usbBadge}</td>
          <td>${escapeHtml(g.type)}</td>
          <td class="hw-num">${escapeHtml(size)}</td>
          <td class="hw-num">${g.clients.length}</td>
        </tr>
        <tr class="details-row ${detailsHidden}" data-hw-details="${id}">
          <td colspan="4"><div class="details"><ul class="computer-list">${computers}</ul></div></td>
        </tr>`;
      });
    byId('hwDiskBody').innerHTML = diskRows.join('') || '<tr><td colspan="4" class="empty">No storage data.</td></tr>';
    renderPager('hwDiskPager', 'hwDisk', diskPage, diskTotalPages, () => renderFilteredHardwarePage());

    const { key: ramSortKey, dir: ramSortDir } = state.sort.hwRam;
    const ramFiltered = applySort(getRamGroups(clients).filter(g => hwMatches([g.totalGb, ...g.clients.map(c => clientDisplayName(c))].join(' '), query)), g => ramSortValue(g, ramSortKey), ramSortDir);
    const { items: ramPageItems, page: ramPage, totalPages: ramTotalPages } = paginate(ramFiltered, state.page.hwRam, state.pageSize.hwRam);
    state.page.hwRam = ramPage;
    const ramRows = ramPageItems.map(g => {
        const id = safeId('ram:' + g.totalMb);
        const detailsHidden = state.expandedDetails.has('hw:' + id) ? '' : 'hidden';
        const computers = g.clients.map(c => hardwareComputerItem(c, c.ramModules && c.ramModules.length ? `<small>${escapeHtml(c.ramModules.length)} module${c.ramModules.length === 1 ? '' : 's'}</small>` : '')).join('');
        return `<tr>
          <td><button class="link-button" type="button" data-hw="${id}">${escapeHtml(g.totalGb)}</button></td>
          <td class="hw-num">${g.clients.length}</td>
        </tr>
        <tr class="details-row ${detailsHidden}" data-hw-details="${id}">
          <td colspan="2"><div class="details"><ul class="computer-list">${computers}</ul></div></td>
        </tr>`;
      });
    byId('hwRamBody').innerHTML = ramRows.join('') || '<tr><td colspan="2" class="empty">No RAM data.</td></tr>';
    renderPager('hwRamPager', 'hwRam', ramPage, ramTotalPages, () => renderFilteredHardwarePage());
  }

  // Applies the .os-filter's current Hardware selection before delegating
  // to renderHardwarePage - the single place that combines the two, so
  // every call site (render() and each of the 3 pagers' onChange) stays
  // filter-aware without repeating the filter call at each site.
  function renderFilteredHardwarePage() {
    renderHardwarePage(filterClientsByOs(getAllClients(), state.osFilter.hardware));
  }

  // Repaints the one shared .os-filter pill from the current view's own
  // selection. Hardware and Clients each keep an independent value in
  // state.osFilter, so without this, setting "Windows" on Hardware and then
  // switching to Clients would leave the Windows chip lit while the Clients
  // table is actually unfiltered. state.osFilter's keys are view names
  // exactly so this lookup works; any other view falls back to 'all' (and
  // the pill is hidden there anyway).
  function renderOsFilterActive() {
    const active = state.osFilter[state.view] || 'all';
    document.querySelectorAll('#osFilter .os-filter-option').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.osFilter === active);
    });
  }

  // Runs one render step, isolated: a throw inside fn() (e.g. a client
  // report with an unexpected shape reaching a section render() hasn't
  // already row-isolated itself) is logged and swallowed here instead of
  // propagating out of render() - which would otherwise abort every
  // later step in the same render() call, including the view-visibility
  // toggles at its end, leaving the wrong panel on screen.
  function renderSafely(label, fn) {
    try {
      fn();
    } catch (err) {
      console.error(`Dashboard render step "${label}" failed:`, err);
    }
  }

  function render() {
    renderSafely('dashboardTiles', renderDashboardTiles);
    renderSafely('sortHeaders', renderSortHeaders);
    renderSafely('clientsTable', renderFilteredClientsTable);
    renderSafely('softwareTable', () => renderSoftwareTable(state.clients));
    renderSafely('hardwarePage', renderFilteredHardwarePage);
    renderSafely('licenses', renderLicenses);
    renderSafely('licensesKeysTable', renderLicensesKeysTable);
    renderSafely('ingestionRejectionsTable', renderIngestionRejectionsTable);
    renderSafely('softwareDatalists', populateSoftwareDatalists);
    byId('dashboardView').classList.toggle('hidden', state.view !== 'dashboard');
    byId('clientsView').classList.toggle('hidden', state.view !== 'clients');
    byId('softwareView').classList.toggle('hidden', state.view !== 'software');
    byId('hardwareView').classList.toggle('hidden', state.view !== 'hardware');
    byId('licensesView').classList.toggle('hidden', !(state.view === 'licenses' && state.subview === 'catalog'));
    byId('licenseKeySourcesView').classList.toggle('hidden', !(state.view === 'licenses' && state.subview === 'sources'));
    byId('licensesKeysView').classList.toggle('hidden', !(state.view === 'licenses' && state.subview === 'keys'));
    byId('windowsUpdatesMissingView').classList.toggle('hidden', !(state.view === 'softwareCatalog' && state.subview === 'windowsUpdates-missing'));
    byId('windowsUpdatesView').classList.toggle('hidden', !(state.view === 'softwareCatalog' && state.subview === 'windowsUpdates-catalog'));
    byId('thirdPartySoftwareView').classList.toggle('hidden', !(state.view === 'softwareCatalog' && state.subview === 'thirdParty'));
    byId('loggingView').classList.toggle('hidden', !(state.view === 'systemLogs' && state.subview === 'ingestion'));
    byId('installHistoryView').classList.toggle('hidden', !(state.view === 'taskHistory' && state.subview === 'agentPush'));
    byId('softwareJobHistoryView').classList.toggle('hidden', !(state.view === 'taskHistory' && state.subview === 'software'));
    byId('debugLogView').classList.toggle('hidden', !(state.view === 'systemLogs' && state.subview === 'debug'));
    byId('wsusDownloadLogView').classList.toggle('hidden', !(state.view === 'taskHistory' && state.subview === 'wsusDownloads'));
    byId('linuxServicesView').classList.toggle('hidden', state.view !== 'linuxServices');
    // The former Deploy sections, now Operations > Agent Actions' 3
    // sub-tabs: Actions shows both platforms' sections together (stacked,
    // own headings); Push & Schedule and Update Package are each already
    // cross-platform on one merged section (no stacking needed).
    byId('installView').classList.toggle('hidden', !(state.view === 'agentActions' && state.subview === 'actions'));
    byId('updatesView').classList.toggle('hidden', !(state.view === 'agentActions' && state.subview === 'push'));
    byId('packageView').classList.toggle('hidden', !(state.view === 'agentActions' && state.subview === 'package'));
    // Settings: one subview is visible at a time, but Server and Security
    // each render as two sibling sections sharing the same subview key
    // (serverSettingsView+generalStatusView; certificateView+adminPasswordView).
    byId('serverSettingsView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'server'));
    byId('generalStatusView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'server'));
    byId('windowsSettingsView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'windows'));
    byId('linuxSettingsView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'linux'));
    byId('credentialsView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'credentials'));
    byId('certificateView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'security'));
    byId('adminPasswordView').classList.toggle('hidden', !(state.view === 'settings' && state.subview === 'security'));
    byId('dashboardTab').classList.toggle('active', state.view === 'dashboard');
    byId('clientsTab').classList.toggle('active', state.view === 'clients');
    byId('softwareTab').classList.toggle('active', state.view === 'software');
    byId('hardwareTab').classList.toggle('active', state.view === 'hardware');
    byId('licensesTab').classList.toggle('active', state.view === 'licenses');
    byId('softwareCatalogTab').classList.toggle('active', state.view === 'softwareCatalog');
    byId('operationsDropdownButton').classList.toggle('active', ['softwareCatalog', 'agentActions'].includes(state.view));
    byId('agentActionsTab').classList.toggle('active', state.view === 'agentActions');
    byId('linuxServicesTab').classList.toggle('active', state.view === 'linuxServices');
    byId('inventoryDropdownButton').classList.toggle('active', ['clients', 'software', 'linuxServices', 'hardware', 'licenses'].includes(state.view));
    byId('historyLogsDropdownButton').classList.toggle('active', ['taskHistory', 'systemLogs'].includes(state.view));
    byId('systemLogsTab').classList.toggle('active', state.view === 'systemLogs');
    byId('taskHistoryTab').classList.toggle('active', state.view === 'taskHistory');
    byId('settingsTab').classList.toggle('active', state.view === 'settings');
    const isInventoryView = inventoryViews.includes(state.view);
    const isLinuxInventoryView = linuxInventoryViews.includes(state.view);
    byId('searchInput').classList.toggle('hidden', !isInventoryView && !isLinuxInventoryView);
    byId('topbar').classList.toggle('hidden', !isInventoryView && !isLinuxInventoryView);
    byId('generatedAt').classList.toggle('hidden', !isInventoryView && !isLinuxInventoryView);
    byId('osFilter').classList.toggle('hidden', !(state.view === 'hardware' || state.view === 'clients'));
    renderOsFilterActive();
    renderSubtabStrips();
    recalculateActivePagination();
  }

  // Re-measures and, if it changed, applies a corrected live page size for
  // whichever table is now visible. Only Clients/Software are viewport-
  // adaptive (Hardware's three sub-tables use a fixed size instead, see
  // HW_PAGE_SIZE above); this function is a no-op for every other view.
  function recalculateActivePagination() {
    if (state.view === 'clients') {
      const size = computeLiveRowsPerPage('inventoryBody');
      if (size && size !== state.pageSize.clients) {
        state.pageSize.clients = size;
        renderFilteredClientsTable();
      }
    } else if (state.view === 'software') {
      const size = computeLiveRowsPerPage('softwareBody');
      if (size && size !== state.pageSize.software) {
        state.pageSize.software = size;
        renderSoftwareTable(state.clients);
      }
    }
  }

  let lastClientsFingerprint = null;
  let pollTimer = null;

  // A cheap "did anything meaningful change" signal: each client's name
  // and most recent report timestamp, sorted for a stable order
  // regardless of how the server orders its response. Deliberately not a
  // full JSON diff of every field (software lists, hardware specs, etc.)
  // - a new/removed client or an updated report timestamp is what "new
  // data arrived" means here, and that's cheap to compute on every poll
  // tick. Not based on the server's own generatedAt field, which is the
  // HTTP response's build time (DateTime.UtcNow on every call, server
  // side), not the data's time - it differs on every poll regardless of
  // whether anything changed.
  function computeClientsFingerprint(clients) {
    return clients
      // Both timestamps, not collectedAt || sourceUpdatedAt - a client
      // that already has a collectedAt from its last real report never
      // falls through to sourceUpdatedAt via ||, so an AD-sync-only
      // update (which advances sourceUpdatedAt but not collectedAt - see
      // ApplyAdSyncFields server-side) would otherwise never change the
      // fingerprint and the poll would silently skip it.
      .map(c => (c.computerName || '') + '|' + (c.collectedAt || '') + '|' + (c.sourceUpdatedAt || ''))
      .sort()
      .join(';');
  }

  // Briefly highlights the "Generated: ..." timestamp so an attentive
  // user notices a background poll just brought in new data - no toast,
  // no layout shift, nothing that steals focus.
  function flashGeneratedAt() {
    const el = byId('generatedAt');
    el.classList.add('generated-at-flash');
    window.setTimeout(() => el.classList.remove('generated-at-flash'), 1000);
  }

  // Re-fetches the same endpoint the initial page load uses. Skips all
  // render work entirely when the fingerprint is unchanged, so a no-op
  // poll tick costs one small GET request and nothing else. A failed poll
  // (network hiccup, a brief server restart) is silent by design - only
  // the initial page-load fetch shows an error banner; a background poll
  // just retries next tick.
  function pollForUpdates() {
    fetch('/api/v1/clients', { cache: 'no-store' })
      .then(response => {
        if (response.status === 401) {
          // The session expired while this tab was already open (or the
          // admin logged this session out remotely). Reload rather than
          // just failing silently - a fresh unauthenticated request to /
          // now correctly renders the login page (see SendUnauthorized).
          stopPolling();
          window.location.reload();
          throw new Error('Session expired');
        }
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(data => {
        state.clientsLoadFailed = false;
        const fingerprint = computeClientsFingerprint(data.clients || []);
        if (fingerprint === lastClientsFingerprint) return;
        lastClientsFingerprint = fingerprint;
        state.clients = stampClientPlatform(data.clients || [], 'windows');
        state.staleHours = data.staleHours || 48;
        state.adDescriptionSyncEnabled = !!data.adDescriptionSyncEnabled;
        state.showUsbStorageIndicator = data.showUsbStorageIndicator !== false;
        byId('generatedAt').textContent = `Generated: ${formatDateTime(data.generatedAt)}`;
        byId('serverVersionBadge').textContent = `Server: v${text(data.serverVersion)}`;
        render();
        flashGeneratedAt();
      })
      .catch(() => {
        state.clientsLoadFailed = true;
        // Silent - see function comment above.
      });

    // Linux data has no separate change-fingerprint (its own dataset is
    // much smaller in practice than the Windows fleet this project was
    // built around) - loadLinuxClients() always re-fetches+re-renders on
    // every 30s tick while a view that reads Linux data is open, same
    // silent-on-failure behavior as the Windows poll above. That now
    // includes the Dashboard (combined tiles/charts) and the merged
    // Hardware view, not just the Linux Inventory tabs.
    if (linuxDataViews.includes(state.view)) {
      loadLinuxClients();
    }

    // Separate fetch, badge-only: the Manage dropdown "Client updates" count should
    // stay live even when the Client updates tab itself isn't open. A full
    // loadClientUpdates()/renderMergedUpdatesTable() call is deliberately NOT used
    // here - it rebuilds #updatesBody's row checkboxes, which would silently
    // clear an in-progress selection if the user has this tab open and rows
    // checked when a poll tick lands. handleClientUpdatesSummary also picks
    // up a scheduled push the browser never itself requested.
    fetch('/api/v1/client-updates', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(handleClientUpdatesSummary)
      .catch(() => {
        // Silent - matches the clients-poll fetch above.
      });

    // Same badge-only concern as the Windows fetch above, for the Linux
    // "Client updates" Manage dropdown count - this was missing entirely, so the
    // count only ever appeared after the user opened the Linux Client
    // updates tab directly (which populates it as a side effect of
    // loadLinuxClientUpdates()).
    fetch('/api/v1/linux-client-updates', { cache: 'no-store' })
      .then(response => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then(handleLinuxClientUpdatesSummary)
      .catch(() => {
        // Silent - matches the clients-poll fetch above.
      });
  }

  function startPolling() {
    if (pollTimer) return;
    pollTimer = window.setInterval(pollForUpdates, 30000);
  }

  function stopPolling() {
    if (!pollTimer) return;
    window.clearInterval(pollTimer);
    pollTimer = null;
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      stopPolling();
    } else {
      startPolling();
      pollForUpdates(); // catch up immediately, don't wait up to 30s
    }
  });

  fetch('/api/v1/clients', { cache: 'no-store' })
    .then(response => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then(data => {
      state.clientsLoadFailed = false;
      state.clients = stampClientPlatform(data.clients || [], 'windows');
      state.staleHours = data.staleHours || 48;
      state.adDescriptionSyncEnabled = !!data.adDescriptionSyncEnabled;
      state.showUsbStorageIndicator = data.showUsbStorageIndicator !== false;
      lastClientsFingerprint = computeClientsFingerprint(state.clients);
      byId('generatedAt').textContent = `Generated: ${formatDateTime(data.generatedAt)}`;
      byId('serverVersionBadge').textContent = `Server: v${text(data.serverVersion)}`;
      render();
    })
    .catch(error => {
      state.clientsLoadFailed = true;
      byId('generatedAt').textContent = `Inventory index is not available: ${error.message}`;
      render();
    })
    .finally(() => {
      // Start polling whether the initial load succeeded or failed - if
      // the server was only briefly unavailable when the page opened, the
      // first successful poll recovers automatically instead of leaving
      // the user stuck on the error message until they manually reload.
      startPolling();
    });

  // Same badge-only fetch pollForUpdates() does on every tick, run once
  // immediately on page load - otherwise the Manage dropdown badge stays blank
  // until the first 30s poll tick, a tab visibility change, or the user
  // opening Client updates directly (which populates it as a side effect).
  // Also baselines state.knownScheduledJobId (see handleClientUpdatesSummary).
  fetch('/api/v1/client-updates', { cache: 'no-store' })
    .then(response => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then(handleClientUpdatesSummary)
    .catch(() => {
      // Silent - matches pollForUpdates()'s badge fetch.
    });

  // Same badge-only fetch pollForUpdates() does on every tick, run once
  // immediately on page load - otherwise the Linux Manage dropdown badge stays
  // blank until the first 30s poll tick or the user opens Linux Client
  // updates directly (which populates it as a side effect).
  fetch('/api/v1/linux-client-updates', { cache: 'no-store' })
    .then(response => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then(handleLinuxClientUpdatesSummary)
    .catch(() => {
      // Silent - matches pollForUpdates()'s badge fetch.
    });

  // Unconditional, mirroring the initial /api/v1/clients fetch above:
  // state.linuxClients must be populated regardless of which view the user
  // lands on, because the Dashboard's combined tiles/charts and the merged
  // Hardware view both read it. Previously this only ran when a Linux
  // Inventory tab was opened, so a user landing on the Dashboard saw
  // Windows-only counts until they clicked into a Linux tab.
  loadLinuxClients();

  loadLicenses();

  byId('searchInput').addEventListener('input', () => {
    state.page.clients = 1;
    state.page.software = 1;
    state.page.hwCpu = 1;
    state.page.hwDisk = 1;
    state.page.hwRam = 1;
    state.page.linuxServices = 1;
    render();
    // The merged Clients table is redrawn by render() itself now; only the
    // Linux Services table still lives outside that pipeline.
    if (state.view === 'linuxServices') {
      renderLinuxServicesTable(state.linuxClients);
    }
  });

  let paginationResizeTimer = null;
  window.addEventListener('resize', () => {
    clearTimeout(paginationResizeTimer);
    paginationResizeTimer = setTimeout(recalculateActivePagination, 150);
  });
  // Shared by the three clickable Dashboard tiles below: jumps to Clients
  // pre-filtered/pre-sorted so whatever the tile promised (the stalest
  // clients, the ones missing an activation) is what's actually on top -
  // clearing any leftover search text so it can't hide them, and resetting
  // to page 1 since the old page number belongs to a completely different
  // sort order.
  function navigateToClientsSortedBy(sortKey, osFilter) {
    byId('searchInput').value = '';
    state.osFilter.clients = osFilter;
    state.sort.clients = { key: sortKey, dir: 1 };
    state.page.clients = 1;
    setView('clients');
  }
  // role="button"/tabindex="0" in the HTML make these keyboard-focusable,
  // but only <button>/<a> get Enter/Space activation for free from the
  // browser - a plain div with role="button" needs it wired by hand.
  const dashboardTileHandlers = [
    ['dashWindowsActivatedTile', () => navigateToClientsSortedBy('activation', 'windows')],
    ['dashOfficeActivatedTile', () => navigateToClientsSortedBy('officeActivation', 'windows')],
    ['dashStaleTile', () => navigateToClientsSortedBy('collectedAt', 'all')],
    ['dashWuDisabledTile', () => navigateToClientsSortedBy('wuServiceUnavailable', 'windows')]
  ];
  dashboardTileHandlers.forEach(([id, handler]) => {
    byId(id).addEventListener('click', handler);
    byId(id).addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        handler();
      }
    });
  });
  byId('dashboardTab').addEventListener('click', () => {
    setView('dashboard');
  });
  byId('clientsTab').addEventListener('click', () => {
    setView('clients');
  });
  byId('softwareTab').addEventListener('click', () => {
    setView('software');
  });
  byId('hardwareTab').addEventListener('click', () => {
    setView('hardware');
  });
  window.addEventListener('hashchange', () => {
    Object.assign(state, getInitialViewState());
    render();
    if (state.view === 'agentActions') loadAgentActionsSubviewData(state.subview);
    if (state.view === 'settings') loadSettingsSubviewData(state.subview);
    if (state.view === 'licenses') loadLicensesSubviewData(state.subview);
    if (state.view === 'softwareCatalog') loadSoftwareCatalogSubviewData(state.subview);
    if (state.view === 'systemLogs') loadSystemLogsSubviewData(state.subview);
    if (state.view === 'taskHistory') loadTaskHistorySubviewData(state.subview);
    if (state.view === 'clients' || state.view === 'linuxServices' || state.view === 'hardware') loadLinuxClients();
    // See the matching comment in setView - keeps the Software table's
    // License-button matching in sync with state.licenses on every
    // navigation to this view, not just via setView's own direct calls.
    if (state.view === 'software') loadLicenses();
  });
  byId('pkgServerUrl').value = `${window.location.origin}/api/v1/inventory`;
  byId('linuxPkgServerUrl').value = `${window.location.origin}/api/v1/linux/inventory`;
  byId('clientAction').addEventListener('change', updateInstallFieldVisibility);
  byId('clientActionMode').addEventListener('change', updateInstallFieldVisibility);
  byId('installSshAuthMode').addEventListener('change', updateInstallFieldVisibility);
  byId('installPreferredSubnetSaveButton').addEventListener('click', saveInstallPreferredSubnet);
  byId('installTrustNewHostKeys').addEventListener('change', updateInstallTrustNewHostKeysUi);
  byId('installAcknowledgeHostKeyRisk').addEventListener('change', updateInstallTrustNewHostKeysUi);
  byId('linuxUpdatesAuthMode').addEventListener('change', updateLinuxUpdatesAuthModeFieldsUi);
  // linuxUpdatesSelectAll/linuxUpdatesPushButton/updatesUseAdCredentials
  // listeners removed here: Task 1's merged Deploy > Updates markup has no
  // such elements any more (one shared updatesSelectAll/updatesPushButton
  // now covers both platforms, and Windows credentials moved to the
  // updatesWinRmAuthMode dropdown below) - the old byId() calls threw and
  // aborted this whole setup block before it reached the wiring below.
  // Re-wiring push-dispatch/credential-UI to the new elements is Task 3's
  // job, not this one's.
  byId('linuxUpdatesPreferredSubnetSaveButton').addEventListener('click', saveLinuxUpdatesPreferredSubnet);
  byId('linuxUpdatesTrustNewHostKeys').addEventListener('change', updateLinuxUpdatesTrustNewHostKeysUi);
  byId('linuxUpdatesAcknowledgeHostKeyRisk').addEventListener('change', updateLinuxUpdatesTrustNewHostKeysUi);
  byId('linuxUpdatesScheduleMode').addEventListener('change', updateLinuxUpdatesScheduleFieldVisibility);
  byId('linuxUpdatesScheduleSaveButton').addEventListener('click', saveLinuxUpdateSchedule);
  byId('installWinRmAuthMode').addEventListener('change', updateInstallFieldVisibility);
  byId('updatesWinRmAuthMode').addEventListener('change', updateUpdatesCredentialFieldVisibility);
  byId('installButton').addEventListener('click', startClientActionJob);
  byId('installLoadAdAllButton').addEventListener('click', () => loadTargetsFromAd(false));
  byId('installLoadAdMissingButton').addEventListener('click', () => loadTargetsFromAd(true));
  byId('exportClientsBtn').addEventListener('click', exportClients);
  byId('clientsBulkInstallWindowsUpdatesButton').addEventListener('click', installSelectedClientsWindowsUpdatesNow);
  byId('clientsBulkInstallThirdPartySoftwareButton').addEventListener('click', installSelectedClientsThirdPartySoftwareNow);
  byId('clientsBulkRescanWsusButton').addEventListener('click', rescanSelectedClientsWsusNow);
  byId('clientsSelectAll').addEventListener('change', () => {
    // Only ever toggles the CURRENTLY RENDERED page's rows, same scope
    // updatesSelectAll's own handler below documents - there is no
    // cross-page "select all matching" for this simpler feature. Querying
    // .client-select-checkbox already excludes Linux rows (no such element
    // renders for them - see checkboxCell in renderClientsTable), so this
    // loop naturally only ever touches Windows rows without needing an
    // isWindows check of its own.
    const checked = byId('clientsSelectAll').checked;
    document.querySelectorAll('.client-select-checkbox').forEach(checkbox => {
      checkbox.checked = checked;
      const key = checkbox.dataset.clientSelect;
      if (checked) {
        state.selectedClients.add(key);
      } else {
        state.selectedClients.delete(key);
      }
    });
    updateClientsSelectAllUi();
    updateClientsBulkActionBar();
  });
  byId('exportSoftwareBtn').addEventListener('click', exportSoftware);
  byId('exportCpuBtn').addEventListener('click', exportHardwareCpu);
  byId('exportDiskBtn').addEventListener('click', exportHardwareDisk);
  byId('exportRamBtn').addEventListener('click', exportHardwareRam);
  // Delegated on document so it keeps working after any of these buttons'
  // rows get replaced outside the full render() pipeline - e.g. a
  // standalone renderFilteredClientsTable() triggered by the Clients
  // pager's Prev/Next, the OS filter, a Linux poll tick, or
  // recalculateActivePagination's live-resize re-render. Binding listeners
  // on the buttons themselves would require re-binding after every
  // innerHTML replacement; delegation needs binding exactly once, here,
  // regardless of how the table DOM changes.
  document.addEventListener('click', e => {
    const th = e.target.closest('th[data-sort-key]');
    if (th) {
      const table = th.dataset.sortTable;
      const key = th.dataset.sortKey;
      const current = state.sort[table];
      if (!current) return;
      if (current.key === key) {
        current.dir = -current.dir;
      } else {
        current.key = key;
        current.dir = 1;
      }
      if (state.page[table] !== undefined) state.page[table] = 1;
      // render() doesn't touch the Linux Services, Updates, or License key
      // sources tables (each is loaded and rendered through its own
      // load.../setView() path, not the main render pipeline) - re-render
      // them directly. Every other table, including the merged Clients
      // table (data-sort-table="clients"), goes through render().
      if (table === 'linuxServices') {
        renderLinuxServicesTable(state.linuxClients);
      } else if (table === 'updates') {
        renderMergedUpdatesTable();
      } else if (table === 'licenseKeySources') {
        renderLicenseKeySources();
      } else if (table === 'windowsUpdatesMissing') {
        renderWsusMissingSummary();
      } else if (table === 'windowsUpdatesCatalog') {
        renderWindowsUpdates();
      } else {
        render();
      }
      return;
    }

    const clientBtn = e.target.closest('[data-client]');
    if (clientBtn) {
      const key = 'client:' + clientBtn.dataset.client;
      const row = document.querySelector(`[data-client-details="${clientBtn.dataset.client}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const revealKeyBtn = e.target.closest('[data-reveal-license-key]');
    if (revealKeyBtn) {
      const clientId = revealKeyBtn.dataset.clientId;
      const index = Number(revealKeyBtn.dataset.licenseKeyIndex);
      if (revealKeyBtn.dataset.revealed === 'true') {
        revealKeyBtn.textContent = '•••••• (show)';
        revealKeyBtn.dataset.revealed = 'false';
        return;
      }
      if (state.revealedLicenseKeys[clientId] && state.revealedLicenseKeys[clientId][index] !== undefined) {
        revealKeyBtn.textContent = state.revealedLicenseKeys[clientId][index] + ' (hide)';
        revealKeyBtn.dataset.revealed = 'true';
        return;
      }
      // No `return` above when the cached array exists but doesn't have this
      // index (e.g. a re-render shifted indices after new licenses were
      // collected) - fall through to a real fetch instead of rendering the
      // stale "undefined (hide)" and permanently marking it revealed, the
      // same failure mode already fixed on the fetch branch below.
      fetch(`/api/v1/clients/${encodeURIComponent(clientId)}/license-keys`, { cache: 'no-store' })
        .then(response => {
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          return response.json();
        })
        .then(data => {
          const keys = (data.licenses || []).map(item => item.key);
          if (keys[index] === undefined) throw new Error('Key missing from response.');
          state.revealedLicenseKeys[clientId] = keys;
          revealKeyBtn.textContent = keys[index] + ' (hide)';
          revealKeyBtn.dataset.revealed = 'true';
        })
        .catch(() => {
          revealKeyBtn.textContent = '•••••• (failed - retry)';
        });
      return;
    }

    const deleteLicenseKeyGroupBtn = e.target.closest('[data-delete-license-key-group]');
    if (deleteLicenseKeyGroupBtn) {
      let members = [];
      try {
        members = JSON.parse(deleteLicenseKeyGroupBtn.dataset.members);
      } catch (error) {
        members = [];
      }
      deleteLicenseKeyGroup(members, deleteLicenseKeyGroupBtn.dataset.product);
      return;
    }

    const addLicenseKeyBtn = e.target.closest('[data-add-license-key]');
    if (addLicenseKeyBtn) {
      const clientId = addLicenseKeyBtn.dataset.clientId;
      const index = Number(addLicenseKeyBtn.dataset.licenseKeyIndex);
      const client = state.clients.find(c => c.computerName === clientId);
      const item = client && Array.isArray(client.licenses) ? client.licenses[index] : null;
      if (!item) return;
      const computers = (item.sharedWith && item.sharedWith.length > 1) ? item.sharedWith.slice() : [clientId];
      addGroupLicenseKeyToCatalog(clientId, index, item.product, computers);
      return;
    }

    const softwareBtn = e.target.closest('[data-software]');
    if (softwareBtn) {
      const key = 'software:' + softwareBtn.dataset.software;
      const row = document.querySelector(`[data-software-details="${softwareBtn.dataset.software}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const attemptBtn = e.target.closest('[data-attempt-toggle]');
    if (attemptBtn) {
      const jobId = attemptBtn.dataset.attemptJob;
      const key = 'attempt:' + jobId + ':' + attemptBtn.dataset.attemptToggle;
      // Scoped to the button's own status box (.install-status), not a
      // bare document-wide query - a job id + index pair is only unique
      // WITHIN one status box's own render, not guaranteed unique
      // document-wide. Only one status box (installHistoryJobDetail) ever
      // renders attempt rows today, so this scoping is currently a no-op
      // in practice, but it costs nothing and keeps this correct if that
      // ever changes.
      const container = attemptBtn.closest('.install-status');
      const row = container && container.querySelector(`[data-attempt-details="${attemptBtn.dataset.attemptToggle}"][data-attempt-job="${CSS.escape(jobId)}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const hwBtn = e.target.closest('[data-hw]');
    if (hwBtn) {
      const key = 'hw:' + hwBtn.dataset.hw;
      const row = document.querySelector(`[data-hw-details="${hwBtn.dataset.hw}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const linuxClientBtn = e.target.closest('[data-linux-client]');
    if (linuxClientBtn) {
      const key = 'linux-client:' + linuxClientBtn.dataset.linuxClient;
      const row = document.querySelector(`[data-linux-client-details="${linuxClientBtn.dataset.linuxClient}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const linuxServicesBtn = e.target.closest('[data-linux-services]');
    if (linuxServicesBtn) {
      const key = 'linux-services:' + linuxServicesBtn.dataset.linuxServices;
      const row = document.querySelector(`[data-linux-services-details="${linuxServicesBtn.dataset.linuxServices}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const softwareJobBtn = e.target.closest('[data-software-job-toggle]');
    if (softwareJobBtn) {
      const rowKey = softwareJobBtn.dataset.softwareJobToggle;
      const key = 'software-job:' + rowKey;
      const row = document.querySelector(`[data-software-job-details="${CSS.escape(rowKey)}"]`);
      if (row) {
        const nowHidden = row.classList.toggle('hidden');
        if (nowHidden) { state.expandedDetails.delete(key); } else { state.expandedDetails.add(key); }
      }
      return;
    }

    const rescanWsusBtn = e.target.closest('[data-rescan-wsus-now]');
    if (rescanWsusBtn) {
      const computerName = rescanWsusBtn.dataset.rescanWsusNow;
      // CSS.escape, not direct interpolation - a computer name is reported
      // by the fleet itself (a compromised endpoint is attacker-influenced
      // input, not necessarily quote-free), same reasoning as the
      // CSS.escape(host)/CSS.escape(rowKey) call sites elsewhere in this
      // same handler. An unescaped quote in the selector throws a
      // synchronous, uncaught SyntaxError that aborts this whole handler
      // before fetch() even runs - permanently breaking this one action
      // for that one machine with nothing shown to the admin.
      const statusEl = document.querySelector(`[data-rescan-wsus-now-status="${CSS.escape(computerName)}"]`);
      rescanWsusBtn.disabled = true;
      fetch(`/api/v1/windows-updates/rescan-now?computerName=${encodeURIComponent(computerName)}`, { method: 'POST' })
        .then(res => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          if (statusEl) statusEl.textContent = 'Rescan requested - will run on this client\'s next check-in.';
        })
        .catch(() => {
          if (statusEl) statusEl.textContent = 'Request failed - try again.';
        })
        .finally(() => {
          rescanWsusBtn.disabled = false;
        });
      return;
    }

    const installWindowsUpdatesBtn = e.target.closest('[data-install-windows-updates-now]');
    if (installWindowsUpdatesBtn) {
      const computerName = installWindowsUpdatesBtn.dataset.installWindowsUpdatesNow;
      const statusEl = document.querySelector(`[data-install-windows-updates-now-status="${CSS.escape(computerName)}"]`);
      installWindowsUpdatesBtn.disabled = true;
      fetch(`/api/v1/clients/install-windows-updates-now?computerName=${encodeURIComponent(computerName)}`, { method: 'POST' })
        .then(res => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          if (statusEl) statusEl.textContent = 'Install requested - will run on this client\'s next contact.';
        })
        .catch(() => {
          if (statusEl) statusEl.textContent = 'Request failed - try again.';
        })
        .finally(() => {
          installWindowsUpdatesBtn.disabled = false;
        });
      return;
    }

    const installThirdPartySoftwareBtn = e.target.closest('[data-install-third-party-software-now]');
    if (installThirdPartySoftwareBtn) {
      const computerName = installThirdPartySoftwareBtn.dataset.installThirdPartySoftwareNow;
      const statusEl = document.querySelector(`[data-install-third-party-software-now-status="${CSS.escape(computerName)}"]`);
      installThirdPartySoftwareBtn.disabled = true;
      fetch(`/api/v1/clients/install-third-party-software-now?computerName=${encodeURIComponent(computerName)}`, { method: 'POST' })
        .then(res => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          if (statusEl) statusEl.textContent = 'Install requested - will run on this client\'s next contact.';
        })
        .catch(() => {
          if (statusEl) statusEl.textContent = 'Request failed - try again.';
        })
        .finally(() => {
          installThirdPartySoftwareBtn.disabled = false;
        });
      return;
    }

    const deleteBtn = e.target.closest('[data-delete-client]');
    if (deleteBtn) {
      deleteClient(deleteBtn.dataset.deleteClient);
      return;
    }

    const deleteLinuxBtn = e.target.closest('[data-delete-linux-client]');
    if (deleteLinuxBtn) {
      deleteLinuxClient(deleteLinuxBtn.dataset.deleteLinuxClient);
      return;
    }

    const osFilterBtn = e.target.closest('[data-os-filter]');
    if (osFilterBtn) {
      // One pill, two consumers: the chip writes to whichever page is
      // showing, resets that page's own pagination, and redraws only that
      // page. The pill is hidden everywhere else, so no other view can
      // reach this block.
      const filter = osFilterBtn.dataset.osFilter;
      if (state.view === 'clients') {
        state.osFilter.clients = filter;
        state.page.clients = 1;
        renderOsFilterActive();
        renderFilteredClientsTable();
      } else if (state.view === 'hardware') {
        state.osFilter.hardware = filter;
        state.page.hwCpu = 1;
        state.page.hwDisk = 1;
        state.page.hwRam = 1;
        renderOsFilterActive();
        renderFilteredHardwarePage();
      }
      // Harmless today only because this happens to be the last branch in
      // this handler - every sibling branch above returns after handling
      // its own data-* action so it can't fall through into a later
      // closest() check and double-fire. Matching that here so the next
      // branch appended after this one doesn't inherit that gap by
      // accident.
      return;
    }
  });
  byId('settingsSubtabServer').addEventListener('click', () => setView('settings', 'server'));
  byId('settingsSubtabSecurity').addEventListener('click', () => setView('settings', 'security'));
  byId('settingsSubtabCredentials').addEventListener('click', () => setView('settings', 'credentials'));
  byId('settingsSubtabWindows').addEventListener('click', () => setView('settings', 'windows'));
  byId('settingsSubtabLinux').addEventListener('click', () => setView('settings', 'linux'));
  byId('licensesSubtabCatalog').addEventListener('click', () => setView('licenses', 'catalog'));
  byId('licensesSubtabSources').addEventListener('click', () => setView('licenses', 'sources'));
  byId('licensesSubtabKeys').addEventListener('click', () => setView('licenses', 'keys'));
  byId('systemLogsSubtabIngestion').addEventListener('click', () => setView('systemLogs', 'ingestion'));
  byId('systemLogsSubtabDebug').addEventListener('click', () => setView('systemLogs', 'debug'));
  byId('taskHistoryTab').addEventListener('click', () => setView('taskHistory', 'software'));
  byId('taskHistorySubtabSoftware').addEventListener('click', () => setView('taskHistory', 'software'));
  byId('taskHistorySubtabAgentPush').addEventListener('click', () => setView('taskHistory', 'agentPush'));
  byId('taskHistorySubtabWsusDownloads').addEventListener('click', () => setView('taskHistory', 'wsusDownloads'));
  byId('debugLogRefreshButton').addEventListener('click', loadDebugLog);
  byId('ingestionRejectionsClearButton').addEventListener('click', clearIngestionRejectionLog);
  byId('debugLogClearButton').addEventListener('click', clearDebugLog);
  byId('wsusDownloadLogClearButton').addEventListener('click', clearWsusDownloadLog);
  byId('windowsUpdatesMissingSearch').addEventListener('input', renderWsusMissingSummary);
  byId('windowsUpdatesMissingSeverityFilter').addEventListener('change', renderWsusMissingSummary);
  byId('windowsUpdatesMissingMachineFilter').addEventListener('change', renderWsusMissingSummary);
  byId('windowsUpdatesCatalogSearch').addEventListener('input', renderWindowsUpdates);
  byId('installHistoryClearButton').addEventListener('click', clearInstallHistory);
  byId('softwareJobHistoryClearButton').addEventListener('click', clearSoftwareJobHistory);
  byId('settingsTab').addEventListener('click', () => setView('settings', 'server'));

  function toggleDropdown(buttonId, menuId, forceClosed) {
    const button = byId(buttonId);
    const menu = byId(menuId);
    const shouldOpen = forceClosed ? false : menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !shouldOpen);
    button.setAttribute('aria-expanded', String(shouldOpen));
    // Menu opened - move focus onto its first item, matching the standard
    // WAI-ARIA menu-button pattern this markup already declares via
    // role="menu"/menuitem/aria-haspopup/aria-expanded but never actually
    // backed with keyboard behavior. Runs for a mouse open too (not just
    // keyboard) - deliberate, so focus is always inside the menu that's
    // visibly open, which is what handleDropdownKeydown below relies on.
    if (shouldOpen) {
      const firstItem = menu.querySelector('.topnav-dropdown-item');
      if (firstItem) firstItem.focus();
    }
  }

  // Escape closes whichever dropdown menu currently has focus, and returns
  // focus to its trigger button; ArrowDown/ArrowUp move focus between its
  // items, wrapping at each end. Reads from the closest .topnav-dropdown-menu
  // rather than hardcoding the id, so it works for every dropdown
  // (Inventory, Operations, Software, and any future one) without change.
  function handleDropdownKeydown(event) {
    if (event.key !== 'Escape' && event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    const menu = event.target.closest('.topnav-dropdown-menu');
    if (!menu) return;
    const button = menu.previousElementSibling;
    if (event.key === 'Escape') {
      event.preventDefault();
      menu.classList.add('hidden');
      button.setAttribute('aria-expanded', 'false');
      button.focus();
      return;
    }
    const items = Array.from(menu.querySelectorAll('.topnav-dropdown-item'));
    const currentIndex = items.indexOf(document.activeElement);
    event.preventDefault();
    const nextIndex = event.key === 'ArrowDown'
      ? (currentIndex + 1) % items.length
      : (currentIndex - 1 + items.length) % items.length;
    items[nextIndex].focus();
  }

  // Opening one top-nav dropdown while another is already open used to
  // leave the first one open too: each button's own click handler calls
  // stopPropagation() (so the click doesn't immediately re-close the menu
  // this same click just opened, via the document listener below), but
  // that also stops the click from ever reaching that document listener -
  // which is the only thing that closes a DIFFERENT, already-open
  // dropdown. Closing every other dropdown here, before toggling this
  // one, fixes that without touching stopPropagation's own reason for
  // being there. Reads .previousElementSibling off each
  // .topnav-dropdown-menu (same lookup handleDropdownKeydown above
  // already uses) rather than hardcoding the id pairs, so a future 4th
  // dropdown is covered automatically.
  function closeOtherTopNavDropdowns(exceptButton) {
    document.querySelectorAll('.topnav-dropdown-menu').forEach((menu) => {
      const button = menu.previousElementSibling;
      if (button !== exceptButton) {
        menu.classList.add('hidden');
        button.setAttribute('aria-expanded', 'false');
      }
    });
  }

  byId('inventoryDropdownButton').addEventListener('click', (event) => {
    event.stopPropagation();
    closeOtherTopNavDropdowns(event.currentTarget);
    toggleDropdown('inventoryDropdownButton', 'inventoryDropdownMenu');
  });
  byId('inventoryDropdownMenu').addEventListener('keydown', handleDropdownKeydown);
  byId('operationsDropdownButton').addEventListener('click', (event) => {
    event.stopPropagation();
    closeOtherTopNavDropdowns(event.currentTarget);
    toggleDropdown('operationsDropdownButton', 'operationsDropdownMenu');
  });
  byId('operationsDropdownMenu').addEventListener('keydown', handleDropdownKeydown);
  byId('historyLogsDropdownButton').addEventListener('click', (event) => {
    event.stopPropagation();
    closeOtherTopNavDropdowns(event.currentTarget);
    toggleDropdown('historyLogsDropdownButton', 'historyLogsDropdownMenu');
  });
  byId('historyLogsDropdownMenu').addEventListener('keydown', handleDropdownKeydown);
  // Clicking any dropdown item closes its own menu (the item's own click
  // handler, registered above/in earlier tasks, has already fired and set
  // the view by the time this delegated listener runs).
  document.querySelectorAll('.topnav-dropdown-menu').forEach((menu) => {
    menu.addEventListener('click', (event) => {
      if (event.target.closest('.topnav-dropdown-item')) {
        menu.classList.add('hidden');
        menu.previousElementSibling.setAttribute('aria-expanded', 'false');
      }
    });
  });
  document.addEventListener('click', () => {
    toggleDropdown('inventoryDropdownButton', 'inventoryDropdownMenu', true);
    toggleDropdown('operationsDropdownButton', 'operationsDropdownMenu', true);
    toggleDropdown('historyLogsDropdownButton', 'historyLogsDropdownMenu', true);
  });
  byId('windowsCredsSaveButton').addEventListener('click', saveClientUpdateCredentials);
  byId('windowsCredsClearButton').addEventListener('click', clearClientUpdateCredentials);
  byId('softwareRepoSaveButton').addEventListener('click', saveSoftwareRepositoryCredentials);
  byId('softwareRepoClearButton').addEventListener('click', clearSoftwareRepositoryCredentials);
  byId('outboundProxySaveButton').addEventListener('click', saveOutboundProxySettings);
  byId('outboundProxyClearButton').addEventListener('click', clearOutboundProxySettings);
  byId('wsusScheduleMode').addEventListener('change', updateWsusScheduleFieldVisibility);
  byId('wsusScheduleSaveButton').addEventListener('click', saveWsusDownloadSchedule);
  byId('wsusDownloadNowButton').addEventListener('click', triggerWsusCabDownloadNow);
  byId('updatesPushButton').addEventListener('click', startMergedUpdatesPush);
  byId('updatesSelectAll').addEventListener('change', () => {
    // Only ever toggles the CURRENT page's rows - "select every matching
    // row across every page" is the separate, explicit "select all N
    // matching" link in the hint below the pager (updateUpdatesSelectAllUi),
    // not something this header checkbox does implicitly.
    const checked = byId('updatesSelectAll').checked;
    document.querySelectorAll('.updates-row-checkbox').forEach(checkbox => {
      checkbox.checked = checked;
      const key = updateRowKey(checkbox.dataset.platform, checkbox.dataset.target);
      if (checked) {
        state.selectedUpdates.add(key);
      } else {
        state.selectedUpdates.delete(key);
      }
    });
    updateUpdatesSelectAllUi();
    updateUpdatesSelectionState();
  });
  document.addEventListener('change', event => {
    if (event.target.classList.contains('updates-row-checkbox')) {
      const key = updateRowKey(event.target.dataset.platform, event.target.dataset.target);
      if (event.target.checked) {
        state.selectedUpdates.add(key);
      } else {
        state.selectedUpdates.delete(key);
      }
      updateUpdatesSelectAllUi();
      updateUpdatesSelectionState();
    }
    if (event.target.classList.contains('client-select-checkbox')) {
      const key = event.target.dataset.clientSelect;
      if (event.target.checked) {
        state.selectedClients.add(key);
      } else {
        state.selectedClients.delete(key);
      }
      updateClientsSelectAllUi();
      updateClientsBulkActionBar();
    }
  });
  byId('pkgSaveButton').addEventListener('click', savePackageConfig);
  byId('linuxPkgSaveButton').addEventListener('click', saveLinuxPackageConfig);
  byId('linuxPkgDownloadButton').addEventListener('click', () => {
    window.location.href = '/api/v1/linux-client-package/download';
  });
  byId('pkgDownloadButton').addEventListener('click', () => {
    window.location.href = '/api/v1/client-package/download';
  });
  byId('inventorySettingsSaveButton').addEventListener('click', saveInventorySettings);
  byId('networkSettingsSaveButton').addEventListener('click', () => saveNetworkSettings(false, false));
  byId('ingestionTokenSaveButton').addEventListener('click', () => saveIngestionTokenSettings(false));
  byId('logRetentionSaveButton').addEventListener('click', saveLogRetentionSettings);
  byId('adSettingsSaveButton').addEventListener('click', saveAdSettings);
  byId('windowsInstallDefaultsSaveButton').addEventListener('click', saveWindowsInstallDefaults);
  byId('windowsUpdateInstallWindowSaveButton').addEventListener('click', saveWindowsUpdateInstallWindow);
  byId('thirdPartySoftwareInstallWindowSaveButton').addEventListener('click', saveThirdPartySoftwareInstallWindow);
  byId('windowsSelfUpdateSaveButton').addEventListener('click', saveWindowsSelfUpdate);
  byId('linuxTargetingSaveButton').addEventListener('click', saveLinuxTargeting);
  byId('linuxInstallDefaultsSaveButton').addEventListener('click', saveLinuxInstallDefaults);
  byId('linuxSelfUpdateSaveButton').addEventListener('click', saveLinuxSelfUpdate);
  byId('generalAdUseServiceIdentity').addEventListener('change', updateAdIdentityFields);
  byId('windowsUpdateInstallWindowEnabled').addEventListener('change', updateWindowsUpdateInstallWindowFieldVisibility);
  byId('thirdPartySoftwareInstallWindowEnabled').addEventListener('change', updateThirdPartySoftwareInstallWindowFieldVisibility);
  byId('generalAdSyncMode').addEventListener('change', updateAdSyncIntervalField);
  byId('updatesScheduleMode').addEventListener('change', updateScheduleFieldVisibility);
  byId('updatesScheduleSaveButton').addEventListener('click', saveClientUpdateSchedule);
  byId('certUploadButton').addEventListener('click', uploadCertificate);
  byId('certDeleteButton').addEventListener('click', deleteCertificate);
  byId('licensesTab').addEventListener('click', () => setView('licenses', 'catalog'));
  byId('licenseKeySourceAddButton').addEventListener('click', () => openLicenseKeySourceForm(null));
  byId('licenseKeySourceSaveButton').addEventListener('click', saveLicenseKeySource);
  byId('licenseKeySourceCancelButton').addEventListener('click', closeLicenseKeySourceForm);
  byId('softwareCatalogTab').addEventListener('click', () => setView('softwareCatalog', 'windowsUpdates-missing'));
  byId('softwareCatalogSubtabWindowsUpdates').addEventListener('click', () => setView('softwareCatalog', 'windowsUpdates-missing'));
  byId('softwareCatalogSubtabThirdParty').addEventListener('click', () => setView('softwareCatalog', 'thirdParty'));
  byId('windowsUpdatesSubtabMissing').addEventListener('click', () => setView('softwareCatalog', 'windowsUpdates-missing'));
  byId('windowsUpdatesSubtabCatalog').addEventListener('click', () => setView('softwareCatalog', 'windowsUpdates-catalog'));
  byId('agentActionsTab').addEventListener('click', () => setView('agentActions', 'actions'));
  byId('agentActionsSubtabActions').addEventListener('click', () => setView('agentActions', 'actions'));
  byId('agentActionsSubtabPush').addEventListener('click', () => setView('agentActions', 'push'));
  byId('agentActionsSubtabPackage').addEventListener('click', () => setView('agentActions', 'package'));
  byId('windowsUpdateAddButton').addEventListener('click', () => openWindowsUpdateForm(null));
  byId('windowsUpdateSaveButton').addEventListener('click', saveWindowsUpdate);
  byId('windowsUpdateCancelButton').addEventListener('click', closeWindowsUpdateForm);
  byId('windowsUpdateScanButton').addEventListener('click', refreshWindowsUpdateScan);
  byId('windowsUpdateAutoCreateSaveButton').addEventListener('click', saveWindowsUpdateAutoCreateSetting);
  byId('windowsUpdateTargetMode').addEventListener('change', () => {
    const mode = byId('windowsUpdateTargetMode').value;
    byId('windowsUpdateTargetsField').classList.toggle('hidden', mode !== 'static');
    byId('windowsUpdateKbIdField').classList.toggle('hidden', mode !== 'missingKb');
    byId('windowsUpdateExcludedComputersField').classList.toggle('hidden', mode !== 'missingKb');
  });
  byId('thirdPartySoftwareAddButton').addEventListener('click', () => openThirdPartySoftwareForm(null));
  byId('thirdPartySoftwareSaveButton').addEventListener('click', saveThirdPartySoftware);
  byId('thirdPartySoftwareCancelButton').addEventListener('click', closeThirdPartySoftwareForm);
  byId('thirdPartySoftwareScanButton').addEventListener('click', refreshThirdPartySoftwareScan);
  byId('systemLogsTab').addEventListener('click', () => setView('systemLogs', 'ingestion'));
  byId('linuxServicesTab').addEventListener('click', () => setView('linuxServices'));
  byId('exportLinuxServicesBtn').addEventListener('click', exportLinuxServices);
  byId('exportLicensesBtn').addEventListener('click', exportLicenses);
  byId('licenseAddButton').addEventListener('click', () => openLicenseForm(null));
  byId('licenseSaveButton').addEventListener('click', saveLicense);
  byId('licenseCancelButton').addEventListener('click', closeLicenseForm);
  byId('licenseName').addEventListener('input', updateVersionDatalist);
  byId('licenseName').addEventListener('change', applySoftwareComputers);
  byId('licenseName').addEventListener('focus', handleDatalistFieldFocus);
  byId('licenseName').addEventListener('blur', handleDatalistFieldBlur);
  byId('licenseVersion').addEventListener('focus', handleDatalistFieldFocus);
  byId('licenseVersion').addEventListener('blur', handleDatalistFieldBlur);
  byId('licenseComputerAddButton').addEventListener('click', addLicenseComputerFromInput);
  byId('licenseComputerInput').addEventListener('keydown', e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addLicenseComputerFromInput();
    }
  });
  byId('adminPasswordSaveButton').addEventListener('click', changeAdminPassword);
  byId('loginLockoutSaveButton').addEventListener('click', saveLoginLockoutSettings);
  byId('ingestionTokenRegenerateButton').addEventListener('click', regenerateIngestionToken);
  byId('enrollmentTokenRegenerateButton').addEventListener('click', regenerateEnrollmentToken);
  byId('linuxCredsSaveButton').addEventListener('click', saveLinuxUpdateCredentials);
  byId('linuxCredsClearButton').addEventListener('click', clearLinuxUpdateCredentials);
  byId('linuxSshKeyUploadButton').addEventListener('click', uploadLinuxSshKey);
  byId('linuxSshKeyDeleteButton').addEventListener('click', deleteLinuxSshKey);
  byId('themeToggle').addEventListener('click', toggleTheme);
  byId('logoutButton').addEventListener('click', handleLogout);
  byId('logoutReloadButton').addEventListener('click', () => window.location.reload());
  updateThemeToggle();
  if (state.view === 'agentActions') loadAgentActionsSubviewData(state.subview);
  if (state.view === 'settings') loadSettingsSubviewData(state.subview);
  if (state.view === 'licenses') loadLicensesSubviewData(state.subview);
  if (state.view === 'softwareCatalog') loadSoftwareCatalogSubviewData(state.subview);
  if (state.view === 'systemLogs') loadSystemLogsSubviewData(state.subview);
  if (state.view === 'taskHistory') loadTaskHistorySubviewData(state.subview);
  updateInstallFieldVisibility();
  // Loaded unconditionally so renderClientsTable's empty-state check
  // below (state.licenseKeySources.length > 0) works correctly even when
  // the admin has never opened the License key sources tab this session -
  // the fetch just populates the hidden table's data with no visible
  // effect on whatever view is actually showing.
  loadLicenseKeySources();
  // Same reasoning as loadLicenseKeySources above, for the same class of
  // problem: renderSoftwareTable's License-button matching (see the
  // setView/hashchange comments) needs state.licenses regardless of
  // whether the admin has visited Licenses this session, including when
  // a reloaded/bookmarked URL lands directly on the Software view.
  loadLicenses();
  updateLinuxUpdatesAuthModeFieldsUi();
  updateUpdatesCredentialFieldVisibility();
  updateUpdatesSelectionState();

  // Inert in a real browser (module is never defined there) - exposes a
  // handful of pure, logic-bearing functions to tests/dashboard-logic.test.js,
  // which runs this whole file under Node against a minimal stub DOM (see
  // that file's own comment) since this project has no bundler/module
  // system to split them into their own file without touching every call
  // site. Keep this list in sync with what that test file actually needs -
  // it is not meant to become a general-purpose export of the whole app.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { normalizeClientReport, getClientSoftware, stampClientPlatform,
      text, formatDateTime, formatInstallDate, escapeHtml, escapeHtmlOrEmpty,
      isStale, safeId, versionSortKey, formatFileSize, applySort, paginate
    };
  }
}());
