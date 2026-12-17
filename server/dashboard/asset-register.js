(function () {
  'use strict';
  const byId = id => document.getElementById(id);
  const escape = value => String(value == null ? '' : value).replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]));
  const labels = { desktop: 'Desktop', laptop: 'Laptop', monitor: 'Monitor', printer: 'Printer', dock: 'Dock', peripheral: 'Peripheral', other: 'Other', draft: 'Draft', active: 'Active', spare: 'Spare', repair: 'Repair', lost: 'Lost', retired: 'Retired' };
  let data = null, getClients = () => [], visible = false, loading = false, saving = false;
  let mode = 'equipment', page = 1, workplaceFilter = '', sort = { key: 'inventoryNumber', dir: 1 };
  let editingId = '', editorRevision = 0, transferAssetId = '', transferRevision = 0, historyAssetId = '';
  let activeAssignments = new Map(), workplaces = new Map();

  function message(text, error = false) {
    const element = byId('assetRegisterMessage');
    element.textContent = text;
    element.dataset.error = String(error);
    element.classList.toggle('hidden', !text);
  }

  function closeEditors() {
    for (const id of ['assetEditor', 'workplaceEditor', 'assetTransferEditor', 'assetHistoryPanel']) byId(id).classList.add('hidden');
  }

  function adopt(register) {
    if (!register || !Number.isSafeInteger(register.revision) || !['assets', 'workplaces', 'assignments', 'audit'].every(field => Array.isArray(register[field]))) {
      throw new Error('Invalid register response. Reload the server data before editing.');
    }
    data = register;
    workplaces = new Map(data.workplaces.map(workplace => [workplace.id, workplace]));
    activeAssignments = new Map(data.assignments.filter(assignment => !assignment.endedAtUtc).map(assignment => [assignment.assetId, assignment]));
    const names = [...new Set([...data.workplaces.map(workplace => workplace.responsible), ...data.assignments.map(assignment => assignment.responsible)].filter(Boolean))].slice(0, 1000);
    byId('registerResponsibleNames').innerHTML = names.map(name => `<option value="${escape(name)}"></option>`).join('');
    render();
  }

  async function request(url, method, payload) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30000);
    try {
      const response = await fetch(url, { method, cache: 'no-store', signal: controller.signal, ...(payload ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) } : {}) });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
      return result;
    } catch (error) {
      if (error.name === 'AbortError') throw new Error('Request timed out. Reload before retrying; a save may already have completed.');
      throw error;
    } finally { clearTimeout(timeout); }
  }

  function setBusy(busy) {
    byId('assetsView').setAttribute('aria-busy', String(busy));
    for (const control of byId('assetsView').querySelectorAll('input,select,textarea,button')) control.disabled = busy;
    if (!busy) render();
  }

  async function load() {
    if (loading || saving) return;
    loading = true;
    setBusy(true);
    try { adopt(await request('/api/v1/assets', 'GET')); message('Register loaded. Reopen an existing form after reloading before saving.'); }
    catch (error) { message(error.message, true); }
    finally { loading = false; setBusy(false); }
  }

  async function save(url, method, payload) {
    if (loading || saving) return;
    saving = true; setBusy(true);
    try {
      const result = await request(url, method, payload);
      adopt(result); closeEditors(); message('Saved.');
    } catch (error) { message(error.message, true); }
    finally { saving = false; setBusy(false); }
  }

  function currentLocation(asset) {
    const assignment = activeAssignments.get(asset.id);
    const workplace = assignment && workplaces.get(assignment.workplaceId);
    return { assignment, workplace, room: workplace ? workplace.room || '' : '', responsible: assignment ? assignment.responsible || '' : '' };
  }

  function filteredRecords() {
    if (!data) return [];
    const query = byId('registerSearch').value.trim().toLocaleLowerCase();
    let records = mode === 'equipment' ? data.assets : data.workplaces;
    const type = byId('registerTypeFilter').value, state = byId('registerStateFilter').value;
    records = records.filter(record => {
      if (mode === 'equipment' && ((type && record.type !== type) || (state && record.state !== state))) return false;
      const location = mode === 'equipment' ? currentLocation(record) : {};
      if (mode === 'equipment' && workplaceFilter && (!location.assignment || location.assignment.workplaceId !== workplaceFilter)) return false;
      const values = [record.name, record.inventoryNumber, record.manufacturer, record.model, record.serialNumber, record.type, record.state, record.observedComputerName, record.notes,
        record.site, record.building, record.room, record.responsible, location.room, location.responsible, location.workplace && location.workplace.name,
        location.workplace && location.workplace.site, location.workplace && location.workplace.building];
      return !query || values.filter(Boolean).join(' ').toLocaleLowerCase().includes(query);
    });
    const assignedCounts = new Map();
    for (const assignment of activeAssignments.values()) assignedCounts.set(assignment.workplaceId, (assignedCounts.get(assignment.workplaceId) || 0) + 1);
    const value = record => {
      if (sort.key === 'assignedCount') return assignedCounts.get(record.id) || 0;
      if (sort.key === 'assignment') {
        const location = currentLocation(record);
        return [location.workplace ? location.workplace.name : location.assignment ? 'Person only' : 'Unassigned', location.room, location.responsible].filter(Boolean).join(' ');
      }
      if (mode === 'workplaces' && sort.key === 'site') return [record.site, record.building].filter(Boolean).join(' ');
      return record[sort.key];
    };
    return records.slice().sort((a, b) => String(value(a) || '').localeCompare(String(value(b) || ''), undefined, { numeric: true, sensitivity: 'base' }) * sort.dir);
  }

  function render() {
    const ready = !!data;
    byId('registerAdd').disabled = !ready;
    byId('registerExport').disabled = !ready;
    byId('registerRevision').textContent = ready ? `Revision ${data.revision} · ${data.assets.length} asset${data.assets.length === 1 ? '' : 's'} · ${data.workplaces.length} workplace${data.workplaces.length === 1 ? '' : 's'}` : 'Not loaded';
    byId('registerEquipmentTab').classList.toggle('primary-button', mode === 'equipment');
    byId('registerWorkplacesTab').classList.toggle('primary-button', mode === 'workplaces');
    byId('registerEquipmentTab').classList.toggle('export-button', mode !== 'equipment');
    byId('registerWorkplacesTab').classList.toggle('export-button', mode !== 'workplaces');
    byId('registerAdd').textContent = mode === 'equipment' ? 'Add equipment' : 'Add workplace';
    for (const id of ['registerTypeFilter', 'registerStateFilter']) byId(id).parentElement.classList.toggle('hidden', mode !== 'equipment');
    const scopedWorkplace = workplaces.get(workplaceFilter);
    byId('registerWorkplaceScope').classList.toggle('hidden', mode !== 'equipment' || !scopedWorkplace);
    byId('registerWorkplaceScopeText').textContent = scopedWorkplace ? `Assigned to ${scopedWorkplace.name}${scopedWorkplace.room ? ` · Room ${scopedWorkplace.room}` : ''}` : '';
    const headings = mode === 'equipment' ? [['inventoryNumber', 'Inventory number'], ['name', 'Equipment'], ['state', 'State'], ['assignment', 'Assignment'], ['observedComputerName', 'Observed source'], ['', 'Actions']]
      : [['name', 'Workplace'], ['site', 'Site / building'], ['room', 'Room'], ['responsible', 'Default responsible'], ['assignedCount', 'Assigned assets'], ['', 'Actions']];
    byId('registerTableHead').innerHTML = '<tr>' + headings.map(([key, label]) => `<th${key ? ` class="sortable${sort.key === key ? sort.dir === 1 ? " sort-asc" : " sort-desc" : ""}" data-register-sort="${key}" tabindex="0" aria-sort="${sort.key === key ? sort.dir === 1 ? 'ascending' : 'descending' : 'none'}"` : ''}>${escape(label)}</th>`).join('') + '</tr>';
    const records = filteredRecords();
    const totalPages = Math.max(1, Math.ceil(records.length / 20)); page = Math.min(page, totalPages);
    const counts = new Map();
    for (const assignment of activeAssignments.values()) counts.set(assignment.workplaceId, (counts.get(assignment.workplaceId) || 0) + 1);
    byId('registerTableBody').innerHTML = records.slice((page - 1) * 20, page * 20).map(record => {
      if (mode === 'workplaces') return `<tr><td>${escape(record.name)}${record.archived ? '<small>Archived</small>' : ''}</td><td>${escape(record.site)}<small>${escape(record.building)}</small></td><td>${escape(record.room)}</td><td>${escape(record.responsible)}</td><td class="hw-num"><button class="link-button" type="button" data-register-workplace="${escape(record.id)}">${counts.get(record.id) || 0} asset${counts.get(record.id) === 1 ? '' : 's'}</button></td><td><button class="link-button" type="button" data-register-edit="${escape(record.id)}">Edit</button></td></tr>`;
      const { assignment, workplace, room, responsible } = currentLocation(record);
      const observed = getClients().some(client => client.computerName === record.observedComputerName);
      return `<tr><td>${escape(record.inventoryNumber || 'Draft (no number)')}</td><td>${escape(record.name)}<small>${escape([record.manufacturer, record.model].filter(Boolean).join(' '))}</small><small>${escape(labels[record.type] || record.type)}</small></td><td>${escape(labels[record.state] || record.state)}</td>
        <td>${assignment ? escape(workplace ? workplace.name : 'Person only') : 'Unassigned'}<small>${escape([room && `Room ${room}`, responsible].filter(Boolean).join(' · '))}</small></td>
        <td>${escape(record.observedComputerName || 'Manual card')}${record.observedComputerName ? `<small>${observed ? 'Report available' : 'Linked report unavailable; card retained'}</small>` : ''}</td>
        <td><div class="register-row-actions"><button class="link-button" type="button" data-register-edit="${escape(record.id)}">Edit</button><button class="link-button" type="button" data-register-transfer="${escape(record.id)}"${record.state === 'retired' ? ' disabled' : ''}>Assign / transfer</button><button class="link-button" type="button" data-register-history="${escape(record.id)}">History</button></div></td></tr>`;
    }).join('') || '<tr><td colspan="6" class="empty">No matching records. Add a card or change the filters.</td></tr>';
    byId('registerPageLabel').textContent = `${page} / ${totalPages} · ${records.length} matching`;
    byId('registerPrevious').disabled = page <= 1; byId('registerNext').disabled = page >= totalPages;
  }

  function openEditor(element) { closeEditors(); message(''); element.classList.remove('hidden'); element.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
  function setFields(prefix, record, fields) { for (const field of fields) byId(prefix + field[0].toUpperCase() + field.slice(1)).value = record[field] || ''; }
  function fields(prefix, names) { return Object.fromEntries(names.map(field => [field, byId(prefix + field[0].toUpperCase() + field.slice(1)).value])); }

  function openAsset(id = '') {
    if (!data) return;
    editingId = id; editorRevision = data.revision;
    byId('assetCardForm').reset();
    const card = data.assets.find(asset => asset.id === id) || { type: 'desktop', state: 'active' };
    setFields('asset', card, ['name', 'inventoryNumber', 'type', 'state', 'manufacturer', 'model', 'serialNumber', 'notes']);
    byId('assetEditorTitle').textContent = id ? 'Edit equipment card' : 'New equipment card';
    byId('assetObservationFields').classList.toggle('hidden', !!id);
    byId('assetSourceComputer').innerHTML = '<option value="">Manual equipment</option>' + getClients().map(client => `<option value="${escape(client.computerName)}">${escape(client.computerName)}</option>`).join('');
    updateMonitorOptions(); updateNumberRequired(); openEditor(byId('assetEditor'));
    byId('assetName').focus();
  }

  function selectedObservation() {
    const client = getClients().find(item => item.computerName === byId('assetSourceComputer').value);
    const index = byId('assetSourceMonitor').value;
    return { client, index, source: client && index !== '' ? (client.monitors || [])[Number(index)] : client };
  }

  function observationPreview() {
    const { client, index, source } = selectedObservation();
    const existing = client && data ? data.assets.filter(asset => asset.observedComputerName === client.computerName && asset.observationSeed && asset.observationSeed.monitorIndex === (index === '' ? -1 : Number(index))).length : 0;
    byId('assetObservationPreview').textContent = source
      ? `${source.manufacturer || source.manufacturerCode || 'Unknown manufacturer'} · ${source.model || 'Unknown model'}${source.diagonalInches ? ` · Approx. ${source.diagonalInches} in` : ''}. Report: ${client.collectedAt || 'unknown'}.${client.monitorDataStale && index !== '' ? ' Last-known monitor observation.' : ''}${existing ? ` Already linked to ${existing} card${existing === 1 ? '' : 's'}; check before creating another.` : ''}`
      : 'No observation selected. You can enter monitor and peripheral details manually.';
  }

  function updateMonitorOptions() {
    const { client } = selectedObservation();
    byId('assetSourceMonitor').innerHTML = '<option value="">System unit</option>' + (client && Array.isArray(client.monitors) ? client.monitors : []).map((monitor, index) => `<option value="${index}">Monitor ${index + 1}: ${escape(monitor.manufacturer || monitor.manufacturerCode || 'Unknown')} ${escape(monitor.model || '')}</option>`).join('');
    observationPreview();
  }

  function updateNumberRequired() { byId('assetInventoryNumber').required = byId('assetState').value !== 'draft'; }

  function openWorkplace(id = '') {
    if (!data) return;
    editingId = id; editorRevision = data.revision; byId('workplaceCardForm').reset();
    const card = workplaces.get(id) || {};
    setFields('workplace', card, ['name', 'site', 'building', 'room', 'responsible', 'notes']);
    byId('workplaceArchived').checked = !!card.archived;
    byId('workplaceEditorTitle').textContent = id ? 'Edit workplace' : 'New workplace';
    openEditor(byId('workplaceEditor')); byId('workplaceName').focus();
  }

  function openTransfer(id) {
    transferAssetId = id; transferRevision = data.revision;
    const asset = data.assets.find(item => item.id === id), current = activeAssignments.get(id);
    byId('assetTransferForm').reset();
    byId('assetTransferTitle').textContent = `Assignment: ${asset.inventoryNumber || asset.name}`;
    byId('transferWorkplace').innerHTML = '<option value="">No workplace</option>' + data.workplaces.filter(workplace => !workplace.archived).map(workplace => `<option value="${escape(workplace.id)}">${escape(workplace.name)}${workplace.room ? ` · Room ${escape(workplace.room)}` : ''}</option>`).join('');
    byId('transferWorkplace').value = current ? current.workplaceId : '';
    byId('transferResponsible').value = current ? current.responsible : '';
    openEditor(byId('assetTransferEditor'));
  }

  function date(value) { if (!value) return 'Current'; const parsed = new Date(value); return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString(); }

  function openHistory(id) {
    historyAssetId = id;
    const card = data.assets.find(asset => asset.id === id), seed = card.observationSeed;
    byId('assetHistoryTitle').textContent = `History: ${card.inventoryNumber || card.name}`;
    byId('assetObservationDetails').innerHTML = `<h4>Reported starting values (read-only)</h4><p>${seed ? escape([seed.computerName, seed.manufacturer, seed.model, seed.serialNumber, seed.observedAtUtc || seed.collectedAt, seed.lastKnown ? 'Last-known observation' : ''].filter(Boolean).join(' · ')) : 'Manual card; no linked observation.'}</p><p>Card fields are maintained manually. Renaming a computer does not relink this card automatically.</p>`;
    const history = data.assignments.filter(assignment => assignment.assetId === id).slice().reverse();
    const audit = data.audit.filter(event => event.recordId === id).slice().reverse();
    byId('assetHistoryContent').innerHTML = `<h4>Assignments and returns</h4>${history.map(assignment => `<article><strong>${escape(assignment.workplaceName || 'No workplace')}${assignment.room ? ` · Room ${escape(assignment.room)}` : ''}</strong><p>${escape(assignment.responsible || 'No named person')} · ${escape(date(assignment.startedAtUtc))} → ${escape(date(assignment.endedAtUtc))}</p><p>${escape(assignment.reason)} · ${escape(assignment.actor)}</p>${assignment.endedAtUtc ? `<p>End: ${escape(assignment.endReason)} · ${escape(assignment.endedBy)}</p>` : ''}</article>`).join('') || '<p>No assignments recorded.</p>'}<h4>Recent register actions</h4>${audit.map(event => `<p>${escape(date(event.timestampUtc))} · ${escape(event.action)} · ${escape(event.actor)}</p>`).join('')}`;
    openEditor(byId('assetHistoryPanel'));
  }

  function csvCell(value) {
    let text = String(value == null ? '' : value);
    if (/^[\s\uFEFF]*[=+\-@]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  }

  function downloadCsv(name, rows) {
    const blob = new Blob(['\uFEFF' + rows.map(row => row.map(csvCell).join(',')).join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob), link = document.createElement('a');
    link.href = url; link.download = name; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportRegister() {
    const records = filteredRecords();
    const rows = mode === 'equipment' ? [['Asset ID', 'Inventory number', 'Name', 'Type', 'State', 'Manufacturer', 'Model', 'Serial number', 'Workplace', 'Site', 'Building', 'Room', 'Responsible', 'Observed computer', 'Notes'], ...records.map(asset => {
      const { workplace, room, responsible } = currentLocation(asset);
      return [asset.id, asset.inventoryNumber, asset.name, asset.type, asset.state, asset.manufacturer, asset.model, asset.serialNumber, workplace && workplace.name, workplace && workplace.site, workplace && workplace.building, room, responsible, asset.observedComputerName, asset.notes];
    })] : [['Workplace ID', 'Name', 'Site', 'Building', 'Room', 'Responsible', 'Archived', 'Notes'], ...records.map(workplace => [workplace.id, workplace.name, workplace.site, workplace.building, workplace.room, workplace.responsible, workplace.archived, workplace.notes])];
    downloadCsv(mode + '-register.csv', rows);
  }

  function switchMode(value, scope = '') { mode = value; workplaceFilter = scope; page = 1; sort = { key: value === 'equipment' ? 'inventoryNumber' : 'name', dir: 1 }; closeEditors(); message(''); render(); }
  byId('registerEquipmentTab').addEventListener('click', () => switchMode('equipment'));
  byId('registerWorkplacesTab').addEventListener('click', () => switchMode('workplaces'));
  byId('registerReload').addEventListener('click', load);
  byId('registerAdd').addEventListener('click', () => mode === 'equipment' ? openAsset() : openWorkplace());
  byId('registerExport').addEventListener('click', exportRegister);
  byId('registerClearWorkplaceScope').addEventListener('click', () => { workplaceFilter = ''; page = 1; render(); });
  for (const id of ['registerSearch', 'registerTypeFilter', 'registerStateFilter']) byId(id).addEventListener(id === 'registerSearch' ? 'input' : 'change', () => { page = 1; render(); });
  byId('registerPrevious').addEventListener('click', () => { page--; render(); });
  byId('registerNext').addEventListener('click', () => { page++; render(); });
  byId('assetsView').addEventListener('click', event => {
    const button = event.target.closest('button');
    if (button && button.hasAttribute('data-register-cancel')) { closeEditors(); message(''); }
    if (button && button.dataset.registerEdit) (mode === 'equipment' ? openAsset : openWorkplace)(button.dataset.registerEdit);
    if (button && button.dataset.registerTransfer) openTransfer(button.dataset.registerTransfer);
    if (button && button.dataset.registerHistory) openHistory(button.dataset.registerHistory);
    if (button && button.dataset.registerWorkplace) {
      byId('registerSearch').value = ''; byId('registerTypeFilter').value = ''; byId('registerStateFilter').value = '';
      switchMode('equipment', button.dataset.registerWorkplace);
    }
    const heading = event.target.closest('[data-register-sort]');
    if (heading) { sort = { key: heading.dataset.registerSort, dir: sort.key === heading.dataset.registerSort ? -sort.dir : 1 }; page = 1; render(); }
  });
  byId('registerTableHead').addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); event.target.click(); } });
  byId('assetState').addEventListener('change', updateNumberRequired);
  byId('assetSourceComputer').addEventListener('change', updateMonitorOptions);
  byId('assetSourceMonitor').addEventListener('change', () => {
    if (byId('assetSourceMonitor').value !== '') byId('assetType').value = 'monitor';
    else if (byId('assetType').value === 'monitor') byId('assetType').value = 'desktop';
    observationPreview();
  });
  byId('assetUseObservation').addEventListener('click', () => {
    const { source, index } = selectedObservation();
    if (!source) return;
    for (const field of ['manufacturer', 'model', 'serialNumber']) byId('asset' + field[0].toUpperCase() + field.slice(1)).value = String(source[field] || '').slice(0, 160);
    if (!byId('assetName').value) byId('assetName').value = [source.manufacturer, source.model].filter(Boolean).join(' ').slice(0, 160) || 'Equipment';
    if (index !== '') byId('assetType').value = 'monitor';
  });
  byId('transferWorkplace').addEventListener('change', () => { const workplace = workplaces.get(byId('transferWorkplace').value); byId('transferResponsible').value = workplace ? workplace.responsible || '' : ''; });
  byId('assetCardForm').addEventListener('submit', event => {
    event.preventDefault();
    const payload = { revision: editorRevision, ...fields('asset', ['name', 'inventoryNumber', 'type', 'state', 'manufacturer', 'model', 'serialNumber', 'notes']) };
    if (!editingId && byId('assetSourceComputer').value) {
      const { client, index } = selectedObservation(); payload.observedComputerName = client.computerName;
      payload.sourceReceiptAtUtc = client.lastInventoryReceivedAtUtc || '';
      if (index !== '') { payload.sourceMonitorIndex = Number(index); payload.sourceCollectedAt = client.collectedAt; }
    }
    save('/api/v1/assets' + (editingId ? '/' + editingId : ''), editingId ? 'PUT' : 'POST', payload);
  });
  byId('workplaceCardForm').addEventListener('submit', event => {
    event.preventDefault();
    save('/api/v1/workplaces' + (editingId ? '/' + editingId : ''), editingId ? 'PUT' : 'POST', { revision: editorRevision, ...fields('workplace', ['name', 'site', 'building', 'room', 'responsible', 'notes']), archived: byId('workplaceArchived').checked });
  });
  byId('assetTransferForm').addEventListener('submit', event => {
    event.preventDefault();
    save('/api/v1/asset-transfers', 'POST', { revision: transferRevision, assetId: transferAssetId, workplaceId: byId('transferWorkplace').value, responsible: byId('transferResponsible').value, reason: byId('transferReason').value });
  });
  byId('assetHistoryExport').addEventListener('click', () => downloadCsv('equipment-assignment-history.csv', [
    ['Assignment ID', 'Asset ID', 'Workplace', 'Room', 'Responsible', 'Started UTC', 'Ended UTC', 'Reason', 'End reason', 'Actor', 'Ended by'],
    ...data.assignments.filter(assignment => assignment.assetId === historyAssetId).map(assignment => [assignment.id, assignment.assetId, assignment.workplaceName, assignment.room, assignment.responsible, assignment.startedAtUtc, assignment.endedAtUtc, assignment.reason, assignment.endReason, assignment.actor, assignment.endedBy])
  ]));
  window.WilAssets = {
    init(dependencies) { getClients = dependencies.getClients; },
    show(isVisible) { if (isVisible && !visible && !data) load(); visible = isVisible; },
    csvCell
  };
  render();
}());
