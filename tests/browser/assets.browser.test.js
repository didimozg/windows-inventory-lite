'use strict';
const assert = require('node:assert/strict');
const { test, before, after } = require('node:test');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');
let root, server, serverExit, browser, origin, seededReport;

async function postInventory() {
  const response = await fetch(origin + '/api/v1/inventory', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json', 'X-Inventory-Token': 'fixture-token' }, body: JSON.stringify(seededReport) });
  assert.equal(response.status, 200, await response.text());
}

before(async () => {
  root = await fs.mkdtemp(path.join(os.tmpdir(), 'wil-asset-browser-'));
  await fs.mkdir(path.join(root, 'data'));
  await fs.writeFile(path.join(root, 'config.json'), JSON.stringify({ AdSyncEnabled: 'false', AdDescriptionSyncEnabled: 'false', Token: 'fixture-token', RequireIngestionToken: 'true' }));
  const monitor = { manufacturer: 'Fixture Maker', model: 'Identical Panel', diagonalInches: 23.4 };
  seededReport = { computerName: 'ASSET-PC', manufacturer: 'Fixture Maker', model: 'Desktop Model', serialNumber: 'SYS-SERIAL', clientVersion: '2.4.0', collectedAt: new Date().toISOString(), monitors: [monitor, monitor], monitorCollectionStatus: 'ok', software: [], licenses: [], disks: [], ramModules: [] };
  const reservation = net.createServer();
  await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve));
  const port = reservation.address().port;
  await new Promise(resolve => reservation.close(resolve));
  origin = `http://127.0.0.1:${port}`;
  server = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'Start-AssetTestServer.ps1'), '-FixtureRoot', root, '-Port', String(port)], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let diagnostics = '';
  for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => { diagnostics = (diagnostics + chunk.toString()).slice(-8192); });
  serverExit = new Promise(resolve => server.once('exit', resolve));
  for (let attempt = 0; attempt < 150; attempt++) {
    try { await fs.access(path.join(root, 'ready')); break; } catch { }
    if (server.exitCode !== null || attempt === 149) throw new Error('Asset test server did not start: ' + diagnostics);
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  browser = await chromium.launch({ headless: true });
  await postInventory();
});

after(async () => {
  if (browser) await browser.close();
  if (root) await fs.writeFile(path.join(root, 'stop'), 'stop');
  if (serverExit) {
    let timeout;
    const result = await Promise.race([serverExit.then(() => true), new Promise(resolve => { timeout = setTimeout(() => resolve(false), 15000); })]);
    clearTimeout(timeout);
    assert.ok(result, 'The test server did not stop through its normal Stop method. It has a three-minute lifetime bound.');
  }
});

async function api(url, method = 'GET', payload, expected = 200) {
  const response = await fetch(origin + url, { method, headers: { Origin: origin, ...(payload ? { 'Content-Type': 'application/json' } : {}) }, ...(payload ? { body: JSON.stringify(payload) } : {}) });
  const result = await response.json();
  assert.equal(response.status, expected, JSON.stringify(result));
  return result;
}
async function waitRevision(page, revision) { await page.locator('#registerRevision').filter({ hasText: `Revision ${revision} ·` }).waitFor(); }

test('Actual server: equipment, workplaces, transfers, CSV, stale edits and report deletion', { timeout: 90000 }, async () => {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  try {
    await page.goto(origin + '/#assets'); await waitRevision(page, 0);
    await page.locator('#registerWorkplacesTab').click(); await page.locator('#registerAdd').click();
    await page.locator('#workplaceName').fill('Workplace A'); await page.locator('#workplaceRoom').fill('205');
    await page.locator('#workplaceResponsible').fill('Person A'); await page.locator('#workplaceSave').click(); await waitRevision(page, 1);
    let register = await api('/api/v1/assets'); const workplaceId = register.workplaces[0].id;
    await page.locator('#registerEquipmentTab').click(); await page.locator('#registerAdd').click();
    await page.locator('#assetSave').click();
    assert.equal(await page.locator('#assetName').evaluate(element => element.validity.valueMissing), true);
    assert.equal((await api('/api/v1/assets')).revision, 1);
    await page.locator('#assetName').fill('Desktop <b>Fixture</b>'); await page.locator('#assetInventoryNumber').fill('SYS-001');
    await page.locator('#assetNotes').fill('=1+1');
    await page.locator('#assetSourceComputer').selectOption('ASSET-PC'); await page.locator('#assetUseObservation').click();
    await page.locator('#assetSave').click(); await waitRevision(page, 2);
    register = await api('/api/v1/assets'); const desktopId = register.assets[0].id;
    assert.equal(register.assets[0].serialNumber, 'SYS-SERIAL');
    assert.equal(await page.locator('#registerTableBody b').count(), 0);
    const desktopRow = () => page.locator('#registerTableBody tr').filter({ hasText: 'SYS-001' });
    await desktopRow().getByRole('button', { name: 'Assign / transfer' }).click();
    await page.locator('#transferWorkplace').selectOption(workplaceId);
    assert.equal(await page.locator('#transferResponsible').inputValue(), 'Person A');
    await page.locator('#transferReason').fill('Initial assignment'); await page.locator('#assetTransferSave').click(); await waitRevision(page, 3);
    await page.locator('#registerWorkplacesTab').click();
    await page.getByRole('button', { name: '1 asset', exact: true }).click();
    assert.match(await page.locator('#registerWorkplaceScopeText').textContent(), /Workplace A/);
    assert.equal(await page.locator('#registerTableBody tr').count(), 1);
    await page.locator('#registerClearWorkplaceScope').click();
    await page.locator('#registerSearch').fill('205'); assert.equal(await page.locator('#registerTableBody tr').count(), 1); await page.locator('#registerSearch').fill('');
    await desktopRow().getByRole('button', { name: 'Edit', exact: true }).click();
    await page.locator('#assetModel').fill('Manual override'); await page.locator('#assetSave').click(); await waitRevision(page, 4);
    await page.locator('#registerAdd').click(); await page.locator('#assetSourceComputer').selectOption('ASSET-PC');
    await page.locator('#assetSourceMonitor').selectOption('0'); await page.locator('#assetUseObservation').click();
    await page.locator('#assetInventoryNumber').fill('MON-STALE');
    seededReport.model = 'New reported model'; await postInventory();
    await page.locator('#assetSave').click();
    await page.locator('#assetRegisterMessage[data-error="true"]').filter({ hasText: 'computer report changed' }).waitFor();
    assert.equal((await api('/api/v1/assets')).assets.length, 1);
    assert.equal((await api('/api/v1/assets')).assets[0].model, 'Manual override');
    await page.reload(); await waitRevision(page, 4);
    for (let index = 0; index < 2; index++) {
      await page.locator('#registerAdd').click(); await page.locator('#assetSourceComputer').selectOption('ASSET-PC');
      await page.locator('#assetSourceMonitor').selectOption(String(index)); await page.locator('#assetUseObservation').click();
      await page.locator('#assetInventoryNumber').fill(`MON-00${index + 1}`); await page.locator('#assetSave').click(); await waitRevision(page, 5 + index);
    }
    register = await api('/api/v1/assets');
    assert.equal(register.assets.filter(asset => asset.type === 'monitor').length, 2);
    assert.equal(new Set(register.assets.map(asset => asset.id)).size, 3);
    await page.locator('#registerTypeFilter').selectOption('monitor'); assert.equal(await page.locator('#registerTableBody tr').count(), 2);
    await page.locator('#registerTypeFilter').selectOption('');
    await page.locator('[data-register-sort="inventoryNumber"]').click();
    assert.match(await page.locator('#registerTableBody tr').first().textContent(), /SYS-001/);
    await page.locator('[data-register-sort="inventoryNumber"]').click();
    await desktopRow().getByRole('button', { name: 'Assign / transfer' }).click();
    await page.locator('#transferWorkplace').selectOption(''); await page.locator('#transferResponsible').fill('Person B');
    await page.locator('#transferReason').fill('Transfer to person'); await page.locator('#assetTransferSave').click(); await waitRevision(page, 7);
    await desktopRow().getByRole('button', { name: 'Assign / transfer' }).click();
    await page.locator('#transferResponsible').fill(''); await page.locator('#transferReason').fill('Return to storage');
    await page.locator('#assetTransferSave').click(); await waitRevision(page, 8);
    await desktopRow().getByRole('button', { name: 'History', exact: true }).click();
    assert.match(await page.locator('#assetHistoryContent').textContent(), /Person A/);
    assert.match(await page.locator('#assetHistoryContent').textContent(), /Person B/);
    assert.match(await page.locator('#assetHistoryContent').textContent(), /Return to storage/);
    await page.locator('#assetHistoryPanel [data-register-cancel]').click();
    const downloadEvent = page.waitForEvent('download'); await page.locator('#registerExport').click();
    const download = await downloadEvent; const csvPath = path.join(root, 'register.csv'); await download.saveAs(csvPath);
    assert.match(await fs.readFile(csvPath, 'utf8'), /"'=1\+1"/);
    await desktopRow().getByRole('button', { name: 'Edit', exact: true }).click();
    await page.locator('#assetModel').fill('Stale edit must not save');
    register = await api('/api/v1/assets');
    await api('/api/v1/workplaces', 'POST', { revision: register.revision, name: 'Concurrent workplace' });
    await page.locator('#assetSave').click();
    await page.locator('#assetRegisterMessage[data-error="true"]').filter({ hasText: 'another session' }).waitFor();
    assert.equal((await api('/api/v1/assets')).assets.find(asset => asset.id === desktopId).model, 'Manual override');
    assert.equal(await page.locator('#assetModel').inputValue(), 'Stale edit must not save');
    await api('/api/v1/clients/ASSET-PC', 'DELETE');
    await page.reload(); await waitRevision(page, 9);
    assert.equal((await api('/api/v1/assets')).assets.length, 3);
    await page.getByText('Linked report unavailable; card retained', { exact: true }).first().waitFor();
    await desktopRow().getByRole('button', { name: 'Edit', exact: true }).click();
    await page.locator('#assetState').selectOption('retired'); await page.locator('#assetSave').click(); await waitRevision(page, 10);
    assert.equal(await desktopRow().getByRole('button', { name: 'Assign / transfer' }).isDisabled(), true);
    await page.screenshot({ path: path.resolve(__dirname, '../../build/assets-register-desktop.png'), fullPage: true });
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('Actual server: equipment pagination, filtering and sorting remain consistent across pages', { timeout: 30000 }, async () => {
  let register = await api('/api/v1/assets');
  for (let index = 0; index < 21; index++) register = await api('/api/v1/assets', 'POST', {
    revision: register.revision, name: `Pagination fixture ${index}`, inventoryNumber: `PAG-${String(index).padStart(3, '0')}`, type: 'peripheral', state: 'spare'
  });
  const page = await browser.newPage();
  try {
    await page.goto(origin + '/#assets'); await waitRevision(page, register.revision);
    assert.equal(await page.locator('#registerTableBody tr').count(), 20);
    await page.locator('#registerNext').click(); assert.equal(await page.locator('#registerTableBody tr').count(), 4);
    await page.locator('#registerSearch').fill('PAG-020'); assert.equal(await page.locator('#registerTableBody tr').count(), 1);
    await page.locator('#registerSearch').fill('');
    await page.locator('#registerTypeFilter').selectOption('peripheral');
    assert.match(await page.locator('#registerPageLabel').textContent(), /21 matching/);
    await page.locator('[data-register-sort="inventoryNumber"]').press('Enter');
    assert.match(await page.locator('#registerTableBody tr').first().textContent(), /PAG-020/);
    await page.locator('#registerTypeFilter').selectOption(''); await page.locator('#registerStateFilter').selectOption('retired');
    assert.equal(await page.locator('#registerTableBody tr').count(), 1);
    assert.match(await page.locator('#registerTableBody tr').first().textContent(), /SYS-001/);
  } finally { await page.close(); }
});

test('Actual server: register forms have explicit spacing at narrow/wide widths in both themes', { timeout: 30000 }, async () => {
  for (const width of [390, 1440]) for (const theme of ['light', 'dark']) {
    const page = await browser.newPage({ viewport: { width, height: 1000 } });
    try {
      await page.goto(origin + '/#assets'); await page.locator('#registerRevision').filter({ hasText: 'Revision' }).waitFor();
      await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
      for (const subview of ['equipment', 'workplaces']) {
        await page.locator(subview === 'equipment' ? '#registerEquipmentTab' : '#registerWorkplacesTab').click();
        await page.locator('#registerAdd').click();
        const measurement = await page.evaluate(() => {
          const editor = document.querySelector('#assetsView .register-editor:not(.hidden)');
          const table = document.querySelector('.register-table-wrap');
          return { width: document.documentElement.clientWidth, content: document.documentElement.scrollWidth,
            margin: Number.parseFloat(getComputedStyle(editor).marginBottom), gap: table.getBoundingClientRect().top - editor.getBoundingClientRect().bottom,
            formGap: Number.parseFloat(getComputedStyle(editor.querySelector('form')).rowGap),
            controlsFit: Array.from(document.querySelectorAll('.register-toolbar label:not(.hidden)')).every(label => {
              const control = label.querySelector('input,select');
              return control.getBoundingClientRect().right <= label.getBoundingClientRect().right + 1;
            }),
            introductionGap: document.querySelector('#assetsView > p').nextElementSibling.getBoundingClientRect().top - document.querySelector('#assetsView > p').getBoundingClientRect().bottom };
        });
        assert.ok(measurement.content <= measurement.width + 1, JSON.stringify(measurement));
        assert.ok(measurement.margin >= 16 && measurement.gap >= 16 && measurement.formGap >= 16, JSON.stringify(measurement));
        assert.ok(measurement.controlsFit && measurement.introductionGap >= 16, JSON.stringify(measurement));
        await page.locator('.register-editor:not(.hidden) [data-register-cancel]').click();
      }
      if (width === 390) await page.screenshot({ path: path.resolve(__dirname, `../../build/assets-register-${theme}-mobile.png`), fullPage: true });
    } finally { await page.close(); }
  }
});

test('Register mutation routes retain existing cross-site protection and strict validation', async () => {
  const register = await api('/api/v1/assets');
  await api('/api/v1/assets', 'POST', { revision: register.revision, name: 'Invalid', type: 'desktop', state: 'active', inventoryNumber: '' }, 400);
  const response = await fetch(origin + '/api/v1/assets', { method: 'POST', headers: { Origin: 'https://other.example.test', 'Content-Type': 'application/json' }, body: JSON.stringify({ revision: register.revision }) });
  assert.equal(response.status, 400);
  assert.match((await response.json()).error, /Cross-site request rejected/);
  assert.equal((await api('/api/v1/assets')).revision, register.revision);
});
