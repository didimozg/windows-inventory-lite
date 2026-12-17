'use strict';

const assert = require('node:assert/strict');
const { test, before, after } = require('node:test');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const dashboardRoot = path.resolve(__dirname, '../../server/dashboard');
const monitor = { manufacturer: 'Fixture Brand', manufacturerCode: 'XYZ', model: 'Panel', diagonalInches: 23.4 };
const clients = ['PC-B', 'PC-A'].map((computerName, index) => ({
  computerName, clientVersion: '0.22.0', domain: 'example.test',
  collectedAt: new Date().toISOString(), lastInventoryReceivedAtUtc: new Date().toISOString(),
  os: { caption: 'Windows 11 Pro', version: '10.0', build: 'fixture' },
  cpu: { name: 'Fixture CPU' }, ramModules: [], disks: [], software: [], licenses: [], activation: {}, office: {},
  monitors: index === 0 ? [monitor, { ...monitor }] : [], monitorCollectionStatus: 'ok',
  ...(index === 0 ? { lastInstalledAtUtc: new Date().toISOString(), expectedClientVersion: '2.4.0', deploymentState: 'awaiting-report' } : {})
}));
let server, browser, origin;
let hardwareAuditClients = null;
let panelAuditData = null;
let settings = { staleHours: 48, showUsbStorageIndicator: true };

before(async () => {
  server = http.createServer(async (request, response) => {
    const pathname = new URL(request.url, 'http://localhost').pathname;
    if (pathname.startsWith('/api/')) {
      let data = {};
      if (pathname === '/api/v1/clients') data = { clients: hardwareAuditClients || clients, staleHours: 48, serverVersion: '2.4.0' };
      else if (pathname === '/api/v1/assets') data = { schemaVersion: 1, revision: 0, assets: [], workplaces: [], assignments: [], audit: [] };
      else if (pathname === '/api/v1/client-updates') data = {
        packageAvailable: true, net35Version: '2.4.0', net40Version: '2.4.0', outdatedCount: 25,
        updates: Array.from({ length: 25 }, (_, index) => ({ computerName: `UPDATE-${index}`, clientVersion: '0.22.0', domain: 'example.test', collectedAt: new Date().toISOString() }))
      };
      else if (pathname === '/api/v1/server/settings') {
        if (request.method === 'POST') {
          let body = '';
          for await (const chunk of request) body += chunk;
          settings = { ...settings, ...JSON.parse(body) };
        }
        data = settings;
      } else if (pathname === '/api/v1/licenses') data = { licenses: [] };
      else if (pathname === '/api/v1/license-key-sources') data = { sources: [] };
      else if (pathname === '/api/v1/client-install') data = { jobs: [] };
      if (panelAuditData && Object.hasOwn(panelAuditData, pathname)) data = panelAuditData[pathname];
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(data));
      return;
    }
    const file = path.resolve(dashboardRoot, '.' + (pathname === '/' ? '/index.html' : pathname));
    if (!file.startsWith(dashboardRoot + path.sep) || !fs.existsSync(file)) {
      response.writeHead(404); response.end(); return;
    }
    const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'application/javascript', '.svg': 'image/svg+xml' };
    response.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
    fs.createReadStream(file).pipe(response);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true });
});

after(async () => {
  if (browser) await browser.close();
  if (server) await new Promise(resolve => server.close(resolve));
});

async function openPage(hash, options = {}) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, ...options });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  await page.goto(`${origin}/#${hash}`);
  await page.locator('#serverVersionBadge').filter({ hasText: '2.4.0' }).waitFor();
  return { context, page, errors };
}

test('Clients sorting, column alignment and expected-version badge use a real DOM', async () => {
  const { context, page, errors } = await openPage('clients');
  try {
    const header = page.locator('th[data-sort-table="clients"][data-sort-key="name"]');
    const names = () => page.locator('#inventoryBody > tr:not(.details-row) td:first-child').allTextContents();
    const initial = await names();
    await header.click();
    const reversed = await names();
    assert.equal(initial.length, 2);
    assert.deepEqual(reversed, [...initial].reverse());
    await header.click();
    assert.deepEqual(await names(), initial);
    const counts = await page.locator('#inventoryBody > tr:not(.details-row)').first().evaluate(row => ({
      cells: row.children.length, headings: row.closest('table').tHead.rows[0].cells.length
    }));
    assert.equal(counts.cells, counts.headings);
    await page.getByText('AWAITING REPORT', { exact: true }).waitFor();
    assert.match(await page.getByText('AWAITING REPORT', { exact: true }).getAttribute('title'), /2\.4\.0/);
    assert.ok((await page.locator('#inventoryBody').textContent()).includes('0.22.0'));
    const expected = page.getByText('Expected 2.4.0', { exact: true });
    await expected.waitFor();
    assert.ok(await expected.evaluate(element => Number.parseFloat(getComputedStyle(element).marginTop) >= 4));
    assert.deepEqual(errors, []);
  } finally { await context.close(); }
});

test('Hardware monitors count identical devices separately and expand computer quantities', async () => {
  const { context, page, errors } = await openPage('hardware');
  try {
    const row = page.locator('#hwMonitorBody > tr:not(.details-row)').first();
    assert.equal(await page.locator('[data-sort-table="hwMonitor"][data-sort-key="computers"]').textContent(), 'Machines');
    assert.equal(await row.locator('td').nth(3).textContent(), '2');
    assert.equal(await row.locator('td').nth(4).textContent(), '1');
    assert.equal(await row.locator('td').nth(4).locator('button').count(), 0);
    const model = row.locator('td').nth(1).getByRole('button', { name: 'Panel', exact: true });
    await model.click();
    const details = page.locator('#hwMonitorBody .details-row:not(.hidden)');
    assert.match(await details.textContent(), /PC-B/);
    assert.match(await details.textContent(), /2 monitors/);
    await model.click();
    assert.equal(await page.locator('#hwMonitorBody .details-row:not(.hidden)').count(), 0);
    assert.deepEqual(errors, []);
  } finally { await context.close(); }
});

function hardwareAuditFixture() {
  const reports = [], records = { hwCpu: [], hwDisk: [], hwRam: [], hwMonitor: [] };
  for (let group = 0; group < 25; group++) {
    const label = String(group).padStart(2, '0'), missing = group === 24;
    const count = [1, 2, 3, 11][group % 4], monitorsPerMachine = 1 + group % 3;
    const size = missing ? 0 : [2, 128, 1024, 64][group % 4], mb = missing ? 0 : (group + 1) * 1024;
    const diagonal = missing ? null : [19, 23.4, 27.1, 32][group % 4];
    const manufacturer = missing ? '' : `Brand ${String(25 - group).padStart(2, '0')}`;
    records.hwCpu.push({ id: `CPU ${label}`, values: { name: `CPU ${label}`, count } });
    records.hwDisk.push({ id: `Disk ${label}`, values: { model: `Disk ${label}`, type: group % 2 ? 'SSD' : 'HDD', sizeGb: size || null, count } });
    records.hwRam.push({ id: missing ? 'Unknown' : `${group + 1} GB`, values: { totalMb: mb || null, count } });
    records.hwMonitor.push({ id: missing ? 'Unknown' : `Panel ${label}`, values: { manufacturer: manufacturer || null, model: missing ? null : `Panel ${label}`, diagonalInches: diagonal, count: count * monitorsPerMachine, computers: count } });
    for (let machine = 0; machine < count; machine++) reports.push({
      computerName: `HW-${label}-${machine}`, domain: 'example.test', clientVersion: '2.4.0', collectedAt: new Date().toISOString(),
      os: { caption: 'Windows 11' }, cpu: { name: `CPU ${label}`, cores: 4, clockMhz: 2400 },
      ramTotalMb: machine % 2 ? mb : String(mb), ramModules: [{ capacityMb: mb }],
      disks: [{ model: `Disk ${label}`, type: group % 2 ? 'SSD' : 'HDD', sizeGb: size, usb: group % 5 === 0 },
        { model: `Disk ${label}`, type: group % 2 ? 'SSD' : 'HDD', sizeGb: size.toFixed(1), usb: group % 5 === 0 }],
      monitors: Array.from({ length: monitorsPerMachine }, () => ({ manufacturer, model: missing ? '' : `Panel ${label}`, diagonalInches: diagonal })),
      monitorCollectionStatus: 'ok', monitorDataStale: group % 7 === 0, software: [], licenses: [], activation: {}, office: {}
    });
  }
  return { reports, records };
}

const hardwareTables = [
  { key: 'hwCpu', body: 'hwCpuBody', pager: 'hwCpuPager', primary: 0, numeric: ['count'] },
  { key: 'hwDisk', body: 'hwDiskBody', pager: 'hwDiskPager', primary: 0, numeric: ['sizeGb', 'count'] },
  { key: 'hwRam', body: 'hwRamBody', pager: 'hwRamPager', primary: 0, numeric: ['totalMb', 'count'] },
  { key: 'hwMonitor', body: 'hwMonitorBody', pager: 'hwMonitorPager', primary: 1, numeric: ['diagonalInches', 'count', 'computers'] }
];

async function hardwarePageRows(page, table) {
  return page.locator(`#${table.body} > tr:not(.details-row)`).evaluateAll((rows, primary) => rows.map(row => ({
    id: row.cells[primary].querySelector('button').textContent.trim(),
    values: Array.from(row.cells, cell => (cell.firstChild ? cell.firstChild.textContent : '').trim()),
    count: row.cells[row.cells.length - 1].textContent.trim(),
    countElements: row.cells[row.cells.length - 1].childElementCount,
    numericCount: row.cells[row.cells.length - 1].classList.contains('hw-num')
  })), table.primary);
}

async function allHardwareRows(page, table) {
  const rows = await hardwarePageRows(page, table);
  const next = page.locator(`#${table.pager} [data-pager-next]`);
  assert.equal(await next.count(), 1, `${table.key} should paginate 25 groups`);
  if (await next.isEnabled()) { await next.click(); rows.push(...await hardwarePageRows(page, table)); }
  return rows;
}

for (const width of [390, 1440]) for (const theme of ['light', 'dark']) {
  test(`Hardware consistency: every column sorts and models expand at ${width}px in ${theme}`, { timeout: 90000 }, async () => {
    const fixture = hardwareAuditFixture(); hardwareAuditClients = fixture.reports;
    const { context, page, errors } = await openPage('hardware', { viewport: { width, height: 1000 } });
    try {
      await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
      let machineFont;
      for (const table of hardwareTables) {
        const headings = page.locator(`th[data-sort-table="${table.key}"]`);
        const keys = await headings.evaluateAll(headers => headers.map(header => header.dataset.sortKey));
        assert.equal((await headings.last().textContent()).trim(), 'Machines');
        const lookup = new Map(fixture.records[table.key].map(record => [record.id, record]));
        for (const [column, key] of keys.entries()) for (let direction = 0; direction < 2; direction++) {
          const header = headings.nth(column); await header.click();
          const order = await header.getAttribute('aria-sort');
          assert.ok(['ascending', 'descending'].includes(order), `${table.key}/${key}: missing sort state`);
          assert.equal(await header.evaluate(element => element.classList.contains('sort-' + (element.getAttribute('aria-sort') === 'ascending' ? 'asc' : 'desc'))), true);
          assert.equal(await page.locator(`#${table.pager} [data-pager-prev]`).isDisabled(), true, 'Sorting must reset the active table to page one');
          const rows = await allHardwareRows(page, table);
          assert.equal(rows.length, 25, `${table.key}/${key}: grouping or pagination changed`);
          assert.equal(new Set(rows.map(row => row.id)).size, 25);
          for (const row of rows) {
            const record = lookup.get(row.id); assert.ok(record, `Unexpected ${table.key} group ${row.id}`);
            assert.match(row.count, /^\d+$/); assert.equal(row.countElements, 0); assert.equal(row.numericCount, true);
            assert.equal(Number(row.count), record.values[table.key === 'hwMonitor' ? 'computers' : 'count']);
          }
          const numeric = table.numeric.includes(key);
          const actual = rows.map(row => row.values[column] === 'Unknown' ? null : numeric ? Number.parseFloat(row.values[column].replace(/^Approx\. /, '')) * (key === 'totalMb' ? 1024 : 1) : row.values[column]);
          const expected = fixture.records[table.key].map(record => record.values[key]);
          const multiplier = order === 'ascending' ? 1 : -1;
          expected.sort((a, b) => a == null ? b == null ? 0 : 1 : b == null ? -1 : (numeric ? a - b : a.localeCompare(b, undefined, { sensitivity: 'base' })) * multiplier);
          assert.deepEqual(actual, expected, `${table.key}/${key}/${order}`);
        }
        const activeHeader = page.locator(`th[data-sort-table="${table.key}"][aria-sort="ascending"],th[data-sort-table="${table.key}"][aria-sort="descending"]`);
        const previousOrder = await activeHeader.getAttribute('aria-sort'); await activeHeader.press('Enter');
        assert.notEqual(await activeHeader.getAttribute('aria-sort'), previousOrder, 'Enter must sort');
        await activeHeader.press('Space'); assert.equal(await activeHeader.getAttribute('aria-sort'), previousOrder, 'Space must sort');
        const row = page.locator(`#${table.body} > tr:not(.details-row)`).first();
        const trigger = row.locator('td').nth(table.primary).locator('button[data-hw]');
        const id = await trigger.getAttribute('data-hw'), count = Number((await row.locator('td').last().textContent()).trim());
        const details = page.locator(`#${table.body} [data-hw-details="${id}"]`);
        await trigger.click(); await details.waitFor({ state: 'visible' });
        assert.equal(await details.locator('.computer-list > li').count(), count);
        assert.equal(await details.locator('.platform-tag').count(), count);
        await headings.first().click();
        if (await details.count() === 0) await page.locator(`#${table.pager} [data-pager-next]`).click();
        assert.equal(await details.isVisible(), true, `${table.key}: sorting/pagination lost the expanded group`);
        await page.locator(`#${table.body} button[data-hw="${id}"]`).click(); assert.equal(await details.isHidden(), true);
        const numericCell = page.locator(`#${table.body} > tr:not(.details-row)`).first().locator('td').last();
        const font = await numericCell.evaluate(element => getComputedStyle(element).fontFamily);
        if (machineFont) assert.equal(font, machineFont); machineFont = font;
      }
      const dimensions = await page.evaluate(() => ({ width: document.documentElement.clientWidth, content: document.documentElement.scrollWidth }));
      assert.ok(dimensions.content <= dimensions.width + 1, JSON.stringify(dimensions));
      await page.screenshot({ path: path.resolve(__dirname, `../../build/browser-hardware-${width}-${theme}.png`), fullPage: true });
      assert.deepEqual(errors, []);
    } finally { hardwareAuditClients = null; await context.close(); }
  });
}

test('Update selection can be selected and cleared after dynamic redraw', async () => {
  const { context, page, errors } = await openPage('agent-actions-push');
  try {
    await page.locator('#updatesBody .updates-row-checkbox').first().waitFor();
    assert.equal(await page.locator('#updatesPushButton').isDisabled(), true);
    await page.locator('#updatesSelectAll').check();
    assert.equal(await page.locator('#updatesPushButton').isEnabled(), true);
    await page.locator('#updatesSelectAllMatchingButton').click();
    await page.locator('#updatesClearSelectionButton').click();
    assert.equal(await page.locator('#updatesPushButton').isDisabled(), true);
    assert.deepEqual(errors, []);
  } finally { await context.close(); }
});

test('Settings save through HTTP and survive a page reload', async () => {
  const { context, page, errors } = await openPage('settings-server');
  try {
    await page.locator('#generalStaleHours').fill('72');
    await page.locator('#inventorySettingsSaveButton').click();
    await page.locator('#inventorySettingsMessage:not(.hidden)').waitFor();
    await page.reload();
    await page.waitForFunction(() => document.getElementById('generalStaleHours').value === '72');
    assert.deepEqual(errors, []);
  } finally { await context.close(); }
});

function panelFixture() {
  const versions = ['2.10.0', '2.2.0', '2.9.0'];
  const dates = ['2026-12-15T10:00:00Z', '2026-01-20T10:00:00Z', '2026-06-01T10:00:00Z'];
  const counts = [2, 11, 3];
  const reports = clients.concat(clients[0]).map((client, i) => ({ ...client,
    computerName: ['PC-C', 'PC-A', 'PC-B'][i], clientVersion: versions[i], domain: ['z.test', 'a.test', 'm.test'][i],
    collectedAt: dates[i], lastInstalledAtUtc: null, deploymentState: '',
    os: { caption: ['Windows Z', 'Windows A', 'Windows M'][i], version: versions[i] },
    office: { name: ['Office A', 'Office Z', 'Office M'][i], version: versions[2 - i] },
    activation: { windows: { activated: i !== 1 }, office: { activated: i === 1 } },
    software: Array.from({ length: counts[i] }, (_, j) => ({ name: `Application ${String(j).padStart(2, '0')}`,
      version: versions[(i + j) % 3], publisher: ['Publisher Z', 'Publisher A', 'Publisher M'][(i + j) % 3],
      installDate: ['20261215', '20260120', '20260601'][(i + j) % 3] })),
    licenses: [{ product: `Product ${['Z', 'A', 'M'][i]}`, source: `HKLM/Fixture${i}`, sharedWith: [] }]
  }));
  const licenses = reports.map((client, i) => ({ id: `catalog-${i}`, name: `Catalog ${['Z', 'A', 'M'][i]}`,
    version: versions[i], license: `Fixture license ${2 - i}`, comment: `Comment ${i}`,
    computers: Array.from({ length: counts[i] }, (_, j) => `LINK-${j}`), detectedComputers: reports.slice(i).map(c => c.computerName) }));
  const sources = reports.map((client, i) => ({ id: `source-${i}`, product: `Source ${2 - i}`,
    registryHive: ['HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER', 'HKEY_USERS'][i],
    registryPath: `Software/${i}`, valueName: `Value ${2 - i}` }));
  const entries = reports.map((client, i) => ({ timestampUtc: dates[i], sourceIp: `192.0.2.${3 - i}`,
    hostname: client.computerName, endpoint: `/fixture/${i}`, reason: ['missing', 'mismatched', 'unknown'][i], matchedClient: reports[2 - i].computerName }));
  const jobs = reports.map((client, i) => ({ id: `00000000-0000-4000-8000-00000000000${i}`, action: ['update', 'install', 'report'][i],
    status: ['completed', 'failed', 'cancelled'][i], createdAt: dates[i], completedAt: dates[2 - i],
    targetCount: counts[i], failedCount: counts[2 - i], retentionDays: [7, 30, 14][i],
    results: [{ target: client.computerName, status: 'failed', message: 'Fixture message ' + 'x'.repeat(180),
      output: 'Output\n' + 'x'.repeat(240), attempts: [{ protocol: 'WinRM', status: 'failed', message: 'First attempt', error: 'Fixture only' },
        { protocol: 'WinRM', status: 'failed', message: 'Second attempt', error: 'Fixture only' }] }] }));
  const tokens = reports.map((client, i) => ({ computerName: client.computerName, issuedAtUtc: dates[i] }));
  const certificates = reports.map((client, i) => ({ id: `cert-${i}`, uploadedAt: dates[i], subject: `CN=Fixture ${2 - i}`,
    notAfter: dates[2 - i], thumbprint: `FIXTURE${i}`, risks: [`Risk ${2 - i}`] }));
  const updates = reports.map(client => ({ ...client }));
  const workplaces = reports.map((client, i) => ({ id: `place-${i}`, name: `Place ${2 - i}`, site: i === 2 ? 'Site A' : 'Site B',
    building: `Building ${2 - i}`, room: String(counts[i]), responsible: `Person ${2 - i}` }));
  const assets = [], assignments = [];
  for (let i = 0; i < workplaces.length; i++) for (let j = 0; j < counts[i]; j++) {
    const id = `asset-${i}-${j}`;
    assets.push({ id, name: `Equipment ${i}-${j}`, inventoryNumber: `INV-${i}-${j}`, type: 'desktop',
      state: ['spare', 'active', 'repair'][i], observedComputerName: reports[i].computerName });
    assignments.push({ id: `assignment-${i}-${j}`, assetId: id, workplaceId: workplaces[i].id, responsible: `Person ${i}` });
  }
  const software = new Map();
  for (const client of reports) for (const item of client.software) {
    const id = [item.name, item.version, item.publisher].join('|');
    if (!software.has(id)) software.set(id, { ...item, id, count: 0 });
    software.get(id).count++;
  }
  const data = {
    '/api/v1/clients': { clients: reports, staleHours: 48, serverVersion: '2.4.0' },
    '/api/v1/licenses': { licenses }, '/api/v1/license-key-sources': { licenseKeySources: sources },
    '/api/v1/server/ingestion-rejections': { entries }, '/api/v1/client-install': { jobs },
    '/api/v1/client-tokens': { tokens }, '/api/v1/server/certificate/history': { history: certificates },
    '/api/v1/assets': { schemaVersion: 1, revision: 0, assets, workplaces, assignments, audit: [] },
    '/api/v1/client-updates': { packageAvailable: true, net35Version: '2.4.0', net40Version: '2.4.0', outdatedCount: 3, updates }
  };
  for (const job of jobs) data[`/api/v1/client-install/${job.id}`] = job;
  const semver = value => value.split('.').map(Number);
  // Independent numeric component comparison catches lexical 2.10 < 2.2 mistakes.
  const compare = (a, b) => Array.isArray(a) ? a.reduce((result, n, i) => result || n - b[i], 0)
    : typeof a === 'number' ? a - b : String(a).localeCompare(String(b), undefined, { sensitivity: 'base' });
  const table = (hash, body, sort, records, id, values, idColumns = [0]) => ({ hash, body, sort, records, id, values, idColumns });
  const tables = [
    table('clients', 'inventoryBody', 'clients', reports, c => c.computerName, {
      name: c => c.computerName, clientVersion: c => semver(c.clientVersion), os: c => semver(c.os.version),
      office: c => semver(c.office.version), activation: c => +c.activation.windows.activated,
      items: c => c.software.length, collectedAt: c => Date.parse(c.collectedAt) }),
    table('software', 'softwareBody', 'software', [...software.values()], c => c.id, {
      name: c => c.name, version: c => semver(c.version), publisher: c => c.publisher, count: c => c.count }, [0, 1, 2]),
    table('licenses', 'licensesBody', 'licenses', licenses, c => c.name, {
      name: c => c.name, version: c => semver(c.version), license: c => c.license, comment: c => c.comment,
      computers: c => c.computers.length, detected: c => c.detectedComputers.length }),
    table('licenses-sources', 'licenseKeySourcesBody', 'licenseKeySources', sources, c => c.product,
      Object.fromEntries(['product', 'registryHive', 'registryPath', 'valueName'].map(key => [key, c => c[key]]))),
    table('licenses-keys', 'licensesKeysBody', 'licensesKeys', reports, c => c.licenses[0].product,
      { product: c => c.licenses[0].product, computer: c => c.computerName }),
    table('agent-actions-push', 'updatesBody', 'updates', updates, c => c.computerName, {
      computerName: c => c.computerName, domain: c => c.domain, clientVersion: c => semver(c.clientVersion), collectedAt: c => Date.parse(c.collectedAt) }),
    table('system-logs', 'ingestionRejectionsBody', 'ingestionRejections', entries, c => c.hostname, {
      timestampUtc: c => Date.parse(c.timestampUtc), ...Object.fromEntries(['sourceIp', 'hostname', 'endpoint', 'reason', 'matchedClient'].map(key => [key, c => c[key]])) }, [2]),
    table('task-history', 'installHistory', 'installHistory', jobs, c => c.id, {
      ...Object.fromEntries(['id', 'action', 'status', 'targetCount', 'failedCount', 'retentionDays'].map(key => [key, c => c[key]])),
      createdAt: c => Date.parse(c.createdAt), completedAt: c => Date.parse(c.completedAt) }, [1]),
    table('settings-server', 'clientTokensBody', 'clientTokens', tokens, c => c.computerName,
      { computerName: c => c.computerName, issuedAtUtc: c => Date.parse(c.issuedAtUtc) }),
    table('settings-security', 'certHistoryBody', 'certificateHistory', certificates, c => c.subject, {
      uploadedAt: c => Date.parse(c.uploadedAt), notAfter: c => Date.parse(c.notAfter), subject: c => c.subject,
      thumbprint: c => c.thumbprint, risks: c => c.risks.join(' ') }, [1])
  ];
  return { data, tables, reports, compare, assets, workplaces, assignments, counts };
}

for (const width of [390, 1440]) for (const theme of ['light', 'dark']) {
  test(`Other sections: populated tables, sorting and expansions at ${width}px in ${theme}`, { timeout: 90000 }, async () => {
    const fixture = panelFixture(); panelAuditData = fixture.data;
    const { context, page, errors } = await openPage('clients', { viewport: { width, height: 1000 } });
    try {
      await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
      await page.evaluate(() => { window.location.hash = 'licenses'; });
      await page.locator('#licensesView').waitFor({ state: 'visible' });
      await page.locator('#licensesSubtabSources').click();
      await page.waitForURL(/#licenses-sources$/);
      await page.locator('#licenseKeySourcesView').waitFor({ state: 'visible' });
      await page.reload();
      await page.locator('#licenseKeySourcesView').waitFor({ state: 'visible' });
      await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
      let columns = 0;
      for (const table of fixture.tables) {
        await page.evaluate(hash => { window.location.hash = hash; }, table.hash);
        const heading = key => page.locator(`th[data-sort-table="${table.sort}"][data-sort-key="${key}"]`);
        await heading(Object.keys(table.values)[0]).waitFor({ state: 'visible' });
        const rowSelector = table.sort === 'installHistory' ? '#installHistory tbody > tr' : `#${table.body} > tr:not(.details-row)`;
        try {
          await page.waitForFunction(({ selector, ids, columns }) => [...document.querySelectorAll(selector)].some(row => columns.map(i => row.cells[i]?.firstChild?.textContent.trim()).join('|') === ids[0]),
            { selector: rowSelector, ids: table.records.map(table.id), columns: table.idColumns }, { timeout: 5000 });
        } catch (error) {
          throw new Error(`${table.sort}: expected ${table.records.length} rows, got ${await page.locator(rowSelector).count()}; ${await page.locator('#' + table.body).textContent()}`, { cause: error });
        }
        for (const [key, value] of Object.entries(table.values)) {
          columns++;
          for (const dir of [1, -1]) {
            const target = dir === 1 ? 'ascending' : 'descending';
            if (await heading(key).getAttribute('aria-sort') !== target) await heading(key).click();
            assert.equal(await heading(key).getAttribute('aria-sort'), target, `${table.sort}/${key} indicator`);
            assert.equal(await heading(key).getAttribute('tabindex'), '0');
            assert.ok((await heading(key).getAttribute('class')).includes(dir === 1 ? 'sort-asc' : 'sort-desc'));
            const ids = [];
            for (let pageIndex = 0; pageIndex < 10; pageIndex++) {
              ids.push(...await page.locator(rowSelector).evaluateAll((rows, columns) => rows.map(row => columns.map(i => row.cells[i].firstChild.textContent.trim()).join('|')), table.idColumns));
              const next = page.locator(`#${table.sort}Pager [data-pager-next]`);
              if (!await next.count() || await next.isDisabled()) break;
              await next.click();
            }
            const values = new Map(table.records.map(record => [table.id(record), value(record)]));
            assert.deepEqual([...ids].sort(), table.records.map(table.id).sort(), `${table.sort}/${key} missing rows`);
            for (let i = 1; i < ids.length; i++) assert.ok(fixture.compare(values.get(ids[i - 1]), values.get(ids[i])) * dir <= 0,
              `${table.sort}/${key} ${target}: ${ids.join(', ')}`);
          }
          await heading(key).press('Enter');
          assert.equal(await heading(key).getAttribute('aria-sort'), 'ascending');
          await heading(key).press('Space');
          assert.equal(await heading(key).getAttribute('aria-sort'), 'descending');
        }
        const invalidRows = await page.locator(rowSelector).evaluateAll(rows => rows.filter(row => [...row.cells].reduce((sum, cell) => sum + cell.colSpan, 0) !== row.closest('table').tHead.rows[0].cells.length).length);
        assert.equal(invalidRows, 0, `${table.sort} cell/header mismatch`);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        assert.ok(overflow <= 1, `${table.sort} viewport overflow: ${overflow}`);
      }
      assert.equal(columns, 48);
      await page.evaluate(() => { window.location.hash = 'assets'; });
      await page.locator('#registerTableBody tr').first().waitFor();
      await page.waitForFunction(() => document.getElementById('registerRevision').textContent.includes('16 assets'));
      for (const mode of ['equipment', 'workplaces']) {
        await page.locator(mode === 'equipment' ? '#registerEquipmentTab' : '#registerWorkplacesTab').click();
        const records = mode === 'equipment' ? fixture.assets : fixture.workplaces;
        const values = record => {
          const assignment = fixture.assignments.find(item => item.assetId === record.id);
          const workplace = assignment && fixture.workplaces.find(item => item.id === assignment.workplaceId);
          return { ...record, assignment: assignment && [workplace.name, workplace.room, assignment.responsible].join(' '),
            assignedCount: fixture.assignments.filter(item => item.workplaceId === record.id).length,
            site: [record.site, record.building].filter(Boolean).join(' ') };
        };
        const headers = page.locator('th[data-register-sort]');
        assert.equal(await headers.count(), 5);
        for (const key of await headers.evaluateAll(nodes => nodes.map(node => node.dataset.registerSort))) {
          const heading = page.locator(`[data-register-sort="${key}"]`);
          for (const dir of [1, -1]) {
            if (await heading.getAttribute('aria-sort') !== (dir === 1 ? 'ascending' : 'descending')) await heading.click();
            assert.ok((await heading.getAttribute('class')).includes(dir === 1 ? 'sort-asc' : 'sort-desc'));
            const names = await page.locator('#registerTableBody tr td:first-child').allTextContents();
            const lookup = new Map(records.map(record => [mode === 'equipment' ? record.inventoryNumber : record.name, values(record)]));
            assert.equal(names.length, records.length);
            for (let i = 1; i < names.length; i++) assert.ok(String(lookup.get(names[i - 1])[key] || '').localeCompare(String(lookup.get(names[i])[key] || ''), undefined,
              { numeric: true, sensitivity: 'base' }) * dir <= 0, `register ${mode}/${key}`);
          }
          await heading.press('Enter'); assert.equal(await heading.getAttribute('aria-sort'), 'ascending');
          await heading.press('Space'); assert.equal(await heading.getAttribute('aria-sort'), 'descending');
        }
      }
      await page.locator('[data-register-workplace]').first().click();
      assert.ok(await page.locator('#registerWorkplaceScope').isVisible(), 'Workplace asset list did not open');
      await page.evaluate(() => { window.location.hash = 'licenses'; });
      const license = page.locator('[data-license-computers]').first();
      await license.waitFor({ state: 'visible' });
      const id = await license.getAttribute('data-license-computers');
      await license.click();
      const linked = page.locator(`[data-license-computers-details="${id}"]`);
      assert.ok(await linked.isVisible());
      await page.locator(`[data-license-detected="${id}"]`).click();
      await page.locator('th[data-sort-table="licenses"][data-sort-key="computers"]').click();
      assert.ok(await linked.isVisible(), 'License linked list collapsed after sorting');
      assert.ok(await page.locator(`[data-license-detected-details="${id}"]`).isVisible());
      await page.evaluate(() => { window.location.hash = 'software'; });
      const software = page.locator('[data-software]').first(); await software.waitFor({ state: 'visible' });
      const group = await software.getAttribute('data-software'); await software.click();
      const list = page.locator(`[data-software-details="${group}"]`);
      assert.ok(await list.isVisible());
      await page.locator('th[data-sort-table="software"][data-sort-key="count"]').click();
      assert.ok(await list.isVisible());
      await page.evaluate(() => { window.location.hash = 'clients'; });
      const computer = page.locator('[data-client]').filter({ hasText: 'PC-C' }).first();
      await computer.waitFor({ state: 'visible' }); await computer.click();
      const detail = page.locator('#inventoryBody > .details-row:not(.hidden)');
      await detail.waitFor({ state: 'visible' });
      for (const key of ['name', 'version', 'publisher', 'installDate']) {
        const th = detail.locator(`th[data-sort-table="clientSoftware"][data-sort-key="${key}"]`);
        await th.click();
        await th.press('Enter');
        const rows = await detail.locator('.nested-table').first().locator('tbody > tr').evaluateAll(rows => rows.map(row => row.cells[0].textContent));
        const records = fixture.reports[0].software;
        const map = new Map(records.map(item => [item.name, item]));
        const dir = await th.getAttribute('aria-sort') === 'ascending' ? 1 : -1;
        const value = item => key === 'version' ? item.version.split('.').map(Number) : item[key];
        for (let i = 1; i < rows.length; i++) assert.ok(fixture.compare(value(map.get(rows[i - 1])), value(map.get(rows[i]))) * dir <= 0, `nested software/${key}`);
      }
      await page.evaluate(() => { window.location.hash = 'task-history'; });
      await page.locator(`[data-action-job="${fixture.data['/api/v1/client-install'].jobs[0].id}"]`).click();
      await page.locator('[data-attempt-toggle]').click();
      assert.ok(await page.locator('[data-attempt-details]:not(.hidden)').isVisible());
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1), 'Expanded job details overflow the viewport');
      const resultWidth = await page.locator('#installHistoryJobDetail .install-results').evaluate(element => ({
        available: element.clientWidth, table: element.querySelector('table').getBoundingClientRect().width
      }));
      assert.ok(resultWidth.table <= Math.max(resultWidth.available, 1160) + 1, `Long job messages stretched the results table: ${JSON.stringify(resultWidth)}`);
      await page.locator('[data-attempt-toggle]').click();
      assert.equal(await page.locator('[data-attempt-details]:not(.hidden)').count(), 0);
      const gap = await page.locator('#installHistoryJobDetail').evaluate(element => element.getBoundingClientRect().top - document.getElementById('installHistory').getBoundingClientRect().bottom);
      assert.ok(gap >= 8, `History/detail gap ${gap}px`);
      await page.screenshot({ path: path.resolve(__dirname, `../../build/browser-sections-${width}-${theme}.png`), fullPage: true });
      assert.deepEqual(errors, []);
    } finally { panelAuditData = null; await context.close(); }
  });
}

for (const width of [390, 1440]) for (const theme of ['light', 'dark']) {
  test(`Layout stays within viewport at ${width}px in ${theme} theme`, async () => {
    const { context, page, errors } = await openPage('agent-actions-push', { viewport: { width, height: 1000 } });
    try {
      await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
      for (const hash of ['dashboard', 'clients', 'hardware', 'software', 'assets', 'licenses', 'licensekeysources', 'licenses-sources', 'licenses-keys', 'agent-actions', 'agent-actions-push', 'agent-actions-package', 'settings-server', 'settings-windows', 'settings-credentials', 'settings-security', 'system-logs', 'system-logs-debug', 'task-history']) {
        await page.evaluate(value => { window.location.hash = value; }, hash);
        await page.waitForTimeout(100);
        const dimensions = await page.evaluate(() => ({ width: document.documentElement.clientWidth, content: document.documentElement.scrollWidth }));
        assert.ok(dimensions.content <= dimensions.width + 1, `${hash} overflows: ${JSON.stringify(dimensions)}`);
      }
      await page.evaluate(() => { window.location.hash = 'agent-actions-push'; });
      await page.waitForTimeout(100);
      const gap = await page.evaluate(() => document.getElementById('updatesPushButton').getBoundingClientRect().top - document.getElementById('updatesPager').getBoundingClientRect().bottom);
      assert.ok(gap >= 8, `Update button/pager gap is ${gap}px`);
      await page.screenshot({ path: path.resolve(__dirname, `../../build/browser-${width}-${theme}.png`), fullPage: true });
      assert.deepEqual(errors, []);
    } finally { await context.close(); }
  });
}
