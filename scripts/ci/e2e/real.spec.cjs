// No mocked routes/transports, injected terminal handles, DB seeding, skipped
// proofs, future TOTPs or modified signed state. Exercise the shipped binaries.
const { test, expect } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const { decodeMetricsRequest, decodeMetricsResponse } = require('./storage-metrics-wire.cjs');
const { freshTOTP, invalidTOTP } = require('./totp.cjs');
const { createRequire } = require('node:module');
// Use the pinned Web's already-installed protobuf runtime for its wire format.
const webRequire = createRequire(path.resolve(__dirname, '../../../third_party/komari-web/package.json'));
const { BinaryReader } = webRequire('@bufbuild/protobuf/wire');

const root = process.env.E2E_ROOT;
const artifacts = process.env.E2E_ARTIFACTS;
const base = 'https://127.0.0.1:29443';
const skipCSV = process.env.KOMARI_E2E_SKIP_CSV === '1';
const enableTOTPStage = 'enable real TOTP for sensitive operations';
const archiveStage = 'real reports archive and charts survive raw deletion';
const backupStage = 'verify TOTP and download the complete cold-history backup';
const databaseStages = new Set([
  'first-run setup, Secure admin cookie and actual Agent enrollment',
  'installed Agent performs a real TCP latency probe',
  'real Agent history remains available across live metric-store reloads',
  'real raw and summary input ownership agrees and built charts expose source precision',
  'enabled rate limits allow 32 concurrent charts and Ping reads',
  'minute traffic trends and daily billing remain independently available',
  enableTOTPStage,
  archiveStage,
  backupStage,
]);
const serviceUser = process.env.KOMARI_E2E_USER || process.env.USER;
require('./guard.cjs');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const shellQuote = text => `'${text.replaceAll("'", "'\\''")}'`;
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const services = {
  enrollment: 'komari.enrollment.v1.EnrollmentAdminService',
  trust: 'komari.enrollment.v1.EnrollmentService',
  config: 'komari.config.v1.PrivilegedDeliveryService',
  browser: 'komari.browser.v1.BrowserService',
  file: 'komari.file.v1.FileService',
  metrics: 'komari.metrics.v1.MetricsService',
  pingTasks: 'komari.admin.v1.PingTaskService',
  dashboard: 'komari.admin.v1.DashboardService',
  workspace: 'komari.workspace.v1.WorkspaceService',
};

function verificationResource(request) {
  expect(request.headers()['content-type']).toContain('application/proto');
  const reader = new BinaryReader(request.postDataBuffer());
  let resource;
  while (reader.pos < reader.len) {
    const [field, wireType] = reader.tag();
    // BeginVerificationRequest.resource is field 3 in the pinned protocol.
    if (field === 3) { expect(wireType).toBe(2); resource = reader.string(); }
    else reader.skip(wireType);
  }
  return resource;
}

function previewPDF() {
  const contents = ['1 0 0 rg\n0 0 100 100 re f\n', '0 0 1 rg\n0 0 100 100 re f\n'];
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Count 2 /Kids [3 0 R 4 0 R] /MediaBox [0 0 100 100] >>',
    '<< /Type /Page /Parent 2 0 R /Resources << >> /Contents 5 0 R >>',
    '<< /Type /Page /Parent 2 0 R /Resources << >> /Contents 6 0 R >>',
    ...contents.map(stream => `<< /Length ${stream.length} >>\nstream\n${stream}endstream`),
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = objects.map((body, index) => {
    const offset = pdf.length;
    pdf += `${index + 1} 0 obj\n${body}\nendobj\n`;
    return offset;
  });
  const xref = pdf.length;
  pdf += `xref\n0 7\n0000000000 65535 f \n${offsets.map(offset => `${String(offset).padStart(10, '0')} 00000 n \n`).join('')}`;
  pdf += `trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(pdf, 'ascii');
}

test('real HTTPS panel and installed Agent: authorization, workspace and files', async ({ page, context }, info) => {
  const events = [];
  const metrics = { createdSessions: 0, closedSessions: 0, uploadChunks: 0 };
  page.on('console', m => events.push({ type: m.type(), text: m.text() }));
  page.on('pageerror', e => events.push({ type: 'pageerror', text: e.stack }));
  page.on('requestfailed', r => events.push({ type: 'requestfailed', url: r.url(), error: r.failure() }));
  page.on('response', r => {
    const url = new URL(r.url());
    events.push({ type: 'response', path: url.pathname, status: r.status() });
    if (!r.ok()) return;
    if (url.pathname.endsWith('.WebSSHService/CreateSession')) metrics.createdSessions++;
    if (url.pathname.endsWith('.WebSSHService/CloseSession')) metrics.closedSessions++;
    if (url.pathname.endsWith('/file/upload') && url.searchParams.get('operation') === 'chunk') metrics.uploadChunks++;
  });
  await context.addInitScript(() => localStorage.setItem('i18nextLng', 'en'));
  const http = context.request;
  let secret;
  let fixturePassword;
  let lastCounter = -1;
  let agentId;
  let pingTaskId;
  let workspaceToken;
  page.on('request', request => {
    // Observe the grant obtained by the actual UI; never inject signed state.
    const grant = request.headers()['x-komari-workspace-grant'];
    if (grant) workspaceToken = grant;
  });
  let exportCount = 0;
  const fixture = name => path.join(root, 'files', name);

  // Local debugging may resume at a completed stage boundary. Saved session
  // data stays in the private fixture, never in uploaded test artifacts. CI
  // always executes the complete scenario without this mechanism.
  const localCheckpoint = path.join(root, 'local-browser-checkpoint.json');
  const completedSteps = [];
  let resume;
  if (process.env.KOMARI_E2E_LOCAL === '1' && process.env.KOMARI_E2E_RESUME === '1') {
    resume = JSON.parse(fs.readFileSync(localCheckpoint, 'utf8'));
    ({secret, fixturePassword, lastCounter, agentId, pingTaskId, workspaceToken} = resume.values);
    await context.addCookies(resume.storage.cookies);
    await context.addInitScript(origins => {
      for (const origin of origins) if (location.origin === origin.origin) {
        for (const item of origin.localStorage) localStorage.setItem(item.name, item.value);
      }
    }, resume.storage.origins);
    await page.goto(resume.url);
  }
  async function stage(name, action) {
    if (skipCSV && !databaseStages.has(name)) return;
    if (resume?.completed.includes(name)) {
      completedSteps.push(name);
      console.log(`LOCAL DEBUG: restored previously completed stage: ${name}`);
      return;
    }
    await test.step(name, action);
    completedSteps.push(name);
    if (process.env.KOMARI_E2E_LOCAL === '1') {
      fs.writeFileSync(localCheckpoint, JSON.stringify({completed:completedSteps,
        values:{secret,fixturePassword,lastCounter,agentId,pingTaskId,workspaceToken},
        storage:await context.storageState(),url:page.url()}), {mode:0o600});
    }
  }

  async function request(url, data, options = {}) {
    const { allowFailure = false, method = 'POST', headers = {} } = options;
    const workspaceHeaders = url.startsWith(`/${services.file}/`) && workspaceToken
      ? { 'X-Komari-Workspace-Grant': workspaceToken } : {};
    const response = await http.fetch(url, {
      method, data, headers: { Origin: base, 'Connect-Protocol-Version': '1', ...workspaceHeaders, ...headers }, timeout: 45_000,
    });
    console.log(`${method} ${new URL(url, base).pathname}: ${response.status()}`);
    if (!allowFailure) {
      expect(response.ok(), `${url}: HTTP ${response.status()} ${response.ok() ? '' : (await response.text()).slice(0, 1500)}`).toBeTruthy();
    }
    return response;
  }
  async function rpc(service, method, data = {}, options) {
    const response = await request(`/${services[service]}/${method}`, data, options);
    return response.json();
  }
  async function freshCode() {
    const proof = await freshTOTP(secret, lastCounter);
    lastCounter = proof.counter;
    return proof.code;
  }
  const backupURL = '/api/admin/download/backup?scope=full';
  async function downloadFullBackup() {
    const code = await freshCode();
    const backupTOTPCounter = lastCounter;
    const backup = await request(backupURL, undefined, { method: 'GET', headers: { 'X-2FA-Code': code } });
    expect(backup.headers()['content-type']).toBe('application/zip');
    fs.writeFileSync(path.join(root, 'real-full-backup.zip'), await backup.body());
    return backupTOTPCounter;
  }
  async function saveRestoreFixture(backupTOTPCounter) {
    await context.storageState({ path: path.join(root, 'qualification-browser-state.json') });
    fs.writeFileSync(path.join(root, 'qualification-scope.json'), JSON.stringify({ agentId, pingTaskId }));
    // Keep credentials with the downloaded backup in the disposable fixture.
    fs.writeFileSync(path.join(root, 'migration-credentials.json'), JSON.stringify({
      username: 'e2e-user', password: fixturePassword, secret, backupTOTPCounter,
    }), { mode: 0o600 });
  }
  async function mutate(method, args) {
    return rpc('file', method, { agentId, ...args });
  }
  async function fileDenied(method, args, headers = {}) {
    const response = await request(`/${services.file}/${method}`, { agentId, ...args }, { allowFailure: true, headers });
    expect(response.ok(), `${method} must reject this operation`).toBeFalsy();
    return response.json();
  }
  async function tabMenu(label, tab = page.getByRole('tab', { selected: true })) {
    // A closed Radix menu remains mounted during its exit animation. Wait for
    // that owner to unmount before reopening a context menu on the same tab.
    await expect(page.getByRole('menu', { includeHidden: true })).toHaveCount(0);
    await tab.click({ button: 'right' });
    await page.getByRole('menuitem', { name: label, exact: true }).click();
    await expect(page.getByRole('menu', { includeHidden: true })).toHaveCount(0);
  }
  async function exportText() {
    const download = page.waitForEvent('download');
    await tabMenu('Export text');
    const item = await download;
    const destination = info.outputPath(`terminal-${++exportCount}.txt`);
    await item.saveAs(destination);
    return fs.readFileSync(destination, 'utf8');
  }
  async function beginVerification(container) {
    await container.getByRole('button', { name: 'Start verification / send code', exact: true }).click();
    await expect(container.getByRole('textbox', { name: 'Enter verification code', exact: true })).toHaveValue('');
  }
  async function verifyCredential(container, code) {
    await container.getByRole('textbox', { name: 'Enter verification code', exact: true }).fill(code);
    await container.getByRole('button', { name: 'Verify and continue', exact: true }).click();
  }
  async function confirmTerminal() {
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('textbox', { name: 'System account on this machine', exact: true }).fill(serviceUser);
    await dialog.getByRole('button', { name: 'Verify and unlock', exact: true }).click();
    await beginVerification(dialog);
    await verifyCredential(dialog, await freshCode());
    await expect(dialog).toBeHidden();
    await expect.poll(() => page.evaluate(() => getComputedStyle(document.body).pointerEvents)).not.toBe('none');
    await expect(page.locator('.km-terminal-session:visible textarea.xterm-helper-textarea')).toBeAttached();
    // Mounting xterm precedes Agent attachment. Input is intentionally disabled
    // until then; wait for the real shell, not a fixed delay or a test handle.
    await expect(page.locator('.km-terminal-session:visible .xterm-rows'))
      .toContainText(`${serviceUser}@`, { timeout: 45_000 });
  }
  async function downloadFile(name) {
    const response = await request(`/api/admin/client/${agentId}/file/download?${new URLSearchParams({ path: fixture(name), chunk_size: '1048576' })}`, undefined, { method: 'GET' });
    return response.body();
  }

  if (resume && new URL(resume.url).pathname === '/terminal') {
    // Browser storage cannot restore React's in-memory workspace identity or
    // file pane. Obtain a new grant through the same real UI ceremony.
    await confirmTerminal();
    if (resume.completed.includes('real file browsing and multi-chunk browser upload/download with SHA256 equality')) {
      await tabMenu('File Manager');
      const location = page.getByRole('textbox', { name: 'Path', exact: true });
      await location.fill(path.join(root, 'files'));
      await location.press('Enter');
      await expect(page.locator('[data-file-path]').filter({ hasText: 'editor.txt' })).toBeVisible();
    }
  }

  try {
    await stage('first-run setup, Secure admin cookie and actual Agent enrollment', async () => {
      const bootstrap = path.join(root, 'local-bootstrap.json');
      const localExisting = process.env.KOMARI_E2E_LOCAL === '1' && fs.existsSync(bootstrap);
      const password = localExisting ? JSON.parse(fs.readFileSync(bootstrap)).password : `Ci9-${crypto.randomBytes(24).toString('hex')}`;
      fixturePassword = password;
      if (process.env.KOMARI_E2E_LOCAL === '1' && !localExisting) fs.writeFileSync(bootstrap, JSON.stringify({password}), {mode:0o600});
      console.log(`::add-mask::${password}`);
      const needsInstall = !localExisting || (await (await http.get('/api/install/status')).json()).data.required;
      if (needsInstall) await request('/api/install/complete', {
        username: 'e2e-user', password, sitename: 'Komari real E2E', description: '', metric_dsn: './data/metrics.db',
      });
      await expect.poll(async () => (await http.get('/api/version')).status(), { timeout: 60_000 }).toBe(200);
      await request('/api/login', { username: 'e2e-user', password, '2fa_code': '' });
      const cookie = (await context.cookies()).find(c => c.name === '__Host-komari_session');
      expect(cookie?.secure).toBe(true);
      expect(cookie?.httpOnly).toBe(true);
      const log = fs.openSync(path.join(artifacts, 'enrollment.log'), 'w', 0o600);
      const loginCommand = process.env.KOMARI_E2E_LOCAL === '1' ? 'sudo' : '/usr/lib/komari/komari-e2e/komari-agent';
      const loginPrefix = process.env.KOMARI_E2E_LOCAL === '1' ? ['-u', serviceUser, '/usr/lib/komari/komari-e2e/komari-agent'] : [];
      const login = spawn(loginCommand, [...loginPrefix, 'login', '--legacy', '--endpoint', base], { stdio: ['ignore', log, log] });
      fs.closeSync(log);
      fs.writeFileSync(path.join(root, 'login.pid'), String(login.pid));
      let pending;
      await expect.poll(async () => {
        pending = (await rpc('enrollment', 'ListPendingEnrollments')).enrollments || [];
        return pending.length;
      }, { timeout: 60_000 }).toBe(1);
      const crossOrigin = await request('/api/bind/ticket', {}, { allowFailure: true,
        headers: { Origin: 'https://status.invalid', 'Sec-Fetch-Site': 'cross-site' } });
      expect(crossOrigin.status()).toBe(403);
      const binding = `/bind?${new URLSearchParams({ code: pending[0].userCode })}`;
      await page.goto(binding);
      await expect(page).toHaveURL(/\/bind-login\?/);
      const loginForm = page.locator('.km-login-form');
      await loginForm.locator('input[name="username"]').fill('e2e-user');
      await loginForm.locator('input[name="password"]').fill(password);
      const ticketResponse = page.waitForResponse(r => new URL(r.url()).pathname === '/api/public/bind/ticket' && r.request().method() === 'POST');
      await loginForm.locator('button[type="submit"]').click();
      expect((await ticketResponse).ok()).toBe(true);
      await expect(page).toHaveURL(`${base}${binding}`);
      const authorization = (await (await request('/api/public/bind/ticket', undefined, { method: 'GET' })).json()).data;
      expect(authorization.expires_in).toBeGreaterThan(0);
      expect(authorization).not.toHaveProperty('ticket');
      const bindCookie = (await context.cookies()).find(cookie => cookie.name === '__Host-komari_bind');
      expect(bindCookie).toMatchObject({ secure: true, httpOnly: true, sameSite: 'Strict' });
      expect(await page.evaluate(() => document.cookie.includes('__Host-komari_bind='))).toBe(false);
      const newMachine = page.getByText('选项 A：接入为新机器', { exact: true }).locator('../..');
      await newMachine.getByRole('textbox').first().fill('Real E2E Agent');
      const approvalResponse = page.waitForResponse(r => new URL(r.url()).pathname === `/${services.enrollment}/ApproveEnrollment`);
      await page.getByRole('button', { name: '确认作为新机器接入' }).click();
      const approval = await approvalResponse;
      expect(approval.ok()).toBe(true);
      const reader = new BinaryReader(await approval.body());
      let created = false;
      while (reader.pos < reader.len) {
        const [field, wireType] = reader.tag();
        if (field === 3) created = reader.bool();
        else reader.skip(wireType);
      }
      expect(created).toBe(true);
      await expect(page.getByText('机器绑定已批准', { exact: true })).toBeVisible();
      agentId = await page.locator('code').textContent();
      expect(agentId).toMatch(/^[a-f0-9-]{36}$/);
      await expect.poll(() => login.exitCode, { timeout: 90_000 }).toBe(0);
      const bundle = await rpc('trust', 'GetTrustBundle');
      const key = bundle.signingKeys.find(k => k.algorithm === 'SIGNATURE_ALGORITHM_ED25519' || k.algorithm === 1);
      expect(key).toBeTruthy();
      fs.writeFileSync(path.join(artifacts, 'public-trust-bundle.json'), JSON.stringify(bundle, null, 2));
      const trustLog = execFileSync('sudo', ['/usr/lib/komari/komari-e2e/komari-host', 'trust',
        '--manifest', '/etc/komari/services/komari-e2e.json', '--endpoint', base,
        '--agent-id', agentId, '--panel-public-key', key.value, '--panel-key-id', key.keyId,
        '--service-user', serviceUser], { encoding: 'utf8', timeout: 30_000 });
      fs.writeFileSync(path.join(artifacts, 'trust-install.log'), trustLog);
      execFileSync('sudo', ['systemctl', 'start', 'komari-e2e.service'], { timeout: 30_000 });
    });

    await stage('installed Agent performs a real TCP latency probe', async () => {
      const created = await rpc('pingTasks', 'CreatePingTask', {
        name: 'Real E2E panel TCP', target: '127.0.0.1:29444', type: 'tcp',
        intervalSeconds: 5, clients: [agentId], defaultOn: false,
      });
      pingTaskId = Number(created.taskId);
      expect(pingTaskId).toBeGreaterThan(0);
      let result;
      await expect.poll(async () => {
        const end = new Date();
        result = await rpc('metrics', 'GetPingStats', {
          agentIds: [agentId], taskIds: [String(pingTaskId)],
          startTime: new Date(end.getTime()-300_000).toISOString(), endTime: end.toISOString(), maxPoints: 100,
        });
        return result.stats?.some(s => String(s.taskId) === String(pingTaskId) && s.valid > 0);
      }, { timeout: 120_000, intervals: [2000, 5000] }).toBe(true);
      fs.writeFileSync(path.join(artifacts, 'real-agent-ping.json'), JSON.stringify(result, null, 2));
    });

    await stage('real Agent history remains available across live metric-store reloads', async () => {
      function window() {
        const end = new Date();
        return { agentIds: [agentId], startTime: new Date(end.getTime() - 300_000).toISOString(), endTime: end.toISOString(), maxPoints: 100 };
      }
      await expect.poll(async () => {
        const result = await rpc('metrics', 'QueryMetrics', { ...window(), metrics: ['cpu.usage'], downsample: false });
        return (result.series || []).some(series => (series.queryPoints || []).length > 0);
      }, { timeout: 120_000, intervals: [2000, 5000] }).toBe(true);
      const original = (await rpc('metrics', 'GetDownsamplingPolicy')).policy;
      const policy = {
        enabled: !!original.enabled,
        minuteRetentionMinutes: original.minuteRetentionMinutes,
        fiveMinuteRetentionMinutes: original.fiveMinuteRetentionMinutes,
        hourRetentionHours: original.hourRetentionHours,
      };
      const results = [];
      for (let iteration = 0; iteration < 6; iteration++) {
        const [history, definitions, ping, reloaded] = await Promise.all([
          rpc('metrics', 'QueryMetrics', { ...window(), metrics: ['cpu.usage'], downsample: false }),
          rpc('metrics', 'ListMetricDefinitions'),
          rpc('metrics', 'GetPingStats', window()),
          rpc('metrics', 'SetDownsamplingPolicy', policy),
        ]);
        expect(history.series?.some(series => series.queryPoints?.length > 0)).toBe(true);
        expect(definitions.definitions?.some(item => item.name === 'cpu.usage')).toBe(true);
        expect(ping.endTime).toBeTruthy();
        expect(ping.stats?.some(s => String(s.taskId) === String(pingTaskId) && s.valid > 0)).toBe(true);
        expect(!!reloaded.policy.enabled).toBe(policy.enabled);
        results.push({ iteration, historySeries: history.series.length, definitions: definitions.definitions.length });
        // Bypass the short response cache before verifying the next instance.
        await delay(5500);
      }
      const after = await rpc('metrics', 'QueryMetrics', { ...window(), metrics: ['cpu.usage'], downsample: false });
      expect(after.series?.some(series => series.queryPoints?.length > 0)).toBe(true);
      fs.writeFileSync(path.join(artifacts, 'metric-store-reloads.json'), JSON.stringify(results, null, 2));
    });

    await stage('real raw and summary input ownership agrees and built charts expose source precision', async () => {
      const end = new Date(Date.now() - 15_000);
      const start = new Date(end.getTime() - 5*60_000);
      const window = { agentIds:[agentId], metrics:['cpu.usage'], startTime:start.toISOString(), endTime:end.toISOString(), maxPoints:30 };
      const raw = await rpc('metrics','QueryMetrics',{...window, downsample:false});
      const summarized = await rpc('metrics','QueryMetrics',{...window, downsample:true, aggregation:'count'});
      const rawCount = (raw.series || []).reduce((n,s)=>n+(s.queryPoints || []).length,0);
      expect(rawCount).toBeGreaterThan(0);
      expect(summarized.series.length).toBeGreaterThan(0);
      let total = 0;
      for (const series of summarized.series) {
        expect(series.requestedInterval).toBe(series.interval);
        expect(series.coverage).toBe('complete');
        expect(series.sources?.length).toBeGreaterThan(0);
        expect(BigInt(series.acceptedThrough || '0')).toBeGreaterThanOrEqual(BigInt(series.summarizedThrough || '0'));
        for (const point of series.queryPoints || []) {
          expect(Number(point.value)).toBe(Number(point.sampleCount));
          expect(point.coverage).toBe('complete');
          total += Number(point.sampleCount);
        }
      }
      expect(total).toBe(rawCount);
      await page.goto(`/instance/${agentId}`);
      const chart = page.locator('.km-load-chart');
      const chartResponse = page.waitForResponse(response => {
        if (!new URL(response.url()).pathname.endsWith('/QueryMetrics') || response.status() !== 200 || !response.request().headers()['content-type']?.includes('application/proto')) return false;
        const request = decodeMetricsRequest(response.request().postDataBuffer());
        return request.agentIds.includes(agentId) && request.metrics.includes('cpu.usage') && request.maxPoints === 600 && new Date(request.endTime)-new Date(request.startTime) === 3600_000;
      });
      await chart.getByRole('radio', { name:/^1\s*hour$/i }).click();
      const rendered = decodeMetricsResponse(await (await chartResponse).body());
      const renderedCPU = rendered.series.find(series => series.metric === 'cpu.usage');
      expect(renderedCPU?.queryPoints.length).toBeGreaterThan(0);
      expect(renderedCPU.coverage).toBe('complete');
      await expect(page.getByTestId('chart-source-precision').first()).toBeVisible();
      // A fresh Agent may occupy only one retained minute. Verify that actual
      // observation as a dot; multiple observations must produce a line.
      await expect(chart.locator(renderedCPU.queryPoints.length === 1 ? '.recharts-line-dots .recharts-dot' : '.recharts-line-curve').first()).toBeVisible();
      fs.writeFileSync(path.join(artifacts,'metric-rendered-1h.json'),JSON.stringify(rendered,null,2));
      await page.screenshot({path:path.join(artifacts,'chart-source-precision.png'),fullPage:true});
      const windows = [];
      // This fresh installation retains CPU for one day. Longer requests
      // must be clipped before choosing precision. The 400-day synthetic
      // migration fixture separately enforces the actual 7d/15d/30d grids.
      const cpuDefinition = (await rpc('metrics','ListMetricDefinitions')).definitions.find(d=>d.name==='cpu.usage');
      expect(cpuDefinition.retentionDays).toBe(1);
      for (const [hours, interval] of [[1,10],[6,60],[12,120],[24,300],[168,300],[360,300],[720,300]]) {
        const last = new Date(Date.now()-15_000);
        const result = await rpc('metrics','QueryMetrics',{agentIds:[agentId],metrics:['cpu.usage'],startTime:new Date(last.getTime()-hours*3600_000).toISOString(),endTime:last.toISOString(),maxPoints:360,downsample:true});
        expect(result.series.length).toBeGreaterThan(0);
        for (const series of result.series) {
          expect(series.interval).toBe(`${interval}s`);
          if (hours>24) {
            expect(series.boundaryAdjusted).toBe(true);
            expect(Date.parse(series.coverageStart)).toBeGreaterThanOrEqual(last.getTime()-86400_000);
          }
        }
        windows.push({hours,result});
      }
      for (const hours of [6,12]) {
        await page.locator('.km-load-chart').getByRole('radio',{name:new RegExp(`^${hours}\\s*hours?$`,'i')}).click();
        await expect(page.getByTestId('chart-source-precision').first()).toBeVisible();
        // A freshly installed Agent can occupy only one 2-minute bucket in
        // the 12h view. Recharts correctly renders that observation as a dot,
        // not a fabricated line joining it to missing historical data.
        await expect(page.locator('.recharts-line-curve, .recharts-line-dots .recharts-dot').first()).toBeVisible();
      }
      await page.screenshot({path:path.join(artifacts,'chart-window-12h.png'),fullPage:true});
      fs.writeFileSync(path.join(artifacts,'metric-chart-windows.json'),JSON.stringify(windows,null,2));
      fs.writeFileSync(path.join(artifacts,'metric-query-ownership.json'),JSON.stringify({rawCount,summarized},null,2));
    });

    await stage('enabled rate limits allow 32 concurrent charts and Ping reads', async () => {
      await request('/api/admin/settings/', { rate_limit_enabled: true });
      const end = new Date();
      // Distinct maxPoints bypass shared cache keys: this exercises actual
      // bounded SQL work as well as HTTP admission through the real proxy.
      const began = Date.now();
      const results = await Promise.all(Array.from({ length: 32 }, async (_, i) => {
        const ping = i >= 24;
        const duration = i < 8 ? 30 * 86400_000 : 300_000;
        const window = {
          agentIds: [agentId], startTime: new Date(end.getTime() - duration).toISOString(),
          endTime: end.toISOString(), maxPoints: 100 + i,
        };
        const response = await rpc('metrics', ping ? 'GetPingStats' : 'QueryMetrics',
          ping ? window : { ...window, metrics: ['cpu.usage'], downsample: true });
        if (ping) {
          expect(response.endTime).toBeTruthy();
          expect(response.stats?.some(s => String(s.taskId) === String(pingTaskId) && s.valid > 0)).toBe(true);
        }
        else expect(response.series?.some(series => series.queryPoints?.length > 0)).toBe(true);
        return { kind: ping ? 'ping' : 'chart', duration, elapsedMs: Date.now() - began };
      }));
      fs.writeFileSync(path.join(artifacts, 'concurrent-charts-ping.json'), JSON.stringify(results, null, 2));
      // Leave rate limiting enabled for the remaining real Agent, terminal,
      // file, history and backup assertions as an integration regression.
    });

    await stage(enableTOTPStage, async () => {
      await request('/api/admin/2fa/generate', undefined, { method: 'POST' });
      secret = (await context.cookies()).find(c => c.name === '__Host-komari_2fa_secret' || c.name === '2fa_secret')?.value;
      expect(secret).toBeTruthy();
      console.log(`::add-mask::${secret}`);
      await request(`/api/admin/2fa/enable?code=${await freshCode()}`);
    });

    await stage('apply a signed same-identity WebSSH grant', async () => {
      let state;
      await expect.poll(async () => {
        state = await rpc('config', 'GetNodeConfigState', { agentId });
        return state.protocolVersion === 2 && Number(state.appliedRevision) > 0 && !!state.observation;
      }, { timeout: 150_000, intervals: [2000, 5000] }).toBe(true);
      const change = await rpc('config', 'UpdatePrivilegedDelivery', {
        agentId, expectedRevision: state.desired?.revision || state.appliedRevision,
        reason: 'Isolated GitHub-hosted E2E; preserve nonroot service identity', protocolVersion: 2,
        privileged: { remoteControlEnabled: true, websshEnabled: true, executionEnabled: false,
          enableGpu: false, rescueHelperEnabled: false, requiredPrivilegeMode: 'PRIVILEGE_MODE_LINUX_NON_ROOT' },
      });
      const revision = change.revision.revision;
      await rpc('config', 'ConfirmPrivilegedDelivery', { agentId, revision, twoFactor: { code: await freshCode() } });
      await expect.poll(async () => {
        state = await rpc('config', 'GetNodeConfigState', { agentId });
        return String(state.appliedRevision);
      }, { timeout: 150_000, intervals: [2000, 5000] }).toBe(String(revision));
      fs.writeFileSync(path.join(artifacts, 'applied-config.json'), JSON.stringify(state, null, 2));
      await expect.poll(async () => (await rpc('browser', 'GetAgent', { agentId })).agent?.capabilities?.webssh?.available,
        { timeout: 60_000 }).toBe(true);
    });

    await stage('built account page rejects wrong OTP and password change requires its own challenge', async () => {
      await page.goto('/admin/account');
      const gate = page.locator('.km-account-2fa-gate');
      await expect(gate).toBeVisible();
      await beginVerification(gate);
      const rejected = page.waitForResponse(r => r.url().endsWith('.TrustedCredentialService/CompleteVerification'));
      await verifyCredential(gate, invalidTOTP(secret));
      expect((await rejected).ok()).toBe(false);
      await expect(gate).toBeVisible();
      await expect(gate.getByRole('alert')).toBeVisible();
      await expect(gate.getByPlaceholder('000000')).toHaveValue('');
      const accepted = page.waitForResponse(r => new URL(r.url()).pathname === '/api/admin/2fa/verify');
      await verifyCredential(gate, await freshCode());
      expect((await accepted).ok()).toBe(true);
      await expect(gate).toHaveCount(0);
      const draft = `Ci9-${crypto.randomBytes(24).toString('hex')}`;
      let passwordWrites = 0;
      const onWrite = r => { if (new URL(r.url()).pathname === '/api/admin/update/user') passwordWrites++; };
      page.on('request', onWrite);
      await page.locator('#password').fill(draft);
      await page.locator('#password_repeat').fill(draft);
      await page.locator('.km-account-password-form').getByRole('button', { name: 'Change Password', exact: true }).click();
      const passwordDialog = page.getByRole('dialog');
      await expect(passwordDialog).toBeVisible();
      await expect(passwordDialog.getByPlaceholder('000000')).toHaveCount(0);
      const challenge = page.waitForRequest(r => r.url().endsWith('.TrustedCredentialService/BeginVerification'));
      await beginVerification(passwordDialog);
      expect(verificationResource(await challenge)).toMatch(/^account:password:/);
      expect(passwordWrites).toBe(0);
      await passwordDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(passwordDialog).toBeHidden();
      await expect(page.locator('#password')).toHaveValue('');
      await expect(page.locator('#password_repeat')).toHaveValue('');
      expect(passwordWrites).toBe(0);
      page.off('request', onWrite);
    });

    await stage('real xterm input, remote output, export, search and system clipboard', async () => {
      await context.addInitScript(({ base, agentId }) => {
        localStorage.setItem('komari:file-transfer:chunk-size:v1', JSON.stringify({
          [`${base}|upload|${agentId}`]: 1048576, [`${base}|download|${agentId}`]: 1048576,
        }));
      }, { base, agentId });
      await page.goto(`/terminal?uuid=${agentId}`);
      await confirmTerminal();
      const terminal = page.locator('.km-terminal-session:visible textarea.xterm-helper-textarea');
      await terminal.focus();
      const suffix = crypto.randomBytes(6).toString('hex');
      const marker = `KOMARI-REAL-${suffix}`;
      await page.keyboard.type(`printf '%s%s\\n' 'KOMARI-' 'REAL-${suffix}'`);
      await page.keyboard.press('Enter');
      await expect.poll(exportText, { timeout: 45_000, intervals: [1000, 2000] }).toContain(marker);
      await tabMenu('Find');
      await page.locator('.km-terminal-search-floating input').fill(marker);
      await expect(page.locator('.km-terminal-search-floating')).toContainText('1/1');
      await terminal.focus();
      await page.keyboard.press('Control+Shift+C');
      await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(marker);
      // A real paste appends exactly one line to a runner-owned disposable file.
      const command = `printf '%s%s\\n' 'PASTE-' '${suffix}' >> ${shellQuote(fixture('paste.txt'))}`;
      await page.evaluate(text => navigator.clipboard.writeText(text), command);
      const pasted = page.waitForResponse(r => r.url().endsWith('.WebSSHService/SendSessionCommand'));
      await page.keyboard.press('Control+Shift+V');
      expect((await pasted).ok()).toBe(true);
      // Bash bracketed paste deliberately does not execute pasted input.
      // Confirm it with the same Enter keystroke a real user sends.
      await page.keyboard.press('Enter');
      await expect.poll(() => fs.existsSync(fixture('paste.txt')) ? fs.readFileSync(fixture('paste.txt'), 'utf8') : '')
        .toBe(`PASTE-${suffix}\n`);
      await delay(1000);
      expect(fs.readFileSync(fixture('paste.txt'), 'utf8')).toBe(`PASTE-${suffix}\n`);
      await page.locator('.km-terminal-search-floating button').last().click();
    });

    await stage('rename, color, duplicate, drag and bulk close real terminal tabs', async () => {
      const active = () => page.getByRole('tab', { selected: true });
      await active().dblclick();
      await page.getByRole('textbox', { name: 'Rename tab', exact: true }).fill('Original E2E');
      await page.getByRole('textbox', { name: 'Rename tab', exact: true }).press('Enter');
      await expect(active()).toContainText('Original E2E');
      await active().click({ button: 'right' });
      await page.getByRole('menuitem', { name: 'Change tab color', exact: true }).hover();
      await page.getByRole('button', { name: '#dc143c', exact: true }).click();
      // Color swatches keep their submenu open so users can try more colors.
      // Radix hides the background accessibility tree while the menu is open.
      await page.keyboard.press('Escape');
      await page.keyboard.press('Escape');
      await expect(active().locator('div').first()).toHaveCSS('background-color', 'rgb(220, 20, 60)');
      await tabMenu('Duplicate tab');
      // A second tab shares the already authorized workspace identity.
      await expect(page.getByRole('dialog')).toHaveCount(0);
      await expect(page.locator('.km-terminal-session:visible textarea.xterm-helper-textarea')).toBeAttached();
      await expect(page.getByRole('tab')).toHaveCount(2);
      await active().dblclick();
      await page.getByRole('textbox', { name: 'Rename tab', exact: true }).fill('Duplicate E2E');
      await page.getByRole('textbox', { name: 'Rename tab', exact: true }).press('Enter');
      const first = await page.getByRole('tab').first().boundingBox();
      const second = await page.getByRole('tab').last().boundingBox();
      await page.mouse.move(second.x + second.width / 2, second.y + second.height / 2);
      await page.mouse.down();
      await page.mouse.move(first.x + first.width / 3, first.y + first.height / 2, { steps: 20 });
      await page.mouse.up();
      await expect(page.getByRole('tab').first()).toContainText('Duplicate E2E');
      await active().click({ button: 'right' });
      await page.getByRole('menuitem', { name: 'Close', exact: true }).hover();
      await page.getByRole('menuitem', { name: 'Others', exact: true }).click();
      await expect(page.getByRole('tab')).toHaveCount(1);
      await expect.poll(() => metrics.closedSessions).toBeGreaterThanOrEqual(1);
      expect(metrics.createdSessions).toBe(2);
      await expect(page.getByRole('menu', { includeHidden: true })).toHaveCount(0);
    });

    await stage('real file browsing and multi-chunk browser upload/download with SHA256 equality', async () => {
      await tabMenu('File Manager');
      const location = page.getByRole('textbox', { name: 'Path', exact: true });
      await expect(location).toBeVisible();
      await location.fill(path.join(root, 'files'));
      await location.press('Enter');
      await expect(page.locator('[data-file-path]').filter({ hasText: 'editor.txt' })).toBeVisible();
      const bytes = crypto.randomBytes(2 * 1048576 + 73);
      await page.locator('input[type=file][multiple]').setInputFiles({
        name: 'roundtrip.bin', mimeType: 'application/octet-stream', buffer: bytes,
      });
      await expect.poll(() => fs.existsSync(fixture('roundtrip.bin')) ? sha256(fs.readFileSync(fixture('roundtrip.bin'))) : '',
        { timeout: 90_000 }).toBe(sha256(bytes));
      await expect.poll(() => metrics.uploadChunks).toBeGreaterThanOrEqual(3);
      expect(sha256(await downloadFile('roundtrip.bin'))).toBe(sha256(bytes));
      fs.writeFileSync(path.join(artifacts, 'file-roundtrip.json'), JSON.stringify({
        size: bytes.length, sha256: sha256(bytes), chunks: metrics.uploadChunks,
      }, null, 2));
    });

    await stage('real workspace PDF renders both pages without a document iframe', async () => {
      const filename = 'page-preview.pdf';
      const bytes = previewPDF();
      await page.locator('input[type=file][multiple]').setInputFiles({
        name: filename, mimeType: 'application/pdf', buffer: bytes,
      });
      await expect.poll(() => fs.existsSync(fixture(filename)) ? sha256(fs.readFileSync(fixture(filename))) : '')
        .toBe(sha256(bytes));
      await page.locator('[data-file-path]').filter({ hasText: filename }).dblclick();
      const editor = page.locator('.km-file-editor');
      const canvas = editor.locator(`canvas[aria-label="${filename}"]`);
      await expect(canvas).toBeVisible();
      await expect(editor.locator('iframe')).toHaveCount(0);
      const pixel = () => canvas.evaluate(node => [...node.getContext('2d').getImageData(20, 20, 1, 1).data]);
      await expect.poll(pixel).toEqual([255, 0, 0, 255]);
      await editor.getByRole('button', { name: 'Next page', exact: true }).click();
      await expect.poll(pixel).toEqual([0, 0, 255, 255]);
      await editor.getByRole('button', { name: 'Previous page', exact: true }).click();
      await expect.poll(pixel).toEqual([255, 0, 0, 255]);
      expect(sha256(await downloadFile(filename))).toBe(sha256(bytes));
      await editor.getByRole('button', { name: 'Close File', exact: true }).click();
      await expect(canvas).toHaveCount(0);
      await editor.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(editor).toBeHidden();
    });

    await stage('actual Monaco editor saves UTF-8 and empty content, and detects stale changes', async () => {
      const describePermissions = name => {
        const stat = fs.statSync(fixture(name));
        return { mode: stat.mode & 0o7777, uid: stat.uid, gid: stat.gid };
      };
      const filePermissions = describePermissions('editor.txt');
      const directoryPermissions = describePermissions('.');
      expect(filePermissions.mode).toBe(0o755);
      expect(directoryPermissions.mode).toBe(0o755);
      const verifyPermissions = () => {
        expect(describePermissions('editor.txt')).toEqual(filePermissions);
        expect(describePermissions('.')).toEqual(directoryPermissions);
      };
      await page.locator('[data-file-path]').filter({ hasText: 'editor.txt' }).dblclick();
      // Current Monaco uses a native EditContext surface in Chromium; address
      // its accessible input instead of assuming the old hidden textarea.
      const editor = page.locator('.km-file-editor').getByRole('textbox', { name: 'Editor content', exact: true });
      // EditContext's focus target has no visual box; Monaco draws the text
      // separately. Focus the real native target and use normal keyboard input.
      await expect(editor).toBeAttached();
      await editor.focus();
      await page.keyboard.press('Control+a');
      // Chromium EditContext synchronizes selection asynchronously. Send real
      // keystrokes at typing speed rather than a zero-delay CDP burst, and
      // verify the rendered buffer before testing the separate save transport.
      await page.keyboard.type('Monaco UTF-8: ', { delay: 50 });
      await page.keyboard.insertText('联调 ✓\n');
      await expect(page.locator('.km-file-editor .view-lines')).toContainText('Monaco UTF-8: 联调 ✓');
      const savedMark = page.locator('.km-file-editor').getByRole('button', { name: 'Close File', exact: true }).locator('svg');
      await expect(savedMark).toHaveCount(0); // React has observed the edited model.
      const isEdit = r => new URL(r.url()).pathname.endsWith('/file/edit') && r.request().method() === 'PUT';
      const savedUtf8 = page.waitForResponse(isEdit);
      await page.keyboard.press('Control+s');
      expect((await savedUtf8).status()).toBe(204);
      await expect.poll(() => fs.readFileSync(fixture('editor.txt'), 'utf8')).toBe('Monaco UTF-8: 联调 ✓\n');
      verifyPermissions();
      // The remote filesystem changes before the upload response and editor's
      // save guard settle. Wait for the actual saved tab state, not a delay.
      await expect(savedMark).toHaveCount(1);
      expect((await downloadFile('editor.txt')).toString()).toBe('Monaco UTF-8: 联调 ✓\n');
      await editor.focus();
      await page.keyboard.press('Control+a');
      await page.keyboard.press('Backspace');
      await expect(page.locator('.km-file-editor .view-lines')).toHaveText(/^\s*$/);
      await expect(savedMark).toHaveCount(0);
      const savedEmpty = page.waitForResponse(isEdit);
      await page.keyboard.press('Control+s');
      expect((await savedEmpty).status()).toBe(204);
      await expect.poll(() => fs.statSync(fixture('editor.txt')).size).toBe(0);
      verifyPermissions();
      await expect(savedMark).toHaveCount(1);
      expect((await downloadFile('editor.txt')).length).toBe(0);
      await editor.focus();
      await page.keyboard.type('preserve this draft', { delay: 35 });
      await expect(page.locator('.km-file-editor .view-lines')).toContainText('preserve this draft');
      execFileSync('sudo', ['-u', serviceUser, 'tee', fixture('editor.txt')], { input: 'external write\n' });
      const staleSave = page.waitForResponse(isEdit);
      await page.keyboard.press('Control+s');
      expect((await staleSave).status()).toBe(412);
      await expect(page.locator('.km-file-editor').getByRole('alert')).toContainText('Your draft is still here');
      await expect(page.locator('.km-file-editor .view-lines')).toContainText('preserve this draft');
      expect((await downloadFile('editor.txt')).toString()).toBe('external write\n');
      verifyPermissions();
      const editorWindow = page.locator('.km-file-editor');
      await editorWindow.getByRole('button', { name: 'Reload from node', exact: true }).click();
      // TerminalDialog mounts under document.body, alongside the editor.
      const reloadDialog = page.getByRole('alertdialog', { name: 'Reload from node', exact: true });
      await expect(reloadDialog).toContainText('discard your draft?');
      await reloadDialog.getByRole('button', { name: 'Reload from node', exact: true }).click();
      await expect(reloadDialog).toBeHidden();
      await expect(editorWindow.locator('.view-lines')).toContainText('external write');
      await editorWindow.getByRole('button', { name: 'Close File', exact: true }).click();
      await editorWindow.getByRole('button', { name: 'Close', exact: true }).click();
    });

    await stage('large log pages by byte range and follows append and rotation', async () => {
      const filename = 'large.log';
      const ranged = page.waitForResponse(r => new URL(r.url()).pathname.endsWith('/file/download') && r.request().headers().range?.startsWith('bytes=0-'));
      await page.locator('[data-file-path]').filter({ hasText: filename }).dblclick();
      const first = await ranged;
      expect(first.status()).toBe(206);
      expect(first.headers()['content-range']).toMatch(/^bytes 0-131074\//);
      const editorWindow = page.locator('.km-file-editor');
      const contents = editorWindow.locator('pre');
      await expect(contents).toContainText('PAGE-ONE');
      await editorWindow.getByRole('button', { name: 'Next', exact: true }).click();
      await expect(contents).toContainText('PAGE-TWO');
      await editorWindow.getByRole('button', { name: 'Follow end of file', exact: true }).click();
      await expect(contents).toContainText('TAIL-BEFORE');
      execFileSync('sudo', ['-u', serviceUser, 'tee', '-a', fixture(filename)], { input: 'TAIL-APPENDED\n' });
      await expect(contents).toContainText('TAIL-APPENDED');
      execFileSync('sudo', ['-u', serviceUser, 'tee', fixture('large.log.next')], { input: 'TAIL-ROTATED\n' });
      execFileSync('sudo', ['-u', serviceUser, 'mv', fixture('large.log.next'), fixture(filename)]);
      await expect(contents).toHaveText('TAIL-ROTATED');
      await editorWindow.getByRole('button', { name: 'Stop following', exact: true }).click();
      await editorWindow.getByRole('button', { name: 'Close File', exact: true }).click();
      await editorWindow.getByRole('button', { name: 'Close', exact: true }).click();
    });

    await stage('file authorization requires the real workspace grant and rejects unsafe overwrite/recursive flags', async () => {
      expect(workspaceToken).toBeTruthy();
      const created = fixture('created.txt');
      const missing = await fileDenied('CreateEntry', { path: created, kind: 'ENTRY_KIND_FILE' }, { 'X-Komari-Workspace-Grant': '' });
      expect(missing.code).toBe('unauthenticated');
      expect(fs.existsSync(created)).toBe(false);
      const invalid = await fileDenied('CreateEntry', { path: created, kind: 'ENTRY_KIND_FILE' }, { 'X-Komari-Workspace-Grant': 'invalid-grant' });
      expect(invalid.code).toBe('unauthenticated');
      expect(fs.existsSync(created)).toBe(false);
      await mutate('CreateEntry', { path: created, kind: 'ENTRY_KIND_FILE', mode: '0600' });
      expect(fs.statSync(created).mode & 0o777).toBe(0o600);
      const overwrite = await fileDenied('CopyEntry', { source: fixture('roundtrip.bin'), destination: fixture('existing.txt'),
        overwrite: false });
      expect(overwrite.message).toMatch(/already exists|file exists/i);
      expect(fs.readFileSync(fixture('existing.txt'), 'utf8')).toBe('destination must survive\n');
      const recursive = await fileDenied('DeleteEntry', { path: fixture('nonempty'), recursive: false });
      expect(recursive.message).toMatch(/directory not empty/i);
      expect(fs.readFileSync(fixture('nonempty/keep.txt'), 'utf8')).toBe('keep\n');
    });

    await stage('Agent executes copy, move, chmod, search and delete under the authorized OS identity', async () => {
      await mutate('CopyEntry', { source: fixture('roundtrip.bin'), destination: fixture('copy.bin'), overwrite: false });
      expect(sha256(fs.readFileSync(fixture('copy.bin')))).toBe(sha256(fs.readFileSync(fixture('roundtrip.bin'))));
      await mutate('MoveEntry', { source: fixture('copy.bin'), destination: fixture('moved.bin'), overwrite: false });
      expect(fs.existsSync(fixture('copy.bin'))).toBe(false);
      expect(fs.existsSync(fixture('moved.bin'))).toBe(true);
      await mutate('ChmodEntry', { path: fixture('moved.bin'), mode: '0600' });
      expect(fs.statSync(fixture('moved.bin')).mode & 0o777).toBe(0o600);
      const search = await rpc('file', 'SearchFiles', { agentId, path: path.join(root, 'files'), query: 'moved', maxResults: 10 });
      expect(search.matches.map(m => m.path)).toContain(fixture('moved.bin'));
      await mutate('DeleteEntry', { path: fixture('moved.bin'), recursive: false });
      expect(fs.existsSync(fixture('moved.bin'))).toBe(false);
    });

    await stage('restart the disposable Agent and verify identity, authorization and file channel recovery', async () => {
      const before = await rpc('config', 'GetNodeConfigState', { agentId });
      execFileSync('sudo', ['systemctl', 'restart', 'komari-e2e.service'], { timeout: 30_000 });
      await expect.poll(async () => (await rpc('browser', 'GetAgent', { agentId })).agent?.capabilities?.webssh?.available,
        { timeout: 90_000, intervals: [2000, 5000] }).toBe(true);
      await expect.poll(async () => {
        try { return (await rpc('file', 'StatFile', { agentId, path: fixture('roundtrip.bin') })).entry?.size; }
        catch { return null; }
      }, { timeout: 90_000, intervals: [2000, 5000] }).toBe(String(2 * 1048576 + 73));
      const after = await rpc('config', 'GetNodeConfigState', { agentId });
      expect(after.appliedRevision).toBe(before.appliedRevision);
      expect(after.observation?.serviceId).toBe(before.observation?.serviceId);
    });

    await stage('workspace revocation rejects old file grants and re-unlock requires fresh UI verification', async () => {
      const old = workspaceToken;
      expect((await rpc('workspace', 'LockWorkspace', { grantToken: old })).locked).toBe(true);
      const blockedPath = fixture('revoked-must-not-exist.txt');
      const denied = await fileDenied('CreateEntry', { path: blockedPath, kind: 'ENTRY_KIND_FILE' });
      expect(denied.code).toBe('unauthenticated');
      expect(fs.existsSync(blockedPath)).toBe(false);
      const download = await request(`/api/admin/client/${agentId}/file/download?${new URLSearchParams({ path: fixture('roundtrip.bin') })}`,
        undefined, { method: 'GET', allowFailure: true });
      expect(download.status()).toBe(401);
      await page.reload();
      await confirmTerminal();
      await expect.poll(() => workspaceToken).not.toBe(old);
      expect(sha256(await downloadFile('roundtrip.bin'))).toBe(sha256(fs.readFileSync(fixture('roundtrip.bin'))));
    });

    await stage('minute traffic trends and daily billing remain independently available', async () => {
      // Real network traffic after the installed Agent's baseline. Fetch public
      // pinned source bytes; no forged timestamps, metric writes or DB seeding.
      execFileSync('curl', ['--fail', '--location', '--max-time', '30', '--output',
        path.join(root, 'traffic-observation.txt'),
        'https://raw.githubusercontent.com/r11234567/komari/cfed6d1f67abcd3316983095391728b88ae1652a/scripts/ci/e2e/real.spec.cjs']);
      await expect.poll(async () => {
        const trend = await rpc('browser', 'GetTrafficTrend');
        return (trend.buckets || []).reduce((sum, b) => sum + BigInt(b.uploadBytes || 0) + BigInt(b.downloadBytes || 0), 0n) > 0n;
      }, { timeout: 120_000, intervals: [3000, 5000] }).toBe(true);
      const results = [];
      for (const seconds of [600, 900, 1200, 1800]) {
        const trend = await rpc('browser', 'GetTrafficTrend', { window: '86400s', interval: `${seconds}s` });
        expect(trend.requestedInterval).toBe(`${seconds}s`);
        expect(trend.interval).toBe(`${seconds}s`);
        expect(['complete', 'partial']).toContain(trend.coverage);
        expect(trend.buckets).toHaveLength(86400 / seconds);
        expect(trend.dataEnd).toBeTruthy();
        expect(trend.accountingThrough).toBeTruthy();
        for (let i = 1; i < trend.buckets.length; i++) {
          expect(Date.parse(trend.buckets[i].startTime) - Date.parse(trend.buckets[i - 1].startTime)).toBe(seconds * 1000);
        }
        results.push(trend);
      }
      const billing = await rpc('dashboard', 'GetDashboardCharts', { charts: ['DASHBOARD_CHART_TRAFFIC'], rankingLimit: 5 });
      expect(billing.charts.traffic.error || '').toBe('');
      expect(billing.charts.traffic.todayError || '').toBe('');
      expect(billing.charts.traffic.trendError || '').toBe('');
      expect(billing.charts.traffic.daily).toHaveLength(30);
      expect(billing.charts.traffic.daily.at(-1).available).not.toBe(false);
      await page.goto('/admin');
      const live = page.locator('section').filter({ has: page.getByText('Live traffic over the last 24 hours', { exact: true }) });
      const daily = page.locator('section').filter({ has: page.getByText('Daily billable traffic', { exact: true }) });
      await expect(live).toBeVisible();
      await expect(live.getByText('Upload and download totals in 15-minute intervals')).toBeVisible();
      await expect(daily).toBeVisible();
      await expect(live.getByText('Data unavailable', { exact: true })).toHaveCount(0);
      await expect(daily.getByText('Data unavailable', { exact: true })).toHaveCount(0);
      await page.screenshot({ path: path.join(artifacts, 'traffic-and-billing.png'), fullPage: true });
      fs.writeFileSync(path.join(artifacts, 'traffic-and-billing.json'), JSON.stringify({ trends: results, billing }, null, 2));
    });

    await stage(archiveStage, async () => {
      // Public settings, not forged timestamps or seeded history, shorten the
      // fixture rotation. All samples still come from the installed Agent.
      await request('/api/admin/settings/', { metric_hot_window_minutes: 1, metric_hot_retention_minutes: 1, metric_archive_segment_minutes: 1 });
      let storage;
      await expect.poll(() => {
        storage = JSON.parse(execFileSync('python3', ['scripts/ci/e2e/check-telemetry-retirement.py'], { encoding: 'utf8' }));
        return storage.complete_archives;
      }, { timeout: 210_000, intervals: [5000] }).toBeGreaterThan(0);
      const end = new Date();
      const start = new Date(end.getTime() - 20 * 60_000);
      const history = await rpc('metrics', 'QueryMetrics', {
        agentIds: [agentId], metrics: ['cpu.usage'], startTime: start.toISOString(), endTime: end.toISOString(), maxPoints: 100, downsample: true,
      });
      expect(history.series?.some(series => series.queryPoints?.some(point => Number(point.sampleCount) > 0))).toBe(true);
      let csvBytes = 0;
      if (!skipCSV) {
        const created = await (await request('/api/admin/history/export', {
          uuid: agentId, category: 'resource', mode: 'raw', start: start.toISOString(), end: end.toISOString(),
        })).json();
        expect(created.data?.id).toBeTruthy();
        let job;
        await expect.poll(async () => {
          job = (await (await request(`/api/admin/history/export/${created.data.id}`, undefined, { method: 'GET' })).json()).data;
          if (job.status === 'failed') throw new Error(job.error);
          return job.status;
        }, { timeout: 90_000 }).toBe('done');
        const csv = await (await request(`/api/admin/history/export/${job.id}/download`, undefined, { method: 'GET' })).body();
        expect(csv.toString('utf8').split('\n').length).toBeGreaterThan(2);
        fs.writeFileSync(path.join(artifacts, 'real-history.csv'), csv);
        csvBytes = csv.length;
      }
      fs.writeFileSync(path.join(artifacts, 'real-storage-roundtrip.json'), JSON.stringify({ ...storage, csvBytes, csv_scenarios: !skipCSV }, null, 2));
    });

    await stage(backupStage, async () => {
      const withoutCode = await request(backupURL, undefined, { method: 'GET', allowFailure: true });
      expect(withoutCode.status()).toBe(401);
      expect((await withoutCode.json()).message).toBe('2FA code is required');
      const invalidCode = await request(backupURL, undefined, { method: 'GET', allowFailure: true, headers: { 'X-2FA-Code': 'invalid' } });
      expect(invalidCode.status()).toBe(401);
      const backupTOTPCounter = await downloadFullBackup();
      if (skipCSV) {
        await saveRestoreFixture(backupTOTPCounter);
        fs.writeFileSync(path.join(artifacts, 'database-scenario-scope.json'), JSON.stringify({
          database_only: true, csv_scenarios: false, totp_protected_backup: true,
          completed: [...completedSteps, backupStage],
        }, null, 2));
      }
    });

    await stage('background export UI: durable pause, refresh, network recovery and ready-only download', async () => {
      await page.goto('/admin/pprof');
      const card = page.getByTestId('history-export-card');
      await expect(card).toBeVisible();
      await expect.poll(async () => (await (await request('/api/admin/history/export/retention', undefined, { method: 'GET' })).json()).data.worker_available,
        { timeout: 60_000 }).toBe(true);
      await expect(card.getByTestId('create-background-export')).toBeEnabled();
      // Freeze the real process, keeping its transient unit/configuration. No
      // forged worker heartbeat or task state is written by the test.
      execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGSTOP', 'komari-e2e-export.service']);
      let id;
      try {
        const response = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/admin/history/export');
        await card.getByTestId('create-background-export').click();
        const created = await (await response).json();
        expect(created.data?.mode).toBe('raw'); expect(created.data?.format_version).toBe(2); id = created.data.id;
        const row = page.getByTestId(`export-job-${id}`);
        await expect(row).toBeVisible();
        await row.getByRole('button', { name: 'Pause', exact: true }).click();
        await expect(row).toContainText('Paused');
        await page.reload(); await expect(page.getByTestId(`export-job-${id}`)).toContainText('Paused');
        await context.setOffline(true);
        await card.getByRole('button', { name: 'Refresh tasks', exact: true }).click();
        await expect(card.getByRole('alert')).toContainText('retrying automatically');
        await context.setOffline(false);
        await card.getByRole('button', { name: 'Refresh tasks', exact: true }).click();
        await expect(page.getByTestId(`export-job-${id}`)).toContainText('Paused');
      } finally {
        await context.setOffline(false);
        execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGCONT', 'komari-e2e-export.service']);
      }
      await page.getByTestId(`export-job-${id}`).getByRole('button', { name: 'Resume', exact: true }).click();
      let job;
      await expect.poll(async () => {
        job = (await (await request(`/api/admin/history/export/${id}`, undefined, { method: 'GET' })).json()).data;
        if (job.status === 'failed' || job.status === 'cancelled') throw new Error(JSON.stringify(job));
        return job.status;
      }, { timeout: 180_000, intervals: [2000, 5000] }).toBe('done');
      await expect(page.getByTestId(`export-job-${id}`)).toContainText('Complete: 100%');
      const first = await request(`/api/admin/history/export/${id}/download`, undefined, { method: 'GET' });
      const bytes = await first.body();
      expect(sha256(bytes)).toBe(job.sha256); expect(first.headers()['x-export-format-version']).toBe('2');
      expect(sha256(await (await request(`/api/admin/history/export/${id}/download`, undefined, { method: 'GET' })).body())).toBe(job.sha256);
      expect(bytes.toString('utf8')).toContain('observation_id,observed_at,received_at,entity_id,metric,tags,labels,value,unit');
      fs.writeFileSync(path.join(artifacts, 'background-export-ui.json'), JSON.stringify(job, null, 2));
      await page.screenshot({ path: path.join(artifacts, 'background-export-ui.png'), fullPage: true });
    });

    await stage('all CSV modes and v1 units, real worker restart, queued cancellation and filesystem-failure retry', async () => {
      const end = new Date(); const start = new Date(end.getTime() - 30 * 60_000);
      const create = async extra => (await (await request('/api/admin/history/export', {
        uuid: agentId, category: 'network', start: start.toISOString(), end: end.toISOString(), ...extra,
      })).json()).data;
      const wait = async id => {
        let result;
        await expect.poll(async () => {
          result = (await (await request(`/api/admin/history/export/${id}`, undefined, { method: 'GET' })).json()).data;
          if (result.status === 'failed' || result.status === 'cancelled') throw new Error(JSON.stringify(result));
          return result.status;
        }, { timeout: 180_000, intervals: [2000, 5000] }).toBe('done'); return result;
      };
      const proofs = [];
      for (const extra of [{ mode: 'summary', interval_seconds: 60, aggregation: 'avg' }, { mode: 'raw' }, {}, { mode: 'sample30s', format_version: 2 }]) {
        const created = await create(extra); expect(created.id).toBeTruthy();
        const job = await wait(created.id);
        const bytes = await (await request(`/api/admin/history/export/${job.id}/download`, undefined, { method: 'GET' })).body();
        expect(sha256(bytes)).toBe(job.sha256);
        const text = bytes.toString('utf8');
        if (extra.mode === 'summary') expect(text).toContain('sample_count,output_interval_seconds,source_precision,coverage');
        else if (extra.mode === 'raw') expect(text).toContain('observation_id,observed_at,received_at,entity_id,metric,tags,labels,value,unit');
        else if (!extra.mode) { expect(job.format_version).toBe(1); expect(text).toContain('Total downloaded (GiB)'); expect(text).toContain('Network inbound (KiB/s)'); }
        else { expect(job.format_version).toBe(2); expect(text).toContain('net.in.rate'); }
        proofs.push({ job, bytes: bytes.length });
      }
      await expect.poll(async () => (await (await request('/api/admin/history/export/retention', undefined, { method: 'GET' })).json()).data.worker_available).toBe(true);
      execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGSTOP', 'komari-e2e-export.service']);
      let cancelled;
      try {
        // A completed identical request is intentionally deduplicated. Give
        // this new queued task its own immutable time range before checking
        // that it cannot download and can be cancelled while the worker stops.
        cancelled = await create({ mode: 'raw', end: new Date(end.getTime()-2).toISOString() });
        const denied = await request(`/api/admin/history/export/${cancelled.id}/download`, undefined, { method: 'GET', allowFailure: true });
        expect(denied.status()).toBe(409);
        await request(`/api/admin/history/export/${cancelled.id}/cancel`, {});
        expect((await (await request(`/api/admin/history/export/${cancelled.id}`, undefined, { method: 'GET' })).json()).data.status).toBe('cancel_requested');
      } finally { execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGCONT', 'komari-e2e-export.service']); }
      await expect.poll(async () => (await (await request(`/api/admin/history/export/${cancelled.id}`, undefined, { method: 'GET' })).json()).data.status).toBe('cancelled');
      await expect.poll(async () => (await (await request('/api/admin/history/export/retention', undefined, { method: 'GET' })).json()).data.worker_available).toBe(true);
      execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGSTOP', 'komari-e2e-export.service']);
      let failed, blocked;
      try {
        failed = await create({ mode: 'raw', category: 'latency' });
        blocked = path.join(root, 'panel/data/exports-v2', `${failed.id}.csv.part`);
        fs.mkdirSync(blocked);
      } finally { execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGCONT', 'komari-e2e-export.service']); }
      await expect.poll(async () => (await (await request(`/api/admin/history/export/${failed.id}`, undefined, { method: 'GET' })).json()).data.status,
        { timeout: 90_000 }).toBe('failed');
      fs.rmdirSync(blocked); // Exactly the empty directory created by this test.
      await page.getByTestId('history-export-card').getByRole('button', { name: 'Refresh tasks', exact: true }).click();
      await page.getByTestId(`export-job-${failed.id}`).getByRole('button', { name: 'Retry from checkpoint', exact: true }).click();
      execFileSync('sudo', ['systemctl', 'restart', 'komari-e2e-export.service'], { timeout: 30_000 });
      const recovered = await wait(failed.id); expect(recovered.retries).toBe(1);
      const outsider = await context.browser().newContext({ baseURL: base });
      try { expect([401, 403]).toContain((await outsider.request.get(`/api/admin/history/export/${recovered.id}/download`)).status()); }
      finally { await outsider.close(); }
      fs.writeFileSync(path.join(artifacts, 'background-export-modes.json'), JSON.stringify({ proofs, cancelled, recovered }, null, 2));
      // The portable full backup must include ready tasks of every output type
      // and a genuinely paused queue entry. Stop only after the worker is idle,
      // so the backup never waits on a process frozen while holding its lock.
      await expect.poll(() => JSON.parse(fs.readFileSync(path.join(root, 'panel/data/exports-v2/worker.json'))).active_job || '').toBe('');
      execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGSTOP', 'komari-e2e-export.service']);
      let backupTOTPCounter;
      try {
        const pausedBackup = await create({ mode: 'raw', category: 'resource', end: new Date(end.getTime()-1000).toISOString() });
        expect(pausedBackup.id).toBeTruthy();
        await request(`/api/admin/history/export/${pausedBackup.id}/pause`, {});
        expect((await (await request(`/api/admin/history/export/${pausedBackup.id}`, undefined, { method: 'GET' })).json()).data.status).toBe('paused');
        backupTOTPCounter = await downloadFullBackup();
        fs.writeFileSync(path.join(root, 'export-restore-proof.json'), JSON.stringify({ ready: proofs.map(p=>p.job), paused: pausedBackup }));
      } finally { execFileSync('sudo', ['systemctl', 'kill', '--kill-whom=all', '--signal=SIGCONT', 'komari-e2e-export.service']); }
      await saveRestoreFixture(backupTOTPCounter);
    });
  } finally {
    fs.writeFileSync(path.join(artifacts, 'browser-events.json'), JSON.stringify(events, null, 2));
    fs.writeFileSync(path.join(artifacts, 'browser-metrics.json'), JSON.stringify(metrics, null, 2));
    await info.attach('browser-events', { body: JSON.stringify(events, null, 2), contentType: 'application/json' });
    await page.screenshot({ path: info.outputPath('last-state.png'), fullPage: true }).catch(() => {});
  }
});
