import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const webRoot = process.env.KOMARI_TEST_WEB_ROOT ?? fileURLToPath(new URL("../../third_party/komari-web/", import.meta.url));
const requireWeb = createRequire(join(webRoot, "package.json"));
const requireBrowser = process.env.KOMARI_TEST_PLAYWRIGHT_ROOT
  ? createRequire(join(process.env.KOMARI_TEST_PLAYWRIGHT_ROOT, "package.json"))
  : requireWeb;
const { createServer } = await import(pathToFileURL(requireWeb.resolve("vite")).href);
const { chromium } = requireBrowser("playwright");

const pages = {
  "domain-watch": "admin.html",
  "cf-ddns": "admin.html",
  "cloudflare-ddns": "web/index.html",
  "komari-daily-weekly-reports": "reports.html",
  "load-notification": "admin.html",
  "komari-traffic-pool": "admin.html",
  "unlock-test": "pages/matrix.html",
};
const parent = `<!doctype html><div id="root"></div><script type="module">
  import { createElement as h } from 'react';
  import { createRoot } from 'react-dom/client';
  import { useLegacyPluginPageBridge } from '/src/utils/legacyPluginPageBridge.ts';
  const short = location.pathname.slice(1);
  const file = ${JSON.stringify(pages)}[short];
  function App() {
    const { iframe, nonce } = useLegacyPluginPageBridge(short, file);
    return nonce ? h('iframe', { ref: iframe, sandbox: 'allow-scripts allow-forms allow-modals',
      style: { width: '100%', height: 'calc(100vh - 96px)', border: 0 },
      src: '/api/admin/plugin/'+short+'/'+file+'#komariBridge='+nonce }) : null;
  }
  createRoot(document.getElementById('root')).render(h(App));
</script>`;

const server = await createServer({
  root: webRoot,
  configFile: false,
  optimizeDeps: { noDiscovery: true, include: ["react", "react-dom/client"] },
  server: { host: "127.0.0.1", port: 0, proxy: { "/api/admin/": {
    target: process.argv[2],
    headers: { "X-Test-Admin": "yes" },
  } } },
  plugins: [{
    name: "original-plugin-page-fixture",
    configureServer(fixture) {
      fixture.middlewares.use(async (request, response, next) => {
        if (!Object.hasOwn(pages, request.url?.slice(1))) return next();
        const html = await fixture.transformIndexHtml(request.url, parent);
        response.setHeader("Content-Type", "text/html");
        response.end(html);
      });
    },
  }],
});

let browser;
try {
  await server.listen();
  const origin = new URL(server.resolvedUrls.local[0]).origin;
  browser = await chromium.launch({ channel: process.env.KOMARI_TEST_BROWSER_CHANNEL, headless: true });
  for (const short of Object.keys(pages)) {
    const page = await browser.newPage();
    page.setDefaultTimeout(12_000);
    const calls = [];
    const bridgeHeaders = [];
    const errors = [];
    const forbidden = [];
    const failedAssets = [];
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => {
      if (message.type() === "error") process.stderr.write(`${short}: ${message.text()}\n`);
    });
    page.on("request", request => {
      const url = new URL(request.url());
      if (url.pathname === "/api/admin/plugin-page/bridge") {
        bridgeHeaders.push(request.allHeaders().catch(error => ({ error: error.message })));
        calls.push(request.postDataJSON());
      } else if (url.origin !== origin || (url.pathname.startsWith("/api/") && !url.pathname.startsWith(`/api/admin/plugin/${short}/`))) {
        forbidden.push(request.url());
      }
    });
    page.on("response", response => {
      if (new URL(response.url()).pathname.startsWith(`/api/admin/plugin/${short}/`) && response.status() >= 400) {
        failedAssets.push(response.url());
      }
    });
    await page.goto(`${origin}/${short}`);
    const frame = page.frameLocator("iframe");
    const waitsFor = (method, target) => page.waitForResponse(response => {
      if (new URL(response.url()).pathname !== "/api/admin/plugin-page/bridge") return false;
      const request = response.request().postDataJSON();
      return target ? request.http?.method === method && request.http?.target.startsWith(target)
        : request.request?.method === `plugin:${short}:${method}`;
    }).catch(error => {
      const operations = calls.map(call => call.request?.method ?? call.http?.method);
      throw new Error(`${short}: waiting for ${method}${target ? ` ${target}` : ""}; bridge operations: ${operations.join(", ")}; page errors: ${errors.join(", ")}`, { cause: error });
    });

    if (short === "domain-watch") {
      await frame.locator("#domain").fill("not_a_domain");
      await Promise.all([waitsFor("GET", "/api/plugin/whois?"), frame.locator("#btn").click()]);
      await frame.getByText(/查询失败/).waitFor();
      const [check] = await Promise.all([waitsFor("POST", "/api/plugin/domainwatch/check"), frame.locator("#check-domains").click()]);
      assert.equal(check.status(), 200);
      await Promise.all([waitsFor("POST", "/api/plugin/domainwatch/test-notify"), frame.locator("#test-notification").click()]);
      assert.equal(calls.filter(call => call.http?.target.endsWith("test-notify")).length, 1);
    } else if (short === "cf-ddns") {
      await frame.locator("#add").click();
      await frame.locator("#fName").fill("fixture.example.com");
      await frame.locator("#fSource").selectOption("ddns-visible");
      const [saved] = await Promise.all([waitsFor("PUT", "/cf-ddns/records"), frame.locator("#save").click()]);
      assert.equal(saved.status(), 200);
      await frame.getByText("fixture.example.com", { exact: true }).waitFor();
      await Promise.all([waitsFor("POST", "/cf-ddns/sync"), frame.locator("#sync").click()]);
      await frame.locator("#tabLogs").click();
      page.once("dialog", dialog => dialog.accept());
      await Promise.all([waitsFor("DELETE", "/cf-ddns/logs"), frame.locator("#logClear").click()]);
    } else if (short === "cloudflare-ddns") {
      await frame.getByText("已保存凭据", { exact: true }).waitFor();
      await frame.getByText("0123456789abcdef0123456789abcdef", { exact: true }).waitFor();
      assert.equal(await frame.locator("#key").inputValue(), "");
    } else if (short === "komari-daily-weekly-reports") {
      await frame.locator("#date").fill("2026-10-25");
      const [response] = await Promise.all([waitsFor("POST", "/api/plugins/komari-daily-weekly-reports/action"), frame.locator("#preview").click()]);
      assert.equal(response.status(), 200);
      await frame.getByText(/操作已完成/).waitFor();
    } else if (short === "load-notification") {
      await frame.locator("#newRuleButton").click();
      await frame.locator("#ruleName").fill("Browser load fixture");
      await frame.locator("#ruleMetric").selectOption("cpu.usage");
      await frame.locator("#ruleThreshold").fill("80");
      const [response] = await Promise.all([waitsFor("saveRule"), frame.locator("#saveRuleButton").click()]);
      assert.ok(!(await response.json()).error);
      await frame.getByText("Browser load fixture", { exact: true }).waitFor();
    } else if (short === "komari-traffic-pool") {
      await frame.locator("#newButton").click();
      await frame.locator('[data-field="name"]').fill("Browser traffic fixture");
      await frame.locator('[data-field="metric"]').selectOption("billed");
      await frame.locator('[data-node-id="ddns-visible"]').check();
      const [response] = await Promise.all([waitsFor("saveGroups"), frame.locator("#saveEditorButton").click()]);
      assert.ok(!(await response.json()).error);
      await frame.getByRole("heading", { name: "Browser traffic fixture" }).waitFor();
    } else if (short === "unlock-test") {
      await frame.getByText("DNS source", { exact: true }).waitFor();
      const [response] = await Promise.all([waitsFor("POST", "/api/plugin/unlock-test/probe"), frame.locator("#probeVisibleBtn").click()]);
      assert.equal(response.status(), 200);
      await frame.getByText("探测任务已提交").waitFor();
    }
    assert.ok(calls.length > 0);
    for (const headers of await Promise.all(bridgeHeaders)) assert.equal(headers.origin, origin);
    assert.equal(await page.evaluate(() => document.querySelector("iframe").contentDocument), null);
    assert.deepEqual(errors, []);
    assert.deepEqual(forbidden, []);
    assert.deepEqual(failedAssets, []);
    console.log(`PASS: ${short} original page and operations`);
    await page.close();
  }
} finally {
  await browser?.close();
  await server.close();
}
