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
  "load-notification": "admin.html",
  "komari-traffic-pool": "admin.html",
  "route-fixture": "admin.html",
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
    headers: { "X-Test-Admin": "yes", Cookie: "__Host-komari_session=page-test-session" },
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
  if (process.env.KOMARI_TEST_V1_BRIDGE_MODE === "binary") {
    const page = await browser.newPage();
    page.setDefaultTimeout(12_000);
    let rejectedToken;
    let renewals = 0;
    let dispatchedPosts = 0;
    await page.route("**/api/admin/plugin-page/bridge", async (route) => {
      const payload = route.request().postDataJSON();
      if (payload.renew) {
        renewals++;
        assert.equal(payload.token, rejectedToken);
      }
      if (payload.http?.method === "POST" && payload.http.target === "/original-route") {
        if (!rejectedToken) {
          rejectedToken = payload.token;
          await route.fulfill({ status: 403, headers: { "X-Komari-Plugin-Session": "invalid" } });
          return;
        }
        assert.notEqual(payload.token, rejectedToken);
        dispatchedPosts++;
      }
      await route.continue();
    });
    await page.goto(`${origin}/route-fixture`);
    const frame = page.frameLocator("iframe");
    const result = await frame.locator("body").evaluate(async () => {
      const blob = new Blob([new Uint8Array([0, 255, 254, 128, 65])], { type: "application/octet-stream" });
      const request = new Request(new URL("/original-route", location.href), {
        method: "POST", body: blob,
        headers: { Authorization: "Bearer iframe-only", "X-Extra": "do not forward" },
      });
      const response = await fetch(request);
      const route = await fetch(new URL("/bridge-item/node-17", location.href));
      const encodedRoute = await fetch(new URL("/bridge-item/%E6%96%B0%20node", location.href));
      const rpc = await fetch(new Request(new URL("/api/rpc2", location.href), {
        method: "POST", body: JSON.stringify({
          jsonrpc: "2.0", id: 1, method: "plugin:route-fixture:echo", params: { hello: "world" },
        }),
      }));
      return {
        status: response.status,
        contentType: response.headers.get("Content-Type"),
        bytes: Array.from(new Uint8Array(await response.arrayBuffer())),
        route: await route.text(),
        encodedRoute: await encodedRoute.text(),
        rpc: await rpc.json(),
      };
    });
    assert.deepEqual(result, { status: 200, contentType: "application/octet-stream", bytes: [0, 255, 254, 128, 65],
      route: "node-17", encodedRoute: "新 node", rpc: { jsonrpc: "2.0", id: 1, result: { hello: "world" } } });
    assert.equal(renewals, 1);
    assert.equal(dispatchedPosts, 1);
    console.log("PASS: cross-origin sandbox bridge preserved request and response bytes");
    await page.close();
  } else {
  for (const short of ["load-notification", "komari-traffic-pool"]) {
    const page = await browser.newPage();
    page.setDefaultTimeout(12_000);
    const calls = [];
    const bridgeHeaders = [];
    const errors = [];
    const forbidden = [];
    const failedAssets = [];
    const unexpectedResponses = [];
    let radixScriptRan = false;
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => {
      if (message.text().startsWith("[radix-theme] bridge loaded")) radixScriptRan = true;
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
      const url = new URL(response.url());
      if (url.pathname === "/foreign.js" || url.pathname === "/api/admin/system") {
        unexpectedResponses.push(response.url());
      }
      if (url.pathname.startsWith(`/api/admin/plugin/${short}/`) && response.status() >= 400) {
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

    if (short === "load-notification") {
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
      await frame.locator('[data-field="metric"]').selectOption("both");
      await frame.locator('[data-node-id="ddns-visible"]').check();
      const [response] = await Promise.all([waitsFor("saveGroups"), frame.locator("#saveEditorButton").click()]);
      assert.ok(!(await response.json()).error);
      await frame.getByRole("heading", { name: "Browser traffic fixture" }).waitFor();
    }
    assert.ok(calls.length > 0);
    assert.ok(radixScriptRan, "the packaged Radix script executed");
    assert.ok(await frame.locator('link[href*="assets/radix-theme.css"]').evaluate(link => Boolean(link.sheet)));
    for (const headers of await Promise.all(bridgeHeaders)) assert.equal(headers.origin, origin);
    assert.equal(await page.evaluate(() => document.querySelector("iframe").contentDocument), null);
    assert.deepEqual(forbidden, []);
    const restrictions = await frame.locator("body").evaluate(async body => {
      const violations = [];
      document.addEventListener("securitypolicyviolation", event => violations.push(event.effectiveDirective));
      const foreignScript = document.createElement("script");
      const blockedScript = new Promise(resolve => {
        foreignScript.onload = () => resolve(false);
        foreignScript.onerror = () => resolve(true);
      });
      foreignScript.src = new URL("/foreign.js", location.href.replace("127.0.0.1", "localhost")).href;
      body.append(foreignScript);

      const dialog = document.createElement("dialog");
      const dialogForm = document.createElement("form");
      dialogForm.method = "dialog";
      const field = document.createElement("input");
      field.required = true;
      dialogForm.append(field);
      dialog.append(dialogForm);
      body.append(dialog);
      dialog.showModal();
      dialogForm.requestSubmit();
      const validated = dialog.open;
      field.value = "valid";
      dialogForm.requestSubmit();
      const closed = !dialog.open;
      dialog.remove();

      const coreSubmission = document.createElement("form");
      coreSubmission.action = "/api/admin/system";
      coreSubmission.method = "post";
      body.append(coreSubmission);
      coreSubmission.requestSubmit();
      const blocked = await blockedScript;
      await new Promise(resolve => setTimeout(resolve, 50));
      return { validated, closed, blocked, violations };
    });
    assert.equal(restrictions.validated, true);
    assert.equal(restrictions.closed, true);
    assert.equal(restrictions.blocked, true);
    assert.ok(restrictions.violations.includes("script-src-elem"));
    assert.ok(restrictions.violations.includes("form-action"));
    // These original pages attempt to inherit the outer theme by reading
    // parent.document. Preserve the sandbox and verify the operations above.
    const sandboxThemeError = error => error.includes("named property 'document' from 'Window'") &&
      error.includes("lacks the \"allow-same-origin\" flag");
    assert.deepEqual(errors.filter(error => !sandboxThemeError(error)), []);
    // Chromium may announce the script request before CSP rejects it.
    assert.ok(forbidden.every(url => new URL(url).pathname === "/foreign.js"));
    assert.deepEqual(unexpectedResponses, []);
    assert.deepEqual(failedAssets, []);
    console.log(`PASS: ${short} original page and operations`);
    await page.close();
  }
  }
} finally {
  await browser?.close();
  await server.close();
}
