package public

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeLoginBridgePrecedesThemeAndIsIdempotent(t *testing.T) {
	document := `<html><HEAD><script src="theme.js"></script></HEAD><body></body></html>`
	got := injectNativeLoginBridge(document)
	if strings.Index(got, nativeLoginBridgeMarker) > strings.Index(got, `src="theme.js"`) {
		t.Fatal("native login bridge installed after theme")
	}
	if !strings.Contains(got, nativeLoginBridgeMarker) || injectNativeLoginBridge(got) != got {
		t.Fatal("missing or duplicate login bridge")
	}
}

func TestNativeLoginBridgeRuntimeBehavior(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	bridgePath, err := filepath.Abs("native_login_bridge.js")
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(t.TempDir(), "test_native_login_bridge.mjs")
	harness := `
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const bridgeSource = fs.readFileSync(process.argv[2], "utf8");

function createEnv(fetchImpl) {
  const navigations = [];
  const listeners = new Map();
  let timerId = 0;
  const timers = new Map();
  const XHR = function () {
    this._listeners = new Map();
    this._headers = {};
    this.readyState = 0;
    this.status = 0;
    this.responseText = "";
    this.response = "";
    this.responseType = "";
  };
  XHR.prototype.addEventListener = function (type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  };
  XHR.prototype.dispatchEvent = function (ev) {
    const list = this._listeners.get(ev.type) || [];
    for (const fn of list) {
      let stopped = false;
      ev.stopImmediatePropagation = () => { stopped = true; };
      fn.call(this, ev);
      if (stopped) break;
    }
  };
  XHR.prototype.open = function (method, url) {
    this._opened = { method, url };
    this.readyState = 1;
  };
  XHR.prototype.setRequestHeader = function (k, v) { this._headers[k.toLowerCase()] = v; };
  XHR.prototype.send = function (body) { this._sent = body; };

  const win = {
    __komariNativeLoginBridge: false,
    location: { origin: "https://panel.example", href: "https://panel.example/login", assign: (u) => navigations.push(u) },
    fetch: fetchImpl,
    XMLHttpRequest: XHR,
    addEventListener: (t, fn) => {
      if (!listeners.has(t)) listeners.set(t, []);
      listeners.get(t).push(fn);
    },
    removeEventListener: (t, fn) => {
      const arr = listeners.get(t) || [];
      listeners.set(t, arr.filter((x) => x !== fn));
    },
  };
  const ctx = vm.createContext({
    window: win,
    XMLHttpRequest: XHR,
    URL,
    Response,
    Request,
    Headers,
    Event: class { constructor(type) { this.type = type; } },
    queueMicrotask,
    setTimeout: (fn, ms) => {
      const id = ++timerId;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
    console,
  });
  vm.runInContext(bridgeSource, ctx);
  return { win, XHR, navigations, timers, runTimers: () => { for (const [id, t] of [...timers]) { timers.delete(id); t.fn(); } } };
}

// 1. 2xx preauth with blocked navigation resolves bounded 409 instead of hanging forever.
{
  const env = createEnv(async () => new Response(JSON.stringify({ authenticated: false, providers: ["totp"] }), { status: 200, headers: { "Content-Type": "application/json" } }));
  const pending = env.win.fetch("/api/login", { method: "POST", body: JSON.stringify({ username: "admin", password: "pw" }) });
  for (let i = 0; i < 20; i++) await Promise.resolve();
  assert.deepEqual(env.navigations, ["/login/verify"]);
  assert.ok(env.timers.size >= 1, "expected navigation grace timer");
  env.runTimers();
  const res = await pending;
  assert.equal(res.status, 409);
  const body = await res.json();
  assert.equal(body.status, "error");
}

// 2. Non-string method does not throw TypeError.
{
  const env = createEnv(async () => new Response("ok", { status: 200 }));
  const res = await env.win.fetch("/other", { method: 123 });
  assert.equal(res.status, 200);
}

// 3. XHR finish() error ("No available second factor") preserves exact message.
{
  const env = createEnv(async () => new Response("", { status: 200 }));
  const xhr = new env.XHR();
  xhr.open("POST", "/api/login");
  xhr.send(JSON.stringify({ username: "admin", password: "pw" }));
  xhr.readyState = 4;
  xhr.status = 200;
  xhr.responseText = JSON.stringify({ authenticated: false, providers: [] });
  xhr.dispatchEvent({ type: "readystatechange" });
  assert.equal(xhr.status, 409);
  assert.equal(JSON.parse(xhr.responseText).message, "No available second factor");
}

// 4. XHR non-2xx HTML response is not rewritten to synthetic 409.
{
  const env = createEnv(async () => new Response("", { status: 200 }));
  const xhr = new env.XHR();
  xhr.open("POST", "/api/login");
  xhr.send(JSON.stringify({ username: "admin", password: "pw" }));
  xhr.readyState = 4;
  xhr.status = 502;
  xhr.responseText = "<html>Bad Gateway</html>";
  xhr.dispatchEvent({ type: "readystatechange" });
  assert.equal(xhr.status, 502);
  assert.equal(xhr.responseText, "<html>Bad Gateway</html>");
}

// 5. XHR send("not-json") does not throw synchronously and dispatches 400 error.
{
  const env = createEnv(async () => new Response("", { status: 200 }));
  const xhr = new env.XHR();
  let events = [];
  xhr.addEventListener("readystatechange", () => events.push("rs:" + xhr.readyState + ":" + xhr.status));
  xhr.addEventListener("load", () => events.push("load"));
  xhr.addEventListener("loadend", () => events.push("loadend"));
  xhr.open("POST", "/api/login");
  xhr.send("not-json");
  assert.equal(xhr._sent, undefined, "invalid JSON must not be sent upstream");
  await new Promise((r) => queueMicrotask(r));
  await new Promise((r) => queueMicrotask(r));
  assert.equal(xhr.status, 400);
  assert.equal(xhr.readyState, 4);
  assert.deepEqual(events, ["rs:4:400", "load", "loadend"]);
}

console.log("NATIVE_LOGIN_BRIDGE_TESTS_OK");
`
	if err := os.WriteFile(scriptPath, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", scriptPath, bridgePath).CombinedOutput()
	if err != nil {
		t.Fatalf("node harness failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "NATIVE_LOGIN_BRIDGE_TESTS_OK") {
		t.Fatalf("unexpected output: %s", string(out))
	}
}
