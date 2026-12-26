// Compatibility for public themes that still POST /api/login. Opening a dialog
// does nothing. Only a submitted password starts the same native cookie-bound
// ceremony used by the system UI. No password, OTP or token crosses documents.
(() => {
  "use strict";
  if (window.__komariNativeLoginBridge) return;
  window.__komariNativeLoginBridge = true;
  const endpoint = "/komari.credential.v1.PasswordLoginService/BeginPasswordLogin";
  const originalFetch = window.fetch;
  const legacyEndpoint = (value) => {
    try {
      const url = new URL(value instanceof Request ? value.url : value, window.location.href);
      return url.origin === window.location.origin && url.pathname === "/api/login";
    } catch { return false; }
  };
  const credentials = (body) => {
    const value = JSON.parse(body);
    if (typeof value?.username !== "string" || typeof value.password !== "string") throw new Error("Username and password are required");
    return JSON.stringify({ username: value.username, password: value.password });
  };
  const finish = (result) => {
    if (result.authenticated === true) {
      window.location.assign("/admin/dashboard");
      return;
    }
    if (!Array.isArray(result.providers) || !result.providers.length) throw new Error("No available second factor");
    // The HttpOnly service cookie is the only authority across documents.
    // No browser storage, client clock, URL credential or password replay.
    window.location.assign("/login/verify");
  };
  const failure = (message, status = 400) => new Response(JSON.stringify({ status: "error", message }), { status, headers: { "Content-Type": "application/json" } });
  const waitForNavigation = (result, status) => new Promise((resolve) => {
    let done = false;
    const cleanup = () => {
      clearTimeout(timer);
      if (typeof window.removeEventListener === "function") {
        window.removeEventListener("pagehide", onUnload);
        window.removeEventListener("beforeunload", onUnload);
      }
    };
    const onUnload = () => {
      if (done) return;
      done = true;
      cleanup();
    };
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      cleanup();
      if (result.authenticated === true) {
        resolve(new Response(JSON.stringify(result), { status: status || 200, headers: { "Content-Type": "application/json" } }));
      } else {
        resolve(failure("Navigation did not complete; please reload and continue login", 409));
      }
    }, 4000);
    if (typeof window.addEventListener === "function") {
      window.addEventListener("pagehide", onUnload);
      window.addEventListener("beforeunload", onUnload);
    }
  });
  window.fetch = async function (input, init) {
    const rawMethod = init?.method ?? (input instanceof Request ? input.method : "GET");
    const method = String(rawMethod || "GET").toUpperCase();
    if (!legacyEndpoint(input) || method !== "POST") return originalFetch.call(this, input, init);
    try {
      const body = init?.body ?? (input instanceof Request ? await input.clone().text() : "");
      const response = await originalFetch.call(window, endpoint, {
        method: "POST", credentials: "same-origin", redirect: "error",
        headers: { "Content-Type": "application/json", "Connect-Protocol-Version": "1" },
        signal: init?.signal ?? (input instanceof Request ? input.signal : undefined), body: credentials(body),
      });
      const result = await response.json();
      if (!response.ok) return failure(result.message || "Login failed", response.status);
      finish(result);
      // Wait briefly for navigation to unload the page without hanging forever
      // if navigation is blocked, and never misreport preauthentication as success.
      return waitForNavigation(result, response.status);
    } catch (error) {
      if (error?.name === "AbortError") throw error;
      return failure("Unable to continue login: " + (error instanceof Error ? error.message : "request failed"));
    }
  };

  // XHR themes use the same endpoint and body adapter. Register before their
  // load handlers and suppress success events during the document handoff.
  const open = XMLHttpRequest.prototype.open;
  const send = XMLHttpRequest.prototype.send;
  const setRequestHeader = XMLHttpRequest.prototype.setRequestHeader;
  const requests = new WeakMap();
  const overrideXHRResponse = (xhr, state, status, message) => {
    state.overridden = true;
    const failed = { status: "error", message };
    Object.defineProperty(xhr, "readyState", { configurable: true, value: 4 });
    Object.defineProperty(xhr, "status", { configurable: true, value: status });
    Object.defineProperty(xhr, "responseText", { configurable: true, value: JSON.stringify(failed) });
    Object.defineProperty(xhr, "response", { configurable: true, value: xhr.responseType === "json" ? failed : JSON.stringify(failed) });
  };
  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    if (requests.get(this)?.overridden) {
      delete this.readyState; delete this.status; delete this.responseText; delete this.response;
    }
    requests.delete(this);
    if (String(method || "GET").toUpperCase() === "POST" && legacyEndpoint(url)) requests.set(this, { handled: false, navigating: false, overridden: false });
    const state = requests.get(this);
    if (state) {
      for (const name of ["readystatechange", "load", "loadend"]) this.addEventListener(name, (event) => {
        if (requests.get(this) !== state || this.readyState !== 4) return;
        if (!state.handled) {
          state.handled = true;
          if (this.status >= 200 && this.status < 300) {
            let result;
            try {
              result = this.responseType === "json" ? this.response : JSON.parse(this.responseText);
            } catch {
              // Invalid response metadata must never look like a full login.
              overrideXHRResponse(this, state, 409, "Unable to continue login; please retry");
              return;
            }
            try {
              finish(result);
              state.navigating = true;
            } catch (error) {
              const message = error instanceof Error && error.message ? error.message : "Unable to continue login; please retry";
              overrideXHRResponse(this, state, 409, message);
            }
          }
        }
        if (state.navigating) event.stopImmediatePropagation();
      });
    }
    const result = open.call(this, method, state ? endpoint : url, ...rest);
    if (state) {
      setRequestHeader.call(this, "Content-Type", "application/json");
      setRequestHeader.call(this, "Connect-Protocol-Version", "1");
    }
    return result;
  };
  XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
    if (requests.has(this) && ["content-type", "connect-protocol-version"].includes(name.toLowerCase())) return;
    return setRequestHeader.call(this, name, value);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const state = requests.get(this);
    if (state) {
      try {
        body = credentials(body);
      } catch (error) {
        const message = "Unable to continue login: " + (error instanceof Error ? error.message : "invalid request body");
        state.handled = true;
        overrideXHRResponse(this, state, 400, message);
        const schedule = typeof queueMicrotask === "function" ? queueMicrotask : (fn) => setTimeout(fn, 0);
        schedule(() => {
          if (requests.get(this) !== state) return;
          for (const type of ["readystatechange", "load", "loadend"]) {
            const event = typeof Event === "function" ? new Event(type) : { type };
            this.dispatchEvent(event);
          }
        });
        return;
      }
    }
    return send.call(this, body);
  };
})();
