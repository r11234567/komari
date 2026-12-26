(() => {
  const nonce = new URLSearchParams(location.hash.slice(1)).get("komariBridge");
  const pluginShort = String(document.currentScript.dataset.short || "").trim().toLowerCase();
  const generation = document.currentScript.dataset.generation;
  const token = document.currentScript.dataset.session;
  const routes = (document.currentScript.dataset.routes || "").split("\n").filter(Boolean).map((key) => {
    const separator = key.indexOf(" ");
    return [key.slice(0, separator), key.slice(separator + 1).split("/")];
  });
  if (!nonce || window.parent === window) return;

  const parentOrigin = new URL(location.href).origin;
  const pending = new Map();
  let nextId = 0;
  let connect;
  const connected = new Promise((resolve) => { connect = resolve; });
  function attach(event) {
    if (event.source !== window.parent || event.origin !== parentOrigin ||
        event.data?.type !== "komari:v1-page-port" || event.data.nonce !== nonce ||
        event.ports.length !== 1) return;
    window.removeEventListener("message", attach);
    const port = event.ports[0];
    port.onmessage = ({ data }) => {
      const finish = pending.get(data?.id);
      if (finish) finish(data.response);
    };
    connect(port);
  }
  window.addEventListener("message", attach);
  window.parent.postMessage({ type: "komari:v1-page-ready", nonce, generation, token }, parentOrigin);

  const originalFetch = window.fetch.bind(window);
  function matchesRoute(method, pathname) {
    if (/%2f/i.test(pathname)) return false;
    let decoded;
    try {
      decoded = decodeURIComponent(pathname);
    } catch {
      return false;
    }
    if (/[\\:*%?#\p{Cc}]/u.test(decoded) || (decoded !== "/" && (decoded.endsWith("/") || decoded.includes("//")))) return false;
    const segments = decoded.split("/");
    if (segments.some((part) => part === "." || part === "..")) return false;
    return routes.some(([verb, pattern]) => verb === method && pattern.every((part, index) => {
      if (part.startsWith("*")) return index < segments.length;
      const value = segments[index];
      return part.startsWith(":") ? Boolean(value) : part === value;
    }) && (pattern.at(-1)?.startsWith("*") || pattern.length === segments.length));
  }
  function abortError() {
    if (typeof DOMException === "function") return new DOMException("The operation was aborted.", "AbortError");
    const err = new Error("The operation was aborted.");
    err.name = "AbortError";
    return err;
  }
  async function encodeBody(request, limit, signal) {
    if (signal?.aborted) throw abortError();
    if (!request.body) return "";
    const reader = request.body.getReader();
    let binary = "";
    try {
      for (;;) {
        if (signal?.aborted) {
          await reader.cancel().catch(() => {});
          throw abortError();
        }
        const { done, value } = await reader.read();
        if (signal?.aborted) {
          await reader.cancel().catch(() => {});
          throw abortError();
        }
        if (done) return btoa(binary);
        if (binary.length + value.byteLength > limit) {
          await reader.cancel();
          throw new TypeError("Plugin page request body is too large");
        }
        for (let offset = 0; offset < value.length; offset += 8192) {
          binary += String.fromCharCode(...value.subarray(offset, offset + 8192));
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  const reservedKomariHeaders = new Set([
    "x-komari-step-up", "x-komari-principal", "x-komari-signature",
    "x-komari-timestamp", "x-komari-nonce", "x-komari-body-mode",
    "x-komari-session",
  ]);
  const blockedHeaders = new Set(["x-real-ip", "x-bind-ticket", "x-install-token"]);
  const blockedHeaderPrefixes = [
    "x-forwarded-", "x-original-", "x-auth-", "x-api-key",
    "x-2fa-", "x-two-factor-", "x-otp", "x-csrf-", "x-xsrf-",
  ];
  function isOwnPluginKomariHeader(lower) {
    if (!pluginShort || !/^[a-z0-9-]+$/.test(pluginShort)) return false;
    const prefix = "x-" + pluginShort;
    return lower === prefix || lower.startsWith(prefix + "-");
  }
  function collectSafeHeaders(src) {
    const out = {};
    let count = 0;
    if (!src) return undefined;
    src.forEach((value, key) => {
      const lower = String(key).trim().toLowerCase();
      if (!/^x-[a-z0-9-]{1,62}$/.test(lower)) return;
      if (blockedHeaders.has(lower) || reservedKomariHeaders.has(lower) ||
          blockedHeaderPrefixes.some((p) => lower.startsWith(p))) return;
      if (lower.startsWith("x-komari-") && !isOwnPluginKomariHeader(lower)) return;
      if (count >= 16) return;
      out[lower] = String(value).slice(0, 256);
      count += 1;
    });
    return count > 0 ? out : undefined;
  }

  window.fetch = async (url, init) => {
    const rawMethod = init?.method ?? (url instanceof Request ? url.method : "GET");
    const method = String(rawMethod || "GET").toUpperCase();
    let parsed;
    try {
      parsed = new URL(url instanceof Request ? url.url : url, location.href);
    } catch {
      return originalFetch(url, init);
    }
    const local = parsed.origin === parentOrigin && !parsed.username && !parsed.password;
    const rpc = local && parsed.pathname === "/api/rpc2" && !parsed.search && method === "POST";
    const http = local && matchesRoute(method, parsed.pathname);
    if (!rpc && !http) return originalFetch(url, init);
    const signal = init?.signal ?? (url instanceof Request ? url.signal : undefined);
    if (signal?.aborted) throw abortError();
    const request = new Request(url instanceof Request ? url : parsed, init);
    const encoded = await encodeBody(request, rpc ? 120_000 : 80 * 1024, signal);
    if (signal?.aborted) throw abortError();
    const safeHeaders = !rpc ? collectSafeHeaders(request.headers) : undefined;
    const operation = !rpc ? { http: {
      method,
      target: parsed.pathname + parsed.search,
      contentType: request.headers.get("Content-Type") || "",
      bodyBase64: encoded,
      ...(safeHeaders ? { headers: safeHeaders } : {}),
    } } : { body: new TextDecoder().decode(Uint8Array.from(atob(encoded), (byte) => byte.charCodeAt(0))) };
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(abortError());
        return;
      }
      const id = ++nextId;
      let settled = false;
      let onAbort = null;
      const cleanup = () => {
        clearTimeout(timer);
        pending.delete(id);
        if (signal && onAbort) signal.removeEventListener("abort", onAbort);
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(new Error("Plugin page request timed out"));
      }, 30000);
      if (signal) {
        onAbort = () => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(abortError());
        };
        signal.addEventListener("abort", onAbort, { once: true });
      }
      pending.set(id, (response) => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          if (!rpc) {
            const { status, bodyBase64, contentType, headers: bridgedHeaders } = response;
            const body = status === 204 || status === 205 ? null :
              Uint8Array.from(atob(bodyBase64 || ""), (byte) => byte.charCodeAt(0));
            const resHeaders = new Headers();
            if (bridgedHeaders && typeof bridgedHeaders === "object") {
              for (const [k, v] of Object.entries(bridgedHeaders)) {
                if (typeof v === "string" && v !== "") resHeaders.set(k, v);
              }
            }
            if (!resHeaders.has("Content-Type")) {
              resHeaders.set("Content-Type", contentType || "application/octet-stream");
            }
            resolve(new Response(body, {
              status,
              headers: resHeaders,
            }));
          } else {
            resolve(new Response(JSON.stringify(response), { headers: { "Content-Type": "application/json" } }));
          }
        } catch (error) {
          reject(error);
        }
      });
      connected.then((port) => {
        if (settled || !pending.has(id) || signal?.aborted) return;
        port.postMessage({ id, ...operation });
      });
    });
  };

  const NativeXMLHttpRequest = window.XMLHttpRequest;
  if (typeof NativeXMLHttpRequest === "function") {
    function BridgedXMLHttpRequest() {
      const listeners = new Map();
      let requestHeaders = new Headers();
      let native = null;
      let bridged = false;
      let method = "GET";
      let targetUrl = "";
      let abortController = null;
      let sendSeq = 0;
      let responseHeaders = new Headers();

      this.UNSENT = 0;
      this.OPENED = 1;
      this.HEADERS_RECEIVED = 2;
      this.LOADING = 3;
      this.DONE = 4;

      this.readyState = 0;
      this.status = 0;
      this.statusText = "";
      this.responseURL = "";
      this.responseType = "";
      this.responseText = "";
      this.response = "";
      this.timeout = 0;
      this.withCredentials = false;
      this.onreadystatechange = null;
      this.onload = null;
      this.onerror = null;
      this.onabort = null;
      this.onloadend = null;
      this.upload = {};

      const emit = (type) => {
        const event = typeof Event === "function" ? new Event(type) : { type };
        const handler = this["on" + type];
        if (typeof handler === "function") handler.call(this, event);
        const set = listeners.get(type);
        if (set) {
          for (const fn of [...set]) {
            if (typeof fn === "function") fn.call(this, event);
            else if (fn && typeof fn.handleEvent === "function") fn.handleEvent(event);
          }
        }
      };

      this.addEventListener = (type, fn) => {
        if (!fn) return;
        let set = listeners.get(type);
        if (!set) {
          set = new Set();
          listeners.set(type, set);
        }
        set.add(fn);
      };

      this.removeEventListener = (type, fn) => {
        listeners.get(type)?.delete(fn);
      };

      this.open = (m, url, asyncFlag = true, user, password) => {
        sendSeq += 1;
        if (abortController) {
          const prev = abortController;
          abortController = null;
          prev.abort();
        }
        requestHeaders = new Headers();
        responseHeaders = new Headers();
        this.status = 0;
        this.statusText = "";
        this.responseText = "";
        this.response = "";
        this.responseURL = "";
        method = String(m || "GET").toUpperCase();
        targetUrl = String(url ?? "");
        let parsed;
        try {
          parsed = new URL(targetUrl, location.href);
        } catch {
          parsed = null;
        }
        const local = Boolean(parsed && parsed.origin === parentOrigin && !parsed.username && !parsed.password);
        const rpc = local && parsed.pathname === "/api/rpc2" && !parsed.search && method === "POST";
        const http = local && matchesRoute(method, parsed.pathname);
        if (asyncFlag !== false && !user && !password && (rpc || http)) {
          bridged = true;
          native = null;
          this.readyState = 1;
          this.responseURL = parsed.href;
          emit("readystatechange");
          return;
        }
        bridged = false;
        native = new NativeXMLHttpRequest();
        native.responseType = this.responseType;
        native.timeout = this.timeout;
        native.withCredentials = this.withCredentials;
        for (const ev of ["readystatechange", "load", "error", "abort", "loadend"]) {
          native["on" + ev] = () => {
            this.readyState = native.readyState;
            this.status = native.status;
            this.statusText = native.statusText;
            this.responseURL = native.responseURL;
            if (native.readyState === 4) {
              try { this.responseText = native.responseText; } catch {}
              try { this.response = native.response; } catch {}
            }
            emit(ev);
          };
        }
        native.open(m, url, asyncFlag, user, password);
      };

      this.setRequestHeader = (name, value) => {
        if (native) return native.setRequestHeader(name, value);
        requestHeaders.append(name, value);
      };

      this.getResponseHeader = (name) => {
        if (native) return native.getResponseHeader(name);
        return responseHeaders.get(name);
      };

      this.getAllResponseHeaders = () => {
        if (native) return native.getAllResponseHeaders();
        const lines = [];
        responseHeaders.forEach((value, key) => { lines.push(`${key}: ${value}`); });
        return lines.length ? lines.join("\r\n") + "\r\n" : "";
      };

      this.overrideMimeType = (mime) => {
        if (native) return native.overrideMimeType(mime);
      };

      this.abort = () => {
        if (native) return native.abort();
        if (abortController) abortController.abort();
      };

      this.send = (body) => {
        if (native) return native.send(body);
        if (!bridged) throw new DOMException("XMLHttpRequest is not opened", "InvalidStateError");
        const mySeq = ++sendSeq;
        const controller = new AbortController();
        abortController = controller;
        let aborted = false;
        let finalized = false;
        const finalizeAbort = () => {
          if (finalized || mySeq !== sendSeq) return;
          finalized = true;
          if (abortController === controller) abortController = null;
          this.readyState = 4;
          this.status = 0;
          emit("readystatechange");
          emit("abort");
          emit("loadend");
        };
        controller.signal.addEventListener("abort", () => {
          aborted = true;
          finalizeAbort();
        }, { once: true });
        void (async () => {
          try {
            const payload = body instanceof Blob ? await body.arrayBuffer() : body;
            if (aborted || finalized || mySeq !== sendSeq) {
              finalizeAbort();
              return;
            }
            const res = await window.fetch(targetUrl, {
              method,
              headers: requestHeaders,
              signal: controller.signal,
              body: method === "GET" || method === "HEAD" ? undefined : payload ?? undefined,
            });
            if (aborted || finalized || mySeq !== sendSeq) {
              finalizeAbort();
              return;
            }
            responseHeaders = res.headers;
            this.status = res.status;
            this.statusText = res.statusText || "";
            this.readyState = 2;
            emit("readystatechange");
            const buf = await res.arrayBuffer();
            if (aborted || finalized || mySeq !== sendSeq) {
              finalizeAbort();
              return;
            }
            const text = new TextDecoder().decode(buf);
            this.responseText = this.responseType === "" || this.responseType === "text" ? text : "";
            switch (this.responseType) {
              case "arraybuffer":
                this.response = buf;
                break;
              case "blob":
                this.response = new Blob([buf], { type: res.headers.get("Content-Type") || "application/octet-stream" });
                break;
              case "json":
                try { this.response = JSON.parse(text); } catch { this.response = null; }
                break;
              default:
                this.response = text;
            }
            if (finalized || mySeq !== sendSeq) return;
            finalized = true;
            if (abortController === controller) abortController = null;
            this.readyState = 4;
            emit("readystatechange");
            emit("load");
            emit("loadend");
          } catch {
            if (finalized || mySeq !== sendSeq) return;
            if (aborted) {
              finalizeAbort();
              return;
            }
            finalized = true;
            if (abortController === controller) abortController = null;
            this.readyState = 4;
            this.status = 0;
            emit("readystatechange");
            emit("error");
            emit("loadend");
          }
        })();
      };
    }
    BridgedXMLHttpRequest.UNSENT = 0;
    BridgedXMLHttpRequest.OPENED = 1;
    BridgedXMLHttpRequest.HEADERS_RECEIVED = 2;
    BridgedXMLHttpRequest.LOADING = 3;
    BridgedXMLHttpRequest.DONE = 4;
    window.XMLHttpRequest = BridgedXMLHttpRequest;
  }

})();
