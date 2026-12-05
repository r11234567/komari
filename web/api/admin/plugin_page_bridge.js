(() => {
  const nonce = new URLSearchParams(location.hash.slice(1)).get("komariBridge");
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
  async function encodeBody(request, limit) {
    if (!request.body) return "";
    const reader = request.body.getReader();
    let binary = "";
    try {
      for (;;) {
        const { done, value } = await reader.read();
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

  window.fetch = async (url, init) => {
    const method = String(init?.method ?? (url instanceof Request ? url.method : "GET")).toUpperCase();
    const parsed = new URL(url instanceof Request ? url.url : url, location.href);
    const local = parsed.origin === parentOrigin && !parsed.username && !parsed.password;
    const rpc = local && parsed.pathname === "/api/rpc2" && !parsed.search && method === "POST";
    const http = local && matchesRoute(method, parsed.pathname);
    if (!rpc && !http) return originalFetch(url, init);
    const request = new Request(url instanceof Request ? url : parsed, init);
    const encoded = await encodeBody(request, rpc ? 120_000 : 80 * 1024);
    const operation = !rpc ? { http: {
      method,
      target: parsed.pathname + parsed.search,
      contentType: request.headers.get("Content-Type") || "",
      bodyBase64: encoded,
    } } : { body: new TextDecoder().decode(Uint8Array.from(atob(encoded), (byte) => byte.charCodeAt(0))) };
    return new Promise((resolve, reject) => {
      const id = ++nextId;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error("Plugin page request timed out"));
      }, 30000);
      pending.set(id, (response) => {
        clearTimeout(timer);
        pending.delete(id);
        try {
          if (!rpc) {
            const { status, bodyBase64, contentType } = response;
            const body = status === 204 || status === 205 ? null :
              Uint8Array.from(atob(bodyBase64 || ""), (byte) => byte.charCodeAt(0));
            resolve(new Response(body, {
              status,
              headers: { "Content-Type": contentType || "application/octet-stream" },
            }));
          } else {
            resolve(new Response(JSON.stringify(response), { headers: { "Content-Type": "application/json" } }));
          }
        } catch (error) {
          reject(error);
        }
      });
      connected.then((port) => {
        if (!pending.has(id)) return;
        port.postMessage({ id, ...operation });
      });
    });
  };

})();
