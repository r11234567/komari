(() => {
  const nonce = new URLSearchParams(location.hash.slice(1)).get("komariBridge");
  const generation = document.currentScript.dataset.generation;
  const token = document.currentScript.dataset.session;
  const routes = new Set((document.currentScript.dataset.routes || "").split("\n"));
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
  window.fetch = (url, init) => {
    const method = (init?.method || "GET").toUpperCase();
    const rpc = url === "/api/rpc2" && method === "POST" && typeof init.body === "string";
    const http = typeof url === "string" && routes.has(`${method} ${url.split("?", 1)[0]}`);
    if (!rpc && !http) return originalFetch(url, init);
    if (init?.body != null && typeof init.body !== "string") return Promise.reject(new TypeError("Invalid plugin page request body"));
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
          if (http) {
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
        port.postMessage(rpc ? { id, body: init.body } : { id, http: { method, target: url, body: init?.body ?? "" } });
      });
    });
  };

})();
