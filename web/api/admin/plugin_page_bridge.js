(() => {
  const nonce = new URLSearchParams(location.hash.slice(1)).get("komariBridge");
  const generation = document.currentScript.dataset.generation;
  const token = document.currentScript.dataset.session;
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
    if (url !== "/api/rpc2" || init?.method !== "POST" || typeof init.body !== "string") {
      return originalFetch(url, init);
    }
    return new Promise((resolve, reject) => {
      const id = ++nextId;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error("Plugin page request timed out"));
      }, 30000);
      pending.set(id, (response) => {
        clearTimeout(timer);
        pending.delete(id);
        resolve(new Response(JSON.stringify(response), { headers: { "Content-Type": "application/json" } }));
      });
      connected.then((port) => {
        if (pending.has(id)) port.postMessage({ id, body: init.body });
      });
    });
  };
})();
