// SPDX-License-Identifier: GPL-3.0-or-later
// The native app transfers a channel to the main frame at its exact origin.
const mobile = (() => {
  let channel, serial = 0, denied = false;
  const pending = new Map();
  let ready;
  const unlocked = new Promise(resolve => { ready = resolve; });
  addEventListener("message", event => {
    if (channel || event.data !== "private-port" || event.ports.length !== 1
        || event.source || window !== top) return;
    channel = event.ports[0];
    channel.onmessage = message => {
      if (message.data === "ready") { ready(); return; }
      const result = JSON.parse(message.data);
      const finish = pending.get(result.id);
      pending.delete(result.id);
      if (finish) finish(result);
    };
  });
  function pairing() {
    if (denied) return;
    denied = true;
    const box = document.createElement("dialog");
    box.style = "background:Canvas;color:CanvasText;border:none;padding:24px;border-radius:18px;"
      + "max-width:21rem;line-height:1.5;position:fixed;margin:auto;display:block";
    box.innerHTML = "<h2>Pair with Emacs</h2><p>Run M-x emacs-mobile-access-pair on your Mac. "
      + "Select this app and device, then tap Pair within two minutes.</p>"
      + "<button>Pair</button> <button>Check pairing</button> <button>Lock</button><p></p>";
    const [pair, retry, lock] = box.querySelectorAll("button");
    pair.onclick = async () => {
      pair.disabled = true;
      const answer = await request("pair");
      if (answer.ok) location.reload();
      else {
        box.lastChild.textContent = (await answer.json()).error;
        pair.disabled = false;
      }
    };
    for (const [control, key] of [[pair, "p"], [retry, "c"], [lock, "l"]]) {
      control.title = control.textContent + " (" + key.toUpperCase() + ")";
      control.setAttribute("aria-keyshortcuts", key);
      control.textContent += " (" + key.toUpperCase() + ")";
      box.addEventListener("keydown", e => {
        if (!e.repeat && !e.ctrlKey && !e.altKey && e.key.toLowerCase() === key) {
          e.preventDefault(); e.stopPropagation(); control.click();
        }
      });
    }
    retry.onclick = () => location.reload();
    lock.onclick = () => request("lock");
    box.oncancel = e => e.preventDefault();
    document.body.replaceChildren(box);
    box.showModal();
  }
  async function request(path, options = {}) {
    await unlocked;
    if (denied && path.startsWith("/api")) throw Error("Pair this device");
    const id = ++serial;
    const reply = new Promise(resolve => pending.set(id, resolve));
    channel.postMessage(JSON.stringify({id, path, method:options.method || "GET", body:options.body || ""}));
    if (path === "lock") return;
    const result = await reply;
    if (result.status === 403 && path !== "pair") {
      pairing();
      throw Error("Access denied");
    }
    return new Response(result.data, {status:result.status, headers:result.version ?
      {"X-Agent-Remote-Version":result.version} : {}});
  }
  // Check for revocation while an idle page is visible. Never renew a timer.
  let checking = false;
  async function checkAccess() {
    if (checking || denied || document.hidden) return;
    checking = true;
    try { await request("/api/presence"); }
    finally { checking = false; }
  }
  unlocked.then(() => {
    const lock = document.getElementById("lock") || document.querySelector("[data-act=lock]");
    if (lock) {
      lock.title = "Lock (Ctrl+L)";
      lock.setAttribute("aria-keyshortcuts", "Control+l");
      addEventListener("keydown", event => {
        if (event.ctrlKey && event.key.toLowerCase() === "l") {
          event.preventDefault();
          request("lock");
        }
      });
    }
    setInterval(checkAccess, 15000);
    document.addEventListener("visibilitychange", checkAccess);
  });
  return { request, unlocked, lock:() => request("lock") };
})();
