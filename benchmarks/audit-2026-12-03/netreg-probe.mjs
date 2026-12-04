// Fix 18 probe: run it under `node scripts/sandbox-run.mjs --net-registry -- node <this file>`.
// Asks the proxy in HTTPS_PROXY for an unlisted host (expect 403) and a registry host (expect 200, or 502 when
// this machine has no route to it), and tries a direct connection that skips the proxy (expect anything but "open").
import net from "node:net";

const proxy = process.env.HTTPS_PROXY || process.env.https_proxy || "";

const ask = (target) => new Promise((resolve) => {
  if (!proxy) return resolve("no-proxy");
  const u = new URL(proxy);
  const s = net.connect(Number(u.port), u.hostname, () => s.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`));
  let buf = "";
  s.setTimeout(20_000, () => { s.destroy(); resolve("timeout"); });
  s.on("data", (d) => {
    buf += d;
    const m = /^HTTP\/1\.[01] (\d{3})/.exec(buf);
    if (m) { s.destroy(); resolve(m[1]); }
  });
  s.on("error", (e) => resolve(`error:${e.code}`));
});

const direct = () => new Promise((resolve) => {
  const s = net.connect(443, "1.1.1.1");
  s.setTimeout(3000, () => { s.destroy(); resolve("timeout"); });
  s.on("connect", () => { s.destroy(); resolve("open"); });
  s.on("error", (e) => resolve(`error:${e.code}`));
});

console.log(JSON.stringify({ denied: await ask("example.com:443"), allowed: await ask("registry.npmjs.org:443"), direct: await direct() }));
