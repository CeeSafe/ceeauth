#!/usr/bin/env node
// Checks the example in a real browser: every flow through its pages, the cookie, and what pages of other sites can do.
// It starts Chrome without a window and with a profile of its own, and puts HTTPS before the example, with these names:
//
//   https://app.site.test:8443     the example
//   https://evil.site.test:8443    a sibling subdomain, which browsers count to the same site
//   https://evil.test:8443         another site
//
// usage: node tools/browser.mjs <chrome> <example> [its arguments before the file]
//        node tools/browser.mjs google-chrome example/out/example
import { spawn, execFileSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import https from "node:https";

const [chromePath, ...command] = process.argv.slice(2);
if (!command.length) {
  console.error("usage: node tools/browser.mjs <chrome> <example command>");
  process.exit(2);
}
const PORT = 8443;
const SITE = `https://app.site.test:${PORT}`;
const SIBLING = `https://evil.site.test:${PORT}`;
const STRANGER = `https://evil.test:${PORT}`;
const PASSWORD = "correct horse battery";
const SECOND = "another long password";

const folder = mkdtempSync(join(tmpdir(), "ceeauth-"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let checks = 0;
function check(what, ok, more = "") {
  if (!ok) throw new Error(`FAILED: ${what} ${typeof more === "string" ? more : JSON.stringify(more)}`);
  checks += 1;
  console.log(`ok  ${what}`);
}

// ---- The example, and HTTPS before it

let said = "";
const file = `/tmp/ceeauth-browser-${process.pid}.db`;
// WSLENV: for an example that runs in WSL, which hands on what this names.
const env = { ...process.env, CEEAUTH_KEY: randomBytes(32).toString("hex"), WSLENV: "CEEAUTH_KEY" };
const example = spawn(command[0], [...command.slice(1), file, SITE], { env });
example.stdout.on("data", (d) => (said += d));
example.stderr.on("data", (d) => (said += d));

/** The last link that was mailed to `address`, once there is one more than `seen` mails. */
async function link(address, path) {
  const start = said.length;
  for (let i = 0; i < 100; i++) {
    const all = [...said.matchAll(/Mail to (\S+)\n.*\n\s+(\S+)/g)].filter((m) => m[1] === address && m[2].includes(path));
    if (all.length > (link.taken.get(address + path) ?? 0)) {
      link.taken.set(address + path, all.length);
      return all.at(-1)[2];
    }
    await sleep(50);
  }
  throw new Error(`FAILED: no mail to ${address} with ${path}: ${said.slice(start - 500)}`);
}
link.taken = new Map();

execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=site.test",
  "-keyout", join(folder, "key.pem"), "-out", join(folder, "cert.pem")], { stdio: "ignore", env: { ...process.env, MSYS_NO_PATHCONV: "1" } });
const requests = [];
const proxy = https.createServer(
  { key: readFileSync(join(folder, "key.pem")), cert: readFileSync(join(folder, "cert.pem")) },
  (req, res) => {
    if (!req.headers.host.startsWith("app.site.test")) {
      res.setHeader("content-type", "text/html");
      return res.end("<!doctype html><title>evil</title>");
    }
    const headers = { ...req.headers, "x-forwarded-for": req.socket.remoteAddress.replace("::ffff:", "") };
    const on = http.request({ host: "127.0.0.1", port: 8080, method: req.method, path: req.url, headers }, (r) => {
      requests.push({ method: req.method, url: req.url, status: r.statusCode, headers: req.headers });
      res.writeHead(r.statusCode, r.rawHeaders);
      r.pipe(res);
    });
    on.on("error", () => { res.statusCode = 502; res.end(); });
    req.pipe(on);
  },
);
proxy.on("upgrade", (req, socket) => {
  // The example has no WebSocket; what matters is what the browser says of itself.
  requests.push({ method: "UPGRADE", url: req.url, status: 0, headers: req.headers });
  socket.destroy();
});

/** What an authenticator app shows that was told `secret`. */
function code(secret, at = Date.now()) {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
  const mac = createHmac("sha1", key).update(step).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

// ---- The browser

const chrome = spawn(chromePath, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${join(folder, "profile")}`,
  "--no-first-run", "--no-default-browser-check", "--ignore-certificate-errors",
  "--host-resolver-rules=MAP *.test 127.0.0.1", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const endpoint = new Promise((done, fail) => {
  let text = "";
  chrome.stderr.on("data", (d) => {
    text += d;
    const m = text.match(/DevTools listening on (\S+)/);
    if (m) done(m[1]);
  });
  chrome.on("exit", () => fail(new Error(`chrome ended: ${text}`)));
});

let socket, last = 0;
const waiting = new Map();
const problems = [];
function send(method, params = {}, sessionId) {
  return new Promise((done, fail) => {
    const id = ++last;
    waiting.set(id, { done, fail });
    socket.send(JSON.stringify({ id, method, params, sessionId }));
  });
}

/** A window with cookies of its own. */
async function browser() {
  const { browserContextId } = await send("Target.createBrowserContext");
  const { targetId } = await send("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Runtime.enable", {}, sessionId);
  await send("Page.enable", {}, sessionId);
  await send("Log.enable", {}, sessionId);
  const page = {
    async js(expression) {
      const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true }, sessionId);
      if (r.exceptionDetails) throw new Error(`${expression}: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
      return r.result.value;
    },
    async until(expression, what = expression) {
      for (let i = 0; i < 200; i++) {
        try { if (await page.js(expression)) return; } catch { /* between two pages */ }
        await sleep(50);
      }
      throw new Error(`FAILED: waiting for ${what} at ${await page.js("location.href + ' ' + document.body.innerText")}`);
    },
    async go(url) {
      await send("Page.navigate", { url: "about:blank" }, sessionId);
      await send("Page.navigate", { url }, sessionId);
      // Not the path: the page may have sent the browser on already.
      await page.until(`location.origin === "${new URL(url).origin}" && document.readyState === "complete"`);
    },
    /** Fills in the form and submits it as a user does, by its button. */
    async fill(form, fields) {
      await page.until(`document.getElementById("${form}")?.checkVisibility()`, `the form ${form}`);
      await page.js(`(() => { const f = document.getElementById("${form}");
        for (const [k, v] of Object.entries(${JSON.stringify(fields)})) f.elements[k].value = v;
        f.querySelector("button").click(); })()`);
    },
    says: (text) => page.until(`document.getElementById("message").textContent.includes(${JSON.stringify(text)})`, `"${text}"`),
    at: (path) => page.until(`location.pathname === "${path}" && document.readyState === "complete"`, path),
    cookies: async () => (await send("Storage.getCookies", { browserContextId })).cookies,
    setCookies: (cookies) => send("Storage.setCookies", { cookies, browserContextId }),
  };
  return page;
}

async function main() {
  await new Promise((r) => proxy.listen(PORT, "127.0.0.1", r));
  socket = new WebSocket(await endpoint);
  await new Promise((r) => socket.addEventListener("open", r, { once: true }));
  socket.addEventListener("message", ({ data }) => {
    const m = JSON.parse(data);
    if (m.id) {
      const w = waiting.get(m.id);
      waiting.delete(m.id);
      return m.error ? w.fail(new Error(`${m.error.message}`)) : w.done(m.result);
    }
    if (m.method === "Runtime.exceptionThrown") problems.push(m.params.exceptionDetails.exception?.description ?? "an exception");
    if (m.method === "Log.entryAdded" && m.params.entry.source === "security") problems.push(m.params.entry.text);
  });
  for (let i = 0; !said.includes("example: open"); i++) {
    if (i > 200) throw new Error(`FAILED: the example does not start: ${said}`);
    await sleep(50);
  }

  // ---- A user's life
  const kim = await browser();
  await kim.go(`${SITE}/sign-up`);
  await kim.fill("sign-up", { email: "Kim@site.test" });
  await kim.says("a mail with a link is on its way");
  await kim.go(await link("kim@site.test", "/choose-password"));
  check("a link's token leaves the address bar", !(await kim.js("location.href")).includes("#"));
  await kim.fill("choose-password", { password: "short" });
  await kim.says("too short");
  await kim.fill("choose-password", { password: PASSWORD });
  await kim.at("/account");
  await kim.until(`document.getElementById("who").textContent === "kim@site.test"`);
  check("a new user is logged in", true);

  const [cookie] = await kim.cookies();
  const all = (await kim.cookies()).length;
  check("the cookie is __Host-, Secure, HttpOnly, Lax and the host's own",
    all === 1 && cookie.name === "__Host-session" && cookie.secure && cookie.httpOnly && cookie.sameSite === "Lax" &&
    cookie.path === "/" && cookie.domain === "app.site.test", cookie);
  const days = (cookie.expires - Date.now() / 1000) / 86400;
  check("the cookie lasts as long as the session", days > 29.9 && days <= 30.01, `${days} days`);
  check("scripts do not see it", (await kim.js("document.cookie")) === "");
  check("no token was in a URL", !requests.some((r) => /[0-9a-f]{64}/.test(r.url) || /[0-9a-f]{64}/.test(r.headers.referer ?? "")));

  const phone = await browser();
  await phone.go(`${SITE}/account`);
  await phone.at("/log-in");
  check("the account's page sends a stranger to log in", true);
  await phone.fill("log-in", { email: "kim@site.test", password: "not the password" });
  await phone.says("That is not right");
  await phone.fill("log-in", { email: "kim@site.test", password: PASSWORD });
  await phone.at("/account");
  await kim.go(`${SITE}/account`);
  await kim.until(`document.querySelectorAll("#sessions li").length === 2`, "two sessions");
  await kim.js(`document.querySelector("#sessions button").click()`);
  await kim.until(`document.querySelectorAll("#sessions li").length === 1`, "one session");
  await phone.go(`${SITE}/account`);
  await phone.at("/log-in");
  check("one session ends another", true);

  await phone.fill("log-in", { email: "kim@site.test", password: PASSWORD });
  await phone.at("/account");
  await kim.fill("change-password", { present: PASSWORD, password: SECOND });
  await kim.says("Your password is changed");
  await phone.go(`${SITE}/account`);
  await phone.at("/log-in");
  check("a new password ends the other sessions and not this one", (await kim.js("fetch('/auth/session').then((r) => r.status)")) === 200);

  await kim.go(`${SITE}/change-email`);
  await kim.fill("change-email", { email: "kim@home.test" });
  await kim.says("Ask for a link");
  await kim.go(`${SITE}/account`);
  await kim.fill("email-link", {});
  await kim.says("a mail with a link is on its way");
  await kim.go(await link("kim@site.test", "/change-email"));
  await kim.fill("change-email", { email: "kim@home.test" });
  await kim.says("a mail with a link is on its way");
  const verify = await link("kim@home.test", "/confirm-email");
  await phone.go(verify);
  await phone.fill("confirm-email", {});
  await phone.says("Log in first");
  await kim.go(verify);
  await kim.fill("confirm-email", {});
  await kim.at("/account");
  await kim.until(`document.getElementById("who").textContent === "kim@home.test"`);
  check("an address is changed by a link to the old one and one to the new, and only by the user", true);

  await phone.go(`${SITE}/forgot`);
  await phone.fill("forgot", { email: "kim@home.test" });
  await phone.says("a mail with a link is on its way");
  const reset = await link("kim@home.test", "/choose-password");
  await phone.go(reset);
  await phone.fill("choose-password", { password: PASSWORD });
  await phone.at("/account");
  await kim.go(`${SITE}/account`);
  await kim.at("/log-in");
  check("a reset logs in, and ends the other sessions", true);
  await kim.go(reset);
  await kim.says("This link was used");
  check("a link is good once", true);

  // ---- A second factor, of another user: so many mails to one address are too many
  const lee = await browser(), other = await browser();
  await lee.go(`${SITE}/sign-up`);
  await lee.fill("sign-up", { email: "lee@site.test" });
  await lee.says("a mail with a link is on its way");
  await lee.go(await link("lee@site.test", "/choose-password"));
  await lee.fill("choose-password", { password: PASSWORD });
  await lee.at("/account");
  await lee.fill("factor-link", {});
  await lee.says("a mail with a link is on its way");
  const setting = await link("lee@site.test", "/second-factor");
  await lee.go(setting);
  await lee.fill("begin-factor", {});
  await lee.until(`document.querySelector("#picture svg path")?.getBoundingClientRect().width > 100`, "the picture");
  check("the picture for the app is shown", true);
  const secret = await lee.js(`document.getElementById("secret").textContent`);
  await lee.fill("confirm-factor", { code: code(secret, Date.now() - 300000) });
  await lee.says("That code is not right");
  await lee.fill("confirm-factor", { code: code(secret) });
  await lee.until(`document.querySelectorAll("#codes li").length === 10 && document.getElementById("recovery").checkVisibility()`, "ten codes");
  const spare = await lee.js(`[...document.querySelectorAll("#codes li")].map((c) => c.textContent)`);
  await lee.js(`document.querySelector("#recovery a").click()`);
  await lee.at("/account");
  await lee.until(`document.getElementById("codes-left").textContent === "10"`);
  check("a second factor is turned on, and the user stays logged in", true);

  await other.go(`${SITE}/log-in`);
  check("nobody is asked for a code before the password is right",
    !(await other.js(`document.querySelector("#log-in .code").checkVisibility()`)));
  await other.fill("log-in", { email: "lee@site.test", password: PASSWORD });
  await other.says("Now the code from your app");
  await other.fill("log-in", { email: "lee@site.test", password: PASSWORD, code: spare[0].toLowerCase().replaceAll("-", " ") });
  await other.at("/account");
  await other.until(`document.getElementById("codes-left").textContent === "9"`);
  check("a recovery code logs in, as somebody types it", true);

  await other.go(`${SITE}/forgot`);
  await other.fill("forgot", { email: "lee@site.test" });
  await other.says("a mail with a link is on its way");
  await other.go(await link("lee@site.test", "/choose-password"));
  await other.fill("choose-password", { password: SECOND });
  await other.at("/log-in");
  await other.fill("log-in", { email: "lee@site.test", password: SECOND });
  await other.says("Now the code from your app");
  // The one that turned it on was used; the next step's is taken too.
  await other.fill("log-in", { email: "lee@site.test", password: SECOND, code: code(secret, Date.now() + 30000) });
  await other.at("/account");
  check("a reset does not log in, and the app's code does", true);
  await other.js(`document.getElementById("factor-end").click()`);
  await other.says("Logging in takes your password only");
  await lee.go(`${SITE}/log-in`);
  await lee.fill("log-in", { email: "lee@site.test", password: SECOND });
  await lee.at("/account");
  check("without it the password is enough again", true);

  // ---- Other sites. `phone` is logged in.
  const alive = async () => phone.js(`location.origin === "${SITE}" ? fetch("/auth/session").then((r) => r.status) : 0`);
  for (const [name, from, sent] of [["a sibling subdomain", SIBLING, "same-site"], ["another site", STRANGER, "cross-site"]]) {
    // A form, as a page can submit it without a script's rights; `text/plain` lets it write JSON.
    for (const [path, type] of [["/auth/logout", "application/x-www-form-urlencoded"], ["/auth/change-password", "text/plain"]]) {
      await phone.go(`${from}/`);
      const before = requests.length;
      await phone.js(`(() => { const f = document.createElement("form"); f.method = "POST"; f.action = "${SITE}${path}";
        f.enctype = "${type}"; document.body.append(f); f.submit(); })()`);
      await phone.until(`location.href === "${SITE}${path}"`);
      const r = requests.slice(before).find((x) => x.url === path);
      check(`${name}'s form to ${path} is refused`, r.status === 403 && r.headers["sec-fetch-site"] === sent, r);
      if (sent === "same-site") check("  although the browser sent the cookie with it", /__Host-session=/.test(r.headers.cookie ?? ""));
    }
    await phone.go(`${from}/`);
    const before = requests.length;
    await phone.js(`fetch("${SITE}/auth/logout", { method: "POST", mode: "no-cors", credentials: "include" }).catch(() => {})`);
    const r = requests.slice(before).find((x) => x.url === "/auth/logout");
    check(`${name}'s script to /auth/logout is refused`, r.status === 403, r);
    check(`${name}'s script cannot read who is logged in`,
      (await phone.js(`fetch("${SITE}/auth/session", { credentials: "include" }).then(() => "read", () => "refused")`)) === "refused");
    await phone.js(`new Promise((r) => { const s = new WebSocket("wss://app.site.test:${PORT}/socket"); s.onclose = s.onerror = () => r(1); })`);
    const s = requests.findLast((x) => x.method === "UPGRADE");
    check(`${name}'s WebSocket says where it is from`, (s.headers["sec-fetch-site"] ?? s.headers.origin) !== undefined &&
      (s.headers["sec-fetch-site"] === undefined || s.headers["sec-fetch-site"] === sent) && s.headers.origin === from, s.headers);
    await phone.js(`document.cookie = "__Host-session=${"0".repeat(64)}; Domain=site.test; Path=/; Secure"`);
    check(`${name} cannot set the cookie`, (await phone.cookies()).filter((c) => c.name === "__Host-session").length === 1);
    // A link, as in a mail: `Lax` keeps the user logged in.
    await phone.js(`(() => { const a = document.createElement("a"); a.href = "${SITE}/account"; document.body.append(a); a.click(); })()`);
    await phone.at("/account");
    check(`a link from ${name} finds the user logged in, and nothing has changed`, (await alive()) === 200);
  }

  // ---- What the browser itself has to say
  await phone.js(`(() => { const s = document.createElement("script"); s.textContent = "window.injected = 1"; document.body.append(s); })()`);
  check("a script that is put into the page does not run", (await phone.js("window.injected")) === undefined);
  await phone.js(`document.getElementById("log-out").click()`);
  await phone.at("/");
  check("logging out takes the cookie away", (await phone.cookies()).length === 0);
  const left = problems.filter((p) => !/inline script|Content Security Policy/.test(p));
  check("no script failed", left.length === 0, left);
  console.log(`${checks} checks, all good`);
}

let failed = 0;
try {
  await main();
} catch (e) {
  failed = 1;
  console.error(e.message);
}
socket?.close();
chrome.removeAllListeners("exit");
chrome.kill();
example.kill();
proxy.closeAllConnections();
proxy.close();
await sleep(500);
try { rmSync(folder, { recursive: true, force: true, maxRetries: 10 }); } catch { console.error(`left behind: ${folder}`); }
process.exit(failed);
