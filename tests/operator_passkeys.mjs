// Exercise the operator console and native WebAuthn forms in a disposable Chromium profile.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const [chromium, fixture, origin, screenshots] = process.argv.slice(2);
let stdin = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) stdin += chunk;
const { credentials, audit_filter: auditFilter } = JSON.parse(stdin);
const certificate = new X509Certificate(await readFile(join(fixture, "browser.pem")));
const spki = certificate.publicKey.export({ type: "spki", format: "der" });
const pin = createHash("sha256").update(spki).digest("base64");
const browserProfile = join(fixture, "chromium");
const browser = spawn(chromium, [
  "--headless", "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
  "--remote-debugging-port=0", `--user-data-dir=${browserProfile}`,
  `--ignore-certificate-errors-spki-list=${pin}`, "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });
let browserError;
let browserStderr = "";
const browserExited = new Promise((resolve) => {
  browser.once("exit", () => resolve(true));
  browser.on("error", (error) => {
    browserError = error;
    if (browser.pid === undefined) resolve(true);
  });
});
browser.stderr.setEncoding("utf8");
browser.stderr.on("data", (chunk) => {
  browserStderr = (browserStderr + chunk).slice(-4_096);
});

const waitFor = async (description, check, timeout = 10_000) => {
  const deadline = performance.now() + timeout;
  while (performance.now() < deadline) {
    const result = await check();
    if (result) return result;
    await delay(100);
  }
  throw new Error(`Timed out waiting for ${description}`);
};

let websocket;
const requests = new Map();
const responses = new Map();
let sequence = 0;

function cdp(method, params = {}, sessionId) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => {
      requests.delete(id);
      reject(new Error(`DevTools request timed out: ${method}`));
    }, 6_000);
    requests.set(id, { resolve, reject, timer });
    websocket.send(JSON.stringify({ id, method, params, sessionId }));
  });
}

async function attach() {
  let port;
  try {
    port = await waitFor("Chromium's DevTools port", async () => {
      if (browserError) throw browserError;
      const exitStatus = browser.exitCode ?? browser.signalCode;
      if (exitStatus !== null) throw new Error(`Chromium exited (${exitStatus})`);
      try {
        return (await readFile(join(browserProfile, "DevToolsActivePort"), "utf8")).split("\n")[0];
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
        return null;
      }
    }, 30_000);
  } catch (error) {
    throw new Error(`${error.message}\nChromium stderr: ${browserStderr.trim() || "(empty)"}`, { cause: error });
  }
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = targets.find(({ type }) => type === "page");
  assert.ok(page, "Chromium created a DevTools page target");
  websocket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    websocket.addEventListener("open", resolve, { once: true });
    websocket.addEventListener("error", reject, { once: true });
  });

  websocket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    const request = requests.get(message.id);
    if (request) {
      requests.delete(message.id);
      clearTimeout(request.timer);
      if (message.error) request.reject(new Error(message.error.message));
      else request.resolve(message.result);
    }
    if (!message.sessionId && message.method === "Network.responseReceived") {
      const { url, status } = message.params.response;
      if (url.startsWith(`${origin}/`)) responses.set(new URL(url).pathname, status);
    }
  });

  await cdp("Network.enable");
  await cdp("WebAuthn.enable", { enableUI: false });
  await cdp("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
}

async function closeBrowser() {
  const waitForExit = () => Promise.race([browserExited, delay(3_000, false, { ref: false })]);
  if (websocket?.readyState === WebSocket.OPEN) {
    // Chromium can close the connection before acknowledging Browser.close.
    websocket.send(JSON.stringify({ id: ++sequence, method: "Browser.close" }));
    if (await waitForExit()) return;
  }
  browser.kill();
  if (await waitForExit()) return;
  browser.kill("SIGKILL");
  if (!await waitForExit()) throw new Error("Chromium did not exit after shutdown signals");
}

const inBrowser = (fn, ...args) => inTab(undefined, fn, ...args);

async function inTab(sessionId, fn, ...args) {
  const value = await cdp("Runtime.evaluate", {
    expression: `(${fn})(${args.map((arg) => JSON.stringify(arg)).join(",")})`,
    returnByValue: true, awaitPromise: true, userGesture: true,
  }, sessionId);
  if (value.exceptionDetails) {
    throw new Error(value.exceptionDetails.exception?.description || value.exceptionDetails.text);
  }
  return value.result.value;
}

async function pageAt(path, element, operation = path, sessionId) {
  const expected = new URL(path, origin);
  try {
    await waitFor(operation, () => inTab(sessionId, (pathname, search, selector) => (
      location.pathname === pathname && (!search || location.search === search)
      && document.readyState === "complete" && Boolean(document.querySelector(selector))
    ), expected.pathname, expected.search, element));
  } catch (error) {
    const status = await inTab(sessionId, () => document.querySelector("[data-passkey-status]")?.textContent);
    throw new Error(`${error.message}. Browser status: ${status || "none"}. HTTP status: ${JSON.stringify([...responses])}`);
  }
}

async function navigate(path, element) {
  const result = await cdp("Page.navigate", { url: `${origin}${path}` });
  assert.equal(result.errorText, undefined, `Navigate to ${path}`);
  await pageAt(path, element);
}

async function submit(selector, fields = {}, button) {
  await inBrowser((formSelector, values, trigger) => {
    const form = document.querySelector(formSelector);
    for (const [name, value] of Object.entries(values)) form.elements.namedItem(name).value = value;
    if (trigger) form.querySelector(trigger).click();
    else form.requestSubmit();
  }, selector, fields, button ?? null);
}

async function expireLogin() {
  // Model the browser losing only this disposable fixture's anonymous session.
  const url = new URL(origin);
  assert.equal(url.hostname, "localhost");
  responses.delete("/console/login/state");
  await cdp("Network.deleteCookies", { name: `__Host-radix-console-${url.port || 443}`, url: url.href });
}

async function waitForLoginCheck(sessionId) {
  await waitFor("initial login state check", () => inTab(sessionId, () =>
    performance.getEntriesByName(location.origin + "/console/login/state").length > 0));
}

async function passwordWithTwoTabs(signIn, login, home) {
  await waitForLoginCheck();
  await inBrowser((selector, values) => {
    const fields = document.querySelector(selector).elements;
    fields.username.value = values.username;
    fields.password.value = values.password;
  }, login, credentials);
  const { targetId } = await cdp("Target.createTarget", { url: origin + signIn });
  try {
    const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
    await pageAt(signIn, login, "second tab login form", sessionId);
    await waitForLoginCheck(sessionId);
    await waitFor("first tab in the background", () => inBrowser(() => document.hidden));
    await inBrowser(() => {
      const field = document.querySelector('form[data-passkey-login] input[name="csrf"]');
      const before = field.value;
      window.loginRefreshed = () => field.value !== before;
    });
    await expireLogin();
    await cdp("Page.bringToFront");
    await waitFor("login refresh on return to the first tab", () => inBrowser(() => window.loginRefreshed()));
    assert.ok(await inBrowser((selector, values) => {
      const fields = document.querySelector(selector).elements;
      return fields.username.value === values.username && fields.password.value === values.password;
    }, login, credentials), "Refreshing the form preserves both entered fields");

    // Lose the session again immediately before the click, without a focus event.
    await expireLogin();
    await submit(login, {}, "button[type=submit]");
    await pageAt(home, "main h1", "first password click after session loss");
    assert.equal(responses.get("/console/login/state"), 200);
    await cdp("Page.bringToFront", {}, sessionId);
    await pageAt(home, "main h1", "other tab recognizes the successful sign-in", sessionId);
  } finally {
    await cdp("Target.closeTarget", { targetId });
  }
}

async function viewport(width, height, mobile) {
  await cdp("Emulation.setDeviceMetricsOverride", { width, height, mobile, deviceScaleFactor: 1 });
  await cdp("Emulation.setTouchEmulationEnabled", { enabled: mobile });
}

async function layout(width, page) {
  const dimensions = await inBrowser(() => {
    const title = document.querySelector("h1").getBoundingClientRect();
    return { width: innerWidth, scroll: document.documentElement.scrollWidth, left: title.left, right: title.right };
  });
  assert.equal(dimensions.width, width, `${page} viewport width`);
  assert.ok(dimensions.scroll <= width && dimensions.left >= 0 && dimensions.right <= width,
            `${page} fits the ${width}px viewport: ${JSON.stringify(dimensions)}`);
}

async function preferencesLayout(page, screenshot) {
  const appearance = await inBrowser(() => {
    const form = document.querySelector(".rx-preferences-panel");
    form.parentElement.querySelector("summary").click();
    const panel = form.getBoundingClientRect();
    const controls = [...form.querySelectorAll("select, button")].map((control) => {
      const bounds = control.getBoundingClientRect();
      return { width: bounds.width, left: bounds.left, right: bounds.right };
    });
    return { width: innerWidth, left: panel.left, right: panel.right, panelWidth: panel.width, controls };
  });
  const { width, left, right, panelWidth, controls } = appearance;
  assert.ok(panelWidth >= 186 && left >= 0 && right <= width,
            `${page} preferences panel fits without shrinking: ${JSON.stringify(appearance)}`);
  assert.equal(controls.length, 3);
  assert.ok(controls.every((control) => control.width >= 156 && control.left >= left && control.right <= right),
            `${page} preferences controls fit inside the panel: ${JSON.stringify(appearance)}`);
  if (screenshot) await capture(screenshot);
  await inBrowser(() => document.querySelector(".rx-preferences > summary").click());
}

async function capture(name) {
  if (!screenshots) return;
  await mkdir(screenshots, { recursive: true });
  const { data } = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  await writeFile(join(screenshots, `${name}.png`), Buffer.from(data, "base64"));
}

async function deviceStates(width) {
  const devices = "/console/devices";
  const states = () => inBrowser(() => [...document.querySelectorAll("main tr [data-device-state]")]
    .map((state) => [
      state.closest("tr").querySelector("a").textContent, state.dataset.deviceState,
      [...state.querySelector(".rx-badge").classList].find((name) => name !== "rx-badge"),
      state.closest("tr").querySelector("[data-valid-count]").textContent.trim(),
    ])
    .sort());
  const attention = [["Lobby kiosk", "expiring", "rx-warn", "2 / 2"], ["Reception PC", "expired", "rx-bad", "0 / 2"]];
  await navigate(`${devices}?status=attention`, "[data-device-state]");
  assert.deepEqual(await states(), attention, "Retired and renewed devices do not require attention");
  await layout(width, "Devices needing attention");
  await navigate(devices, "[data-device-state]");
  assert.deepEqual(await states(), [
    ...attention, ["Retired workstation", "disabled", "rx-neutral", "0 / 1"], ["Shared desk", "ready", "rx-good", "2 / 3"],
  ]);
  await layout(width, "Device states");
  await capture(`states-${width}`);

  for (const [device, label, count, session, action] of [
    ["expired", "证书全部过期", "0 / 2", "未收到结束记录", "重新签发"],
    ["retired", "已停用", "0 / 1", "暂无会话开始记录", "保持停用"],
  ]) {
    const status = device === "retired" ? "disabled" : "expired";
    await inBrowser((value) => {
      const row = document.querySelector(`main tr [data-device-state="${value}"]`).closest("tr");
      row.querySelector("a").click();
    }, status);
    await pageAt(devices, "[data-current-device]", device);
    await layout(width, device);
    const detail = await inBrowser(() => {
      const current = document.querySelector("[data-current-device]");
      const history = document.querySelector("[data-device-history]");
      return {
        device: new URLSearchParams(location.search).get("device"),
        label: current.querySelector(".rx-state-head .rx-badge").innerText,
        summary: current.innerText,
        count: document.querySelector("[data-valid-count]").innerText.trim(),
        history: history.innerText,
        historicalGreen: Boolean(history.querySelector(".rx-good")),
        currentFirst: current.getBoundingClientRect().bottom <= history.getBoundingClientRect().top,
        tabs: [...document.querySelectorAll(".rx-device-tabs a")].map((tab) => tab.pathname + tab.search),
      };
    });
    assert.equal(detail.device, device);
    assert.equal(detail.label, label);
    assert.ok(detail.summary.includes("未确认") && detail.summary.includes(action), detail.summary);
    assert.equal(detail.count, count);
    assert.ok(detail.currentFirst && !detail.historicalGreen, "History cannot imply current access");
    assert.ok(["上次认证通过", "当时允许接入", session].every((text) => detail.history.includes(text)), detail.history);
    if (device === "expired") {
      for (const address of ["192.0.2.40", "2001:db8:40::1"]) {
        assert.ok(detail.history.includes(address) && !detail.summary.includes(address), detail.history);
      }
    }
    await capture(`${device}-${width}`);
    assert.deepEqual(detail.tabs.map((href) => new URL(href, origin).pathname).sort(),
      ["/console/credentials", "/console/enforcement", "/console/policies", "/console/sessions"]);
    for (const href of detail.tabs) {
      assert.equal(new URL(href, origin).searchParams.get("device"), device);
      await navigate(href, `[data-device-state="${status}"]`);
      await layout(width, `${device} ${new URL(href, origin).pathname}`);
      if (href.startsWith("/console/credentials?")) {
        assert.equal(await inBrowser(() => !!document.querySelector('form[action="/console/credentials/review"]')), false);
        const credentials = await inBrowser(() => [...document.querySelectorAll("main table tbody tr")]
          .map((row) => row.textContent));
        const rows = credentials.filter((text) => text.includes(device === "expired" ? "已过期" : "已撤销"));
        assert.equal(rows.length, device === "expired" ? 2 : 1);
        assert.equal(rows.every((row) => row.includes("已禁止新的接入")), device === "retired");
        assert.equal(await inBrowser(() => !!document.querySelector("main tbody .rx-bad")), device === "expired");
      }
    }
    await navigate(devices, "main tr [data-device-state]");
  }
}

async function accessTicket(width, mobile) {
  const ticketLayout = async (page) => {
    await layout(width, page);
    const wrapped = await inBrowser(() => [...document.querySelectorAll('html[lang="zh-CN"] .rx-panel-head h2')]
      .filter((heading) => heading.checkVisibility() && heading.innerText.trim().length <= 10
        && heading.getBoundingClientRect().height > parseFloat(getComputedStyle(heading).lineHeight) + 1)
      .map((heading) => heading.innerText));
    assert.deepEqual(wrapped, [], `${page} short headings stay on one line at ${width}px`);
  };
  await viewport(width, mobile ? 844 : 940, mobile);
  await navigate("/console/", "[data-access-filters]");
  await ticketLayout("Access overview");
  assert.ok(await inBrowser(() => {
    const list = document.querySelector("[data-device-attention]").innerText;
    return document.querySelector("[data-attention-count]").textContent.trim() === "2"
      && list.includes("Reception PC") && list.includes("Lobby kiosk")
      && !list.includes("Retired workstation") && !list.includes("Shared desk");
  }), "Overview lists only actionable devices");
  await capture(`overview-${width}`);
  const toggle = '[data-access-toggle="12"]';
  const target = "#access-inline-12";
  for (const page of ["overview", "diagnostics"]) {
    const expanded = await inBrowser((trigger, selector) => {
      const row = document.querySelector(trigger).closest("tr");
      const inline = document.querySelector(selector);
      const previous = location.href;
      row.querySelector(".rx-access-reason").click();
      return !inline.hidden && previous === location.href && inline.innerText.includes("撤销")
        && row.innerText.includes("设备未确认") && !row.querySelector("[data-access-device]")
        && document.querySelector(trigger).getAttribute("aria-expanded") === "true";
    }, toggle, target);
    assert.ok(expanded, "Inspect a rejection without leaving the list or suggesting an unverified owner");
    await ticketLayout(page);
    assert.ok(await inBrowser(() => [...document.querySelectorAll(".rx-access-result .rx-badge")].every((badge) => {
      const style = getComputedStyle(badge);
      return badge.offsetHeight <= Math.ceil(parseFloat(style.lineHeight)
        + parseFloat(style.paddingTop) + parseFloat(style.paddingBottom));
    })), `Outcomes fit a single line at ${width}px`);
    if (page === "diagnostics") break;
    const minute = await inBrowser((trigger) => {
      const toggle = document.querySelector(trigger);
      toggle.click();
      if (toggle.getAttribute("aria-expanded") !== "false") return null;
      const time = toggle.closest("tr").querySelector("time");
      const form = document.querySelector("[data-access-filters]");
      const { range, nas, from, to } = form.elements;
      if (!(nas instanceof HTMLSelectElement) || to.value || form.querySelector("[name=address]")) return null;
      nas.value = "lab";
      range.value = "custom";
      range.dispatchEvent(new Event("change"));
      from.value = time.textContent.replace(" ", "T").slice(0, 16);
      for (const input of [from, to]) {
        const field = input.closest("label").getBoundingClientRect();
        const bounds = input.getBoundingClientRect();
        if (!bounds.width || bounds.left < field.left - 1 || bounds.right > field.right + 1) {
          throw new Error(`Custom time input ${input.name} must fit its field at ${innerWidth}px`);
        }
      }
      form.requestSubmit();
      return time.dateTime.slice(0, 16);
    }, toggle);
    assert.ok(minute);
    await waitFor("single minute search from the overview", () => inBrowser((value, selector) => {
      const filters = new URLSearchParams(location.search);
      return location.pathname === "/console/diagnostics" && document.readyState === "complete"
        && filters.get("nas") === "lab" && filters.get("from") === value
        && filters.get("to") === value && !filters.has("address") && !!document.querySelector(selector);
    }, minute, toggle));
  }
  await capture(`diagnostics-${width}`);
  if (mobile) {
    assert.ok(await inBrowser(() => {
      const summary = document.querySelector(".rx-filter-summary");
      const form = document.querySelector("[data-access-filters]");
      if (!summary.checkVisibility() || !summary.innerText.includes("lab") || form.checkVisibility()) return false;
      summary.click();
      const editable = form.checkVisibility() && form.elements.nas.value === "lab";
      summary.click();
      return editable && !form.checkVisibility();
    }), "Mobile search results keep filters visible and editable");
  }
  const search = await inBrowser(() => {
    const query = location.search;
    const device = document.querySelector(".rx-access-row [data-access-device]");
    if (device.textContent !== "Lobby kiosk") return null;
    device.click();
    return query;
  });
  assert.ok(search);
  await pageAt("/console/devices", ".rx-device-grid", "verified device in the same minute");
  await ticketLayout("Device overview");
  assert.ok(await inBrowser(() => {
    const main = document.querySelector("main");
    return main.querySelector(".rx-state-head .rx-badge").innerText.includes("证书即将到期")
      && ["VLAN 10", "Kiosk", "2001:db8::a1"].every((text) => main.innerText.includes(text));
  }), "Device, network and recorded session are visible together");
  await capture(`device-${width}`);
  await inBrowser(() => document.querySelector("main a.rx-back").click());
  await pageAt("/console/diagnostics", "[data-access-filters]", "restored ticket search");
  const restored = await inBrowser(() => Object.fromEntries(new URLSearchParams(location.search)));
  for (const [key, value] of new URLSearchParams(search)) {
    if (value) assert.equal(restored[key], value);
  }
  await deviceStates(width);
}

try {
  const login = "form[data-passkey-login]";
  const register = "form[data-passkey-register]";
  const remove = 'form[action="/console/account/passkeys/remove"]';
  const preferences = 'form[action="/console/preferences"]';
  const account = "/console/account";
  const signIn = "/console/login";
  const home = "/console/";
  const label = "Fixture security key";

  await attach();
  await viewport(506, 532, false);
  await navigate(signIn, login);
  assert.ok(await inBrowser(() => isSecureContext && Boolean(window.PublicKeyCredential)));
  await submit(preferences, { locale: "zh-CN", theme: "dark" });
  await pageAt(signIn, 'html[lang="zh-CN"][data-theme="dark"]', "Chinese dark login");
  await preferencesLayout("Chinese dark login at 506px", "compact-login-preferences");
  await viewport(320, 640, true);
  await preferencesLayout("Chinese dark login at 320px", "mobile-login-preferences");

  await viewport(1440, 1000, false);
  await submit(preferences, { locale: "en", theme: "light" });
  await pageAt(signIn, 'html[lang="en"][data-theme="light"]', "English light theme");
  assert.equal(await inBrowser(() => getComputedStyle(document.documentElement).colorScheme), "light");
  await layout(1440, "Desktop login");
  await preferencesLayout("English light desktop login");
  await capture("desktop-login");

  await passwordWithTwoTabs(signIn, login, home);
  await pageAt(home, 'html[lang="en"][data-theme="light"]', "desktop preferences after recovery");
  await layout(1440, "Desktop overview");
  const chromeCheck = await inBrowser(() => {
    const logo = document.querySelector(".rx-sidebar img.rx-mark");
    const sidebarOperators = document.querySelector('.rx-sidebar a[href="/console/operators"]');
    const sidebarAccount = document.querySelector('.rx-sidebar a[href="/console/account"]');
    const headerAccount = document.querySelector('header.rx-top a[href="/console/account"]');
    return {
      logoLoaded: Boolean(logo && logo.complete && logo.naturalWidth > 0),
      operatorsLabel: sidebarOperators?.textContent.trim() ?? null,
      hasSidebarAccount: Boolean(sidebarAccount),
      hasHeaderAccount: Boolean(headerAccount && headerAccount.checkVisibility()),
    };
  });
  assert.deepEqual(chromeCheck, {
    logoLoaded: true,
    operatorsLabel: "Operators",
    hasSidebarAccount: false,
    hasHeaderAccount: true,
  });
  await capture("desktop-overview");

  const createOperator = 'form[action="/console/operators/create"]';
  await navigate("/console/operators", createOperator);
  const chooser = await inBrowser((selector) => {
    const form = document.querySelector(selector);
    const role = form.elements.namedItem("role");
    const controls = form.querySelector("[data-operator-capabilities]");
    const write = form.elements.namedItem("cap_change_policy");
    const state = () => new FormData(form);
    const viewer = role.value === "viewer" && write.disabled
      && state().get("cap_diagnostics") === "on" && state().get("cap_audit") === "on";
    const selectRole = (value) => {
      role.value = value;
      role.dispatchEvent(new Event("change", { bubbles: true }));
    };
    selectRole("operator");
    write.click();
    const operator = !write.disabled && state().get("cap_change_policy") === "on";
    selectRole("admin");
    const admin = controls.hidden && !state().has("cap_change_policy");
    selectRole("viewer");
    return { viewer, operator, admin };
  }, createOperator);
  assert.deepEqual(chooser, { viewer: true, operator: true, admin: true });
  const temporary = "Fixture password for the console browser test";
  for (const [username, level] of [["fixture-viewer", "viewer"], ["fixture-policy-operator", "operator"]]) {
    await inBrowser((selector, value) => {
      const form = document.querySelector(selector);
      const role = form.elements.namedItem("role");
      role.value = value;
      role.dispatchEvent(new Event("change", { bubbles: true }));
      if (value === "operator") form.elements.namedItem("cap_change_policy").checked = true;
    }, createOperator, level);
    await submit(createOperator, { username, password: temporary, password_confirm: temporary });
    await waitFor(`operator ${username} in the listing`, () => inBrowser((expected) => (
      [...document.querySelectorAll(".rx-operator-summary code")].some((node) => node.textContent === expected)
    ), username));
  }
  await layout(1440, "Desktop operator administration");
  await capture("desktop-operators");

  await navigate(account, register);
  await submit(register, { label, password: "Synthetic incorrect passkey confirmation" });
  await waitFor("the failed Passkey confirmation", () => inBrowser(() => {
    const form = document.querySelector("form[data-passkey-register]");
    return form.querySelector("[data-passkey-status]").textContent === form.dataset.passkeyFailed;
  }));
  await submit(register, { label, password: credentials.password });
  await pageAt(signIn, login, "Passkey enrollment");

  await viewport(390, 844, true);
  await layout(390, "Mobile login");
  assert.ok(await inBrowser(() => matchMedia("(pointer: coarse)").matches));
  assert.ok(await inBrowser(() => document.querySelector("[data-passkey-submit]").getBoundingClientRect().height >= 44));
  await capture("mobile-login");
  await waitForLoginCheck();
  await expireLogin();
  await submit(login, { username: credentials.username }, "[data-passkey-submit]");
  await pageAt(home, "main h1", "first Passkey click after session loss");
  assert.equal(responses.get("/console/login/state"), 200);
  await pageAt(home, 'html[lang="en"][data-theme="light"]', "mobile preferences after recovery");
  await layout(390, "Mobile overview");
  assert.ok(await inBrowser(() => document.querySelector(".rx-mobile-nav summary").checkVisibility()));
  await inBrowser(() => document.querySelector(".rx-mobile-nav summary").click());
  assert.ok(await inBrowser(() => document.querySelector(".rx-mobile-nav").open));
  await inBrowser(() => document.querySelector(".rx-mobile-nav summary").click());
  await capture("mobile-overview");

  await submit(preferences, { locale: "zh-CN", theme: "dark" });
  await pageAt(home, 'html[lang="zh-CN"][data-theme="dark"]', "Chinese dark theme");
  assert.equal(await inBrowser(() => getComputedStyle(document.documentElement).colorScheme), "dark");
  await layout(390, "Mobile Chinese overview");
  await capture("mobile-overview-zh-dark");
  await viewport(320, 640, true);
  await preferencesLayout("Chinese dark overview at 320px", "mobile-overview-preferences");
  await viewport(390, 844, true);

  await accessTicket(1440, false);
  await accessTicket(390, true);
  await accessTicket(320, true);
  await viewport(390, 844, true);

  const devices = "/console/devices";
  const next = 'nav.rx-pagination a[rel="next"]';
  await navigate(`${devices}?limit=1`, next);
  await inBrowser((selector) => document.querySelector(selector).click(), next);
  await waitFor("the mobile device list's second page", () => inBrowser(() => (
    new URLSearchParams(location.search).get("page") === "2"
    && Boolean(document.querySelector('nav.rx-pagination a[rel="prev"]'))
  )));
  await layout(390, "Mobile device pagination");
  await capture("mobile-device-pager-zh-dark");

  const audit = "/console/audit";
  const auditForm = `form[action="${audit}"]`;
  const auditResults = "#audit-results";
  const previous = 'nav.rx-pagination a[rel="prev"]';
  const reset = `${auditForm} a[href="${audit}"]`;
  await cdp("Emulation.setTimezoneOverride", { timezoneId: "America/New_York" });
  await navigate(audit, auditForm);
  assert.ok(await inBrowser((selector) => {
    const form = document.querySelector(selector);
    const { from } = form.elements;
    return ["2024-03-10T02:30", "2024-11-03T01:30"].every((value) => {
      from.value = value;
      from.dispatchEvent(new Event("input"));
      const event = new Event("submit", { cancelable: true });
      return !form.dispatchEvent(event) && from.validity.customError;
    });
  }, auditForm), "Audit rejects missing and ambiguous local minutes");
  await navigate(`${audit}?from=2024-11-03T06%3A30`, auditForm);
  assert.ok(await inBrowser((selector) => {
    const form = document.querySelector(selector);
    const zone = form.querySelector("[data-access-zone]");
    if (form.elements.from.value !== "2024-11-03T01:30") return false;
    zone.value = "utc";
    zone.dispatchEvent(new Event("change"));
    const valid = form.elements.from.value === "2024-11-03T06:30" && !form.elements.to.value;
    zone.value = "local";
    zone.dispatchEvent(new Event("change"));
    return valid;
  }, auditForm), "UTC restores the precise second occurrence of a repeated minute");
  await cdp("Emulation.setTimezoneOverride", { timezoneId: "Asia/Shanghai" });
  await navigate(`${audit}?limit=1`, next);
  const pageSize = await inBrowser((selector) => {
    const select = document.querySelector(selector).elements.namedItem("limit");
    return { value: select.value, choices: [...select.options].map(({ value }) => value) };
  }, auditForm);
  assert.equal(pageSize.value, "1");
  assert.deepEqual(pageSize.choices.map(Number).sort((a, b) => a - b), [1, 5, 10, 25, 50, 100]);
  await inBrowser((selector) => document.querySelector(selector).click(), next);
  await waitFor("the audit page at its original size", () => inBrowser((selector) => (
    Boolean(document.querySelector(selector)) && new URLSearchParams(location.search).get("page") === "2"
  ), previous));

  await viewport(320, 640, true);
  await layout(320, "Narrow audit filters");
  await viewport(390, 844, true);
  const auditControls = await inBrowser((selector) => {
    const form = document.querySelector(selector);
    const controls = form.querySelectorAll("input, select, button, a");
    return [...controls].map((control) => {
      const { left, right, width, height } = control.getBoundingClientRect();
      return { name: control.name || control.textContent.trim(), left, right, width, height };
    });
  }, auditForm);
  assert.equal(auditControls.length, 8);
  assert.ok(auditControls.every(({ left, right, width, height }) => left >= 0 && right <= 390
    && width >= 44 && height >= 44), `Audit filters fit touch controls: ${JSON.stringify(auditControls)}`);

  const criteria = { ...auditFilter, limit: "5" };
  const shanghaiMinute = (utc) => new Date(Date.parse(`${utc}Z`) + 8 * 3_600_000).toISOString().slice(0, 16);
  const displayed = { ...criteria, from: shanghaiMinute(criteria.from), to: shanghaiMinute(criteria.to) };
  const checkAudit = (page, snapshot, rows) => inBrowser((path, fields, local, number, token, count, anchor) => {
    const form = document.querySelector(`form[action="${path}"]`);
    if (location.pathname !== path || !form || document.readyState !== "complete") return false;
    const query = new URLSearchParams(location.search);
    return query.get("page") === number && query.get("snapshot") === token
      && location.hash === (number ? anchor : "")
      && Object.entries(fields).every(([name, value]) => (
        query.get(name) === value && form.elements.namedItem(name).value === local[name]
      ))
      && document.querySelector("[data-access-time-zone]")?.textContent === "UTC+08:00"
      && document.querySelector("main time")?.textContent.startsWith(local.from.replace("T", " "))
      && document.querySelectorAll("main nav.rx-pagination").length === 1
      && document.querySelectorAll("main tbody tr").length === count;
  }, audit, criteria, displayed, page, snapshot, rows, auditResults);

  const auditPagerTouch = async (selector) => {
    const target = await inBrowser((selector) => {
      const control = document.querySelector(selector);
      control.closest("nav").scrollIntoView({ block: "center" });
      const { left, top, bottom, width, height } = control.getBoundingClientRect();
      const x = left + width / 2;
      const y = top + height / 2;
      return { x, y, top, bottom, width, height, viewport: innerHeight,
        reachable: control.contains(document.elementFromPoint(x, y)) };
    }, selector);
    assert.ok(target.reachable && target.height >= 44 && target.width >= 44
      && target.top >= 0 && target.bottom <= target.viewport,
    `Bottom audit pager offers an unobstructed touch target: ${JSON.stringify(target)}`);
    return target;
  };

  const tapPager = async ({ x, y }) => {
    await cdp("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
    await cdp("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  };

  const auditResultsVisible = () => inBrowser((anchor) => {
    const results = document.querySelector(anchor).getBoundingClientRect();
    const firstRow = document.querySelector("main tbody tr").getBoundingClientRect();
    const header = document.querySelector(".rx-top").getBoundingClientRect();
    // A short last page can reach the document end before the anchor reaches the header.
    const remainingScroll = document.scrollingElement.scrollHeight - innerHeight - scrollY;
    return results.top >= header.bottom - 1 && firstRow.top >= header.bottom - 1
      && firstRow.top < innerHeight
      && (results.top <= header.bottom + 80 || remainingScroll <= 1);
  }, auditResults);

  await submit(auditForm, displayed, 'button[type="submit"]');
  await waitFor("audit filters applied from page two", () => checkAudit(null, null, 5));
  await layout(390, "Mobile audit filters");
  assert.ok(await inBrowser((filters, anchor) => {
    const form = document.querySelector(filters);
    const results = document.querySelector(anchor);
    const table = document.querySelector("main table");
    const pager = document.querySelector("main nav.rx-pagination");
    const before = (first, second) => first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING;
    return before(form, results) && before(results, table) && before(table, pager);
  }, auditForm, auditResults), "Audit results sit between the filter form and the bottom pager");
  await capture("mobile-audit-filters-zh-dark");
  const snapshot = await inBrowser((selector) => (
    new URL(document.querySelector(selector).href).searchParams.get("snapshot")
  ), next);
  assert.ok(Number(snapshot) > 0);
  await tapPager(await auditPagerTouch(next));
  await waitFor("the filtered mobile audit list's second page", () => checkAudit("2", snapshot, 2));
  await waitFor("the visible start of audit page two", auditResultsVisible);
  await layout(390, "Mobile audit pagination");
  await capture("mobile-audit-next-results-zh-dark");
  const previousTouch = await auditPagerTouch(previous);
  await capture("mobile-audit-pager-zh-dark");
  await tapPager(previousTouch);
  await waitFor("return to filtered audit page one", () => checkAudit("1", snapshot, 5));
  await waitFor("the visible start of audit page one", auditResultsVisible);
  await capture("mobile-audit-previous-results-zh-dark");
  await viewport(1440, 1000, false);
  await inBrowser(() => window.scrollTo(0, 0));
  await layout(1440, "Desktop audit filters");
  await capture("desktop-audit-filters-zh-dark");
  await inBrowser((selector) => document.querySelector(selector).click(), reset);
  await waitFor("reset audit filters", () => inBrowser((path, selector) => {
    const form = document.querySelector(selector);
    return location.pathname === path && !location.search && form
      && ["action", "q", "from", "to"].every((name) => form.elements.namedItem(name).value === "")
      && form.elements.namedItem("limit").value === "25";
  }, audit, auditForm));

  await inBrowser(() => {
    const zone = document.querySelector("[data-access-zone]");
    zone.value = "utc";
    zone.dispatchEvent(new Event("change"));
  });
  await navigate("/console/credentials", "main time");
  assert.ok(await inBrowser(() => [...document.querySelectorAll("main time")].every((time) =>
    time.closest("[data-access-time]").querySelector("[data-access-time-zone]").textContent === "UTC"
    && time.textContent === time.dateTime.slice(0, 19).replace("T", " "))),
    "An explicit UTC selection carries across to certificate records");

  await navigate("/console/operators", createOperator);
  assert.equal(await inBrowser(() => document.querySelector("h1").textContent), "账户管理");
  assert.equal(
    await inBrowser(() => document.querySelector('.rx-sidebar a[href="/console/operators"]')?.textContent.trim()),
    "账户管理",
  );
  assert.equal(
    await inBrowser(() => Boolean(document.querySelector('.rx-sidebar a[href="/console/account"]'))),
    false,
  );
  assert.ok(
    await inBrowser(() => document.querySelector('header.rx-top a[href="/console/account"]')?.textContent.includes("操作员设置")),
  );
  await capture("desktop-operators-zh-dark");
  await navigate(account, register);
  await layout(1440, "Desktop Chinese dark operator settings");
  await capture("desktop-account-zh-dark");
  await viewport(390, 844, true);

  const filtered = `${devices}?q=private&limit=1`;
  const detailsLink = 'main a[href*="device="]';
  await navigate(filtered, detailsLink);
  await inBrowser((selector) => document.querySelector(selector).click(), detailsLink);
  await pageAt(devices, "main a.rx-back", "device details with a return link");
  const back = await inBrowser(() => {
    const link = document.querySelector("main a.rx-back");
    return {
      path: link.pathname, filters: Object.fromEntries(new URL(link.href).searchParams),
      text: link.lastChild.textContent.trim(), visible: link.checkVisibility(),
    };
  });
  assert.deepEqual(back, {
    path: devices, filters: { q: "private", limit: "1" }, text: "返回设备列表", visible: true,
  });
  await layout(390, "Mobile filtered device detail");
  await capture("mobile-device-zh-dark");
  await inBrowser(() => document.querySelector("main a.rx-back").click());
  await waitFor("the original filtered device list", () => inBrowser((path) => {
    const filters = new URLSearchParams(location.search);
    return location.pathname === path && filters.get("q") === "private" && filters.get("limit") === "1"
      && !document.querySelector("main a.rx-back");
  }, devices));

  await navigate(account, remove);
  assert.ok(await inBrowser((expected) => document.body.textContent.includes(expected), label));
  await submit(remove, { current_password: credentials.password });
  await pageAt(signIn, login, "Passkey removal");
  await submit(login, credentials);
  await pageAt(home, "main h1", "password recovery after removal");
  await navigate(account, register);
  assert.equal(await inBrowser((selector) => Boolean(document.querySelector(selector)), remove), false);
} finally {
  try {
    await closeBrowser();
    // Chromium subprocesses can briefly write to the disposable profile as they exit.
    await rm(browserProfile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } finally {
    websocket?.close();
    browser.stderr.destroy();
  }
}
