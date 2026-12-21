"use strict";

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || event.defaultPrevented) return;
  if (!form.hasAttribute("data-console-submit-once")) return;
  if (form.getAttribute("aria-busy") === "true") {
    event.preventDefault();
    return;
  }
  form.setAttribute("aria-busy", "true");
});

window.addEventListener("pageshow", () => {
  for (const form of document.querySelectorAll("form[data-console-submit-once][aria-busy]")) {
    form.removeAttribute("aria-busy");
  }
});

// Refresh only the anonymous form. Never persist or replay credentials.
const loginSession = (() => {
  const form = document.querySelector('form[action="/console/login"]');
  // Two windows can both be visible. The hint only triggers a server check.
  if ("BroadcastChannel" in window) {
    try {
      if (form) {
        const channel = new BroadcastChannel("radix-console-login");
        channel.onmessage = refresh;
      } else if (document.querySelector('form[action="/console/logout"]')) {
        const channel = new BroadcastChannel("radix-console-login");
        channel.postMessage("signed-in");
        channel.close();
      }
    } catch {
      // The focus and submission checks also work with storage disabled.
    }
  }
  if (!form) return;
  const status = form.querySelector("[data-login-status]");
  let timer;
  let inFlight;

  async function readState() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch("/console/login/state", {
        credentials: "same-origin", cache: "no-store", redirect: "error",
        signal: controller.signal,
      });
      if (!response.ok) throw new Error("Cannot check sign-in state");
      const state = await response.json();
      if (state.signed_in === true) {
        window.location.replace("/console/");
        return null;
      }
      if (state.signed_in !== false || !/^[a-f0-9]{64}$/.test(state.csrf)
          || !Number.isSafeInteger(state.expires_in_ms) || state.expires_in_ms < 0) {
        throw new Error("Invalid sign-in state");
      }
      form.elements.namedItem("csrf").value = state.csrf;
      if (status.textContent === status.dataset.unavailable) status.hidden = true;
      clearTimeout(timer);
      timer = setTimeout(refresh, state.expires_in_ms + 50);
      return state.expires_in_ms;
    } finally {
      clearTimeout(timeout);
    }
  }

  function sync() {
    if (!inFlight) inFlight = readState().finally(() => { inFlight = null; });
    return inFlight;
  }

  function refresh() {
    if (document.hidden || form.getAttribute("aria-busy") === "true") return;
    sync().catch(() => {
      clearTimeout(timer);
      timer = setTimeout(refresh, 30000);
    });
  }

  async function prepare(retryPasskey = false) {
    status.hidden = true;
    try {
      let remaining = await sync();
      // Avoid submitting just as the five-minute login window closes.
      if (remaining !== null && remaining < 1500) {
        await new Promise((resolve) => setTimeout(resolve, remaining + 50));
        remaining = await sync();
      }
      if (remaining === null) return false;
      if (!retryPasskey) return true;
      status.textContent = status.dataset.retry;
    } catch {
      status.textContent = status.dataset.unavailable;
    }
    status.hidden = false;
    return false;
  }

  window.addEventListener("pageshow", refresh);
  window.addEventListener("focus", refresh);
  window.addEventListener("online", refresh);
  document.addEventListener("visibilitychange", refresh);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (form.getAttribute("aria-busy") === "true") return;
    form.setAttribute("aria-busy", "true");
    if (await prepare() && form.reportValidity()) form.submit();
    else form.removeAttribute("aria-busy");
  });
  return { prepare, refresh };
})();

for (const disclosure of document.querySelectorAll(".rx-mobile-nav, .rx-preferences")) {
  disclosure.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && disclosure.open) {
      disclosure.open = false;
      disclosure.querySelector("summary")?.focus();
    }
  });
}

document.addEventListener("click", (event) => {
  const target = event.target;
  if (!(target instanceof Node)) return;
  for (const disclosure of document.querySelectorAll(".rx-mobile-nav[open], .rx-preferences[open]")) {
    if (!disclosure.contains(target)) {
      disclosure.open = false;
    }
  }
});

for (const form of document.querySelectorAll("form[data-operator-access]")) {
  const level = form.elements.namedItem("role");
  const capabilities = form.querySelector("[data-operator-capabilities]");
  const writes = capabilities.querySelectorAll("[data-operator-write]");

  const syncAccess = () => {
    const admin = level.value === "admin";
    const viewer = level.value === "viewer";
    capabilities.hidden = admin;
    capabilities.disabled = admin;
    for (const input of writes) {
      input.disabled = viewer;
      if (viewer) input.checked = false;
    }
  };

  level.addEventListener("change", syncAccess);
  syncAccess();
}

function wallMinute(date, local) {
  const time = local ? date.getTime() - date.getTimezoneOffset() * 60_000 : date.getTime();
  return new Date(time).toISOString().slice(0, -8);
}

function localInstant(input, zone) {
  const date = new Date(input.value);
  if (!Number.isFinite(date.getTime()) || wallMinute(date, true) !== input.value) {
    input.setCustomValidity(zone.dataset.invalidTime);
    return null;
  }
  const offset = date.getTimezoneOffset();
  // A clock change can give two instants the same local time. Require the
  // operator to choose UTC rather than silently searching the earlier one.
  for (const days of [-1, 1]) {
    const adjacentOffset = new Date(date.getTime() + days * 86_400_000).getTimezoneOffset();
    if (adjacentOffset === offset) continue;
    const other = new Date(date.getTime() + (adjacentOffset - offset) * 60_000);
    if (wallMinute(other, true) === input.value) {
      input.setCustomValidity(zone.dataset.ambiguousTime);
      return null;
    }
  }
  return date;
}

for (const field of document.querySelectorAll("[data-access-switch]")) {
  const mode = field.querySelector("[data-switch-mode]");
  const picker = field.querySelector("select");
  const manual = document.createElement("input");
  manual.type = "search";
  manual.name = picker.name;
  manual.id = picker.id;
  manual.className = "rx-input";
  manual.placeholder = picker.options[0].label;
  manual.maxLength = 256;
  manual.spellcheck = false;
  const enter = mode.textContent;
  mode.hidden = false;
  mode.addEventListener("click", () => {
    if (picker.isConnected) {
      manual.value = picker.value;
      picker.replaceWith(manual);
      mode.textContent = mode.dataset.pick;
      manual.focus();
      manual.select();
    } else {
      picker.value = manual.value;
      if (picker.selectedIndex < 0) picker.selectedIndex = 0;
      manual.replaceWith(picker);
      mode.textContent = enter;
      picker.focus();
    }
  });
}

for (const toggle of document.querySelectorAll("[data-access-toggle]")) {
  const inline = document.getElementById(toggle.getAttribute("aria-controls"));
  const row = toggle.closest("tr");
  toggle.hidden = false;
  toggle.addEventListener("click", () => {
    inline.hidden = !inline.hidden;
    toggle.setAttribute("aria-expanded", String(!inline.hidden));
  });
  row.addEventListener("click", (event) => {
    if (event.target.closest("a, button") || !window.getSelection().isCollapsed) return;
    toggle.click();
  });
}

const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
const clockKey = "radix.console.timezone";

function preferredClock() {
  if (!localZone) return "utc";
  try {
    return sessionStorage.getItem(clockKey) === "utc" ? "utc" : "local";
  } catch {
    return "local";
  }
}

function displayTimes(mode) {
  const local = mode === "local";
  for (const clock of document.querySelectorAll("[data-access-clock]")) {
    clock.textContent = local && localZone ? localZone : "UTC";
  }
  for (const slot of document.querySelectorAll("[data-access-time]")) {
    const time = slot.querySelector("time[datetime]");
    if (!time) continue;
    const date = new Date(time.dateTime);
    if (!Number.isFinite(date.getTime())) continue;
    const offset = local ? -date.getTimezoneOffset() : 0;
    const hours = String(Math.trunc(Math.abs(offset) / 60)).padStart(2, "0");
    const minutes = String(Math.abs(offset) % 60).padStart(2, "0");
    time.title = time.dateTime;
    time.textContent = `${wallMinute(date, local).replace("T", " ")}:${time.dateTime.slice(17, 19)}`;
    slot.querySelector("[data-access-time-zone]").textContent =
      offset === 0 ? "UTC" : `UTC${offset > 0 ? "+" : "-"}${hours}:${minutes}`;
  }
}

const initialClock = preferredClock();
displayTimes(initialClock);

for (const zone of document.querySelectorAll("[data-access-zone]")) {
  const form = zone.form;
  const range = form.elements.namedItem("range");
  const fields = form.querySelector("[data-access-custom]");
  const inputs = ["from", "to"].map((name) => form.elements.namedItem(name));
  const [from, to] = inputs;
  const local = zone.querySelector('[value="local"]');
  if (localZone) local.textContent += ` (${localZone})`;
  zone.value = initialClock;
  form.querySelector("[data-access-zone-field]").hidden = false;
  const minute = form.querySelector("[data-access-minute]");
  if (minute) minute.hidden = false;

  // The server always sends and receives UTC, including when scripts are disabled.
  const displayMinute = (utc) => utc && zone.value === "local"
    ? wallMinute(new Date(`${utc}Z`), true) : utc;

  for (const input of inputs) {
    input.value = displayMinute(input.defaultValue);
    input.addEventListener("input", () => {
      input.setCustomValidity("");
      to.setCustomValidity("");
    });
  }

  // Keep the applied search visible while editing the next one.
  const summary = form.previousElementSibling;
  const syncLabels = () => {
    for (const label of form.querySelectorAll("[data-access-utc]")) label.hidden = zone.value === "local";
  };
  syncLabels();
  let showSummary = () => {};
  if (summary?.matches(".rx-filter-summary")) {
    const nas = form.elements.namedItem("nas");
    const status = form.elements.namedItem("status");
    const applied = [nas.value || nas.selectedOptions?.[0]?.textContent || nas.placeholder,
      status.value && status.selectedOptions[0].textContent];
    const relative = range.value === "custom" ? null : range.selectedOptions[0].textContent;
    showSummary = () => {
      const times = [...new Set(inputs.map((input) => input.defaultValue).filter(Boolean))];
      const suffix = zone.value === "utc" ? " UTC" : "";
      const time = relative || times.map(displayMinute).join(" – ").replaceAll("T", " ") + suffix;
      summary.querySelector("span").textContent = [time, ...applied].filter(Boolean).join(" · ");
    };
    showSummary();
    const update = (expanded) => {
      summary.setAttribute("aria-expanded", String(expanded));
      summary.querySelector("strong").textContent = expanded ? summary.dataset.collapse : summary.dataset.edit;
    };
    summary.hidden = false;
    update(false);
    summary.addEventListener("click", () => update(summary.getAttribute("aria-expanded") === "false"));
  }

  if (range) {
    const syncRange = () => {
      const custom = range.value === "custom";
      fields.hidden = !custom;
      for (const input of inputs) {
        input.disabled = !custom;
        input.required = custom && input === from;
        input.setCustomValidity("");
      }
    };
    range.addEventListener("change", syncRange);
    syncRange();
  }

  zone.addEventListener("change", () => {
    const showLocal = zone.value === "local";
    for (const input of inputs) {
      if (!input.value) continue;
      // A UTC link may land in a repeated minute. Switching back to UTC
      // must restore the original instant, even if the clock was set back.
      const original = new Date(`${input.defaultValue}Z`);
      const unchanged = input.defaultValue && wallMinute(original, true) === input.value;
      const date = showLocal ? new Date(`${input.value}Z`) : unchanged ? original : localInstant(input, zone);
      input.value = date && Number.isFinite(date.getTime()) ? wallMinute(date, showLocal) : "";
      input.setCustomValidity("");
    }
    try {
      sessionStorage.setItem(clockKey, zone.value);
    } catch {
      // The selector still works on this page with browser storage blocked.
    }
    syncLabels();
    showSummary();
    displayTimes(zone.value);
  });

  form.addEventListener("submit", (event) => {
    if (range && range.value !== "custom") return;
    if (zone.value === "local") {
      for (const input of inputs) {
        if (!input.value || localInstant(input, zone)) continue;
        event.preventDefault();
        input.reportValidity();
        return;
      }
    }
    if (from.value && to.value && to.valueAsNumber < from.valueAsNumber) {
      event.preventDefault();
      to.setCustomValidity(zone.dataset.order);
      to.reportValidity();
    }
  });

  form.addEventListener("formdata", ({ formData }) => {
    if (range && range.value !== "custom") return;
    if (zone.value === "local") {
      for (const input of inputs) {
        if (!input.value) continue;
        const date = localInstant(input, zone);
        if (date) formData.set(input.name, wallMinute(date, false));
      }
    }
    // Audit accepts open-ended searches. A single access time means one minute.
    if (range && !to.value) formData.set("to", formData.get("from"));
  });
}

for (const btn of document.querySelectorAll("[data-copy-target]")) {
  btn.addEventListener("click", async () => {
    const target = document.getElementById(btn.getAttribute("data-copy-target"));
    if (!target) return;
    const text = "value" in target ? target.value : target.textContent;
    const orig = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = btn.dataset.copied || "Copied";
      setTimeout(() => {
        btn.textContent = orig;
      }, 2000);
    } catch {
      if ("select" in target) target.select();
    }
  });
}
