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

function accessWallTime(date, local) {
  const time = local ? date.getTime() - date.getTimezoneOffset() * 60_000 : date.getTime();
  return new Date(time).toISOString().slice(0, 16);
}

function accessLocalTime(input, form) {
  const date = new Date(input.value);
  if (!Number.isFinite(date.getTime()) || accessWallTime(date, true) !== input.value) {
    input.setCustomValidity(form.dataset.accessInvalidTime);
    return null;
  }
  const offset = date.getTimezoneOffset();
  // A clock change can give two instants the same local time. Require the
  // operator to choose UTC rather than silently searching the earlier one.
  for (const days of [-1, 1]) {
    const adjacentOffset = new Date(date.getTime() + days * 86_400_000).getTimezoneOffset();
    if (adjacentOffset === offset) continue;
    const other = new Date(date.getTime() + (adjacentOffset - offset) * 60_000);
    if (accessWallTime(other, true) === input.value) {
      input.setCustomValidity(form.dataset.accessAmbiguousTime);
      return null;
    }
  }
  return date;
}

for (const form of document.querySelectorAll("form[data-access-filters]")) {
  const range = form.elements.namedItem("range");
  const zone = form.querySelector("[data-access-zone]");
  const fields = form.querySelector("[data-access-custom]");
  const inputs = ["from", "to"].map((name) => form.elements.namedItem(name));
  const utcLabels = form.querySelectorAll("[data-access-utc]");
  const local = zone.querySelector('[value="local"]');
  const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (localZone) local.textContent += ` (${localZone})`;
  form.querySelector("[data-access-zone-field]").hidden = false;

  for (const input of inputs) {
    if (input.value) input.value = accessWallTime(new Date(`${input.value}Z`), true);
    input.addEventListener("input", () => input.setCustomValidity(""));
  }

  const syncRange = () => {
    const custom = range.value === "custom";
    fields.hidden = !custom;
    for (const input of inputs) {
      input.disabled = !custom;
      input.required = custom;
      input.setCustomValidity("");
    }
  };
  const syncLabels = () => {
    for (const label of utcLabels) label.hidden = zone.value === "local";
  };
  range.addEventListener("change", syncRange);
  syncRange();
  syncLabels();

  zone.addEventListener("change", () => {
    const showLocal = zone.value === "local";
    for (const input of inputs) {
      if (!input.value) continue;
      const date = showLocal ? new Date(`${input.value}Z`) : accessLocalTime(input, form);
      input.value = date && Number.isFinite(date.getTime()) ? accessWallTime(date, showLocal) : "";
      input.setCustomValidity("");
    }
    syncLabels();
  });

  form.addEventListener("submit", (event) => {
    if (zone.value !== "local" || range.value !== "custom") return;
    for (const input of inputs) {
      if (accessLocalTime(input, form)) continue;
      event.preventDefault();
      input.reportValidity();
      break;
    }
  });

  form.addEventListener("formdata", ({ formData }) => {
    if (zone.value !== "local" || range.value !== "custom") return;
    for (const input of inputs) {
      const date = accessLocalTime(input, form);
      if (date) formData.set(input.name, accessWallTime(date, false));
    }
  });
}

for (const slot of document.querySelectorAll("[data-access-time]")) {
  const time = slot.querySelector("time[datetime]");
  if (!time) continue;
  const date = new Date(time.dateTime);
  if (!Number.isFinite(date.getTime())) continue;
  const offset = -date.getTimezoneOffset();
  const hours = String(Math.trunc(Math.abs(offset) / 60)).padStart(2, "0");
  const minutes = String(Math.abs(offset) % 60).padStart(2, "0");
  time.title = `${time.textContent} UTC`;
  time.textContent = `${accessWallTime(date, true).replace("T", " ")}:${time.dateTime.slice(17, 19)}`;
  slot.querySelector("[data-access-time-zone]").textContent =
    offset === 0 ? "UTC" : `UTC${offset > 0 ? "+" : "-"}${hours}:${minutes}`;
}
