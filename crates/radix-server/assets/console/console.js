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
for (const clock of document.querySelectorAll("[data-access-clock]")) {
  if (localZone) clock.textContent = localZone;
}

for (const form of document.querySelectorAll("form[data-access-filters]")) {
  const range = form.elements.namedItem("range");
  const zone = form.querySelector("[data-access-zone]");
  const fields = form.querySelector("[data-access-custom]");
  const inputs = ["from", "to"].map((name) => form.elements.namedItem(name));
  const utcLabels = form.querySelectorAll("[data-access-utc]");
  const local = zone.querySelector('[value="local"]');
  if (localZone) local.textContent += ` (${localZone})`;
  form.querySelector("[data-access-zone-field]").hidden = false;
  form.querySelector("[data-access-minute]").hidden = false;
  const [from, to] = inputs;

  for (const input of inputs) {
    if (input.value) input.value = accessWallTime(new Date(`${input.value}Z`), true);
    input.addEventListener("input", () => {
      input.setCustomValidity("");
      to.setCustomValidity("");
    });
  }

  // Keep the submitted search visible on small screens, even as the
  // operator edits the next search. Use only the applied filter values.
  const summary = form.previousElementSibling;
  if (summary?.matches(".rx-filter-summary")) {
    const nas = form.elements.namedItem("nas");
    const status = form.elements.namedItem("status");
    const time = range.value === "custom"
      ? [from.value, to.value !== from.value && to.value].filter(Boolean).join(" – ").replaceAll("T", " ")
      : range.selectedOptions[0].textContent;
    summary.querySelector("span").textContent = [
      time, nas.value || nas.selectedOptions?.[0]?.textContent || nas.placeholder,
      status.value && status.selectedOptions[0].textContent,
    ].filter(Boolean).join(" · ");
    const update = (expanded) => {
      summary.setAttribute("aria-expanded", String(expanded));
      summary.querySelector("strong").textContent = expanded ? summary.dataset.collapse : summary.dataset.edit;
    };
    summary.hidden = false;
    update(false);
    summary.addEventListener("click", () => update(summary.getAttribute("aria-expanded") === "false"));
  }

  const syncRange = () => {
    const custom = range.value === "custom";
    fields.hidden = !custom;
    for (const input of inputs) {
      input.disabled = !custom;
      input.required = custom && input === from;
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
    if (range.value !== "custom") return;
    if (zone.value === "local") {
      for (const input of inputs) {
        if (!input.value || accessLocalTime(input, form)) continue;
        event.preventDefault();
        input.reportValidity();
        return;
      }
    }
    if (to.value && to.valueAsNumber < from.valueAsNumber) {
      event.preventDefault();
      to.setCustomValidity(form.dataset.accessOrder);
      to.reportValidity();
    }
  });

  form.addEventListener("formdata", ({ formData }) => {
    if (range.value !== "custom") return;
    if (zone.value === "local") {
      for (const input of inputs) {
        if (!input.value) continue;
        const date = accessLocalTime(input, form);
        if (date) formData.set(input.name, accessWallTime(date, false));
      }
    }
    if (!to.value) formData.set("to", formData.get("from"));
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
