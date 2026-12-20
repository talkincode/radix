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
