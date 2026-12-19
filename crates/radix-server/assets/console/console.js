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

const menu = document.querySelector(".rx-mobile-nav");
menu?.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && menu.open) {
    menu.open = false;
    menu.querySelector("summary").focus();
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
