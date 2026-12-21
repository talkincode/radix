"use strict";

(() => {
  function decode(value) {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }

  function encode(buffer) {
    let binary = "";
    for (const byte of new Uint8Array(buffer)) {
      binary += String.fromCharCode(byte);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function browserOptions(options, registering) {
    if (registering && PublicKeyCredential.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(options);
    }
    if (!registering && PublicKeyCredential.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(options);
    }

    const converted = { ...options, challenge: decode(options.challenge) };
    if (options.user) {
      converted.user = { ...options.user, id: decode(options.user.id) };
    }
    for (const list of ["allowCredentials", "excludeCredentials"]) {
      if (options[list]) {
        converted[list] = options[list].map((entry) => ({ ...entry, id: decode(entry.id) }));
      }
    }
    return converted;
  }

  function credentialJSON(credential, registering) {
    if (typeof credential.toJSON === "function") {
      return credential.toJSON();
    }
    const raw = credential.response;
    const response = { clientDataJSON: encode(raw.clientDataJSON) };
    if (registering) {
      response.attestationObject = encode(raw.attestationObject);
      if (typeof raw.getTransports === "function") {
        response.transports = raw.getTransports();
      }
    } else {
      response.authenticatorData = encode(raw.authenticatorData);
      response.signature = encode(raw.signature);
      response.userHandle = raw.userHandle ? encode(raw.userHandle) : null;
    }
    return {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      response,
      clientExtensionResults: credential.getClientExtensionResults(),
    };
  }

  async function post(path, body, signal) {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      body: JSON.stringify(body),
      signal,
    });
    if (response.status === 409 && path.startsWith("/console/passkeys/login/")) {
      const error = new Error("Sign-in state changed");
      error.login = (await response.json()).login;
      throw error;
    }
    if (!response.ok) {
      throw new Error("Passkey request failed");
    }
    return await response.json();
  }

  function bind(form) {
    const registering = form.hasAttribute("data-passkey-register");
    const trigger = form.querySelector("[data-passkey-submit]") || form.querySelector("[type=submit]");
    const status = form.querySelector("[data-passkey-status]");
    if (!trigger || !status) {
      return;
    }

    const supported = window.isSecureContext && window.PublicKeyCredential
      && (registering ? navigator.credentials?.create : navigator.credentials?.get);
    if (!supported) {
      trigger.disabled = true;
      status.textContent = form.dataset.passkeyUnsupported;
      return;
    }

    let busy = false;
    async function submit(event) {
      event.preventDefault();
      if (busy || form.getAttribute("aria-busy") === "true") {
        return;
      }

      const username = form.elements.namedItem("username");
      const password = form.elements.namedItem("password");
      if (registering ? !form.reportValidity() : !username?.reportValidity()) {
        return;
      }
      const base = registering ? "/console/passkeys/register" : "/console/passkeys/login";
      const controller = new AbortController();
      const abort = () => controller.abort();
      const setBusy = (value) => {
        busy = value;
        trigger.disabled = value;
        form.setAttribute("aria-busy", String(value));
      };

      window.addEventListener("pagehide", abort, { once: true });
      setBusy(true);
      status.textContent = form.dataset.passkeyRunning;
      try {
        if (!registering && !await loginSession.prepare()) {
          status.textContent = "";
          return;
        }
        const csrf = form.elements.namedItem("csrf").value;
        const input = registering
          ? { csrf, label: form.elements.namedItem("label").value, password: password.value }
          : { csrf, username: username.value };
        const pending = await post(base + "/begin", input, controller.signal);
        if (registering) {
          password.value = "";
        }
        const publicKey = browserOptions(pending.publicKey, registering);
        const options = { publicKey, signal: controller.signal };
        const credential = registering
          ? await navigator.credentials.create(options)
          : await navigator.credentials.get(options);
        if (!credential) {
          throw new DOMException("No passkey credential", "NotAllowedError");
        }

        await post(base + "/finish", {
          csrf,
          challenge_id: pending.challenge_id,
          credential: credentialJSON(credential, registering),
        }, controller.signal);
        window.location.assign(registering ? "/console/login" : "/console/");
      } catch (error) {
        if (!registering && (error.login === "expired" || error.login === "authenticated")) {
          status.textContent = "";
          await loginSession.prepare(true);
          return;
        }
        status.textContent = error.name === "NotAllowedError" || error.name === "AbortError"
          ? form.dataset.passkeyCanceled
          : form.dataset.passkeyFailed;
        if (!registering && !controller.signal.aborted) setTimeout(loginSession.refresh, 0);
      } finally {
        window.removeEventListener("pagehide", abort);
        if (registering) {
          password.value = "";
        }
        setBusy(false);
      }
    }

    if (trigger.type === "button") {
      trigger.addEventListener("click", submit);
    } else {
      form.addEventListener("submit", submit);
    }
  }

  for (const form of document.querySelectorAll("form[data-passkey-login], form[data-passkey-register]")) {
    bind(form);
  }
})();
