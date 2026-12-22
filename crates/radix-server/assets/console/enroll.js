"use strict";

// Self-service device certificate enrollment using browser WebCrypto.
// Private keys are generated locally in the browser and never leave the device.
const RadixEnroll = (() => {
  // ---- Minimal canonical ASN.1 DER encoder ----
  function concat(...arrays) {
    const total = arrays.reduce((n, a) => n + a.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  }

  function derLen(n) {
    if (n < 0x80) return new Uint8Array([n]);
    const bytes = [];
    let x = n;
    while (x > 0) {
      bytes.unshift(x & 0xff);
      x >>= 8;
    }
    return new Uint8Array([0x80 | bytes.length, ...bytes]);
  }

  function derTag(tag, body) {
    return concat(new Uint8Array([tag]), derLen(body.length), body);
  }

  function derSeq(...items) {
    return derTag(0x30, concat(...items));
  }

  function derSet(...items) {
    return derTag(0x31, concat(...items));
  }

  function derCtx(n, constructed, body) {
    return derTag((constructed ? 0xa0 : 0x80) | n, body);
  }

  function derIntBytes(raw) {
    let i = 0;
    while (i < raw.length - 1 && raw[i] === 0) i++;
    const trimmed = raw.slice(i);
    if (trimmed[0] & 0x80) {
      return derTag(0x02, concat(new Uint8Array([0]), trimmed));
    }
    return derTag(0x02, trimmed);
  }

  function derInt(n) {
    if (n === 0) return new Uint8Array([0x02, 0x01, 0x00]);
    const bytes = [];
    let x = n;
    while (x > 0) {
      bytes.unshift(x & 0xff);
      x = Math.floor(x / 256);
    }
    return derIntBytes(new Uint8Array(bytes));
  }

  function derOctet(bytes) {
    return derTag(0x04, bytes);
  }

  function derBitString(bytes) {
    return derTag(0x03, concat(new Uint8Array([0]), bytes));
  }

  function derNull() {
    return new Uint8Array([0x05, 0x00]);
  }

  function derOid(dot) {
    const parts = dot.split(".").map(Number);
    const out = [parts[0] * 40 + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let v = parts[i];
      const enc = [v & 0x7f];
      v = Math.floor(v / 128);
      while (v > 0) {
        enc.unshift((v & 0x7f) | 0x80);
        v = Math.floor(v / 128);
      }
      out.push(...enc);
    }
    return derTag(0x06, new Uint8Array(out));
  }

  function derUtf8(str) {
    return derTag(0x0c, new TextEncoder().encode(str));
  }

  function derBmpString(str) {
    const out = new Uint8Array(str.length * 2);
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      out[i * 2] = (code >> 8) & 0xff;
      out[i * 2 + 1] = code & 0xff;
    }
    return derTag(0x1e, out);
  }

  function toBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function fromBase64(b64) {
    const bin = atob(b64.replace(/\s+/g, ""));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function toPem(label, der) {
    const b64 = toBase64(der);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
  }

  // ---- Canonical PKCS#10 CSR builder (ECDSA P-256 + SHA-256) ----
  async function buildCsrDer(keyPair, cn = "Radix Device") {
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
    const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8(cn))));
    const attrs = derCtx(0, true, new Uint8Array(0));
    const cri = derSeq(derInt(0), subject, spki, attrs);

    // WebCrypto ECDSA returns raw IEEE P1363 (r || s, 64 bytes for P-256).
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, cri)
    );
    const r = rawSig.slice(0, 32);
    const s = rawSig.slice(32, 64);
    const asn1Sig = derSeq(derIntBytes(r), derIntBytes(s));
    const sigAlg = derSeq(derOid("1.2.840.10045.4.3.2")); // ecdsa-with-SHA256 (no NULL params!)
    return derSeq(cri, sigAlg, derBitString(asn1Sig));
  }

  // ---- RFC 7292 Appendix B.2 PKCS#12 KDF (SHA-256, v=64, u=32) for MacData ----
  async function pkcs12DeriveKeySha256(password, salt, idByte, iterations, keyLen) {
    const v = 64;
    const u = 32;
    const pwdBytes = new Uint8Array((password.length + 1) * 2);
    for (let i = 0; i < password.length; i++) {
      const c = password.charCodeAt(i);
      pwdBytes[i * 2] = (c >> 8) & 0xff;
      pwdBytes[i * 2 + 1] = c & 0xff;
    }
    const D = new Uint8Array(v).fill(idByte);
    const tile = (src) => {
      if (src.length === 0) return new Uint8Array(0);
      const len = v * Math.ceil(src.length / v);
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) out[i] = src[i % src.length];
      return out;
    };
    const S = tile(salt);
    const P = tile(pwdBytes);
    const I = concat(S, P);
    const c = Math.ceil(keyLen / u);
    const blocks = [];

    for (let i = 1; i <= c; i++) {
      let A = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(D, I)));
      for (let r = 1; r < iterations; r++) {
        A = new Uint8Array(await crypto.subtle.digest("SHA-256", A));
      }
      blocks.push(A);
      if (i < c) {
        const B = new Uint8Array(v);
        for (let j = 0; j < v; j++) B[j] = A[j % u];
        for (let k = 0; k < I.length; k += v) {
          let carry = 1;
          for (let j = v - 1; j >= 0; j--) {
            const sum = I[k + j] + B[j] + carry;
            I[k + j] = sum & 0xff;
            carry = sum >> 8;
          }
        }
      }
    }
    return concat(...blocks).slice(0, keyLen);
  }

  // ---- PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) helper ----
  async function pbes2Encrypt(plaintext, password, iterations = 10000) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const baseKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    const aesKey = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      baseKey,
      { name: "AES-CBC", length: 256 },
      false,
      ["encrypt"]
    );
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-CBC", iv }, aesKey, plaintext)
    );
    const kdfAlg = derSeq(
      derOid("1.2.840.113549.1.5.12"), // id-PBKDF2
      derSeq(
        derOctet(salt),
        derInt(iterations),
        derSeq(derOid("1.2.840.113549.2.9"), derNull()) // id-hmacWithSHA256
      )
    );
    const encAlg = derSeq(
      derOid("2.16.840.1.101.3.4.1.42"), // aes256-CBC
      derOctet(iv)
    );
    const algId = derSeq(
      derOid("1.2.840.113549.1.5.13"), // id-PBES2
      derSeq(kdfAlg, encAlg)
    );
    return { algId, ciphertext };
  }

  // ---- Standards-compliant PKCS#12 (.p12) bundle builder ----
  async function buildPkcs12(pkcs8Der, certDer, caDer, password, friendlyName) {
    const localKeyId = new Uint8Array(await crypto.subtle.digest("SHA-1", certDer));
    const bagAttrs = derSet(
      derSeq(derOid("1.2.840.113549.1.9.20"), derSet(derBmpString(friendlyName))),
      derSeq(derOid("1.2.840.113549.1.9.21"), derSet(derOctet(localKeyId)))
    );
    const caAttrs = derSet(
      derSeq(derOid("1.2.840.113549.1.9.20"), derSet(derBmpString("Radix Issuing CA")))
    );

    // 1. Shrouded PKCS#8 private key bag
    const keyEnc = await pbes2Encrypt(pkcs8Der, password);
    const encryptedPrivateKeyInfo = derSeq(keyEnc.algId, derOctet(keyEnc.ciphertext));
    const keyBag = derSeq(
      derOid("1.2.840.113549.1.12.10.1.2"), // pkcs8ShroudedKeyBag
      derCtx(0, true, encryptedPrivateKeyInfo),
      bagAttrs
    );
    const keySafeContent = derSeq(
      derOid("1.2.840.113549.1.7.1"), // data
      derCtx(0, true, derOctet(derSeq(keyBag)))
    );

    // 2. Encrypted certificate bags (client leaf + issuing CA)
    const makeCertBag = (der, attrs) =>
      derSeq(
        derOid("1.2.840.113549.1.12.10.1.3"), // certBag
        derCtx(
          0,
          true,
          derSeq(
            derOid("1.2.840.113549.1.9.22.1"), // x509Certificate
            derCtx(0, true, derOctet(der))
          )
        ),
        attrs
      );
    const certBagsDer = derSeq(makeCertBag(certDer, bagAttrs), makeCertBag(caDer, caAttrs));
    const certEnc = await pbes2Encrypt(certBagsDer, password);
    const encryptedData = derSeq(
      derInt(0),
      derSeq(
        derOid("1.2.840.113549.1.7.1"), // data
        certEnc.algId,
        derCtx(0, false, certEnc.ciphertext)
      )
    );
    const certSafeContent = derSeq(
      derOid("1.2.840.113549.1.7.6"), // encryptedData
      derCtx(0, true, encryptedData)
    );

    const authSafeBytes = derSeq(certSafeContent, keySafeContent);
    const authSafe = derSeq(
      derOid("1.2.840.113549.1.7.1"), // data
      derCtx(0, true, derOctet(authSafeBytes))
    );

    // 3. RFC 7292 HMAC-SHA256 MacData
    const macSalt = crypto.getRandomValues(new Uint8Array(16));
    const macIterations = 10000;
    const macKeyRaw = await pkcs12DeriveKeySha256(password, macSalt, 3, macIterations, 32);
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      macKeyRaw,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const digest = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, authSafeBytes));
    const macData = derSeq(
      derSeq(
        derSeq(derOid("2.16.840.1.101.3.4.2.1"), derNull()), // sha256
        derOctet(digest)
      ),
      derOctet(macSalt),
      derInt(macIterations)
    );

    return derSeq(derInt(3), authSafe, macData);
  }

  function randomUuid() {
    if (crypto.randomUUID) return crypto.randomUUID().toUpperCase();
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase();
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  function xmlEscape(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ---- Apple macOS / iOS .mobileconfig profile builder ----
  function buildMobileconfig(p12Der, caDer, password, deviceName, deviceId) {
    const rootUuid = randomUuid();
    const caUuid = randomUuid();
    const certUuid = randomUuid();
    const ethUuid = randomUuid();
    const label = xmlEscape(deviceName || deviceId);
    const idSafe = xmlEscape(deviceId.replace(/[^a-zA-Z0-9._-]/g, "-"));
    const caB64 = toBase64(caDer);
    const p12B64 = toBase64(p12Der);

    return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>radix-ca.cer</string>
      <key>PayloadContent</key>
      <data>${caB64}</data>
      <key>PayloadDescription</key>
      <string>Trusts the Radix network issuing CA.</string>
      <key>PayloadDisplayName</key>
      <string>Radix Network CA</string>
      <key>PayloadIdentifier</key>
      <string>net.radix.ca.${idSafe}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>${caUuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
    <dict>
      <key>Password</key>
      <string>${xmlEscape(password)}</string>
      <key>PayloadCertificateFileName</key>
      <string>${idSafe}.p12</string>
      <key>PayloadContent</key>
      <data>${p12B64}</data>
      <key>PayloadDescription</key>
      <string>Client certificate and private key for ${label}.</string>
      <key>PayloadDisplayName</key>
      <string>Radix Device Certificate (${label})</string>
      <key>PayloadIdentifier</key>
      <string>net.radix.cert.${idSafe}</string>
      <key>PayloadType</key>
      <string>com.apple.security.pkcs12</string>
      <key>PayloadUUID</key>
      <string>${certUuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
    <dict>
      <key>EAPClientConfiguration</key>
      <dict>
        <key>AcceptEAPTypes</key>
        <array><integer>13</integer></array>
        <key>OuterIdentity</key>
        <string>anonymous@radix.local</string>
        <key>PayloadCertificateAnchorUUID</key>
        <array><string>${caUuid}</string></array>
        <key>TLSTrustedServerNames</key>
        <array><string>*</string></array>
      </dict>
      <key>Interface</key>
      <string>FirstActiveEthernet</string>
      <key>PayloadCertificateUUID</key>
      <string>${certUuid}</string>
      <key>PayloadDescription</key>
      <string>Wired 802.1X EAP-TLS network access profile.</string>
      <key>PayloadDisplayName</key>
      <string>Radix Wired 802.1X</string>
      <key>PayloadIdentifier</key>
      <string>net.radix.eth.${idSafe}</string>
      <key>PayloadType</key>
      <string>com.apple.firstactiveethernet.managed</string>
      <key>PayloadUUID</key>
      <string>${ethUuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs Radix CA trust, device certificate, and wired 802.1X configuration for ${label}.</string>
  <key>PayloadDisplayName</key>
  <string>Radix Network Access (${label})</string>
  <key>PayloadIdentifier</key>
  <string>net.radix.profile.${idSafe}</string>
  <key>PayloadOrganization</key>
  <string>Radix</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${rootUuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
  }

  function randomPassword() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const raw = crypto.getRandomValues(new Uint8Array(12));
    let s = "";
    for (let i = 0; i < 12; i++) {
      if (i > 0 && i % 4 === 0) s += "-";
      s += alphabet[raw[i] % alphabet.length];
    }
    return s;
  }

  function triggerDownload(filename, data, mime) {
    const blob = new Blob([data], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  // Expose crypto builders for automated Node/OpenSSL verification tests.
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { buildCsrDer, buildPkcs12, buildMobileconfig, toPem, fromBase64, toBase64 };
    return;
  }

  // ---- Browser UI driver ----
  const root = document.getElementById("radix-enroll-app");
  if (!root) return;

  const isZh = document.documentElement.lang.startsWith("zh");
  const t = (en, zh) => (isZh ? zh : en);
  const ua = navigator.userAgent || "";
  const isApple = /Macintosh|Mac OS X|iPhone|iPad|iPod/i.test(ua);

  const tokenInput = document.getElementById("enroll-token");
  const checkBtn = document.getElementById("enroll-check");
  const statusEl = document.getElementById("enroll-status");
  const deviceCard = document.getElementById("enroll-device-card");
  const deviceFacts = document.getElementById("enroll-device-facts");
  const issueBtn = document.getElementById("enroll-issue");
  const resultCard = document.getElementById("enroll-result-card");
  const pwdEl = document.getElementById("enroll-p12-password");
  const copyPwdBtn = document.getElementById("enroll-copy-pwd");
  const dlMobileconfig = document.getElementById("dl-mobileconfig");
  const dlP12 = document.getElementById("dl-p12");
  const dlPem = document.getElementById("dl-pem");
  const dlKey = document.getElementById("dl-key");
  const dlCa = document.getElementById("dl-ca");
  const dlWpa = document.getElementById("dl-wpa");

  let activeToken = "";
  let activeInfo = null;
  let bundle = null;

  function setStatus(msg, tone) {
    statusEl.hidden = !msg;
    statusEl.textContent = msg || "";
    statusEl.className = "rx-notice";
    if (tone === "bad") statusEl.style.borderColor = "var(--bad, #c43)";
    else if (tone === "good") statusEl.style.borderColor = "var(--good, #2a7)";
    else statusEl.style.borderColor = "";
  }

  async function inspectToken(raw) {
    const cleaned = (raw || "").trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(cleaned)) {
      setStatus(t("Please enter a valid 64-character enrollment code.", "请输入有效的 64 位领证码，或直接点击管理员发给你的完整链接。"), "bad");
      deviceCard.hidden = true;
      return;
    }
    setStatus(t("Checking enrollment link...", "正在校验领证链接..."));
    try {
      const resp = await fetch("/enroll/info", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: cleaned }),
        cache: "no-store",
      });
      if (!resp.ok) {
        deviceCard.hidden = true;
        setStatus(
          t(
            "This enrollment link is invalid, expired, or has already been used. Ask your administrator for a new link.",
            "该领证链接无效、已过期或已被使用。请联系管理员重新生成。"
          ),
          "bad"
        );
        return;
      }
      const info = await resp.json();
      activeToken = cleaned;
      activeInfo = info;
      const exp = new Date(info.expires_at * 1000).toLocaleString();
      deviceFacts.replaceChildren();
      const kindLabels = {
        employee: t("Employee", "员工"),
        guest: t("Guest", "访客"),
        contractor: t("Contractor", "外包 / 驻场"),
        service: t("Service account", "公共 / 哑终端"),
      };
      const kindLabel = kindLabels[info.owner_kind] || info.owner_kind || "";
      const ownerText = [info.owner_username, kindLabel, info.owner_department]
        .filter(Boolean)
        .join(" · ");
      const rows = [
        [t("Device", "终端设备"), info.display_name ? `${info.display_name} (${info.device_id})` : info.device_id],
        [t("Owner", "持有人"), ownerText],
        [t("Network VLAN", "分配网络"), `VLAN ${info.vlan}`],
        [t("Link expires", "链接有效期至"), exp],
      ];
      if (info.owner_expires_at) {
        rows.push([
          t("Account valid until", "账号有效期至"),
          new Date(info.owner_expires_at * 1000).toLocaleString(),
        ]);
      }
      for (const [k, v] of rows) {
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = v;
        deviceFacts.appendChild(dt);
        deviceFacts.appendChild(dd);
      }
      setStatus("", "");
      deviceCard.hidden = false;
    } catch {
      setStatus(t("Network error while checking link.", "网络异常，无法校验领证链接。"), "bad");
    }
  }

  async function runEnrollment() {
    if (!activeToken || !activeInfo) return;
    if (!window.crypto || !window.crypto.subtle) {
      setStatus(
        t(
          "WebCrypto is unavailable. Open this link over HTTPS in a modern browser.",
          "当前浏览器不支持 WebCrypto，请使用现代浏览器通过 HTTPS 打开此链接。"
        ),
        "bad"
      );
      return;
    }
    issueBtn.disabled = true;
    setStatus(
      t(
        "Generating ECDSA P-256 key pair locally on this device and requesting certificate...",
        "正在你的本机浏览器内生成 ECDSA P-256 私钥并自动向服务器领证（私钥绝不上传）..."
      )
    );
    try {
      const keyPair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"]
      );
      const csrDer = await buildCsrDer(keyPair, activeInfo.device_id);
      const pkcs8Der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));

      const resp = await fetch("/enroll/redeem", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: activeToken, csr_der_b64: toBase64(csrDer) }),
        cache: "no-store",
      });
      if (!resp.ok) {
        issueBtn.disabled = false;
        setStatus(
          t(
            "Certificate issuance was rejected (link expired, already used, or device disabled).",
            "证书签发被拒绝（链接已失效、已被使用或终端状态已变更）。"
          ),
          "bad"
        );
        return;
      }
      const data = await resp.json();
      const certDer = fromBase64(data.cert_der_b64);
      const caDer = fromBase64(data.ca_der_b64);
      const password = randomPassword();
      const friendly = data.display_name || data.device_id;
      const p12Der = await buildPkcs12(pkcs8Der, certDer, caDer, password, `Radix - ${friendly}`);
      const mobileconfig = buildMobileconfig(p12Der, caDer, password, data.display_name, data.device_id);
      const keyPem = toPem("PRIVATE KEY", pkcs8Der);
      const wpaConf = `ctrl_interface=/run/wpa_supplicant\nap_scan=0\nnetwork={\n  key_mgmt=IEEE8021X\n  eap=TLS\n  identity="anonymous@radix.local"\n  ca_cert="/etc/radix/ca.pem"\n  client_cert="/etc/radix/device.pem"\n  private_key="/etc/radix/device.key"\n  eapol_flags=0\n}\n`;

      bundle = {
        deviceId: data.device_id,
        password,
        p12Der,
        mobileconfig,
        certPem: data.cert_pem,
        keyPem,
        caPem: data.ca_pem,
        wpaConf,
      };
      pwdEl.value = password;
      if (isApple) {
        dlMobileconfig.classList.add("rx-primary");
      } else {
        dlP12.classList.add("rx-primary");
      }
      deviceCard.hidden = true;
      resultCard.hidden = false;
      setStatus(
        t(
          "Certificate issued! Download the installer for your system below.",
          "证书已签发成功！私钥仅保留在你的本机，请立即下载下方的安装包完成配置。"
        ),
        "good"
      );
      // Clear token from URL hash after redemption.
      if (window.location.hash) {
        history.replaceState(null, "", window.location.pathname);
      }
    } catch (err) {
      issueBtn.disabled = false;
      setStatus(t(`Enrollment failed: ${err.message || err}`, `领证失败：${err.message || err}`), "bad");
    }
  }

  checkBtn.addEventListener("click", () => inspectToken(tokenInput.value));
  issueBtn.addEventListener("click", runEnrollment);
  copyPwdBtn.addEventListener("click", async () => {
    if (!pwdEl.value) return;
    try {
      await navigator.clipboard.writeText(pwdEl.value);
      copyPwdBtn.textContent = t("Copied!", "已复制");
      setTimeout(() => (copyPwdBtn.textContent = t("Copy password", "复制密码")), 2000);
    } catch {
      pwdEl.select();
    }
  });

  const safeName = () => (bundle ? bundle.deviceId.replace(/[^a-zA-Z0-9._-]/g, "-") : "device");
  dlMobileconfig.addEventListener("click", () => {
    if (bundle) triggerDownload(`${safeName()}.mobileconfig`, bundle.mobileconfig, "application/x-apple-aspen-config");
  });
  dlP12.addEventListener("click", () => {
    if (bundle) triggerDownload(`${safeName()}.p12`, bundle.p12Der, "application/x-pkcs12");
  });
  dlPem.addEventListener("click", () => {
    if (bundle) triggerDownload("device.pem", bundle.certPem, "application/x-pem-file");
  });
  dlKey.addEventListener("click", () => {
    if (bundle) triggerDownload("device.key", bundle.keyPem, "application/x-pem-file");
  });
  dlCa.addEventListener("click", () => {
    if (bundle) triggerDownload("ca.pem", bundle.caPem, "application/x-pem-file");
  });
  dlWpa.addEventListener("click", () => {
    if (bundle) triggerDownload("wpa_supplicant.conf", bundle.wpaConf, "text/plain");
  });

  // Auto-load token from URL hash fragment (#<64-hex> or #token=<64-hex>).
  const rawHash = (window.location.hash || "").replace(/^#/, "");
  const initialToken = rawHash.startsWith("token=") ? rawHash.slice(6) : rawHash;
  if (/^[a-f0-9]{64}$/i.test(initialToken)) {
    tokenInput.value = initialToken.toLowerCase();
    inspectToken(initialToken);
  }
})();
