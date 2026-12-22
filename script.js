"use strict";
/* 232 AES Encryption Tool - real WebCrypto AES-256-GCM + PBKDF2.
   Passwords and keys: memory only, never stored persistently. */
var ITERATIONS = 210000;
var BUNDLE_PREFIX = "AES256GCM-PBKDF2";
var MAX_MESSAGE_CHARS = 100000;

function subtleAvailable() {
  return typeof crypto !== "undefined" && !!crypto.subtle &&
    typeof crypto.subtle.deriveKey === "function" &&
    typeof crypto.getRandomValues === "function";
}
function bytesToB64(bytes) {
  var bin = "";
  var CHUNK = 8192;
  for (var i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}
function b64ToBytes(b64) {
  var bin = atob(b64);
  var out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function passwordStrength(pw) {
  if (!pw) return { score: 0, label: "-" };
  var score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  var labels = ["very weak", "weak", "fair", "good", "strong", "excellent"];
  return { score: score, label: labels[score] + " (" + score + "/5)" };
}

function deriveKey(password, salt) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"])
    .then(function (base) {
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: salt, iterations: ITERATIONS, hash: "SHA-256" },
        base,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    });
}

function encryptText(message, password) {
  if (!subtleAvailable()) return Promise.reject(new Error("crypto.subtle unavailable in this context."));
  if (!message) return Promise.reject(new Error("Enter a message to encrypt."));
  if (message.length > MAX_MESSAGE_CHARS) return Promise.reject(new Error("Message too long for this demo (max " + MAX_MESSAGE_CHARS + " characters)."));
  if (!password) return Promise.reject(new Error("Enter a password. Without it the message cannot be decrypted later."));
  if (password.length < 4) return Promise.reject(new Error("Password is too short: use at least 4 characters (12 or more is far better)."));
  var salt = crypto.getRandomValues(new Uint8Array(16));
  var iv = crypto.getRandomValues(new Uint8Array(12));
  return deriveKey(password, salt).then(function (key) {
    return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, new TextEncoder().encode(message));
  }).then(function (buf) {
    return [BUNDLE_PREFIX, bytesToB64(salt), bytesToB64(iv), bytesToB64(new Uint8Array(buf))].join(".");
  });
}

function parseBundle(bundle) {
  if (typeof bundle !== "string" || !bundle.trim()) return { ok: false, error: "Paste an encrypted bundle first." };
  var parts = bundle.trim().split(".");
  if (parts.length !== 4 || parts[0] !== BUNDLE_PREFIX) {
    return { ok: false, error: "That is not a bundle from this tool. Expected format: " + BUNDLE_PREFIX + ".<salt>.<iv>.<ciphertext> (Base64 parts separated by dots)." };
  }
  try {
    var salt = b64ToBytes(parts[1]);
    var iv = b64ToBytes(parts[2]);
    var cipher = b64ToBytes(parts[3]);
    if (salt.length !== 16 || iv.length !== 12 || cipher.length < 17) {
      return { ok: false, error: "Bundle parts have unexpected sizes - it may be truncated or altered." };
    }
    return { ok: true, salt: salt, iv: iv, cipher: cipher };
  } catch (e) {
    return { ok: false, error: "Bundle contains invalid Base64 - check for missing or extra characters when copying." };
  }
}

function decryptBundle(bundle, password) {
  if (!subtleAvailable()) return Promise.reject(new Error("crypto.subtle unavailable in this context."));
  if (!password) return Promise.reject(new Error("Enter the password used to encrypt this bundle."));
  var parsed = parseBundle(bundle);
  if (!parsed.ok) return Promise.reject(new Error(parsed.error));
  return deriveKey(password, parsed.salt).then(function (key) {
    return crypto.subtle.decrypt({ name: "AES-GCM", iv: parsed.iv }, key, parsed.cipher);
  }).then(function (buf) {
    return new TextDecoder().decode(buf);
  }).catch(function (e) {
    if (e && /bundle|Base64|format/i.test(e.message || "")) throw e;
    throw new Error("Decryption failed: wrong password, or the bundle was altered. AES-GCM authentication refuses to return garbled text - check the password and try again.");
  });
}

function init() {
  var encBtn = document.getElementById("encBtn");
  var decBtn = document.getElementById("decBtn");
  var copyBtn = document.getElementById("copyBtn");
  var error = document.getElementById("error");
  var encPass = document.getElementById("encPass");
  var strength = document.getElementById("strength");

  encPass.addEventListener("input", function () {
    strength.textContent = "Password strength: " + passwordStrength(encPass.value).label;
  });

  if (!subtleAvailable()) {
    document.getElementById("fallback").hidden = false;
    encBtn.disabled = true; decBtn.disabled = true;
    return;
  }

  encBtn.addEventListener("click", function () {
    error.textContent = "";
    encBtn.disabled = true;
    encryptText(document.getElementById("plainIn").value, encPass.value)
      .then(function (bundle) {
        document.getElementById("bundleOut").value = bundle;
      })
      .catch(function (e) { error.textContent = e.message; })
      .then(function () { encBtn.disabled = false; });
  });

  copyBtn.addEventListener("click", function () {
    var bundle = document.getElementById("bundleOut").value;
    if (!bundle) { error.textContent = "Nothing to copy yet: encrypt something first."; return; }
    error.textContent = "";
    document.getElementById("bundleIn").value = bundle;
  });

  decBtn.addEventListener("click", function () {
    error.textContent = "";
    decBtn.disabled = true;
    decryptBundle(document.getElementById("bundleIn").value, document.getElementById("decPass").value)
      .then(function (text) {
        document.getElementById("plainOut").value = text;
      })
      .catch(function (e) { error.textContent = e.message; document.getElementById("plainOut").value = ""; })
      .then(function () { decBtn.disabled = false; });
  });
}

if (typeof document !== "undefined" && document.getElementById("encBtn")) init();

if (typeof window !== "undefined") {
  window.__lab232 = {
    ITERATIONS: ITERATIONS, BUNDLE_PREFIX: BUNDLE_PREFIX,
    subtleAvailable: subtleAvailable, passwordStrength: passwordStrength,
    encryptText: encryptText, decryptBundle: decryptBundle, parseBundle: parseBundle
  };
}
