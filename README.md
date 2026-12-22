# 232 AES Encryption Tool - Cybersecurity

Real password-based encryption in your browser via WebCrypto: PBKDF2-HMAC-SHA-256 (210,000 iterations, random 16-byte salt) derives an AES-256 key, AES-GCM (random 12-byte IV) encrypts and authenticates. The output bundle (`AES256GCM-PBKDF2.<salt>.<iv>.<ciphertext>`, Base64) can be copied anywhere and decrypted later with the password. Works offline by double-clicking `index.html` in a browser that exposes WebCrypto on `file://`. No CDN, no fonts, no images, no network calls.

Built by MITHAIGHAR TOUFIQ

## Features

- Real cryptography only: `crypto.subtle.deriveKey` (PBKDF2) plus AES-256-GCM encrypt/decrypt. No simulated or home-made crypto.
- Fresh random salt and IV per encryption, so identical message + password never yields the same bundle twice.
- Wrong-password and tamper handling: GCM authentication failure produces a clear error, never garbled plaintext.
- Bundle validation: wrong prefix, wrong part count, invalid Base64 and truncated parts each get a specific message.
- Password strength hint while typing; empty message/password and too-short password rejected with plain-language errors.
- Graceful fallback: if `crypto.subtle` is unavailable in the current context, a notice explains why and the crypto buttons are disabled.
- Passwords and keys are never stored persistently (no localStorage) and never transmitted; output goes through textarea values, not `innerHTML` with user text.

## Safety and scope

Defensive and educational only, for learning and your own systems only. Never test other people's systems without permission. Everything happens locally on this page; if you lose the password, the bundle cannot be recovered - that is the design, not a bug.

## Honest limits

- WebCrypto needs a secure context. Most browsers treat `file://` as trustworthy, but some configurations block `crypto.subtle` there; the fallback notice covers that case, and serving the folder from `http://localhost` also works.
- Security rests on password strength: PBKDF2 at 210,000 iterations slows guessing, but a weak password can still be brute-forced offline by anyone holding the bundle. Use a long passphrase.
- This is a single-message teaching tool, not a file vault: no key files, no sharing/recipient model, and messages are capped at 100,000 characters.
