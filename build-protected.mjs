// Encrypts a plaintext HTML file into a password-gated index.html for static hosting.
// Usage: node build-protected.mjs <source.html> <output.html> <password>
import { webcrypto } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const { subtle } = webcrypto;
const [, , sourcePath, outputPath, password] = process.argv;

if (!sourcePath || !outputPath || !password) {
  console.error('Usage: node build-protected.mjs <source.html> <output.html> <password>');
  process.exit(1);
}

const PBKDF2_ITERATIONS = 250000;

async function encrypt(plaintext, password) {
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const keyMaterial = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  return {
    salt: Buffer.from(salt).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    ciphertext: Buffer.from(ciphertext).toString('base64'),
  };
}

const plaintext = readFileSync(sourcePath, 'utf8');
const { salt, iv, ciphertext } = await encrypt(plaintext, password);

const gate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<title>Enter password</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
    background: #f4f5f1; color: #18211d;
  }
  form {
    background: #fff; padding: 32px; border-radius: 16px; box-shadow: 0 18px 50px rgba(22,36,29,.12);
    width: min(340px, calc(100% - 32px)); text-align: center;
  }
  h1 { font-size: 18px; margin: 0 0 16px; }
  input[type="password"] {
    width: 100%; padding: 10px 12px; border: 1px solid #dde1db; border-radius: 8px; font-size: 15px;
  }
  button {
    margin-top: 12px; width: 100%; padding: 10px 12px; border: none; border-radius: 8px;
    background: #1f5c4a; color: #fff; font-size: 15px; cursor: pointer;
  }
  button:disabled { opacity: .6; cursor: default; }
  p.error { color: #a83f16; font-size: 13px; min-height: 18px; margin: 10px 0 0; }
</style>
</head>
<body>
<form id="gate" autocomplete="off">
  <h1>This page is password protected</h1>
  <input type="password" id="pw" placeholder="Password" autofocus />
  <button type="submit">Unlock</button>
  <p class="error" id="err"></p>
</form>
<script>
const SALT = "${salt}";
const IV = "${iv}";
const CIPHERTEXT = "${ciphertext}";
const ITERATIONS = ${PBKDF2_ITERATIONS};

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function tryDecrypt(password) {
  const keyMaterial = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64ToBytes(SALT), iterations: ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(IV) }, key, b64ToBytes(CIPHERTEXT));
  return new TextDecoder().decode(plainBuf);
}

const form = document.getElementById('gate');
const err = document.getElementById('err');
const btn = form.querySelector('button');

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = document.getElementById('pw').value;
  btn.disabled = true;
  err.textContent = '';
  try {
    const html = await tryDecrypt(pw);
    document.open();
    document.write(html);
    document.close();
  } catch {
    err.textContent = 'Incorrect password.';
    btn.disabled = false;
  }
});
</script>
</body>
</html>
`;

writeFileSync(outputPath, gate, 'utf8');
console.log(`Wrote ${outputPath} (${(gate.length / 1024 / 1024).toFixed(2)} MB)`);
