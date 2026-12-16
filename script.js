const passwordInput = document.querySelector("#password");
const toggleVisibility = document.querySelector("#toggle-visibility");
const strengthLabel = document.querySelector("#strength-label");
const strengthMeter = document.querySelector("#strength-meter");
const crackEstimate = document.querySelector("#crack-estimate strong");
const warnings = document.querySelector("#warnings");
const checkLeaksButton = document.querySelector("#check-leaks");
const leakStatus = document.querySelector("#leak-status");
const generateButton = document.querySelector("#generate-password");
const copyButton = document.querySelector("#copy-password");
const actionStatus = document.querySelector("#action-status");

document.querySelector("#password-form").addEventListener("submit", (event) => {
  event.preventDefault();
});

const guessesPerSecond = 10_000_000_000;
const commonWords = new Set([
  "admin", "dragon", "football", "iloveyou", "letmein", "monkey", "password",
  "qwerty", "welcome", "sunshine", "changeme",
]);
const keyboardRows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];
const keyboardSequences = keyboardRows.flatMap((row) => {
  const reverse = [...row].reverse().join("");
  return [row, reverse].flatMap((sequence) =>
    Array.from({ length: sequence.length - 3 }, (_, index) => sequence.slice(index, index + 4)));
});
let leakTimer;
let activeLeakRequest;
let leakRequestId = 0;

function normalizedPassword(password) {
  return password.toLowerCase()
    .replaceAll("@", "a")
    .replaceAll("0", "o")
    .replaceAll("1", "i")
    .replaceAll("!", "i")
    .replaceAll("$", "s")
    .replaceAll("3", "e")
    .replaceAll("5", "s")
    .replaceAll("7", "t");
}

function getWarnings(password) {
  const found = [];
  const lower = password.toLowerCase();
  const normalized = normalizedPassword(password);

  if (/(.)\1{2,}/iu.test(password)) {
    found.push("Repeated characters are easy to guess.");
  }
  if (keyboardSequences.some((sequence) => lower.includes(sequence))) {
    found.push("Keyboard sequences like “qwerty” are predictable.");
  }
  if ([...commonWords].some((word) => normalized.includes(word.trim()))) {
    found.push("Common words and symbol-swapped variants are predictable.");
  }
  return found;
}

function characterPoolSize(password) {
  let pool = 0;
  if (/[a-z]/u.test(password)) pool += 26;
  if (/[A-Z]/u.test(password)) pool += 26;
  if (/\d/u.test(password)) pool += 10;
  if (/[^\p{L}\d]/u.test(password)) pool += 33;
  return pool;
}

function getStrength(password, issues) {
  if (!password) return { level: 0, label: "—", entropy: 0 };

  const entropy = password.length * Math.log2(Math.max(characterPoolSize(password), 1));
  const penalty = issues.reduce((total, warning) =>
    total + (warning.includes("Repeated") ? 20 : 16), 0);
  const effectiveEntropy = Math.max(0, entropy - penalty);
  let level = 1;

  if (password.length >= 8 && effectiveEntropy >= 30) level = 2;
  if (password.length >= 12 && effectiveEntropy >= 55 && issues.length === 0) level = 3;
  if (password.length >= 16 && effectiveEntropy >= 75 && issues.length === 0) level = 4;

  return {
    level,
    label: ["—", "Weak", "Fair", "Good", "Strong"][level],
    entropy: effectiveEntropy,
  };
}

function formatCrackTime(entropy) {
  if (entropy <= 0) return "instantly";
  const seconds = Math.pow(2, Math.min(entropy, 1023)) / (2 * guessesPerSecond);
  if (!Number.isFinite(seconds) || seconds >= 31_557_600 * 1_000_000_000) {
    return "billions of years";
  }
  if (seconds < 1) return "less than a second";
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86_400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 31_557_600) return `${Math.round(seconds / 86_400)} days`;
  const years = seconds / 31_557_600;
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1_000_000) return `${Math.round(years / 1000)} thousand years`;
  return "billions of years";
}

function renderWarnings(items) {
  warnings.replaceChildren(...items.map((message) => {
    const item = document.createElement("div");
    item.className = "warning";
    item.textContent = message;
    return item;
  }));
  warnings.hidden = items.length === 0;
}

function resetLeakStatus() {
  window.clearTimeout(leakTimer);
  leakRequestId += 1;
  activeLeakRequest?.abort();
  activeLeakRequest = undefined;
  checkLeaksButton.disabled = !passwordInput.value;
  checkLeaksButton.textContent = "Check safely";
  leakStatus.textContent = "Check whether this password has appeared in known breaches.";
}

function updatePassword() {
  const password = passwordInput.value;
  const issues = getWarnings(password);
  const result = getStrength(password, issues);
  strengthLabel.textContent = result.label;
  strengthLabel.dataset.level = String(result.level);
  strengthMeter.dataset.level = String(result.level);
  strengthMeter.setAttribute("aria-valuenow", String(result.level));
  crackEstimate.textContent = password
    ? formatCrackTime(result.entropy)
    : "—";
  renderWarnings(issues);
  copyButton.disabled = !password;
  actionStatus.textContent = "";
  resetLeakStatus();
}

function bytesToHex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function checkPasswordLeak() {
  const password = passwordInput.value;
  if (!password) return;

  const requestId = ++leakRequestId;
  activeLeakRequest?.abort();
  activeLeakRequest = new AbortController();
  checkLeaksButton.disabled = true;
  checkLeaksButton.textContent = "Checking…";
  leakStatus.textContent = "Checking securely…";

  try {
    const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
    if (requestId !== leakRequestId) return;
    const hash = bytesToHex(new Uint8Array(digest)).toUpperCase();
    const response = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, {
      headers: { "Add-Padding": "true" },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: activeLeakRequest.signal,
    });
    if (!response.ok) throw new Error("The breach lookup is unavailable.");

    const suffixes = await response.text();
    if (requestId !== leakRequestId) return;
    const suffix = hash.slice(5);
    const match = suffixes.split(/\r?\n/u).find((line) => line.startsWith(`${suffix}:`));
    if (match) {
      const count = Number(match.slice(suffix.length + 1));
      leakStatus.textContent = `Found in ${count.toLocaleString()} known breach${count === 1 ? "" : "es"}. Choose a different password.`;
    } else {
      leakStatus.textContent = "Not found in known breaches. This does not guarantee it is safe.";
    }
  } catch (error) {
    if (error.name !== "AbortError" && requestId === leakRequestId) {
      leakStatus.textContent = "Could not complete the lookup. Please try again.";
    }
  } finally {
    if (requestId === leakRequestId) {
      checkLeaksButton.disabled = !passwordInput.value;
      checkLeaksButton.textContent = "Check safely";
      activeLeakRequest = undefined;
    }
  }
}

function secureRandomIndex(max) {
  const limit = Math.floor(256 / max) * max;
  const byte = new Uint8Array(1);
  do {
    crypto.getRandomValues(byte);
  } while (byte[0] >= limit);
  return byte[0] % max;
}

function generatePassword(length = 20) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+";
  const values = Array.from({ length }, () => alphabet[secureRandomIndex(alphabet.length)]);
  return values.join("");
}

async function copyPassword() {
  const password = passwordInput.value;
  if (!password) return;

  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(password);
    } else {
      const temporaryInput = document.createElement("textarea");
      temporaryInput.value = password;
      temporaryInput.setAttribute("readonly", "");
      temporaryInput.style.position = "fixed";
      temporaryInput.style.opacity = "0";
      document.body.append(temporaryInput);
      temporaryInput.select();
      const copied = document.execCommand("copy");
      temporaryInput.remove();
      if (!copied) throw new Error("Clipboard copy failed.");
    }
    actionStatus.textContent = "Password copied to clipboard.";
  } catch {
    actionStatus.textContent = "Could not copy automatically. Select and copy the password instead.";
  }
}

passwordInput.addEventListener("input", updatePassword);
toggleVisibility.addEventListener("click", () => {
  const visible = passwordInput.type === "password";
  passwordInput.type = visible ? "text" : "password";
  toggleVisibility.setAttribute("aria-label", visible ? "Hide password" : "Show password");
  toggleVisibility.setAttribute("aria-pressed", String(visible));
});
checkLeaksButton.addEventListener("click", checkPasswordLeak);
generateButton.addEventListener("click", async () => {
  passwordInput.value = generatePassword();
  updatePassword();
  actionStatus.textContent = "Strong password generated.";
  await copyPassword();
});
copyButton.addEventListener("click", copyPassword);
