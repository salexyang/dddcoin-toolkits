const wallets = window.DDDCOIN_WALLETS || [];
const enc = new TextEncoder();
const MINING_LEADING_ZEROS = 4;
const AUTO_MINE_AVERAGE_MS = 120000;
const AUTO_MINE_BATCH_SIZE = 16;
let autoMineTimer = null;
let autoMineRunning = false;
const VERIFY_EXAMPLE_MESSAGE = "from_address=DDD-E9D117D2A698|to_address=DDD-3B02C7C31176|amount=10|fee=1";
const VERIFY_EXAMPLE_SIGNATURE =
  "zNoHdc9CqANxJmu8kt9cbk9P+hVkHQJItZquPm8AZhag/9mJFaEHg9E/aLDv+5Zpd23BXw6QXj7g6kyGnYgpwA==";

const $ = (id) => document.getElementById(id);

function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBytes(base64) {
  const clean = base64.replace(/\s+/g, "");
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function sha256(text) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

function getWallet(name) {
  return wallets.find((wallet) => wallet.wallet === name);
}

function prettyJson(obj) {
  return JSON.stringify(obj, null, 2);
}

function readJsonField(id) {
  try {
    return JSON.parse($(id).value);
  } catch {
    throw new Error("That key field is not valid JSON.");
  }
}

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.add("show");
  window.setTimeout(() => toast.classList.remove("show"), 1400);
}

function setResult(element, text, ok) {
  element.textContent = text;
  element.classList.toggle("good", ok === true);
  element.classList.toggle("bad", ok === false);
}

function setFingerprint(hash) {
  const target = $("hashFingerprint");
  target.innerHTML = "";
  const chars = hash || "0".repeat(64);
  for (let i = 0; i < 64; i += 1) {
    const value = parseInt(chars[i] || "0", 16);
    const cell = document.createElement("span");
    const hue = 178 + value * 6;
    const light = 84 - value * 2.8;
    cell.style.background = `hsl(${hue} 38% ${light}%)`;
    target.appendChild(cell);
  }
}

function populateSelect(select, selectedWallet) {
  select.innerHTML = "";
  for (const wallet of wallets) {
    const option = document.createElement("option");
    option.value = wallet.wallet;
    option.textContent = `${wallet.wallet} (${wallet.address})`;
    select.appendChild(option);
  }
  if (selectedWallet) select.value = selectedWallet;
}

function switchTab(tabName) {
  document.querySelectorAll(".tab-button").forEach((button) => {
    button.classList.toggle("active", button.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `${tabName}-panel`);
  });
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through to the local textarea copy path for browser contexts
      // where clipboard permissions are unavailable.
    }
  }
  const temp = document.createElement("textarea");
  temp.value = text;
  document.body.appendChild(temp);
  temp.select();
  document.execCommand("copy");
  temp.remove();
}

async function computeMessageHash() {
  const hash = await sha256($("hashInput").value);
  $("hashOutput").value = hash;
  $("shortHash").textContent = hash.slice(0, 12);
  $("hashLength").textContent = `${hash.length} hex chars`;
  setFingerprint(hash);
  return hash;
}

function createTransactionMessage() {
  const sender = getWallet($("txSender").value);
  const receiver = getWallet($("txReceiver").value);
  const amount = $("txAmount").value.trim();
  const fee = $("txFee").value.trim();

  if (!sender || !receiver) throw new Error("Choose a sender and receiver.");
  if (sender.wallet === receiver.wallet) throw new Error("Sender and receiver should be different wallets.");
  if (amount === "" || Number(amount) <= 0) throw new Error("Enter a positive amount.");
  if (fee === "" || Number(fee) < 0) throw new Error("Enter a fee of zero or more.");

  return [
    `from_address=${sender.address}`,
    `to_address=${receiver.address}`,
    `amount=${amount}`,
    `fee=${fee}`,
  ].join("|");
}

async function updateTransactionMessage() {
  const message = createTransactionMessage();
  $("txMessage").value = message;
  $("txHash").value = "";
  $("txSignatureOutput").value = "";
  return message;
}

async function hashCurrentTransactionMessage() {
  const message = $("txMessage").value;
  if (!message.trim()) throw new Error("Create a transaction message first.");
  const hash = await sha256(message);
  $("txHash").value = hash;
  return hash;
}

async function importPrivateKey(jwk) {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

async function importPublicKey(jwk) {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

async function signTransactionMessage() {
  const message = $("txMessage").value;
  if (!message.trim()) throw new Error("Create a transaction message first.");
  if (!$("txPrivateKey").value.trim()) throw new Error("Paste the sender's private key first.");

  const hash = await sha256(message);
  const privateKey = await importPrivateKey(readJsonField("txPrivateKey"));
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    enc.encode(message),
  );
  $("txHash").value = hash;
  $("txSignatureOutput").value = bytesToBase64(signature);
  showToast("Message signed");
}

function updateVerifyPublicKey() {
  const wallet = getWallet($("verifyWallet").value);
  $("verifyPublicKey").value = wallet ? prettyJson(wallet.publicKey) : "";
  $("verifySignatureHash").value = "";
  setResult($("verifyResult"), "Not checked");
}

async function hashVerifyMessage() {
  const message = $("verifyMessage").value;
  if (!message.trim()) throw new Error("Paste the message being checked.");
  const messageHash = await sha256(message);
  $("verifyHash").value = messageHash;
  $("verifySignatureHash").value = "";
  setResult($("verifyResult"), "Not checked");
  return messageHash;
}

async function verifyMessage() {
  const message = $("verifyMessage").value;
  const signatureText = $("verifySignature").value;
  if (!message.trim()) throw new Error("Paste the message being checked.");
  if (!signatureText.trim()) throw new Error("Paste the signature being checked.");

  const publicKey = await importPublicKey(readJsonField("verifyPublicKey"));
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    base64ToBytes(signatureText),
    enc.encode(message),
  );
  const messageHash = await sha256(message);
  $("verifyHash").value = messageHash;
  $("verifySignatureHash").value = ok ? messageHash : "No matching hash from this signature and public key.";
  setResult(
    $("verifyResult"),
    ok ? "Verified" : "Not verified: the message, signature, or selected wallet do not match.",
    ok,
  );
}

function fillVerifyExample() {
  $("verifyMessage").value = VERIFY_EXAMPLE_MESSAGE;
  $("verifySignature").value = VERIFY_EXAMPLE_SIGNATURE;
  $("verifyWallet").value = "Wallet-Ada";
  updateVerifyPublicKey();
  $("verifyHash").value = "";
  $("verifySignatureHash").value = "";
  setResult($("verifyResult"), "Not checked");
  showToast("Example inputs loaded");
}

function canonicalBlockText() {
  const miner = getWallet($("minerName").value);
  const height = $("blockHeight").value.trim();
  const previousHash = $("previousHash").value.trim();
  const nonce = $("nonceInput").value.trim();
  const txs = [$("mineTx1").value, $("mineTx2").value, $("mineTx3").value]
    .map((text) => text.trim())
    .filter(Boolean);

  if (!height) throw new Error("Enter a block height.");
  if (!previousHash) throw new Error("Enter the previous block hash.");
  if (!miner) throw new Error("Choose a miner.");
  if (nonce === "") throw new Error("Enter a nonce.");

  return [
    `BLOCK|height=${height}`,
    `prev=${previousHash}`,
    `miner=${miner.wallet}`,
    `miner_address=${miner.address}`,
    `coinbase=${miner.wallet} receives 50 DDDcoin`,
    `tx1=${txs[0] || ""}`,
    `tx2=${txs[1] || ""}`,
    `tx3=${txs[2] || ""}`,
    `nonce=${nonce}`,
  ].join("|");
}

function blockForExcel(hash) {
  const miner = getWallet($("minerName").value);
  const txs = [$("mineTx1").value, $("mineTx2").value, $("mineTx3").value].map((text) => text.trim());
  return [
    "Field\tValue",
    `height\t${$("blockHeight").value.trim()}`,
    `previous_block_hash\t${$("previousHash").value.trim()}`,
    `miner_wallet\t${miner?.wallet || ""}`,
    `miner_address\t${miner?.address || ""}`,
    "coinbase_reward\t50 DDDcoin",
    `transaction_1\t${txs[0] || ""}`,
    `transaction_2\t${txs[1] || ""}`,
    `transaction_3\t${txs[2] || ""}`,
    `nonce\t${$("nonceInput").value.trim()}`,
    `block_hash\t${hash}`,
  ].join("\n");
}

function requiredLeadingZeros() {
  return MINING_LEADING_ZEROS;
}

async function hashBlock() {
  const text = canonicalBlockText();
  const hash = await sha256(text);
  const target = "0".repeat(requiredLeadingZeros());
  const valid = hash.startsWith(target);
  $("blockHashInput").value = text;
  $("blockHashOutput").value = hash;
  setResult($("mineResult"), valid ? "Valid nonce" : "Keep trying", valid);
  $("minedBlockOutput").value = valid ? blockForExcel(hash) : "";
  return valid;
}

function autoMineDelay() {
  const expectedAttempts = 16 ** requiredLeadingZeros();
  return Math.max(4, Math.round((AUTO_MINE_AVERAGE_MS * AUTO_MINE_BATCH_SIZE) / expectedAttempts));
}

function randomNonce() {
  const values = new Uint32Array(1);
  crypto.getRandomValues(values);
  return values[0];
}

function stopAutoMining(message) {
  if (autoMineTimer) window.clearTimeout(autoMineTimer);
  autoMineTimer = null;
  autoMineRunning = false;
  $("autoMineBtn").textContent = "Mine Automatically";
  if (message) showToast(message);
}

async function autoMineStep() {
  try {
    for (let attempt = 0; attempt < AUTO_MINE_BATCH_SIZE && autoMineRunning; attempt += 1) {
      const valid = await hashBlock();
      if (valid) {
        stopAutoMining("Valid nonce found");
        return;
      }
      if (attempt < AUTO_MINE_BATCH_SIZE - 1) {
        $("nonceInput").value = String((Number($("nonceInput").value) || 0) + 1);
      }
    }
    if (autoMineRunning) {
      autoMineTimer = window.setTimeout(() => {
        $("nonceInput").value = String((Number($("nonceInput").value) || 0) + 1);
        autoMineStep();
      }, autoMineDelay());
    }
  } catch (error) {
    stopAutoMining();
    showError(error);
  }
}

function toggleAutoMining() {
  if (autoMineRunning) {
    stopAutoMining("Auto mining stopped");
    return;
  }
  autoMineRunning = true;
  $("nonceInput").value = String(randomNonce());
  $("autoMineBtn").textContent = "Stop Mining";
  setResult($("mineResult"), "Auto mining...");
  showToast("Started from a random nonce");
  autoMineStep();
}

function clearMineOutputs() {
  $("blockHashInput").value = "";
  $("blockHashOutput").value = "";
  $("minedBlockOutput").value = "";
  setResult($("mineResult"), "Not checked");
}

function fillMineExample() {
  stopAutoMining();
  $("blockHeight").value = "4";
  $("previousHash").value = "41ab8d798c19813307d0ba29a6af4da8f4d90888f5179de48415a8d6e6eb701c";
  $("minerName").value = "Wallet-Curie";
  $("nonceInput").value = "0";
  $("mineTx1").value = "from_address=DDD-E9D117D2A698|to_address=DDD-3B02C7C31176|amount=10|fee=1";
  $("mineTx2").value = "from_address=DDD-E9D117D2A698|to_address=DDD-18E0B5A0B9FE|amount=10|fee=1";
  $("mineTx3").value = "from_address=DDD-E9D117D2A698|to_address=DDD-33FCEB04D25C|amount=10|fee=1";
  clearMineOutputs();
  showToast("Example inputs loaded");
}

function clearMineFields() {
  stopAutoMining();
  $("blockHeight").value = "";
  $("previousHash").value = "";
  $("minerName").selectedIndex = -1;
  $("nonceInput").value = "";
  $("mineTx1").value = "";
  $("mineTx2").value = "";
  $("mineTx3").value = "";
  clearMineOutputs();
  showToast("Mining fields cleared");
}

function showError(error) {
  console.error(error);
  showToast(error.message || "Something went wrong");
}

function wireEvents() {
  document.querySelectorAll(".tab-button").forEach((button) => {
    button.addEventListener("click", () => switchTab(button.dataset.tab));
  });

  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const field = $(button.dataset.copy);
      await copyText(field.value);
      showToast("Copied");
    });
  });

  $("createTxBtn").addEventListener("click", () => updateTransactionMessage().catch(showError));
  $("signTxBtn").addEventListener("click", () => signTransactionMessage().catch(showError));

  $("verifyWallet").addEventListener("change", updateVerifyPublicKey);
  $("verifyExampleBtn").addEventListener("click", fillVerifyExample);
  $("verifyHashBtn").addEventListener("click", () => hashVerifyMessage().catch(showError));
  $("verifyBtn").addEventListener("click", () => verifyMessage().catch(showError));

  $("hashBlockBtn").addEventListener("click", () => hashBlock().catch(showError));
  $("incrementNonceBtn").addEventListener("click", () => {
    stopAutoMining();
    $("nonceInput").value = String((Number($("nonceInput").value) || 0) + 1);
    hashBlock().catch(showError);
  });
  $("autoMineBtn").addEventListener("click", () => toggleAutoMining());
  $("mineExampleBtn").addEventListener("click", fillMineExample);
  $("clearMineBtn").addEventListener("click", clearMineFields);
}

async function init() {
  if (!window.crypto?.subtle) {
    console.error("Web Crypto unavailable");
    return;
  }
  if (wallets.length !== 15) {
    console.error("Wallet data missing");
    return;
  }

  populateSelect($("txSender"), "Wallet-Ada");
  populateSelect($("txReceiver"), "Wallet-Byron");
  populateSelect($("verifyWallet"), "Wallet-Ada");
  populateSelect($("minerName"), "Wallet-Curie");
  updateVerifyPublicKey();

  wireEvents();
  $("txMessage").value = "";
  $("txHash").value = "";
  $("txPrivateKey").value = "";
  $("txSignatureOutput").value = "";
  $("verifyMessage").value = "";
  $("verifySignature").value = "";
  $("verifyHash").value = "";
  $("verifySignatureHash").value = "";
  clearMineOutputs();
}

init().catch(showError);
