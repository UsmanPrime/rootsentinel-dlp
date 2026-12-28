import { gateway } from "./gateway.js";

if (window.top !== window.self) {
  document.body.replaceChildren("Open managed delivery in a top-level tab.");
  throw new Error("Framed managed delivery is disabled.");
}

const field = (id) => document.getElementById(id);
const identifier = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const secret = /^[a-zA-Z0-9_-]{43}$/;
const limit = 2 * 1024 * 1024;
const form = field("delivery");
let selection = null;
let checking = false;

function select(files) {
  selection = files.length === 1 && files[0].size <= limit ? files[0] : null;
  field("selection").textContent = selection ? "One file selected." : "Choose one file of at most 2 MiB.";
}

form.addEventListener("change", (event) => {
  if (event.target.matches("input[type=file]")) select(event.target.files);
});
for (const name of ["dragover", "drop"]) {
  document.addEventListener(name, (event) => {
    // Suppress Chromium's default local file navigation across this managed page.
    event.preventDefault();
    if (name !== "drop" || checking || !field("drop").contains(event.target)) return;
    field("file").value = "";
    select(event.dataTransfer.files);
  });
}

async function execute(publish) {
  const controls = Array.from(form.elements);
  if (checking) return;
  checking = true;
  controls.forEach((item) => { item.disabled = true; });
  const status = field("result");
  status.textContent = "Checking transfer.";
  try {
    const raw = field("grant").value;
    if (raw.length > 4096) throw new Error("Invalid grant.");
    const grant = JSON.parse(raw);
    const credential = field("credential").value;
    if (!identifier.test(grant.connector_id) || !identifier.test(grant.id) ||
        !secret.test(grant.grant) || !secret.test(credential) ||
        !/^[a-f0-9]{64}$/.test(grant.sha256) || grant.operation !== "BROWSER_PUBLISH") {
      throw new Error("Invalid grant.");
    }
    if (publish) {
      const expiry = Date.parse(grant.expires_at);
      if (!Number.isFinite(expiry) || expiry <= Date.now()) throw new Error("Grant expired.");
      const file = selection;
      const text = field("text").value;
      if (Boolean(file) === Boolean(text) || (file && file.size > limit)) {
        throw new Error("Select one supported file or paste the original text.");
      }
      const data = file ? await file.arrayBuffer() : new TextEncoder().encode(text);
      if (data.byteLength > limit || data.byteLength !== grant.size) throw new Error("Content does not match.");
      const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", data)),
        (byte) => byte.toString(16).padStart(2, "0")).join("");
      if (hash !== grant.sha256) throw new Error("Content does not match.");
    }
    const url = new URL(`/api/v1/enterprise/connectors/${grant.connector_id}/deliveries/${grant.id}`, gateway);
    let response;
    try {
      response = await fetch(url, {
        method: publish ? "POST" : "GET",
        headers: { Authorization: `Bearer ${credential}`, "X-Delivery-Grant": grant.grant, "X-Content-SHA256": grant.sha256 },
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        signal: AbortSignal.timeout(10000),
      });
    } catch {
      throw new Error("Server unavailable. Check the receipt before creating another transfer.");
    }
    if (!response.ok) throw new Error("Delivery held. Check the receipt or contact your administrator.");
    const receipt = await response.json();
    // A used grant is of no more use. While the outcome is open it stays, because the receipt check needs it.
    if (receipt.state === "PUBLISHED") field("grant").value = "";
    status.textContent = receipt.state === "PUBLISHED" ? "Publication observed."
      : receipt.state === "NOT_STARTED" ? "The transfer has not started." : "The delivery outcome is unconfirmed.";
  } catch (error) {
    status.textContent = error instanceof SyntaxError ? "Invalid grant format." : error.message;
  } finally {
    field("credential").value = "";
    field("file").value = "";
    field("text").value = "";
    field("selection").textContent = "";
    selection = null;
    checking = false;
    controls.forEach((item) => { item.disabled = false; });
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  void execute(true);
});
field("receipt").addEventListener("click", () => void execute(false));
