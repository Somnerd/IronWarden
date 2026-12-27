const statusBadge = document.getElementById("statusBadge");
const enabledToggle = document.getElementById("enabledToggle");
const scannedCount = document.getElementById("scannedCount");
const redactedCount = document.getElementById("redactedCount");
const presetSelect = document.getElementById("presetSelect");
const portInput = document.getElementById("portInput");
const tokenInput = document.getElementById("tokenInput");
const saveBtn = document.getElementById("saveBtn");
const feedback = document.getElementById("feedback");

function sendMsg(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
}

async function refreshStatus() {
  const res = await sendMsg({ type: "IW_GET_STATUS" });
  if (res?.ok && res.data) {
    statusBadge.textContent = "SHIELD ACTIVE";
    statusBadge.className = "badge badge-on";
    scannedCount.textContent = String(res.data.prompts_scanned ?? 0);
    redactedCount.textContent = String(res.data.pii_entities_redacted ?? 0);
    if (res.data.active_preset) {
      presetSelect.value = res.data.active_preset;
    }
    feedback.textContent = `Connected to IronWarden v${res.data.version || "1.4.0"} on 127.0.0.1:${portInput.value}`;
    feedback.style.color = "#34d399";
  } else {
    statusBadge.textContent = "DISCONNECTED";
    statusBadge.className = "badge badge-off";
    feedback.textContent =
      res?.error === "not_paired"
        ? "Paste your Local Token from IronWarden Desktop."
        : `Cannot reach 127.0.0.1:${portInput.value} (${res?.error || "offline"})`;
    feedback.style.color = "#fbbf24";
  }
}

async function init() {
  const res = await sendMsg({ type: "IW_GET_SETTINGS" });
  if (res?.ok && res.settings) {
    enabledToggle.checked = res.settings.enabled;
    portInput.value = String(res.settings.port || 8080);
    tokenInput.value = res.settings.token || "";
  }
  await refreshStatus();
}

enabledToggle.addEventListener("change", async () => {
  await sendMsg({
    type: "IW_SAVE_SETTINGS",
    settings: {
      enabled: enabledToggle.checked,
      port: Number(portInput.value) || 8080,
      token: tokenInput.value.trim(),
    },
  });
});

presetSelect.addEventListener("change", async () => {
  const res = await sendMsg({ type: "IW_SET_PRESET", preset: presetSelect.value });
  if (res?.ok) {
    feedback.textContent = `Switched preset to ${presetSelect.value}`;
    feedback.style.color = "#34d399";
  }
});

saveBtn.addEventListener("click", async () => {
  await sendMsg({
    type: "IW_SAVE_SETTINGS",
    settings: {
      enabled: enabledToggle.checked,
      port: Number(portInput.value) || 8080,
      token: tokenInput.value.trim(),
    },
  });
  await refreshStatus();
});

init();
