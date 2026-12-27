const DEFAULT_SETTINGS = {
  enabled: true,
  port: 8080,
  token: "",
};

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  return {
    enabled: stored.enabled !== false,
    port: Number(stored.port) || 8080,
    token: String(stored.token || "").trim(),
  };
}

async function callLocalApi(path, method = "GET", body = null) {
  const settings = await getSettings();
  if (!settings.token) {
    return { ok: false, error: "not_paired" };
  }
  const url = `http://127.0.0.1:${settings.port}${path}`;
  try {
    const resp = await fetch(url, {
      method,
      headers: {
        Authorization: `Bearer ${settings.token}`,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!resp.ok) {
      return { ok: false, status: resp.status, error: `HTTP ${resp.status}` };
    }
    const data = await resp.json();
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "IW_GET_SETTINGS": {
        sendResponse({ ok: true, settings: await getSettings() });
        return;
      }
      case "IW_SAVE_SETTINGS": {
        const next = {
          enabled: msg.settings?.enabled !== false,
          port: Number(msg.settings?.port) || 8080,
          token: String(msg.settings?.token || "").trim(),
        };
        await chrome.storage.local.set(next);
        sendResponse({ ok: true, settings: next });
        return;
      }
      case "IW_GET_STATUS": {
        const res = await callLocalApi("/api/v1/status", "GET");
        sendResponse(res);
        return;
      }
      case "IW_SET_PRESET": {
        const res = await callLocalApi("/api/v1/presets/select", "POST", {
          preset: msg.preset,
        });
        sendResponse(res);
        return;
      }
      case "IW_SCRUB": {
        const settings = await getSettings();
        if (!settings.enabled) {
          sendResponse({ ok: true, bypassed: true, sanitized_text: msg.text, redaction_count: 0, token_map: {} });
          return;
        }
        const res = await callLocalApi("/api/v1/scrub", "POST", {
          text: msg.text,
          session_id: msg.session_id || "browser_extension",
          check_injection: false,
          preview_only: false,
        });
        if (!res.ok) {
          sendResponse({ ok: false, error: res.error });
          return;
        }
        const d = res.data || {};
        sendResponse({
          ok: true,
          sanitized_text: d.sanitized_text ?? msg.text,
          is_blocked: Boolean(d.is_blocked),
          redaction_count: Array.isArray(d.redactions) ? d.redactions.length : 0,
          token_map: d.token_map?.tokens || d.token_map || {},
        });
        return;
      }
      case "IW_RESTORE": {
        const res = await callLocalApi("/api/v1/restore", "POST", {
          text: msg.text,
          session_id: msg.session_id || "browser_extension",
          token_map: msg.token_map || undefined,
        });
        if (!res.ok) {
          sendResponse({ ok: false, error: res.error });
          return;
        }
        sendResponse({
          ok: true,
          restored_text: res.data?.restored_text ?? msg.text,
        });
        return;
      }
      default:
        sendResponse({ ok: false, error: "unknown_message" });
    }
  })();
  return true;
});
