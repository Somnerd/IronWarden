(() => {
  const PAGE_TO_EXT = "__IRONWARDEN_PAGE_TO_EXT__";
  const EXT_TO_PAGE = "__IRONWARDEN_EXT_TO_PAGE__";

  function showToast(message, isWarn = false) {
    if (!document.documentElement) return;
    let toast = document.getElementById("__ironwarden_toast__");
    if (!toast) {
      toast = document.createElement("div");
      toast.id = "__ironwarden_toast__";
      Object.assign(toast.style, {
        position: "fixed",
        bottom: "20px",
        right: "20px",
        zIndex: "2147483647",
        padding: "10px 14px",
        borderRadius: "10px",
        fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
        fontSize: "13px",
        fontWeight: "600",
        color: "#f8fafc",
        boxShadow: "0 8px 24px rgba(0, 0, 0, 0.35)",
        transition: "opacity 0.25s ease",
        pointerEvents: "none",
      });
      document.documentElement.appendChild(toast);
    }
    toast.style.background = isWarn ? "#b45309" : "#059669";
    toast.textContent = message;
    toast.style.opacity = "1";
    clearTimeout(toast.__iwTimer);
    toast.__iwTimer = setTimeout(() => {
      toast.style.opacity = "0";
    }, 3500);
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.channel !== PAGE_TO_EXT) {
      return;
    }
    const { id, action, payload } = event.data;
    if (action === "TOAST") {
      showToast(payload?.message || "", Boolean(payload?.warn));
      return;
    }
    if (action === "SCRUB") {
      chrome.runtime.sendMessage(
        {
          type: "IW_SCRUB",
          text: payload?.text || "",
          session_id: payload?.session_id || `web_${location.hostname}`,
        },
        (resp) => {
          const err = chrome.runtime.lastError;
          window.postMessage(
            {
              channel: EXT_TO_PAGE,
              id,
              response: err ? { ok: false, error: err.message } : resp,
            },
            "*"
          );
        }
      );
    }
  });
})();
