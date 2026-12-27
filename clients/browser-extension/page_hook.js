(() => {
  if (window.__IRONWARDEN_HOOKED__) return;
  window.__IRONWARDEN_HOOKED__ = true;

  const PAGE_TO_EXT = "__IRONWARDEN_PAGE_TO_EXT__";
  const EXT_TO_PAGE = "__IRONWARDEN_EXT_TO_PAGE__";
  const HOST = (location.hostname || "").toLowerCase();
  const SESSION_ID = `browser_${HOST}`;

  let reqSeq = 1;
  const pending = new Map();
  const sessionTokenMap = Object.create(null);

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.channel !== EXT_TO_PAGE) {
      return;
    }
    const resolver = pending.get(event.data.id);
    if (resolver) {
      pending.delete(event.data.id);
      resolver(event.data.response);
    }
  });

  function postToast(message, warn = false) {
    window.postMessage(
      { channel: PAGE_TO_EXT, action: "TOAST", payload: { message, warn } },
      "*"
    );
  }

  function scrubTextViaBridge(text) {
    return new Promise((resolve) => {
      if (!text || !text.trim()) {
        resolve({ ok: true, sanitized_text: text, redaction_count: 0, token_map: {} });
        return;
      }
      const id = `iw_${reqSeq++}_${Date.now()}`;
      const timer = setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          resolve({ ok: false, error: "timeout" });
        }
      }, 4000);
      pending.set(id, (resp) => {
        clearTimeout(timer);
        resolve(resp || { ok: false, error: "no_response" });
      });
      window.postMessage(
        {
          channel: PAGE_TO_EXT,
          id,
          action: "SCRUB",
          payload: { text, session_id: SESSION_ID },
        },
        "*"
      );
    });
  }

  function mergeTokens(tokenMap) {
    if (!tokenMap || typeof tokenMap !== "object") return;
    for (const [k, v] of Object.entries(tokenMap)) {
      if (k && typeof v === "string") {
        sessionTokenMap[k] = v;
      }
    }
  }

  function hasTokens() {
    return Object.keys(sessionTokenMap).length > 0;
  }

  function restoreString(str) {
    if (!str || !hasTokens()) return str;
    let out = str;
    for (const [placeholder, original] of Object.entries(sessionTokenMap)) {
      if (out.includes(placeholder)) {
        out = out.split(placeholder).join(original);
      }
    }
    return out;
  }

  function createRestoreStream(origBody) {
    if (!origBody || !hasTokens() || typeof TransformStream === "undefined") {
      return origBody;
    }
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    let carry = "";
    const maxLen = Math.max(
      24,
      ...Object.keys(sessionTokenMap).map((k) => k.length)
    );

    const transform = new TransformStream({
      transform(chunk, controller) {
        carry += decoder.decode(chunk, { stream: true });
        carry = restoreString(carry);
        const openIdx = carry.lastIndexOf("[");
        if (openIdx !== -1) {
          const tail = carry.slice(openIdx);
          if (!tail.includes("]") && tail.length < maxLen) {
            const emit = carry.slice(0, openIdx);
            carry = tail;
            if (emit) controller.enqueue(encoder.encode(emit));
            return;
          }
        }
        if (carry) {
          controller.enqueue(encoder.encode(carry));
          carry = "";
        }
      },
      flush(controller) {
        carry += decoder.decode();
        carry = restoreString(carry);
        if (carry) controller.enqueue(encoder.encode(carry));
        carry = "";
      },
    });

    return origBody.pipeThrough(transform);
  }

  function isTargetPromptUrl(urlStr, method) {
    if (!method || method.toUpperCase() !== "POST") return false;
    const lower = String(urlStr || "").toLowerCase();
    if (HOST.includes("chatgpt.com") || HOST.includes("chat.openai.com")) {
      if (lower.includes("/sentinel/") || lower.includes("/lat/") || lower.includes("/ces/")) {
        return false;
      }
      return (
        lower.includes("/backend-api/conversation") ||
        lower.includes("/backend-api/f/conversation") ||
        lower.includes("/backend-api/codex/") ||
        lower.includes("/conversation")
      );
    }
    if (HOST.includes("claude.ai")) {
      return (
        lower.includes("/completion") ||
        lower.includes("/chat_conversations/") ||
        lower.includes("/append_message")
      );
    }
    if (HOST.includes("gemini.google.com")) {
      if (lower.includes("cspreport") || lower.includes("/log")) return false;
      return (
        lower.includes("streamgenerate") ||
        lower.includes("bardfrontendservice") ||
        lower.includes("batchexecute") ||
        lower.includes("processsession") ||
        lower.includes("/_/bardchatui/data/") ||
        lower.includes("generatecontent")
      );
    }
    if (HOST.includes("grok.com")) {
      return lower.includes("/rest/app-chat/") || lower.includes("/conversations") || lower.includes("/chat");
    }
    if (HOST.includes("perplexity.ai")) {
      return lower.includes("perplexity_ask") || lower.includes("/ask") || lower.includes("/chat");
    }
    if (HOST.includes("deepseek.com") || HOST.includes("mistral.ai") || HOST.includes("qwen.ai")) {
      return lower.includes("/completion") || lower.includes("/chat") || lower.includes("/messages");
    }
    if (HOST.includes("copilot.microsoft.com")) {
      return lower.includes("/c/api/") || lower.includes("/conversations") || lower.includes("/chat");
    }
    if (HOST.includes("poe.com")) {
      return lower.includes("/api/gql_post") || lower.includes("/chat");
    }
    return false;
  }

  function looksLikeGeminiUserText(s) {
    if (typeof s !== "string") return false;
    const t = s.trim();
    if (t.length < 4) return false;
    if (
      t.startsWith("http://") ||
      t.startsWith("https://") ||
      t.startsWith("c_") ||
      t.startsWith("r_") ||
      t.startsWith("rc_") ||
      t.startsWith("boq_") ||
      t.startsWith("/")
    ) {
      return false;
    }
    return t.includes(" ") || t.includes("@") || /[^\x00-\x7F]/.test(t) || (t.match(/\d/g) || []).length >= 6;
  }

  async function scrubNestedGeminiValue(val, depth) {
    if (depth > 6) return { val, count: 0 };
    if (Array.isArray(val)) {
      let count = 0;
      for (let i = 0; i < val.length; i++) {
        const res = await scrubNestedGeminiValue(val[i], depth + 1);
        val[i] = res.val;
        count += res.count;
      }
      return { val, count };
    }
    if (typeof val === "string") {
      const t = val.trim();
      if ((t.startsWith("[") && t.endsWith("]")) || (t.startsWith("{") && t.endsWith("}"))) {
        try {
          const parsed = JSON.parse(t);
          const res = await scrubNestedGeminiValue(parsed, depth + 1);
          if (res.count > 0) {
            return { val: JSON.stringify(res.val), count: res.count };
          }
          return { val, count: 0 };
        } catch (_) {}
      }
      if (looksLikeGeminiUserText(val)) {
        const r = await scrubTextViaBridge(val);
        if (r.ok && r.sanitized_text !== val) {
          mergeTokens(r.token_map);
          return { val: r.sanitized_text, count: r.redaction_count || 1 };
        }
      }
    }
    return { val, count: 0 };
  }

  async function scrubPayloadString(rawBody) {
    if (typeof rawBody !== "string" || !rawBody.trim()) {
      return { body: rawBody, count: 0 };
    }

    // 1. Gemini Web: StreamGenerate & batchexecute form-urlencoded f.req payloads
    if (HOST.includes("gemini.google.com") && rawBody.includes("f.req=")) {
      try {
        const params = new URLSearchParams(rawBody);
        const freq = params.get("f.req");
        if (freq) {
          const outer = JSON.parse(freq);
          const res = await scrubNestedGeminiValue(outer, 0);
          if (res.count > 0) {
            params.set("f.req", JSON.stringify(res.val));
            return { body: params.toString(), count: res.count };
          }
        }
      } catch (_) {}
      return { body: rawBody, count: 0 };
    }

    // 2. ChatGPT Web & Claude Web JSON payloads
    try {
      const json = JSON.parse(rawBody);
      let totalCount = 0;

      // Claude Web: { prompt: "..." }
      // Top-level prompt / message / query / text fields (Claude, Grok, Perplexity, Mistral, Copilot)
      for (const key of ["prompt", "message", "query", "query_str", "text", "content"]) {
        if (typeof json[key] === "string" && json[key].trim()) {
          const res = await scrubTextViaBridge(json[key]);
          if (res.ok && res.sanitized_text !== json[key]) {
            json[key] = res.sanitized_text;
            mergeTokens(res.token_map);
            totalCount += res.redaction_count || 1;
          }
        }
      }

      // GraphQL variables (Poe & GraphQL AI apps)
      if (json.variables && typeof json.variables === "object") {
        for (const key of ["query", "message", "prompt", "text", "queryText", "humanMessage"]) {
          if (typeof json.variables[key] === "string" && json.variables[key].trim()) {
            const res = await scrubTextViaBridge(json.variables[key]);
            if (res.ok && res.sanitized_text !== json.variables[key]) {
              json.variables[key] = res.sanitized_text;
              mergeTokens(res.token_map);
              totalCount += res.redaction_count || 1;
            }
          }
        }
      }

      // ChatGPT Web: { messages: [{ content: { parts: ["..."] } }] }
      if (Array.isArray(json.messages)) {
        for (const msg of json.messages) {
          const content = msg?.content;
          if (typeof content === "string" && content.trim()) {
            const res = await scrubTextViaBridge(content);
            if (res.ok && res.sanitized_text !== content) {
              msg.content = res.sanitized_text;
              mergeTokens(res.token_map);
              totalCount += res.redaction_count || 1;
            }
          } else if (content && Array.isArray(content.parts)) {
            for (let i = 0; i < content.parts.length; i++) {
              const part = content.parts[i];
              if (typeof part === "string" && part.trim()) {
                const res = await scrubTextViaBridge(part);
                if (res.ok && res.sanitized_text !== part) {
                  content.parts[i] = res.sanitized_text;
                  mergeTokens(res.token_map);
                  totalCount += res.redaction_count || 1;
                }
              } else if (part && typeof part.text === "string" && part.text.trim()) {
                const res = await scrubTextViaBridge(part.text);
                if (res.ok && res.sanitized_text !== part.text) {
                  part.text = res.sanitized_text;
                  mergeTokens(res.token_map);
                  totalCount += res.redaction_count || 1;
                }
              }
            }
          }
        }
      }

      if (totalCount > 0) {
        return { body: JSON.stringify(json), count: totalCount };
      }
    } catch (_) {}

    return { body: rawBody, count: 0 };
  }

  // --- Hook 1: window.fetch (ChatGPT, Claude, modern web clients) ---
  const origFetch = window.fetch.bind(window);
  window.fetch = async function ironWardenFetch(input, init) {
    const urlStr = typeof input === "string" ? input : input?.url || "";
    const method = (init?.method || (input instanceof Request ? input.method : "GET")).toUpperCase();

    if (!isTargetPromptUrl(urlStr, method)) {
      return origFetch(input, init);
    }

    let nextInput = input;
    let nextInit = init ? { ...init } : undefined;
    let scrubbedCount = 0;

    try {
      let bodyText = null;
      if (typeof nextInit?.body === "string") {
        bodyText = nextInit.body;
      } else if (input instanceof Request && !nextInit?.body) {
        bodyText = await input.clone().text();
      }

      if (typeof bodyText === "string" && bodyText.length > 0) {
        const result = await scrubPayloadString(bodyText);
        if (result.count > 0) {
          scrubbedCount = result.count;
          if (input instanceof Request && !init) {
            nextInput = new Request(input, { body: result.body });
          } else {
            nextInit = { ...(nextInit || {}), body: result.body };
          }
          postToast(`IronWarden scrubbed ${scrubbedCount} PII item(s) before sending`);
        }
      }
    } catch (_) {}

    const response = await origFetch(nextInput, nextInit);
    if (hasTokens() && response.body) {
      try {
        const restoredBody = createRestoreStream(response.body);
        return new Response(restoredBody, {
          status: response.status,
          statusText: response.statusText,
          headers: response.headers,
        });
      } catch (_) {}
    }
    return response;
  };

  // --- Hook 2: XMLHttpRequest (Gemini Web StreamGenerate uses XHR) ---
  const origXhrOpen = XMLHttpRequest.prototype.open;
  const origXhrSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function ironWardenXhrOpen(method, url, ...rest) {
    this.__iwMethod = String(method || "GET").toUpperCase();
    this.__iwUrl = String(url || "");
    return origXhrOpen.call(this, method, url, ...rest);
  };

  XMLHttpRequest.prototype.send = function ironWardenXhrSend(body) {
    const xhr = this;
    if (!isTargetPromptUrl(xhr.__iwUrl, xhr.__iwMethod) || typeof body !== "string") {
      return origXhrSend.call(xhr, body);
    }

    // Intercept responseText / response getters so Gemini displays restored values locally.
    const respTextDesc = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, "responseText");
    if (respTextDesc && respTextDesc.get && !xhr.__iwPatchedResp) {
      xhr.__iwPatchedResp = true;
      Object.defineProperty(xhr, "responseText", {
        configurable: true,
        get() {
          const raw = respTextDesc.get.call(this);
          return typeof raw === "string" ? restoreString(raw) : raw;
        },
      });
    }

    scrubPayloadString(body)
      .then((result) => {
        if (result.count > 0) {
          postToast(`IronWarden scrubbed ${result.count} PII item(s) before sending`);
        }
        origXhrSend.call(xhr, result.body);
      })
      .catch(() => {
        origXhrSend.call(xhr, body);
      });
  };
})();
