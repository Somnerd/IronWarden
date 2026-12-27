# IronWarden Browser Extension (Chrome / Edge / Brave)

Zero-Root-CA, Manifest V3 pre-TLS privacy shield for **ChatGPT** (`chatgpt.com`), **Claude** (`claude.ai`), and **Gemini** (`gemini.google.com`).

## Install (30 seconds)
1. Launch **IronWarden Desktop** (`ironwarden_app.exe`), flip the **Shield** toggle **ON**, and click **Copy Extension Token**.
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
3. Enable **Developer mode** (top right) and click **Load unpacked**.
4. Select this extracted `ironwarden-browser-extension` folder.
5. Click the IronWarden extension icon, paste the token, and click **Test & Save Connection**.

Every prompt you type on ChatGPT, Claude, or Gemini is scrubbed locally on `127.0.0.1:8080` **before TLS encryption**, and placeholders (`[NAME_1]`, `[EMAIL_1]`, `[AFM_1]`) are restored live as responses stream back.
