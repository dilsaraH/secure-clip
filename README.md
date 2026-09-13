# SecureClip - Real-Time Clipboard DLP

SecureClip is a context-aware Visual Studio Code extension designed for real-time Data Loss Prevention (DLP). It prevents the accidental exposure of embedded secrets such as API keys, database credentials, and authentication tokens when developers copy code and paste it into external, untrusted applications like browser-based AI assistants.

This repository represents the **Final Project Submission** for the SLIIT Information Security Project (IE3092) Created by following Students.
<ul>
    <li>Hansaja R.D - IT23662346</li>
    <li>H.M.A.S.B. Herath - IT23641310</li>
    <li>D.M.K.C Dissanayake - IT23715042</li>
    <li>R.Y. Rajapakshe - IT23785960</li>
</ul>

---

## 🚀 Features

* **Real-Time Copy Interception:** Intercepts the copy action inside the editor and sanitizes the selected text before it reaches the operating system clipboard.
* **Multi-Layered Detection Engine:** 
  * **Regex Signatures:** Detects 12+ standard formats including AWS keys, GitHub tokens, Slack tokens, Stripe keys, RSA private keys, JWTs, Database URIs, IPv4/MAC addresses, and Phone Numbers.
  * **Shannon Entropy Heuristic:** Calculates the entropy of remaining string literals to catch highly random, unrecognised secrets (Threshold > 4.3).
* **Context-Aware Restoration:** Replaces detected secrets with placeholder tokens (e.g., `🔒[VAULT_GITHUB_TOKEN_1]`). If pasted back into the same trusted VS Code session, the original secret is recursively unmasked and restored. If pasted externally, only the masked placeholder is visible.
* **In-Memory Secure Vault:** Secrets are mapped to placeholders in a volatile, in-memory Map. No plaintext secrets are ever written to disk.
* **Dashboard Webview:** An interactive UI panel to audit currently masked secrets and manually clear the vault memory.

## 🛠️ How to Use 
1. **Secure Copy:** Highlight any code snippet containing sensitive data. Open the Command Palette (`Ctrl+Shift+P`) and run `Secure Clip: Secure Copy` or copy selected data using (`Ctrl+Shift+C`).
2. **External Paste (Masked):** Open Notepad or a browser and paste (`Ctrl+V`). Observe that the sensitive data has been replaced with vault placeholders.
3. **Internal Paste (Restored):** Go back to your VS Code editor, move to a new line, and paste (`Ctrl+V`). The extension will automatically intercept the placeholders and paste the original secrets.
4. **Audit Dashboard:** Open the Command Palette and run `Secure Clip: Open Vault Dashboard` to view the interactive vault memory UI.

## ⚙️ Requirements

* Visual Studio Code version 1.75.0 or higher.
* Node.js (for compiling the source code using `npm run compile`).

## ⚠️ Known Issues / Limitations

* **Volatile Memory:** Because the secure vault is intentionally in-memory to prevent disk writing, all stored placeholders are permanently lost if the VS Code extension host is closed or reloaded.
* **Large File Scanning:** Running the Shannon Entropy calculator on massive text files (10,000+ lines) simultaneously may cause slight temporary latency. 
