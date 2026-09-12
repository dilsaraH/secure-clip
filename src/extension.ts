import * as vscode from 'vscode';

// --- THE SECURE VAULT ---
const secretVault = new Map<string, string>();
let vaultCounter = 0;
let isModifying = false;

// Known Regex Patterns (Upgraded)
type SecretPattern = { name: string; regex: RegExp; validator?: (match: string) => boolean };

const secretPatterns: SecretPattern[] = [
    //API Key Detection
    { name: 'GitHub Token', regex: /ghp_[a-zA-Z0-9]{36}/g },
    { name: 'AWS Access Key', regex: /(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g },
    { name: 'Google API Key', regex: /AIza[0-9A-Za-z\-_]{35}/g },
    { name: 'Slack Token', regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34}/g },
    { name: 'Stripe API Key', regex: /(sk_live|sk_test)_[0-9a-zA-Z]{24}/g },
    { name: 'RSA Private Key', regex: /-----BEGIN (?:RSA|OPENSSH) PRIVATE KEY-----[\s\S]*?-----END (?:RSA|OPENSSH) PRIVATE KEY-----/g },
    // JSON Web Tokens (JWT)
    { name: 'JWT Token', regex: /eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*/g },
    // Database Connection Strings (Catches MongoDB, Postgres, MySQL credentials)
    { name: 'Database URI', regex: /(mongodb(?:\+srv)?|postgres(?:ql)?|mysql):\/\/[a-zA-Z0-9_]+:[a-zA-Z0-9_!@#$%^&*]+@[a-zA-Z0-9_.-]+(?::[0-9]+)?\/[a-zA-Z0-9_]+/g },
    // Generic secret Detection
    { name: 'Generic Secret', regex: /["']?[a-zA-Z0-9_]*(?:password|secret|api_key|access_token|token)[a-zA-Z0-9_]*["']?\s*[:=]\s*["']([^"'🔒]+)["']/gi },
    // IPv4 Addresses (Strict matching for valid 0.0.0.0 to 255.255.255.255)
    { name: 'IP Address', regex: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g },
    // MAC Addresses (Matches 00:1A:2B:3C:4D:5E or 00-1A-2B-3C-4D-5E)
    { name: 'MAC Address', regex: /\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b/g },
    // Phone Number Detection
    { name: 'Phone Number', regex: /(?:\+\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{4}\b/g },
    //Sevice token detection using regex
    { name: 'Service Token (SK)', regex: /\bsk-[a-zA-Z0-9]{20,48}\b/g }
];

// --- SHANNON ENTROPY CALCULATOR ---
function calculateShannonEntropy(str: string): number {
    let entropy = 0;
    const len = str.length;
    const frequencies: Record<string, number> = {};

    for (let i = 0; i < len; i++) {
        const char = str[i];
        frequencies[char] = (frequencies[char] || 0) + 1;
    }

    for (const char in frequencies) {
        const probability = frequencies[char] / len;
        entropy -= probability * Math.log2(probability);
    }
    return entropy;
}

// Security function to partially mask the secret for the dashboard UI
function maskSecretForDisplay(secret: string): string {
    if (secret.length <= 4) return '****';
    return `${secret.substring(0, 2)}...${secret.substring(secret.length - 2)}`;
}

// --- MAIN ACTIVATION FUNCTION ---
export function activate(context: vscode.ExtensionContext) {
    console.log('Secure Clip: Two-Way Vault & Entropy Engine are active!');

    // 1. OUTGOING: "Secure Copy" (Ctrl+Shift+C)
    let secureCopyCommand = vscode.commands.registerCommand('secure-clip.secureCopy', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) return;

        const selection = editor.selection;
        let selectedText = editor.document.getText(selection);
        if (!selectedText) {
            vscode.window.showInformationMessage('Secure Clip: Nothing selected to copy.');
            return;
        }

        let maskedText = selectedText;
        let secretsFound = 0;

        // Phase 1: Scan for Known Patterns via Regex
        for (const pattern of secretPatterns) {
            maskedText = maskedText.replace(pattern.regex, (match) => {
                vaultCounter++;
                const vaultId = `🔒[VAULT_${pattern.name.toUpperCase().replace(/\s/g, '_')}_${vaultCounter}]`;
                secretVault.set(vaultId, match);
                secretsFound++;
                return vaultId;
            });
        }

        // Phase 2: Heuristic Scan using Shannon Entropy
        const stringLiteralRegex = /["']([a-zA-Z0-9+/=_\-]{16,64})["']/g;
        
        maskedText = maskedText.replace(stringLiteralRegex, (fullMatch, innerString) => {
            const entropy = calculateShannonEntropy(innerString);
            
            if (entropy > 4.3) {
                vaultCounter++;
                const vaultId = `🔒[VAULT_HIGH_ENTROPY_SECRET_${vaultCounter}]`;
                const replacement = fullMatch[0] + vaultId + fullMatch[fullMatch.length - 1]; 
                secretVault.set(vaultId, innerString);
                secretsFound++;
                return replacement;
            }
            return fullMatch; 
        });

        await vscode.env.clipboard.writeText(maskedText);
        
        if (secretsFound > 0) {
            vscode.window.showInformationMessage(`Secure Clip: Copied securely! Masked ${secretsFound} secrets.`);
        } else {
            vscode.window.showInformationMessage(`Secure Clip: Copied (No secrets found).`);
        }
    });

// 2. INCOMING: Context-Aware Unmasking (Normal Paste)
    let pasteMonitor = vscode.workspace.onDidChangeTextDocument(async (event) => {
        if (isModifying || event.contentChanges.length === 0) return;

        const change = event.contentChanges[0];
        if (change.text.length < 15) return; 

        const editor = vscode.window.activeTextEditor;
        if (!editor || event.document !== editor.document) return;
        
        let pastedText = change.text;
        const vaultIdRegex = /🔒\[VAULT_[A-Z_]+_[0-9]+\]/g;
        
        if (vaultIdRegex.test(pastedText)) {
            isModifying = true;

            // Recursively unpack nested vault IDs
            let restoredText = pastedText;
            let previousText;
            
            do {
                previousText = restoredText;
                restoredText = restoredText.replace(/🔒\[VAULT_[A-Z_]+_[0-9]+\]/g, (match) => {
                    return secretVault.get(match) || match;
                });
            } while (restoredText !== previousText);

            const startPos = change.range.start;
            const endPos = event.document.positionAt(event.document.offsetAt(startPos) + change.text.length);
            const pasteRange = new vscode.Range(startPos, endPos);

            await editor.edit(editBuilder => {
                editBuilder.replace(pasteRange, restoredText);
            });
            
            vscode.window.showInformationMessage('Secure Clip: Restored secrets from the Vault!');
            isModifying = false;
        }
    });

    // 3. DASHBOARD: Open the Webview UI
    let dashboardDisposable = vscode.commands.registerCommand('secure-clip.showDashboard', () => {
        const panel = vscode.window.createWebviewPanel(
            'dlpDashboard',
            'Secure Clip - Active Vault',
            vscode.ViewColumn.One,
            {
                enableScripts: true,
                retainContextWhenHidden: true
            }
        );

        panel.webview.html = getWebviewContent();

        panel.webview.onDidReceiveMessage(
            message => {
                switch (message.command) {
                    case 'requestVaultData':
                        const vaultEntries = Array.from(secretVault.entries()).map(([id, secret]) => ({
                            id, 
                            secret: maskSecretForDisplay(secret)
                        }));
                        
                        panel.webview.postMessage({ command: 'loadVaultData', data: vaultEntries });
                        return;

                    //Listen for the clear command from the UI
                    case 'clearVault':
                        secretVault.clear(); // Empty the Map
                        vaultCounter = 0;    // Reset the ID counter
                        vscode.window.showInformationMessage('Secure Clip: Vault successfully cleared!');
                        
                        // Send empty data back to the webview to update the table instantly
                        panel.webview.postMessage({ command: 'loadVaultData', data: [] });
                        return;
                }
            },
            undefined,
            context.subscriptions
        );
    });

    // Push all three commands to subscriptions
    context.subscriptions.push(secureCopyCommand, pasteMonitor, dashboardDisposable);
}

export function deactivate() {}

// --- WEBVIEW HTML CONTENT ---
function getWebviewContent() {
    return `
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>DLP Vault Dashboard</title>
        <style>
            body {
                font-family: var(--vscode-font-family);
                color: var(--vscode-editor-foreground);
                background-color: var(--vscode-editor-background);
                padding: 20px;
            }
            h1 { color: var(--vscode-textLink-foreground); }
            
            /* Style the button to look like native VS Code buttons */
            .btn-clear {
                background-color: var(--vscode-button-background);
                color: var(--vscode-button-foreground);
                border: none;
                padding: 8px 14px;
                cursor: pointer;
                font-size: 14px;
                margin-top: 10px;
                margin-bottom: 20px;
                border-radius: 2px;
            }
            .btn-clear:hover {
                background-color: var(--vscode-button-hoverBackground);
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }
            th, td {
                padding: 10px;
                text-align: left;
                border-bottom: 1px solid var(--vscode-panel-border);
            }
            th { background-color: var(--vscode-editor-inactiveSelectionBackground); }
            .empty-state {
                text-align: center;
                padding: 40px;
                color: var(--vscode-descriptionForeground);
                font-style: italic;
            }
        </style>
    </head>
    <body>
        <h1>🔒 Active Vault Sessions</h1>
        <p>The following secrets are currently held in memory and mapped to placeholders.</p>
        
        <!-- Clear Vault Button -->
        <button id="clearBtn" class="btn-clear">Clear Vault Memory</button>
        
        <table>
            <thead>
                <tr>
                    <th>Placeholder ID</th>
                    <th>Masked Value</th>
                </tr>
            </thead>
            <tbody id="vaultTableBody">
                <!-- Data will be injected here via JavaScript -->
            </tbody>
        </table>

        <script>
            const vscode = acquireVsCodeApi();

            vscode.postMessage({ command: 'requestVaultData' });

            // Add click listener to the button
            document.getElementById('clearBtn').addEventListener('click', () => {
                vscode.postMessage({ command: 'clearVault' });
            });

            window.addEventListener('message', event => {
                const message = event.data;

                if (message.command === 'loadVaultData') {
                    const tableBody = document.getElementById('vaultTableBody');
                    tableBody.innerHTML = ''; 

                    if (message.data.length === 0) {
                        tableBody.innerHTML = '<tr><td colspan="2" class="empty-state">The vault is currently empty. Copy some secrets to populate this table.</td></tr>';
                        return;
                    }

                    message.data.forEach(entry => {
                        const row = document.createElement('tr');
                        row.innerHTML = \`
                            <td><code>\${entry.id}</code></td>
                            <td><code>\${entry.secret}</code></td>
                        \`;
                        tableBody.appendChild(row);
                    });
                }
            });
        </script>
    </body>
    </html>`;
}