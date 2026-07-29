import * as vscode from 'vscode';

// --- THE SECURE VAULT ---
const secretVault = new Map<string, string>();
let vaultCounter = 0;
let isModifying = false;

// Known Regex Patterns
const secretPatterns = [
    { name: 'GitHub Token', regex: /ghp_[a-zA-Z0-9]{36}/g },
    { name: 'AWS Access Key', regex: /(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g },
    { name: 'Google API Key', regex: /AIza[0-9A-Za-z\-_]{35}/g },
    { name: 'Slack Token', regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34}/g },
    { name: 'Stripe API Key', regex: /(sk_live|sk_test)_[0-9a-zA-Z]{24}/g },
    { name: 'RSA Private Key', regex: /-----BEGIN RSA PRIVATE KEY-----[\s\S]*?-----END RSA PRIVATE KEY-----/g },
    // UPGRADED: Generic Secret (Now handles prefixes like 'deepseek_' and quotes around the key name)
    { name: 'Generic Secret', regex: /["']?[a-zA-Z0-9_]*(?:password|secret|api_key|access_token|token)[a-zA-Z0-9_]*["']?\s*[:=]\s*["']([^"']+)["']/gi },
	// NEW: Standard 'sk-' tokens (OpenAI, DeepSeek, Stripe, etc.)
    { name: 'Service Token (SK)', regex: /\bsk-[a-zA-Z0-9]{20,48}\b/g }
];

// --- SHANNON ENTROPY CALCULATOR ---
function calculateShannonEntropy(str: string): number {
    let entropy = 0;
    const len = str.length;
    const frequencies: Record<string, number> = {};

    // Count character frequencies
    for (let i = 0; i < len; i++) {
        const char = str[i];
        frequencies[char] = (frequencies[char] || 0) + 1;
    }

    // Calculate entropy
    for (const char in frequencies) {
        const probability = frequencies[char] / len;
        entropy -= probability * Math.log2(probability);
    }
    return entropy;
}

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
        // Look for any string literal inside quotes that is between 16 and 64 characters long
        const stringLiteralRegex = /["']([a-zA-Z0-9+/=_\-]{16,64})["']/g;
        
        maskedText = maskedText.replace(stringLiteralRegex, (fullMatch, innerString) => {
            const entropy = calculateShannonEntropy(innerString);
            
            // If entropy is unusually high (e.g., > 4.3), it's likely a cryptographic key
            if (entropy > 4.3) {
                vaultCounter++;
                const vaultId = `🔒[VAULT_HIGH_ENTROPY_SECRET_${vaultCounter}]`;
                // Keep the quotes, mask the inside
                const replacement = fullMatch[0] + vaultId + fullMatch[fullMatch.length - 1]; 
                secretVault.set(vaultId, innerString);
                secretsFound++;
                return replacement;
            }
            return fullMatch; // Return unchanged if entropy is low
        });

        // Write the safe code to the clipboard
        await vscode.env.clipboard.writeText(maskedText);
        
        if (secretsFound > 0) {
            vscode.window.showInformationMessage(`Secure Clip: Copied securely! Masked ${secretsFound} secrets (including high-entropy strings).`);
        } else {
            vscode.window.showInformationMessage(`Secure Clip: Copied (No secrets found).`);
        }
    });

    // 2. INCOMING: Context-Aware Unmasking (Normal Paste)
    let pasteMonitor = vscode.workspace.onDidChangeTextDocument(async (event) => {
        if (isModifying || event.contentChanges.length === 0) return;

        const editor = vscode.window.activeTextEditor;
        if (!editor || event.document !== editor.document) return;

        const change = event.contentChanges[0];
        let pastedText = change.text;
        
        const vaultIdRegex = /🔒\[VAULT_[A-Z_]+_[0-9]+\]/g;
        
        if (vaultIdRegex.test(pastedText)) {
            isModifying = true;

            let restoredText = pastedText.replace(vaultIdRegex, (match) => {
                return secretVault.get(match) || match;
            });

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

    context.subscriptions.push(secureCopyCommand, pasteMonitor);
}

export function deactivate() {}