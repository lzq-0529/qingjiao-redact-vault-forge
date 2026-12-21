<div align="center">

<img src="docs/images/01-hero-3d-codegeist-cover.png" alt="QingJiao Redact Vault — Zero-Egress PII/PHI Firewall & Live Rovo MCP" width="100%" />

# QingJiao Redact Vault

### **Embrace frontier AI, protect your core data.**
*Zero-Egress PII/PHI Firewall · AES-256-GCM Forge Vault · 5 Live OAuth 2.1 `rovo:mcp` Tools · Offline Multi-Format Desktop Edge*

<p>
  <img src="https://img.shields.io/badge/Runs_on_Atlassian-Verified_v2.3.0-0052CC?style=for-the-badge&logo=atlassian&logoColor=white" alt="Runs on Atlassian" />
  <img src="https://img.shields.io/badge/External_Egress-0_URLs-10B981?style=for-the-badge&logo=shield&logoColor=white" alt="Zero External URLs" />
  <img src="https://img.shields.io/badge/Atlassian_MCP-5_Live_Tools-38BDF8?style=for-the-badge" alt="5 Live MCP Tools" />
  <img src="https://img.shields.io/badge/Vault_Crypto-AES--256--GCM_+_HKDF-0F172A?style=for-the-badge" alt="AES-256-GCM" />
  <img src="https://img.shields.io/badge/PCI_DSS_3.3.1-CVV%2FPIN_Purged-F43F5E?style=for-the-badge" alt="PCI DSS 3.3.1" />
  <img src="https://img.shields.io/badge/Desktop_Edge-v2026.12.20.3-059669?style=for-the-badge" alt="Desktop Companion" />
  <img src="https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge" alt="MIT License" />
</p>

<p>
  <a href="https://youtu.be/Um_B26PlY4E"><b>Watch Demo Video (4:38)</b></a> ·
  <a href="https://devpost.com/software/qingjiao-redact-vault"><b>Devpost Submission</b></a> ·
  <a href="#60-second-judge-walkthrough"><b>60s Judge Walkthrough</b></a> ·
  <a href="#live-atlassian-forge-rovomcp--skillmd"><b>Live MCP &amp; SKILL.md</b></a> ·
  <a href="#zero-egress-architecture"><b>Architecture</b></a> ·
  <a href="#5-local-desktop-companion-v202612203"><b>Offline Desktop App</b></a> ·
  <a href="https://global.qingjiaolab.com"><b>global.qingjiaolab.com</b></a>
</p>

</div>

---

## Why Regulated Teams Built This

Healthcare (**HIPAA**), Legal (**FRCP 5.2 / Attorney-Client Privilege**), Finance (**PCI DSS v4.0 / GLBA**), and DevSecOps teams want to unlock **Atlassian Rovo** and external AI agents (**Codex, Antigravity, Claude, Cursor**) over **Atlassian MCP** — yet real Jira tickets, Confluence pages, and attached contracts routinely contain patient names, MRNs, SSNs, IBANs, credit card PANs, CVVs, witness details, and production API keys.

| Approach | AI Capability | External Data Egress | Reversible Restoration? |
| :--- | :--- | :--- | :---: |
| **In-House Local LLM** | Heavy GPU cost; trails frontier reasoning | None | N/A |
| **Cloud AI As-Is** | Frontier quality | **Raw PII/PHI sent to third-party APIs** | Yes |
| **Legacy DLP / Masking** | Blocks teams or breaks context | Often calls external DLP SaaS | No |
| **QingJiao Redact Vault** | **Full Rovo + MCP Frontier AI** | **`0 External URLs` (100% Runs on Atlassian + Local CPU Desktop)** | **1-Click Lossless Restore** *(CVV/PIN strictly purged)* |

---

## Visual Tour

### 1. Executive Privacy Command Center & Atlassian Admin Proof
> **`permissions.external` is intentionally empty.** Atlassian Admin independently confirms the **Runs on Atlassian** badge (`v2.3.0`), **`0 URLs`** external data sharing, and **`Expose tools to MCP-compatible apps: Enabled`**.

<img src="docs/images/02-forge-zero-egress-command.png" alt="Executive Privacy Command Center and Atlassian Admin Zero-Egress Proof" width="100%" />

---

### 2. One-Click In-Place Jira Redaction (`CRITICAL 100 → CLEAN 0`) & Hard PCI DSS 3.3.1 Boundary
> Built-in pure-JS mathematical checksums (**Luhn**, **ISO 7064 IBAN**, **ABA**, **SSA SSN**, **UK NHS MOD 11**, **US NPI**, **ISO 3779 VIN**, **DE/FR/ES/NL/PT National IDs**) eliminate false positives. Sensitive Authentication Data (`CARD_CVV`, `CARD_PIN`) is **irreversibly purged** (`[PURGED_CARD_CVV_PCI_3.3.1]`) and **never** enters the reversible vault.

<img src="docs/images/03-jira-inplace-and-pci331.png" alt="Jira In-Place Redaction and PCI DSS 3.3.1 Boundary" width="100%" />

---

### 3. Live Atlassian Forge `rovo:mcp` + Codex / Antigravity `SKILL.md` + Human `QJA` Gate
> OAuth 2.1 PKCE + Dynamic Client Registration binds cleanly at `https://mcp.atlassian.com/forge/1a728855-d18c-441a-aedc-363062e2a930`. Unauthorized `restore-from-vault` calls are **blocked immediately**; approved calls with `writeToJiraComment: true` write restored summaries straight inside Jira so **plaintext PII never returns to the external LLM context**.

<img src="docs/images/04-live-rovo-mcp-human-gate.png" alt="5 Live Atlassian Forge rovo:mcp Tools and Human Approval Gate" width="100%" />

---

### 4. Teamwork Graph Privacy Blast Radius, Local Re-Hydration & SHA-256 Audit Chain
> Traverses connected Jira issues & Confluence pages via `api.asUser().requestTeamworkGraph(...)` to expose cross-workspace PII spread, restores AI drafts locally inside Atlassian, and seals every event in a live-verifiable **SHA-256 hash chain**.

<img src="docs/images/05-teamwork-graph-audit-chain.png" alt="Teamwork Graph Blast Radius, AI Re-Hydration, and 9-Block SHA-256 Audit Ledger" width="100%" />

---

### 5. Local Desktop Companion (`v2026.12.20.3`)
> Protect confidential Office attachments and signed scans **before** they ever enter Jira or cloud AI. Powered by a **58 MB local ONNX NER model** + local RapidOCR on an ordinary CPU (~1.2 GB peak RAM, no GPU required). Download Apple-notarized macOS & Windows installers or try online at [**global.qingjiaolab.com**](https://global.qingjiaolab.com).

<img src="docs/images/06-desktop-edge-4formats-rules.png" alt="QingJiao Redact Offline Desktop Workbench — 4 Formats and Custom Rules" width="100%" />

---

## Zero-Egress Architecture

```mermaid
flowchart LR
    subgraph EDGE["Layer 1 · Local Desktop Edge (Offline CPU · 0 Bytes Uploaded)"]
        D1["DOCX · XLSX (=SUM) · PPTX · Complex PDF"]
        D2["58 MB ONNX NER + RapidOCR<br/>Signature / Seal / QR Physical Blackout"]
        D3["Custom Blocklist & Allowlist"]
        D1 --> D2 --> D3
    end

    subgraph FORGE["Layer 2 · Atlassian Cloud Boundary (100% Runs on Atlassian · 0 External URLs)"]
        UI["Jira Issue Panel · Confluence Byline<br/>Executive Privacy Command Center"]
        ENG["Deterministic Compliance Engine<br/>HIPAA · FRCP 5.2 · PCI 3.3.1 · DevSecOps<br/>Luhn · ISO 7064 · ABA · NHS · NPI · EU IDs"]
        KVS["AES-256-GCM + HKDF-SHA256 Vault<br/>Forge KVS + Secret Master Key<br/>SHA-256 Hash-Chained Audit Ledger"]
        TWG["Teamwork Graph Scanner<br/>api.asUser().requestTeamworkGraph()"]
        MCP["Rovo Agent + rovo:skill + rovo:mcp<br/>5 Zero-Trust Tools + Human QJA Gate"]

        UI --> ENG
        ENG -->|"Reversible {{TOKENS}}"| KVS
        ENG -->|"CVV / PIN Purged Permanently"| KVS
        UI --> TWG
        KVS --> MCP
        TWG --> MCP
    end

    subgraph AI["Layer 3 · External AI Agents (Placeholders Only · Zero Plaintext Return)"]
        AG["Rovo · Codex · Antigravity · Claude · Cursor<br/>Guided by skills/qingjiao-redact-gateway/SKILL.md"]
    end

    D3 -. "Sanitized Files" .-> UI
    MCP ==>|"OAuth 2.1 · Masked Previews & {{TOKENS}} Only"| AG
    AG ==>|"Human QJA-... Code + writeToJiraComment: true"| MCP
```

---

## Live Atlassian Forge `rovo:mcp` & `SKILL.md`

- **Live Endpoint:** `https://mcp.atlassian.com/forge/1a728855-d18c-441a-aedc-363062e2a930`
- **Open-Source Agent Skill:** [`skills/qingjiao-redact-gateway/SKILL.md`](skills/qingjiao-redact-gateway/SKILL.md)

### Connect Codex / Antigravity / MCP Clients in 2 Lines
```toml
[mcp_servers.qingjiao_redact_vault]
url = "https://mcp.atlassian.com/forge/1a728855-d18c-441a-aedc-363062e2a930"
```

### Exposed Zero-Trust Tools (`rovo:mcp`)

| # | Tool Key | Verb | Zero-Trust Security Contract |
| :-: | :--- | :-: | :--- |
| **1** | `scan-work-item-pii` | `GET` | Scans Jira issue / Confluence page / raw text; returns risk score, regulatory citations & **masked previews only** (`zeroEgressGuaranteed: true`). |
| **2** | `audit-graph-blast-radius` | `GET` | Queries Atlassian Teamwork Graph (`atlassianUserContent`) to locate overlapping unredacted PII/PHI across linked Jira & Confluence items. |
| **3** | `redact-and-vault-item` | `CREATE` | Assigns deterministic coreference tokens (`{{PERSON_NAME_0001}}`), encrypts vault under **AES-256-GCM + HKDF-SHA256**, and permanently purges PCI 3.3.1 CVV/PIN. |
| **4** | `get-sanitized-context` | `GET` | Serves placeholder-only context; blocks with `awaiting_user_approval` whenever a human reviewer pauses or revokes MCP access. |
| **5** | `restore-from-vault` | `UPDATE` | **Rejects** missing/invalid codes. Requires the human-issued one-time `QJA-...` code; supports `writeToJiraComment: true` so plaintext restores strictly inside Jira. |

<details>
<summary><b>Inspect Real Verified Live JSON-RPC 2.0 Execution Trace (Jira KAN-2)</b></summary>

```json
// 1. scan-work-item-pii({ issueKey: "KAN-2", profile: "strict" }) -> HTTP 200
{ "zeroEgressGuaranteed": true, "riskScore": 100, "severity": "CRITICAL", "totalFindings": 12,
  "maskedPreviews": ["Ca••••••••••SC", "Da•••••••••es", "28•••••••31 (US_SSN)", "47••••••02 (US_EIN)"] }

// 2. audit-graph-blast-radius({ issueKey: "KAN-2" }) -> HTTP 200
{ "teamworkGraphStatus": "CONNECTED", "scannedCount": 3, "exposedCount": 2,
  "flagged": ["KAN-3 [Demo] Payment Dispute & API Incident (PCI DSS 3.3.1 + Secrets)"] }

// 3. redact-and-vault-item({ issueKey: "KAN-2", mode: "TOK" }) -> HTTP 200
{ "status": "vaulted_and_ready", "vaultedTokenCount": 11, "cipher": "AES-256-GCM / HKDF-SHA256",
  "fingerprint": "ae501ea7fb417972", "mcpApproved": true }

// 4. get-sanitized-context({ issueKey: "KAN-2" }) -> HTTP 200
{ "sanitizedText": "Case No.: {{CASE_DOCKET_NO_0001}} | Plaintiff: {{PERSON_NAME_0001}} | SSN: {{US_SSN_0001}}" }

// 5a. restore-from-vault({ resourceId: "KAN-2", approvalCode: "QJA-INVALID-0000" }) -> BLOCKED
{ "error": "MCP_OPERATION_FAILED: Invalid vault approval code. Human authorization inside Atlassian is required." }

// 5b. restore-from-vault({ resourceId: "KAN-2", approvalCode: "QJA-9FF3A02A7590", writeToJiraComment: true }) -> HTTP 200
{ "status": "restored_to_atlassian_comment", "restoredCount": 3, "missingTokens": [],
  "fingerprint": "ae501ea7fb417972",
  "message": "Restored text was written directly inside the Jira issue comment so plaintext PII does not return to external LLM context." }
```

</details>

---

## 60-Second Judge Walkthrough

1. **Install:** Use the Forge installation link on any Jira (and optionally Confluence) Cloud site.
2. **Command Center:** Open **Apps → QingJiao Privacy Center** in Jira.
3. **Verify PCI 3.3.1 Purge:** Click **`Load: Payment Dispute & API Incident`** → **`Scan, Redact & Lock AES-256-GCM Vault`**. Confirm `CARD_CVV` and `CARD_PIN` become `[PURGED_CARD_CVV_PCI_3.3.1]` and remain permanently purged even after decrypting the vault.
4. **Live Jira Ticket:** Click **`Seed Real Legal Jira Ticket`** → open the created ticket → open the **QingJiao Redact Vault** Issue Panel → run **Redact Jira Description (Reversible)** (`CRITICAL 100 → CLEAN 0`), run **Teamwork Graph Blast Radius**, and inspect the one-time `QJA-...` code in **Vault & MCP Gate**.
5. **Live MCP / Rovo:** Ask **QingJiao Privacy Guard** in Rovo — or connect Codex/Antigravity/Claude to the live `rovo:mcp` endpoint — to scan, vault, and restore safely.
6. **Audit Proof:** Open **Tamper-Evident Audit Chain** to verify every operation is linked in the live SHA-256 ledger.

---

## Local Development & Verification

```bash
npm install
npm test                    # Unit tests: checksums, HIPAA/Legal/PCI 3.3.1, AES-256-GCM AAD, SHA-256 chain
forge lint                  # 0 errors, 0 warnings — validates rovo:mcp, rovo:agent, rovo:skill & Teamwork Graph
forge deploy -e production
forge install
```

## Security & Privacy Guarantees

- **Zero External Egress:** `permissions.external` is empty; all icons are bundled locally; zero third-party APIs or telemetry.
- **Cryptographic Isolation:** Native Node.js `crypto` `AES-256-GCM`, 96-bit CSPRNG IVs, per-document `HKDF-SHA256` subkeys, AAD bound to `resourceId`, master secret locked inside Atlassian Forge Secret Storage (`kvs.setSecret`).
- **License:** [MIT](LICENSE)
