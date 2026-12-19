# QingJiao Redact Vault — Zero-Egress PII/PHI Firewall & Reversible MCP Gateway for Atlassian

> **100% Runs on Atlassian (Zero External Data Egress)** · **AES-256-GCM + HKDF-SHA256 Encrypted Forge Vault** · **Atlassian MCP (`rovo:mcp`) + Rovo Agent (`rovo:agent`) + Embedded `SKILL.md` (`rovo:skill`)** · **Teamwork Graph Privacy Blast Radius**

Built for **Atlassian Codegeist 2026** (*Apps for Specialized Industries* + *Best App with Atlassian MCP*, with native *Rovo Agent*, *Rovo Skill*, and *Teamwork Graph* integrations).

- **Devpost Submission:** https://devpost.com/software/qingjiao-redact-vault
- **YouTube Demo Video (1080p):** https://youtu.be/nGvq-tIbuqw
- **Forge Production App ID:** `ari:cloud:ecosystem::app/1a728855-d18c-441a-aedc-363062e2a930` (`v2.2.0` — officially certified **eligible for the Runs on Atlassian program**, `0 forge lint issues`)

---

## Why Regulated Teams Need This

Healthcare (HIPAA), Legal (FRCP 5.2 / Attorney-Client Privilege), Financial Services (PCI DSS v4.0 / GLBA), and DevSecOps teams want to use **Atlassian Rovo** and third-party AI agents (**Claude, Cursor, Codex, ChatGPT**) via **Atlassian MCP** — yet Jira tickets and Confluence pages routinely contain patient names, MRNs, SSNs, IBANs, credit card PANs, CVVs, witness details, and production API keys.

Existing privacy tools either:
1. **Egress sensitive data to a third-party SaaS API** (violating Zero-Egress compliance), or
2. **Only block workflows** (stopping AI adoption altogether).

**QingJiao Redact Vault** turns Atlassian Forge itself into a **Zero-Egress Reversible Privacy Firewall**:
- **Zero External Domains (`permissions.external` is completely empty):** Every byte of scanning, encryption, vault storage, and Teamwork Graph inspection runs inside Atlassian Forge (`nodejs24.x` + `@forge/kvs`).
- **Mathematical Checksum Accuracy (Near-Zero False Positives):** Built-in pure-JS validators for **Luhn (PAN)**, **ISO 7064 MOD 97-10 (IBAN)**, **US ABA Routing**, **SSA SSN rules**, **UK NHS MOD 11**, **US Healthcare NPI**, **ISO 3779 VIN**, **German Steuer-ID (ISO 7064 MOD 11,10)**, **French NIR (`97 - mod 97`)**, **Spanish DNI/NIE (MOD 23)**, **Dutch BSN (11-proof)**, and **Portuguese NIF (MOD 11)**.
- **Strict PCI DSS v4.0 §3.3.1 Enforcement:** Sensitive Authentication Data (`CARD_CVV`, `CARD_PIN`) is **permanently purged** (`[PURGED_CARD_CVV_PCI_3.3.1]`) and **NEVER** written to the reversible encrypted vault.
- **Deterministic Coreference Pseudonymization (`45 CFR 164.514(c)` / `GDPR Art. 4(5)`):** Repeated mentions of the same patient or witness receive the identical non-derived token (`{{PATIENT_NAME_0001}}`), preserving multi-turn AI reasoning while storing the encrypted mapping separately under **AES-256-GCM + HKDF-SHA256**.
- **Human-in-the-Loop Zero-Trust MCP Gate:** External AI agents calling `rovo:mcp` can only read sanitized placeholder context once approved (`APPROVED` / `REVOKED`), and vault restoration (`restore-from-vault`) strictly requires a human-issued one-time `approvalCode` (`QJA-...`) from inside Atlassian UI.
- **Teamwork Graph Privacy Blast Radius:** Uses `api.asUser().requestTeamworkGraph(...)` (`atlassianUserContent`) to traverse connected Jira issues & Confluence pages and flag cross-product PII/PHI spread.
- **Tamper-Evident Audit Ledger:** Every scan, redaction, MCP gate change, restoration, and erasure is linked with a live-verifiable **SHA-256 hash chain**.

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────────┐
│                 ATLASSIAN CLOUD BOUNDARY (ZERO EGRESS)                   │
│                                                                          │
│  ┌─────────────────────┐   ┌──────────────────────┐   ┌───────────────┐ │
│  │ Jira Issue Panel    │   │ Confluence Byline    │   │ Global Command│ │
│  │ (Native UI Kit 2)   │   │ (Native UI Kit 2)    │   │ Center + Demo │ │
│  └──────────┬──────────┘   └──────────┬───────────┘   └───────┬───────┘ │
│             └─────────────────────────┼───────────────────────┘         │
│                                       ▼                                  │
│             ┌──────────────────────────────────────────────┐            │
│             │   QingJiao Deterministic Compliance Engine   │            │
│             │  • HIPAA 18 Safe Harbor / FRCP 5.2 / PCI 4.0 │            │
│             │  • Luhn, ISO 7064, ABA, NHS, NPI, EU IDs     │            │
│             │  • PCI 3.3.1 Non-Vaultable Purge (CVV / PIN) │            │
│             └──────┬──────────────────────┬────────────────┘            │
│                    ▼                      ▼                              │
│  ┌────────────────────────────────┐  ┌────────────────────────────────┐ │
│  │ AES-256-GCM + HKDF-SHA256 Vault│  │ Teamwork Graph Blast Radius    │ │
│  │  • Forge KVS + Secret MasterKey│  │  • api.asUser()                │ │
│  │  • SHA-256 Hash-Chained Audit  │  │    .requestTeamworkGraph()     │ │
│  │  • Human Approval Code (QJA-…) │  │  • Cross-product PII overlap   │ │
│  └─────────────────┬──────────────┘  └────────────────┬───────────────┘ │
│                    └──────────────────┬───────────────┘                 │
│                                       ▼                                  │
│  ┌────────────────────────────────────────────────────────────────────┐ │
│  │ Rovo Agent ("QingJiao Privacy Guard") + Embedded rovo:skill        │ │
│  │ + Atlassian MCP Server ("QingJiao Redact MCP" via rovo:mcp)        │ │
│  │   1. scan-work-item-pii        (masked risk summary only)          │ │
│  │   2. redact-and-vault-item     (AES-256-GCM vault + PCI purge)     │ │
│  │   3. get-sanitized-context     (enforces Human MCP Gate)           │ │
│  │   4. audit-graph-blast-radius  (Teamwork Graph PII spread)         │ │
│  │   5. restore-from-vault        (requires human QJA-… approvalCode) │ │
│  └────────────────────────────────────┬───────────────────────────────┘ │
└───────────────────────────────────────┼──────────────────────────────────┘
                                        │ ONLY {{ENTITY_0001}} Placeholders
                                        ▼
                 Third-Party AI Agents (Claude / Cursor / Codex)
                 guided by open-source skills/qingjiao-redact-gateway/SKILL.md
```

---

## Exposed `rovo:mcp` Tools & Open-Source `SKILL.md`

The embedded & open-source agent skill lives at [`skills/qingjiao-redact-gateway/SKILL.md`](skills/qingjiao-redact-gateway/SKILL.md).

| Tool Key | Verb | Zero-Trust Behavior |
| :--- | :--- | :--- |
| `scan-work-item-pii` | `GET` | Scans Jira issue / Confluence page / text; returns risk score, regulations & **masked previews only** (never leaks raw PII). |
| `redact-and-vault-item` | `CREATE` | Assigns deterministic tokens (`{{PATIENT_NAME_0001}}`), encrypts vault in Forge KVS (`AES-256-GCM`), purges CVV/PIN per PCI 3.3.1. |
| `get-sanitized-context` | `GET` | Serves placeholder-only context; blocks with `awaiting_user_approval` if human reviewer revoked/paused MCP access. |
| `audit-graph-blast-radius` | `GET` | Queries Atlassian Teamwork Graph (`atlassianUserContent`) to find overlapping unredacted PII/PHI across Jira & Confluence. |
| `restore-from-vault` | `UPDATE` | Re-hydrates AI-drafted placeholder output using Forge Vault **only** when the human provides the `QJA-...` approval code. |

---

## Local Development & Testing

```bash
npm install
npm test        # Runs unit test suite (checksums, HIPAA/Legal/PCI 3.3.1, AES-256-GCM, SHA-256 audit chain)
forge lint      # Validates manifest.yml, rovo:mcp, rovo:agent, rovo:skill SKILL.md, and Teamwork Graph scopes
forge deploy -e production
forge install
```

## Privacy & Security Statement
- **Data Residency:** 100% Runs on Atlassian (`@forge/kvs`). Zero external HTTP calls, zero third-party model APIs, zero telemetry egress.
- **Cryptography:** Node.js native `crypto` `AES-256-GCM` with 96-bit CSPRNG IVs, per-document `HKDF-SHA256` derived subkeys, AAD bound to `resourceId`, and tenant master key stored in Forge Secret Storage (`kvs.setSecret`).
- **License:** MIT
