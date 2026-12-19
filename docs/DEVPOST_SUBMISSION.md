# Codegeist 2026 Devpost Submission Package — QingJiao Redact Vault

## 0. Live Verified URLs & Production Identifiers
- **Devpost Submission (SUBMITTED):** `https://devpost.com/software/qingjiao-redact-vault`
- **Public YouTube Demo Video (3m 59s, 1080p English):** `https://youtu.be/nGvq-tIbuqw`
- **Forge App ID:** `ari:cloud:ecosystem::app/1a728855-d18c-441a-aedc-363062e2a930` (Production `v2.2.0`, **0 lint errors / 0 warnings**, officially verified **"eligible for the Runs on Atlassian program"**)
- **Marketplace Partner Account:** `QingJiao Lab` (`https://marketplace.atlassian.com/manage/vendors/986464738/addons`) + Dedicated Marketplace Forge App ID `ari:cloud:ecosystem::app/aae8d801-6350-4cb5-b1da-484b772a2361`
- **Public GitHub Repo (MIT + `SKILL.md`):** `https://github.com/lzq-0529/qingjiao-redact-vault-forge`
- **Official Forge Installation Link (Jira + Confluence):**
  `https://developer.atlassian.com/console/install/1a728855-d18c-441a-aedc-363062e2a930?signature=AYABeOn8P1wr6pgKoCmGw8kERygAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBZbclyig8AqczoPEuNkgJpwAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDD6xbk1QBMkGNTBXkwIBEIA7nSo%2FCRpTn9sm6Q9xi9%2FiJlCBvtVMkYwfB0i3W0QlLNBcdQM4GKl5RiNSdlV7GHl7xtk7wvUOyFsVFjkAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgE9rdR6ScCVrvhNSnEP9iwBAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMLCQ%2F0pLDEiq8Pa%2BhAgEQgDu8%2F5pTG9nmmAsNHS%2BPlv%2FNapPkBR3N0edjv%2Flx9LrnHuPnBUltN%2FD4Mi8UnGifdL7VzLleoG9yY8vNdgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAUVytbHjSHMwkvbFhBm4Df0AAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwTfW5PGOwHhiT0sv0CARCAO1jWOnVi8WV%2BplKcFsNv171TCf8tL%2F5JjZfTN4x07hHqUFPATIP77KLkn4ARpRhJoLoGEgthOVol6EC7AgAAAAAMAAAQAAAAAAAAAAAAAAAAABWKFlw2dHdU8IzoWPIjJ6f%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADKOLf%2BnMLDrVs%2BDiHq2AfLr0GhK2h3PcVyN1uRJD8pE32MQ5tdHsaQIXgwdTW2XxuVqRX4trnAmDyh7GDX19gSCxSc%3D&product=jira&product=confluence`

## 1. Track Selection Strategy
- **Main Category (Primary):** `Apps for Specialized Industries`
- **Eligible Bonus Categories (All Engineered Natively in 1 Cohesive App):**
  1. **Best App with Atlassian MCP** (`rovo:mcp` exposing 5 Zero-Trust tools + open-source `skills/qingjiao-redact-gateway/SKILL.md`)
  2. **Best Agents** (`rovo:agent` "QingJiao Privacy Guard" + `rovo:skill` + 5 Forge `action`s)
  3. **Best Apps with Teamwork Graph Integration** (`api.asUser().requestTeamworkGraph(...)` powering Cross-Product Privacy Blast Radius across Jira & Confluence)
  4. **Best Marketplace Published App** (submit Marketplace review listing ticket after production deploy!)

---

## 2. Devpost Form Copy (Ready to Paste)

### Project Name
`QingJiao Redact Vault — Zero-Egress PII/PHI Firewall & Reversible MCP Gateway`

### Tagline (max 120 chars)
`Zero-egress HIPAA/Legal/PCI reversible redaction vault, Teamwork Graph PII blast-radius scanner & Rovo MCP firewall.`

### Inspiration
Regulated enterprises in **Healthcare (HIPAA)**, **Legal (FRCP 5.2 / Privilege)**, and **Financial Services (PCI DSS v4.0 / GLBA)** are eager to adopt **Atlassian Rovo** and external AI agents via **Atlassian MCP** (Claude, Cursor, Codex). Yet a single oncology intake ticket, litigation discovery memo, or payment chargeback issue often contains patient names, MRNs, SSNs, IBANs, PANs, CVVs, and leaked API secrets.

Traditional DLP apps either **egress customer data to an external third-party API** (a non-starter for healthcare & finance security teams) or **hard-block workflows** without enabling safe AI collaboration. We built **QingJiao Redact Vault** so regulated teams can safely use Rovo and third-party MCP agents on Jira and Confluence with **100% Zero Data Egress** — every byte stays inside Atlassian Forge.

### What it does
1. **Zero-Egress Regulatory Redaction Engine (Runs 100% on Atlassian Forge):**
   - Ships 5 specialized compliance profiles: **Healthcare HIPAA Safe Harbor (`45 CFR 164.514`)**, **Legal FRCP 5.2 & Privilege**, **Finance PCI DSS v4.0 & GLBA**, **DevSecOps OWASP LLM02 Secrets**, and **All-in-One Enterprise Strict**.
   - Verifies structured identifiers using pure-JS **mathematical checksums** (Luhn PAN, ISO 7064 IBAN, ABA Routing, SSA SSN rules, UK NHS MOD 11, US Healthcare NPI, ISO 3779 VIN, plus DE/FR/ES/NL/PT National IDs) to keep false positives near zero.
   - Enforces **PCI DSS v4.0 §3.3.1** natively: `CARD_CVV` and `CARD_PIN` are **irreversibly purged** (`[PURGED_CARD_CVV_PCI_3.3.1]`) and **never** enter the reversible vault.
   - Supports 3 regulatory output modes: **Reversible Deterministic Tokens (`{{PATIENT_NAME_0001}}`)** preserving coreference for AI reasoning, **FRCP 5.2 / PCI 3.4.1 Partial Masking** (last-4 hints), and **Irreversible Purge (DSAR)**.

2. **AES-256-GCM Encrypted Reversible Vault + Human-in-the-Loop Gate:**
   - Derives a unique per-document AES-256 key using **HKDF-SHA256** from a CSPRNG master key stored exclusively inside Atlassian Forge Secret Storage (`kvs.setSecret`), binding GCM AAD to each `resourceId`.
   - Embeds native Atlassian UI Kit 2 panels inside **Jira Issues**, **Confluence Page Bylines**, and a tenant-wide **QingJiao Privacy Command Center** (with a 1-click synthetic demo ticket seeder & interactive playground).
   - Lets reviewers approve or revoke AI/MCP access per document, generate a one-time human approval code (`QJA-...`), and re-hydrate AI-drafted placeholder responses losslessly inside Atlassian.

3. **Atlassian MCP (`rovo:mcp`) + Rovo Agent (`rovo:agent`) + Embedded `SKILL.md` (`rovo:skill`):**
   - Exposes 5 Zero-Trust tools via `rovo:mcp` (`scan-work-item-pii`, `redact-and-vault-item`, `get-sanitized-context`, `audit-graph-blast-radius`, `restore-from-vault`) paired with an open-source `SKILL.md` usable by both **QingJiao Privacy Guard (Rovo Agent)** and external MCP agents (Claude Desktop, Cursor, Codex).
   - Guarantees that AI models only ever see masked scan previews or approved `{{ENTITY_0001}}` placeholders — and cannot decrypt the vault without an explicit human-issued approval code.

4. **Teamwork Graph Privacy Blast-Radius Scanner:**
   - Queries **Atlassian Teamwork Graph** (`api.asUser().requestTeamworkGraph` -> `atlassianUserContent`) to traverse connected `JiraWorkItem` and `ConfluencePage` nodes across the user's workspace, scanning them in-sandbox to surface **shared unredacted PII/PHI spread** across teams.

5. **Tamper-Evident Compliance Audit Ledger:**
   - Links every scan, redaction, MCP approval/revocation, restoration, and vault erasure into a **SHA-256 hash chain** verifiable in real time from the Command Center.

### How we built it
- **Platform:** Atlassian Forge (`nodejs24.x`, `arm64`, `@forge/react` UI Kit 2 with `render: native`, `@forge/api`, `@forge/kvs`, `@forge/resolver`).
- **Zero External Egress:** `permissions.external` is intentionally omitted from `manifest.yml`; icons are bundled locally via Forge `resources`, and all cryptography uses Node.js built-in `crypto`.
- **Cross-Product Modules:** `jira:issuePanel`, `jira:globalPage`, `confluence:contentBylineItem`, `confluence:globalPage`, `rovo:mcp`, `rovo:agent`, `rovo:skill`, and 5 shared `action` handlers + 5 Teamwork Graph scopes.
- **Verification:** Validated with Atlassian Forge `FullValidationProcessor` (`0 errors`), compiled with Forge `NativeUIBundler`, and covered by automated unit tests (`node --test`) verifying checksums, PCI 3.3.1 purge invariants, AES-256-GCM AAD tamper rejection, and SHA-256 audit chain integrity.

### Testing Instructions for Judges (60-Second Walkthrough)
1. Install the app via the Forge Installation Link on any Jira (and optionally Confluence) Cloud site.
2. Open **Apps -> QingJiao Privacy Center** in Jira.
3. Click **"Load: Clinical Oncology Escalation (HIPAA PHI)"** (or **Legal FRCP 5.2** / **Payment Dispute PCI DSS 3.3.1**) -> click **"Scan, Redact & Lock AES-256-GCM Vault"**.
   - Observe deterministic coreference (`{{PATIENT_NAME_0001}}`), checksum verification, and PCI 3.3.1 permanent CVV/PIN purge.
   - Click **"Decrypt Forge Vault & Restore Placeholders"** to verify lossless restoration while CVV/PIN remain permanently purged.
4. Click **"Seed Real HIPAA Jira Ticket"** -> open the created Jira ticket -> open the **QingJiao Redact Vault** Issue Panel:
   - Toggle individual entities, click **"Redact Jira Description (Reversible)"**, switch to **Teamwork Graph Blast Radius** and click **"Scan Blast Radius"**, and check **Vault & MCP Gate** to test revoking/approving MCP access and viewing the `QJA-...` approval code.
5. Open **Rovo** -> select **QingJiao Privacy Guard** (or connect an MCP client using `skills/qingjiao-redact-gateway/SKILL.md`) -> ask: *"Scan PROJ-1 for HIPAA PHI, check its Teamwork Graph blast radius, and draft a safe clinical summary."*
6. Return to **QingJiao Privacy Center -> Tamper-Evident Audit Chain** to verify the live SHA-256 hash-chain ledger.

---

## 3. 3-Minute YouTube Demo Video Script (For TTS Narration + Screen Recording)

- **[0:00 – 0:25] The Hook (Problem):**
  - *Visual:* Show a realistic HIPAA clinical Jira ticket (`Patient: Eleanor Vance`, SSN, MRN, NPI, DOB) + PCI chargeback ticket (Card PAN, CVV, AWS Key).
  - *Narration:* "Regulated teams in healthcare, legal, and finance want to unlock Atlassian Rovo and MCP AI agents — but one clinical ticket or payment incident with raw SSNs, MRNs, or CVVs makes AI off-limits. Meet QingJiao Redact Vault: a 100% Zero-Egress privacy firewall and reversible MCP gateway running entirely inside Atlassian Forge."
- **[0:25 – 1:10] Native Jira Issue Panel & Human-in-the-Loop Redaction:**
  - *Visual:* Open Jira ticket -> QingJiao Redact Vault panel -> switch profiles (HIPAA / Legal / PCI-DSS) -> toggle entities -> click "Redact Jira Description (Reversible)" -> show clean `{{PATIENT_NAME_0001}}` tokens in Jira and PCI 3.3.1 warning banner purging CVV/PIN permanently.
  - *Narration:* "Zero bytes ever leave Atlassian Cloud. Our deterministic engine runs mathematical checksums — Luhn, ISO 7064 IBAN, ABA, NHS, NPI, and EU national IDs — while enforcing PCI DSS 3.3.1 by permanently purging CVVs and PINs so they never touch storage. Approved mappings are encrypted with AES-256-GCM and per-document HKDF-SHA256 keys inside Forge KVS."
- **[1:10 – 1:45] Teamwork Graph Privacy Blast Radius & Confluence Byline:**
  - *Visual:* Click "Teamwork Graph Blast Radius" tab -> click "Scan Blast Radius" -> show cross-product Jira + Confluence nodes with "SHARED PII SPREAD" badges -> open a Confluence page byline showing identical Zero-Egress protection.
  - *Narration:* "Because leaks rarely stop at one ticket, we query Atlassian's Teamwork Graph API to map connected Jira issues and Confluence pages in real time, flagging cross-product privacy blast radius."
- **[1:45 – 2:30] Rovo Agent + Atlassian MCP (`rovo:mcp`) + `SKILL.md` + Re-Hydration:**
  - *Visual:* Show `Vault & MCP Gate` (revoke -> show MCP blocked -> approve) -> ask **QingJiao Privacy Guard** Rovo Agent to summarize the clinical ticket -> paste AI placeholder response into **AI Re-Hydration** -> click Restore Locally -> original names/MRNs snap back cleanly inside Atlassian!
  - *Narration:* "Through our `rovo:mcp` server, Rovo Agent, and open-source `SKILL.md`, Rovo, Claude, or Cursor can only read human-approved placeholder context — never raw PHI. Once the AI finishes drafting, authorized staff re-hydrate original entities inside Atlassian with one click, and every step is recorded in a tamper-evident SHA-256 audit chain."
- **[2:30 – 2:55] Command Center & Closing:**
  - *Visual:* Open QingJiao Privacy Center -> show KPI cards, BarChart by compliance domain, verified SHA-256 Audit Chain badge, and `manifest.yml` showing zero `permissions.external`.
  - *Narration:* "Zero external egress. Real regulatory enforcement. Seamless Rovo & MCP AI safety. QingJiao Redact Vault brings compliant AI to Jira and Confluence."
