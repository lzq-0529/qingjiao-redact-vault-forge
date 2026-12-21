# Privacy Policy — QingJiao Redact Vault for Jira & Confluence

**Effective Date:** December 21, 2026  
**Publisher:** QingJiao Lab (`support@qingjiaolab.com` · https://global.qingjiaolab.com)  
**Platform Architecture:** 100% Native Atlassian Forge (`Runs on Atlassian` eligible · **0 external URLs**)

---

## 1. Zero External Egress Guarantee

QingJiao Redact Vault is architected as a **100% Zero External Egress** Atlassian Forge application:

- `permissions.external` in `manifest.yml` is completely empty (`0` external fetch, image, script, frame, or remote endpoints).
- Every compliance scan, mathematical checksum check, redaction pass, AES-256-GCM encryption/decryption, Teamwork Graph blast-radius check, and workflow validation executes **strictly inside Atlassian's Forge runtime** within your Atlassian Cloud boundary.
- **No Jira issue text, Confluence page content, PII, PHI, cardholder data, credentials, encryption keys, or user identifiers are ever transmitted to QingJiao Lab servers or any third-party AI/SaaS API.**

## 2. Data Stored Inside Your Atlassian Tenant (Forge KVS & Entity Properties)

All application state lives exclusively inside Atlassian's tenant-isolated Forge Key-Value Store (`@forge/kvs`) and Jira issue entity properties under your own Atlassian Cloud site:

1. **Encrypted Reversible Vault Envelopes (`qj_vault:<resourceId>`):**
   - Stores only reversible token mappings (e.g., `{{PATIENT_NAME_0001}} -> original value`) encrypted with **AES-256-GCM** using per-document **HKDF-SHA256** subkeys derived from a tenant master key stored in **Forge Secret Storage (`kvs.setSecret`)**, with 96-bit CSPRNG IVs and GCM AAD bound to `resourceId`.
   - **PCI DSS v4.0 §3.3.1 Hard Boundary:** Sensitive Authentication Data (`CARD_CVV`, `CARD_PIN`) is **never stored in Forge KVS**—not even encrypted. It is irreversibly purged (`[PURGED_CARD_CVV_PCI_3.3.1]`).
2. **Proactive Compliance Metadata (`qj_scan:<resourceId>` & `qingjiao.compliance` Jira Entity Property):**
   - Stores only non-PII risk metadata (`riskLevel`, `riskScore`, `piiCount`, `pciSadCount`, `vaulted`, `gateStatus`, `scannedAt`) to power JQL indexing, sidebar status lozenges, and server-side workflow validation. Contains **zero plaintext PII**.
3. **Tamper-Evident Audit Ledger (`qingjiao:audit_ledger_v1`):**
   - Stores SHA-256 hash-chained operational audit entries (action type, `resourceId`, Atlassian `accountId`, timestamp, vault fingerprint, entity count summary). Contains **zero plaintext PII**.

## 3. Data Retention & Right to Erasure (GDPR / CCPA / HIPAA)

- **Instant Vault Erasure:** Authorized Jira/Confluence users can permanently destroy any document's encrypted vault envelope at any time via the **Purge Vault** control inside the QingJiao Redact Vault panel.
- **Uninstall Cleanup:** Uninstalling the app from your Atlassian Cloud site removes all Forge KVS storage and secrets managed by Atlassian according to Atlassian's Forge data lifecycle policy.

## 4. Access Controls & Least-Privilege Scopes

- Interactive UI and Rovo/MCP operations run under `api.asUser()`, respecting the calling user's native Jira and Confluence permissions.
- Background event triggers (`avi:jira:created:issue`, `avi:jira:updated:issue`) and `jira:workflowValidator` execute strictly inside Forge using read-only inspection and non-PII property sync (`ignoreSelf: true`).
- MCP tool `restore-from-vault` enforces a human-issued one-time `approvalCode` (`QJA-...`) and **never returns decrypted plaintext PII in MCP tool responses**.

## 5. Subprocessors

**None.** Because QingJiao Redact Vault runs 100% natively on Atlassian Forge with zero external egress, QingJiao Lab uses **zero third-party subprocessors** to process customer Atlassian data.

## 6. Contact & Privacy Requests

For privacy inquiries, security reports, or enterprise compliance questionnaires:  
- **Email:** `support@qingjiaolab.com`  
- **Website:** https://global.qingjiaolab.com  
- **Source Code (MIT):** https://github.com/lzq-0529/qingjiao-redact-vault-forge
