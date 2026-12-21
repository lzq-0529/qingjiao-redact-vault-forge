# Security Architecture & Vulnerability Disclosure — QingJiao Redact Vault

## 1. Zero-Egress Platform Boundary (`Runs on Atlassian`)

- **`permissions.external`:** Explicitly absent (`0` outbound URLs). Verified automatically on every CI/test run by `test/manifest.test.mjs` and `forge lint`.
- **Runtime:** Atlassian Forge `nodejs24.x` (`arm64`, 256 MB memory), Native UI Kit 2 (`render: native`).
- **Least-Privilege Scopes:** Strictly limited to `storage:app`, Jira/Confluence work & user scopes, and read-only Atlassian Teamwork Graph scopes (`read:graph:*`). No destructive admin scopes (`delete:project:jira`, `delete:space:confluence`, `manage:jira-configuration`).

## 2. Cryptographic Specification

| Layer | Implementation |
| :--- | :--- |
| **Tenant Master Key** | 256-bit CSPRNG key stored in Atlassian Forge Secret Storage (`kvs.setSecret`) |
| **Per-Document Key Derivation** | `HKDF-SHA256` with random 128-bit per-document salt and `info = "qingjiao-redact-vault:v1:<resourceId>"` |
| **Authenticated Encryption** | `AES-256-GCM` with random 96-bit CSPRNG IV and GCM AAD cryptographically bound to `aad:<resourceId>:v1` (prevents cross-document ciphertext transplantation) |
| **Audit Chain Integrity** | Tamper-evident `SHA-256` hash chain (`GENESIS -> block_1 -> ... -> block_n`) verifiable live in the Command Center |
| **Human Approval Codes** | 48-bit random-nonce SHA-256 one-time code (`QJA-<12-HEX>`) required before MCP/Rovo restoration |

## 3. Hard Security Invariants (Verified by Automated Unit Tests)

1. **PCI DSS v4.0 §3.3.1 Non-Vaultable SAD Invariant:** `CARD_CVV` and `CARD_PIN` are flagged `nonVaultable: true` and irreversibly purged (`[PURGED_CARD_CVV_PCI_3.3.1]`). They are **never** written into `vaultMapping` or Forge KVS.
2. **Zero Plaintext in MCP Responses:**
   - `scan-work-item-pii` strips `_rawValue` before returning masked previews only.
   - `get-sanitized-context` returns placeholder-only context and blocks with `awaiting_user_approval` when human access is revoked.
   - `restore-from-vault` strictly requires `approvalCode` (`QJA-...`) and **never returns decrypted `restoredText` to MCP/LLM callers** (`plaintextReturnedToAgent: false`); restored Jira summaries are written directly inside Jira comments within the tenant boundary.
3. **Prompt-Injection Isolation:** All MCP scan and context responses attach `untrustedSourceContent: true` and explicit untrusted-data security boundaries.
4. **Anti-Spoofing Workflow Gate:** `jira:workflowValidator` re-scans live Jira issue content directly via `api.asApp()` and cross-checks Forge KVS (`qj_scan:<issueKey>`), rather than trusting user-writable Jira issue properties.
5. **Anti-Loop Event Trigger:** Background issue triggers declare `filter.ignoreSelf: true`.

## 4. Reporting a Vulnerability

Please report security issues privately to `support@qingjiaolab.com` or via GitHub Private Security Advisories at https://github.com/lzq-0529/qingjiao-redact-vault-forge/security/advisories. We acknowledge reports within 48 hours.
