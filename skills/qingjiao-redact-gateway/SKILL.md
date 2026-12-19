---
name: qingjiao-redact-gateway
description: Zero-Egress reversible PII, HIPAA PHI, FRCP 5.2 legal, PCI DSS v4.0, and secret redaction workflow for Jira and Confluence via Atlassian Forge Vault and MCP.
compatibility: Atlassian Rovo Studio, Atlassian MCP Server, Claude Desktop, Cursor, and Codex MCP clients.
license: MIT
allowed-tools: scan-work-item-pii redact-and-vault-item get-sanitized-context audit-graph-blast-radius restore-from-vault
metadata:
  author: QingJiao Lab
  version: "1.0.0"
  compliance: "HIPAA-45CFR164.514,FRCP-5.2,PCI-DSS-v4.0-3.3.1,GDPR-Art4-5,OWASP-LLM02"
---

# QingJiao Redact Vault — Zero-Trust AI Privacy Gateway Skill

Use this skill whenever triaging, summarizing, or drafting responses for regulated Jira issues or Confluence pages containing Healthcare PHI (HIPAA), Legal PII/Privilege (FRCP 5.2), Payment Data (PCI DSS v4.0), National IDs (GDPR), or DevSecOps Credentials (OWASP LLM02).

All detection, AES-256-GCM encryption, vaulting, and Teamwork Graph scanning execute strictly inside Atlassian Forge with **Zero External Data Egress**.

## Mandatory Zero-Trust Operating Procedure

1. **Assess risk without reading raw PII**
   - Call `scan-work-item-pii` with the target `issueKey` (Jira) or `pageId` (Confluence) and the appropriate compliance `profile` (`hipaa`, `legal`, `finance`, `devsecops`, or `strict`).
   - Review the returned `riskScore`, `riskLevel`, `regulationsTriggered`, and `maskedFindings`. Never ask the user to paste unredacted SSNs, payment card numbers, CVVs, or credentials into chat.

2. **Check Cross-Product Privacy Blast Radius**
   - When `totalFindings > 0` or the user asks about PII exposure across projects/docs, call `audit-graph-blast-radius` to traverse Atlassian Teamwork Graph (`JiraWorkItem` + `ConfluencePage`) and report how many connected records share overlapping sensitive entities.

3. **Redact & Lock into the AES-256-GCM Forge Vault**
   - Call `redact-and-vault-item` to replace sensitive entities with deterministic semantic placeholders (e.g. `{{PATIENT_NAME_0001}}`, `{{MEDICAL_RECORD_NO_0001}}`, `{{US_SSN_0001}}`).
   - Note PCI DSS v4.0 §3.3.1 enforcement: any detected `CARD_CVV` or `CARD_PIN` is permanently purged (`[PURGED_CARD_CVV_PCI_3.3.1]`) and is **never** stored in the reversible vault.
   - If the user requests human sign-off before AI exposure, pass `requireHumanApproval: true` and instruct the user to approve the document inside the Atlassian QingJiao Redact Vault panel.

4. **Read Only Approved Sanitized Context for Reasoning**
   - Call `get-sanitized-context` to retrieve the placeholder-protected text.
   - If `status` is `awaiting_user_approval`, stop and tell the human reviewer to click **Approve AI / MCP Access** inside the Jira Issue Panel or Confluence Byline. Never bypass the approval gate.
   - Perform all clinical triage, legal briefing, compliance summarization, or incident drafting strictly using the placeholders (`{{ENTITY_0001}}`). Preserve placeholder strings verbatim so restoration remains 100% lossless.

5. **Authorized Local Restoration Only**
   - Never guess, infer, or attempt to reverse placeholder values.
   - Only when the human explicitly requests restoration and provides the document's `approvalCode` (`QJA-...`) from the Atlassian Vault panel, call `restore-from-vault` (prefer `writeToJiraComment: true` so plaintext PII stays inside the Atlassian tenant boundary).
