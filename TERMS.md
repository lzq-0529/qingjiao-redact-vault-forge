# Terms of Use & End User License Agreement (EULA) — QingJiao Redact Vault

**Effective Date:** December 21, 2026  
**Publisher:** QingJiao Lab (`support@qingjiaolab.com` · https://global.qingjiaolab.com)

---

## 1. Scope & License Grant

QingJiao Redact Vault for Jira & Confluence ("the App") is distributed as an open-source, free Atlassian Forge application licensed under the **MIT License** (see `LICENSE`). By installing or using the App on an Atlassian Cloud site, you agree to these Terms alongside the Atlassian Marketplace Terms of Use.

## 2. Permitted Use & Compliance Responsibility

- The App provides deterministic zero-egress PII, PHI, legal, financial, and credential detection, reversible AES-256-GCM tokenization inside Atlassian Forge KVS, PCI DSS 3.3.1 CVV/PIN purging, proactive workflow validation, and Rovo/MCP privacy guardrails.
- **Advisory & Technical Safeguard Notice:** While the App implements mathematical checksum verification and compliance-aligned profiles (HIPAA Safe Harbor, FRCP 5.2, PCI DSS v4.0, GDPR, OWASP LLM02), automated detection is a technical safeguard and **does not constitute legal advice or formal regulatory certification**. Customers remain responsible for reviewing redactions, configuring workflow validators, and maintaining their organization's legal compliance posture.

## 3. Data Handling & Zero External Egress

All processing and encrypted storage occur strictly within Atlassian's Forge platform as documented in [`PRIVACY.md`](./PRIVACY.md). QingJiao Lab has no remote access to customer Jira issues, Confluence pages, or Forge KVS vaults.

## 4. Support & Maintenance

- Community and marketplace support is provided via GitHub Issues (https://github.com/lzq-0529/qingjiao-redact-vault-forge/issues) and `support@qingjiaolab.com`.
- Target response time for security-critical reports is within 2 business days.

## 5. Warranty Disclaimer & Limitation of Liability

THE APP IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT. IN NO EVENT SHALL QINGJIAO LAB OR ITS CONTRIBUTORS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING FROM OR IN CONNECTION WITH THE USE OF THE APP.
