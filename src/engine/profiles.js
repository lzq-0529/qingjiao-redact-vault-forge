/**
 * Specialized Industry Compliance Profiles & Zero-Friction Synthetic Demo Cases.
 * Grounded in HIPAA 45 CFR 164.514, FRCP 5.2, PCI DSS v4.0, GDPR Art. 4(5), and OWASP LLM02:2025.
 */

export const COMPLIANCE_PROFILES = {
  strict: {
    id: 'strict',
    label: 'All-in-One Enterprise Zero-Trust',
    shortLabel: 'Enterprise Strict',
    regulation: 'HIPAA + FRCP 5.2 + PCI DSS v4.0 + GDPR + OWASP LLM02',
    description:
      'Enables every PII, PHI, legal, financial, national ID, and credential detector. Enforces PCI DSS 3.3.1 non-vaultable purge on CVV/PIN.',
    defaultOutputMode: 'TOK',
    categories: ['HIPAA_PHI', 'LEGAL_PII', 'FINANCE_PCI', 'NATIONAL_ID', 'CREDENTIAL_SECRET'],
  },
  hipaa: {
    id: 'hipaa',
    label: 'Healthcare — HIPAA Safe Harbor',
    shortLabel: 'Healthcare HIPAA',
    regulation: '45 CFR 164.514(b)(2) & (c) Safe Harbor De-Identification',
    description:
      'Targets HIPAA 18 Safe Harbor identifiers (patient names, MRNs, NPI/DEA, DOB, dates, >89 age, addresses, contact info, health plan IDs, VIN/device IDs) with non-derived reversible re-identification codes.',
    defaultOutputMode: 'TOK',
    categories: ['HIPAA_PHI', 'NATIONAL_ID', 'CREDENTIAL_SECRET'],
  },
  legal: {
    id: 'legal',
    label: 'Legal — FRCP 5.2 & Privilege Shield',
    shortLabel: 'Legal FRCP 5.2',
    regulation: 'FRCP 5.2(a)/(g) & Attorney-Client Privilege Redaction',
    description:
      'Protects SSNs, TINs, DOBs, client/witness identities, case dockets, financial accounts, and settlement figures with reversible reference tokens or FRCP 5.2(a) last-4 partial masking.',
    defaultOutputMode: 'TOK',
    categories: ['LEGAL_PII', 'FINANCE_PCI', 'NATIONAL_ID'],
  },
  finance: {
    id: 'finance',
    label: 'Finance — PCI DSS v4.0 & GLBA',
    shortLabel: 'Finance PCI-DSS',
    regulation: 'PCI DSS v4.0 §3.3.1 / §3.4.1 & GLBA 16 CFR 313.3',
    description:
      'Checksum-verified PAN (Luhn), IBAN (ISO 7064), ABA routing, bank accounts, and SWIFT. Automatically purges CVV/PIN irreversibly per PCI DSS 3.3.1 (never stored in Vault).',
    defaultOutputMode: 'TOK',
    categories: ['FINANCE_PCI', 'NATIONAL_ID', 'CREDENTIAL_SECRET'],
  },
  devsecops: {
    id: 'devsecops',
    label: 'DevSecOps — OWASP LLM02 Secret Guard',
    shortLabel: 'DevSecOps Secrets',
    regulation: 'OWASP LLM02:2025 Sensitive Information Disclosure & CCPA',
    description:
      'Prevents API tokens (AWS, OpenAI, Anthropic, GitHub, Stripe, Atlassian), JWTs, private keys, database URIs, and customer PII from leaking into AI prompts.',
    defaultOutputMode: 'TOK',
    categories: ['CREDENTIAL_SECRET', 'LEGAL_PII'],
  },
};

export const OUTPUT_MODES = {
  TOK: {
    id: 'TOK',
    label: 'Reversible Token (AI / MCP Safe)',
    shortLabel: 'Reversible {{TOKEN}}',
    description:
      'Non-derived semantic placeholders ({{PATIENT_NAME_0001}}) stored in AES-256-GCM Forge Vault for lossless restoration.',
  },
  PART: {
    id: 'PART',
    label: 'Partial Mask (FRCP 5.2 / PCI 3.4.1)',
    shortLabel: 'Partial Mask (Last 4)',
    description:
      'Preserves compliant trailing hints (SSN last 4, PAN last 4, DOB year) while masking sensitive prefixes.',
  },
  IRR: {
    id: 'IRR',
    label: 'Irreversible Purge (DSAR / Public Release)',
    shortLabel: 'Irreversible Purge',
    description:
      'Permanently strips raw values without writing them to the reversible vault.',
  },
};

export const DEMO_SAMPLES = {
  hipaa: {
    id: 'hipaa',
    title: 'Clinical Oncology Escalation (HIPAA PHI)',
    profile: 'hipaa',
    text: `Clinical Intake Escalation — Memorial Oncology Center
Patient: Eleanor Vance (Age: 91, DOB: 04/18/1935)
MRN: MRN-88492014 | Health Plan ID: HP-772910445
Attending Physician: Dr. Marcus Chen (NPI: 1234567893)
SSN: 412-55-8932 | Phone: (415) 555-0194 | Email: eleanor.vance@healthmail.example
Home Address: 742 Evergreen Terrace, Suite 4B, San Francisco, CA 94107
Admission Date: 11/14/2026 | Infusion Pump Serial: DEV-99201-XA | Patient Portal IP: 192.168.42.19
Clinical Notes: Patient Eleanor Vance presented with Grade 2 neutropenia following Cycle 3. Needs prior-authorization review before external Rovo/Claude triage.`,
  },
  legal: {
    id: 'legal',
    title: 'Litigation Privilege Memo (FRCP 5.2)',
    profile: 'legal',
    text: `CONFIDENTIAL — ATTORNEY-CLIENT PRIVILEGED WORK PRODUCT
Case No.: Case 3:26-cv-04812-JSC (N.D. Cal.)
Plaintiff: David Morales | Defendant: Apex BioLabs Inc.
Key Witness: Sarah Jenkins (Phone: +1-212-555-0148, Email: s.jenkins@lawclient.example)
Taxpayer SSN: 289-41-7731 | Corporate EIN: 47-2918402
Escrow Account: Acct# 884019283746 | ABA Routing: 021000021
Proposed Settlement Amount: $2,450,000.00 wired to IBAN DE89 3704 0044 0532 0130 00.
Related Clinical Reference: MRN-88492014 (cross-department escalation copy).
Summary: David Morales confirmed the clinical discrepancy on 10/09/2026. Prepare a safe redacted brief for external AI summarization without revealing witness identity or escrow details.`,
  },
  finance: {
    id: 'finance',
    title: 'Payment Dispute & API Incident (PCI DSS 3.3.1 + Secrets)',
    profile: 'finance',
    text: `URGENT — Chargeback & Webhook Token Leak Investigation
Customer: Liam O'Connor | Email: liam.oconnor@fintech-client.example | UK NHS Ref: 943 476 5919
Cardholder PAN: 4532-0151-1283-0366 | CVV: 842 | PIN: 4910
SEPA Payout IBAN: GB29 NWBK 6016 1331 9268 19 | SWIFT: NWBKGB2L
Incident Trace: Production worker logged AWS Key ${['AKIA', 'IOSFODNN7EXAMPLE'].join('')} and API token ${['sk', 'proj', 'Demo92kLmPq88zRt7vWq23AbC99XyZ'].join('-')} plus DB URI postgres://billing_admin:Sup3rS3cretP@ss!@db.internal:5432/ledger.
Action Needed: Sanitize this incident ticket before sharing with Rovo or external AI debugging agents. Verify CVV/PIN are irreversibly purged per PCI DSS 3.3.1.`,
  },
};

export function getProfile(profileId) {
  return COMPLIANCE_PROFILES[profileId] || COMPLIANCE_PROFILES.strict;
}
