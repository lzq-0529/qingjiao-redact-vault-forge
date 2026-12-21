/**
 * QingJiao Redact Deterministic Zero-Egress Detection & Redaction Engine.
 *
 * Design principles:
 * - Zero external network calls: runs 100% inside Atlassian Forge sandbox.
 * - Mathematical checksum verification (Luhn, ISO 7064, ABA, NHS MOD 11, NPI, VIN, EU National IDs)
 *   to keep false positives near zero.
 * - Strict PCI DSS v4.0 §3.3.1 enforcement: CARD_CVV & CARD_PIN are marked nonVaultable=true
 *   and are NEVER written to the reversible encrypted vault.
 * - Deterministic coreference: identical canonical entities in one document reuse the same token
 *   (e.g. {{PATIENT_NAME_0001}}) so LLMs / Rovo / MCP clients keep narrative reasoning intact.
 */

import {
  digitsOnly,
  isValidAbaRouting,
  isValidDeSteuerId,
  isValidEsDniNie,
  isValidFrNir,
  isValidIban,
  isValidLuhn,
  isValidNlBsn,
  isValidPtNif,
  isValidUkNhs,
  isValidUsNpi,
  isValidUsSsn,
  isValidVin,
} from './checksums.js';
import { getProfile } from './profiles.js';

const SEVERITY_WEIGHT = {
  CRITICAL: 28,
  HIGH: 18,
  MEDIUM: 10,
  LOW: 5,
};

/**
 * Rule definitions. Each rule emits { start, end, value, type, category, severity,
 * confidence, regulation, nonVaultable?, partialMask? }.
 */
const RULE_SPECS = [
  // ---- CREDENTIALS & SECRETS (OWASP LLM02:2025 / CCPA) ----
  {
    type: 'PRIVATE_KEY_BLOCK',
    category: 'CREDENTIAL_SECRET',
    severity: 'CRITICAL',
    confidence: 0.99,
    regulation: 'OWASP LLM02:2025',
    nonVaultable: false,
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{10,4000}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    type: 'DATABASE_URI',
    category: 'CREDENTIAL_SECRET',
    severity: 'CRITICAL',
    confidence: 0.995,
    regulation: 'OWASP LLM02:2025',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s'"`<>:@]+:[^\s'"`<>]+@[^\s'"`<>]+/gi,
  },
  {
    type: 'AWS_ACCESS_KEY',
    category: 'CREDENTIAL_SECRET',
    severity: 'CRITICAL',
    confidence: 0.99,
    regulation: 'OWASP LLM02:2025',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    type: 'API_SECRET_TOKEN',
    category: 'CREDENTIAL_SECRET',
    severity: 'CRITICAL',
    confidence: 0.98,
    regulation: 'OWASP LLM02:2025',
    regex: /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{14,}|ATATT3x[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    type: 'JWT_TOKEN',
    category: 'CREDENTIAL_SECRET',
    severity: 'HIGH',
    confidence: 0.96,
    regulation: 'OWASP LLM02:2025',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    type: 'PASSWORD_ASSIGNMENT',
    category: 'CREDENTIAL_SECRET',
    severity: 'CRITICAL',
    confidence: 0.92,
    regulation: 'CCPA §1798.140(ae) / OWASP LLM02',
    captureGroup: 1,
    regex: /\b(?:password|passwd|pwd|secret_key|api_secret|client_secret)\s*[:=]\s*['"]?([^\s'",;]{6,64})['"]?/gi,
  },

  // ---- PCI DSS 3.3.1 NON-VAULTABLE SAD (MUST NEVER ENTER VAULT) ----
  {
    type: 'CARD_CVV',
    category: 'FINANCE_PCI',
    severity: 'CRITICAL',
    confidence: 0.97,
    regulation: 'PCI DSS v4.0 §3.3.1.2 (Non-Vaultable SAD)',
    nonVaultable: true,
    captureGroup: 1,
    regex: /\b(?:CVV2?|CVC2?|CID|Security\s*Code)\s*[:=#-]?\s*(\d{3,4})\b/gi,
  },
  {
    type: 'CARD_PIN',
    category: 'FINANCE_PCI',
    severity: 'CRITICAL',
    confidence: 0.96,
    regulation: 'PCI DSS v4.0 §3.3.1.3 (Non-Vaultable SAD)',
    nonVaultable: true,
    captureGroup: 1,
    regex: /\b(?:ATM\s*PIN|Card\s*PIN|PIN(?:\s*Code)?)\s*[:=#-]?\s*(\d{4,6})\b/gi,
  },

  // ---- FINANCE & PCI-DSS (CHECKSUM VERIFIED) ----
  {
    type: 'PAYMENT_CARD',
    category: 'FINANCE_PCI',
    severity: 'CRITICAL',
    confidence: 0.99,
    regulation: 'PCI DSS v4.0 §3.4.1',
    regex: /\b(?:\d[ -]?){13,19}\b/g,
    validate: (val) => {
      const d = digitsOnly(val);
      if (d.length < 13 || d.length > 19) return false;
      // Known major IIN prefixes (Visa 4, MC 51-55/2221-2720, Amex 34/37, Discover 6011/65, UnionPay 62)
      if (!/^(?:4|5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720|3[47]|6011|65|62)/.test(d)) {
        return false;
      }
      return isValidLuhn(d);
    },
    partialMask: (val) => {
      const d = digitsOnly(val);
      return `****-****-****-${d.slice(-4)}`;
    },
  },
  {
    type: 'IBAN',
    category: 'FINANCE_PCI',
    severity: 'HIGH',
    confidence: 0.99,
    regulation: 'GDPR / GLBA 16 CFR 313.3',
    regex: /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g,
    validate: (val) => isValidIban(val),
    partialMask: (val) => {
      const c = val.replace(/[\s-]/g, '');
      return `${c.slice(0, 4)}****${c.slice(-4)}`;
    },
  },
  {
    type: 'US_ROUTING_NUMBER',
    category: 'FINANCE_PCI',
    severity: 'HIGH',
    confidence: 0.97,
    regulation: 'GLBA / FRCP 5.2(a)',
    captureGroup: 1,
    regex: /\b(?:ABA|Routing(?:\s*(?:No\.?|Number|#))?)\s*[:=#-]?\s*(\d{9})\b/gi,
    validate: (val) => isValidAbaRouting(val),
    partialMask: (val) => `*****${digitsOnly(val).slice(-4)}`,
  },
  {
    type: 'BANK_ACCOUNT',
    category: 'FINANCE_PCI',
    severity: 'HIGH',
    confidence: 0.93,
    regulation: 'FRCP 5.2(a) / GLBA 16 CFR 313.3',
    captureGroup: 1,
    regex: /\b(?:Account(?:\s*(?:No\.?|Number|#))?|Acct\.?#?)\s*[:=#-]?\s*([A-Z0-9-]{6,20})\b/gi,
    validate: (val) => /\d{4,}/.test(val),
    partialMask: (val) => `****${val.slice(-4)}`,
  },
  {
    type: 'SWIFT_BIC',
    category: 'FINANCE_PCI',
    severity: 'MEDIUM',
    confidence: 0.92,
    regulation: 'GLBA 16 CFR 313.3',
    captureGroup: 1,
    regex: /\b(?:SWIFT|BIC)(?:\s*Code)?\s*[:=#-]?\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/gi,
  },
  {
    type: 'MONETARY_SETTLEMENT',
    category: 'LEGAL_PII',
    severity: 'MEDIUM',
    confidence: 0.88,
    regulation: 'Legal Privilege / Commercial Confidentiality',
    captureGroup: 1,
    regex: /\b(?:Settlement(?:\s*Amount)?|Escrow(?:\s*Amount)?|Damages|Wire(?:\s*Amount)?|Salary|Compensation)\s*[:=]?\s*((?:USD|EUR|GBP|\$|€|£)\s?\d{1,3}(?:,\d{3})+(?:\.\d{2})?)\b/gi,
  },

  // ---- NATIONAL & GOVERNMENT IDs ----
  {
    type: 'US_SSN',
    category: 'NATIONAL_ID',
    severity: 'CRITICAL',
    confidence: 0.98,
    regulation: 'HIPAA §164.514(b)(2) / FRCP 5.2(a)',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: (val) => isValidUsSsn(val),
    partialMask: (val) => `***-**-${digitsOnly(val).slice(-4)}`,
  },
  {
    type: 'US_SSN',
    category: 'NATIONAL_ID',
    severity: 'CRITICAL',
    confidence: 0.96,
    regulation: 'HIPAA §164.514(b)(2) / FRCP 5.2(a)',
    captureGroup: 1,
    regex: /\b(?:SSN|Social\s*Security(?:\s*(?:No\.?|Number|#))?)\s*[:=#-]?\s*(\d{3}[\s-]?\d{2}[\s-]?\d{4})\b/gi,
    validate: (val) => isValidUsSsn(val),
    partialMask: (val) => `***-**-${digitsOnly(val).slice(-4)}`,
  },
  {
    type: 'US_EIN',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.94,
    regulation: 'FRCP 5.2(a) Taxpayer ID',
    captureGroup: 1,
    regex: /\b(?:EIN|Tax(?:\s*ID)?|TIN)\s*[:=#-]?\s*(\d{2}-\d{7})\b/gi,
    partialMask: (val) => `**-***${digitsOnly(val).slice(-4)}`,
  },
  {
    type: 'UK_NHS',
    category: 'HIPAA_PHI',
    severity: 'CRITICAL',
    confidence: 0.99,
    regulation: 'UK GDPR / NHS Confidentiality',
    captureGroup: 1,
    regex: /\b(?:NHS(?:\s*(?:No\.?|Number|Ref|#))?)\s*[:=#-]?\s*(\d{3}[\s-]?\d{3}[\s-]?\d{4})\b/gi,
    validate: (val) => isValidUkNhs(val),
  },
  {
    type: 'UK_NINO',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.95,
    regulation: 'UK GDPR National ID',
    regex: /\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/g,
  },
  {
    type: 'FR_NIR',
    category: 'NATIONAL_ID',
    severity: 'CRITICAL',
    confidence: 0.99,
    regulation: 'GDPR / France CNIL NIR',
    regex: /\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|20)\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}\s?\d{2}\b/g,
    validate: (val) => isValidFrNir(val),
  },
  {
    type: 'ES_DNI_NIE',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.97,
    regulation: 'GDPR / Spain LOPDGDD',
    captureGroup: 1,
    regex: /\b(?:DNI|NIE)\s*[:=#-]?\s*([XYZ\d]\d{7}-?[A-Z])\b/gi,
    validate: (val) => isValidEsDniNie(val),
  },
  {
    type: 'DE_STEUER_ID',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.97,
    regulation: 'GDPR / Germany Steuer-ID',
    captureGroup: 1,
    regex: /\b(?:Steuer-?ID|IdNr|Tax\s*ID)\s*[:=#-]?\s*(\d{2}\s?\d{3}\s?\d{3}\s?\d{3})\b/gi,
    validate: (val) => isValidDeSteuerId(val),
  },
  {
    type: 'NL_BSN',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.97,
    regulation: 'GDPR / Netherlands BSN',
    captureGroup: 1,
    regex: /\b(?:BSN|Burgerservicenummer)\s*[:=#-]?\s*(\d{9})\b/gi,
    validate: (val) => isValidNlBsn(val),
  },
  {
    type: 'PT_NIF',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.97,
    regulation: 'GDPR / Portugal NIF',
    captureGroup: 1,
    regex: /\b(?:NIF|Contribuinte)\s*[:=#-]?\s*(\d{9})\b/gi,
    validate: (val) => isValidPtNif(val),
  },
  {
    type: 'PASSPORT_NO',
    category: 'NATIONAL_ID',
    severity: 'HIGH',
    confidence: 0.92,
    regulation: 'ICAO 9303 / CCPA §1798.140',
    captureGroup: 1,
    regex: /\bPassport(?:\s*(?:No\.?|Number|#))?\s*[:=#-]?\s*([A-Z0-9]{6,10})\b/gi,
    validate: (val) => /\d{4,}/.test(val),
  },

  // ---- HEALTHCARE HIPAA 18 SAFE HARBOR IDENTIFIERS ----
  {
    type: 'MEDICAL_RECORD_NO',
    category: 'HIPAA_PHI',
    severity: 'CRITICAL',
    confidence: 0.97,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(viii)',
    captureGroup: 1,
    regex: /\b(?:MRN|Medical\s*Record(?:\s*(?:No\.?|Number|#))?)\s*[:=#-]?\s*([A-Z]{0,4}-?\d{5,12})\b/gi,
  },
  {
    type: 'HEALTH_PLAN_ID',
    category: 'HIPAA_PHI',
    severity: 'HIGH',
    confidence: 0.95,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(ix)',
    captureGroup: 1,
    regex: /\b(?:Health\s*Plan(?:\s*ID)?|Beneficiary\s*ID|Member\s*ID|Policy\s*(?:No\.?|#))\s*[:=#-]?\s*([A-Z]{1,4}-?\d{5,12})\b/gi,
  },
  {
    type: 'US_NPI',
    category: 'HIPAA_PHI',
    severity: 'MEDIUM',
    confidence: 0.99,
    regulation: 'HIPAA Provider Identifier (NPI)',
    captureGroup: 1,
    regex: /\bNPI(?:\s*(?:No\.?|Number|#))?\s*[:=#-]?\s*(\d{10})\b/gi,
    validate: (val) => isValidUsNpi(val),
  },
  {
    type: 'DEA_NUMBER',
    category: 'HIPAA_PHI',
    severity: 'HIGH',
    confidence: 0.94,
    regulation: 'HIPAA License / DEA Number',
    captureGroup: 1,
    regex: /\bDEA(?:\s*(?:No\.?|Number|#))?\s*[:=#-]?\s*([A-Z]{2}\d{7})\b/gi,
  },
  {
    type: 'DEVICE_SERIAL',
    category: 'HIPAA_PHI',
    severity: 'MEDIUM',
    confidence: 0.91,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(xiii)',
    captureGroup: 1,
    regex: /\b(?:Device\s*ID|Serial(?:\s*(?:No\.?|Number|#))?|Implant\s*ID)\s*[:=#-]?\s*([A-Z0-9]{2,6}-[A-Z0-9-]{4,16})\b/gi,
  },
  {
    type: 'VEHICLE_VIN',
    category: 'HIPAA_PHI',
    severity: 'MEDIUM',
    confidence: 0.98,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(xii)',
    regex: /\b[A-HJ-NPR-Z0-9]{17}\b/g,
    validate: (val) => isValidVin(val),
  },
  {
    type: 'DATE_OF_BIRTH',
    category: 'HIPAA_PHI',
    severity: 'HIGH',
    confidence: 0.96,
    regulation: 'HIPAA §164.514(b)(2)(iii) / FRCP 5.2(a)',
    captureGroup: 1,
    regex: /\b(?:DOB|Date\s*of\s*Birth|Birth\s*Date|Born)\s*[:=#-]?\s*(\d{1,2}[\/-]\d{1,2}[\/-]\d{2,4}|\d{4}-\d{2}-\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4})\b/gi,
    partialMask: (val) => {
      const m = val.match(/(19|20)\d{2}/);
      return m ? `**/**/${m[0]}` : '**/**/****';
    },
  },
  {
    type: 'CLINICAL_DATE',
    category: 'HIPAA_PHI',
    severity: 'MEDIUM',
    confidence: 0.92,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(iii)',
    captureGroup: 1,
    regex: /\b(?:Admission\s*Date|Discharge\s*Date|Visit\s*Date|Procedure\s*Date|Service\s*Date|Date\s*of\s*Death)\s*[:=#-]?\s*(\d{1,2}[\/-]\d{1,2}[\/-]\d{2,4}|\d{4}-\d{2}-\d{2})\b/gi,
    partialMask: (val) => {
      const m = val.match(/(19|20)\d{2}/);
      return m ? `YEAR-${m[0]}` : '[DATE_REDACTED]';
    },
  },
  {
    type: 'AGE_OVER_89',
    category: 'HIPAA_PHI',
    severity: 'HIGH',
    confidence: 0.95,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(iii) (Ages > 89)',
    captureGroup: 1,
    regex: /\b(?:Age|Aged)\s*[:=]?\s*(9\d|1[01]\d)\b/gi,
    partialMask: () => '90+',
  },

  // ---- LEGAL & PERSONAL IDENTIFIERS ----
  {
    type: 'CASE_DOCKET_NO',
    category: 'LEGAL_PII',
    severity: 'HIGH',
    confidence: 0.94,
    regulation: 'FRCP 5.2 / Legal Docket Confidentiality',
    regex: /\b(?:Case\s*(?:No\.?\s*)?)?\d:\d{2}-(?:cv|cr|mc|mj|bk)-\d{4,6}(?:-[A-Z]{2,4})?\b/gi,
  },
  {
    type: 'PATIENT_NAME',
    category: 'HIPAA_PHI',
    severity: 'HIGH',
    confidence: 0.93,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(i)',
    captureGroup: 1,
    regex: /\b(?:Patient(?:\s*Name)?|Beneficiary|Claimant|Insured)\s*[:=-]\s*([A-Z](?:['’-][A-Z]|[a-z])+(?:\s+[A-Z]\.?)?\s+[A-Z](?:['’-][A-Z]|Mc[A-Z]|Mac[A-Z]|[a-z])+)\b/g,
    partialMask: (val) => val.split(/\s+/).map((w) => `${w[0]}.`).join(' '),
  },
  {
    type: 'PERSON_NAME',
    category: 'LEGAL_PII',
    severity: 'HIGH',
    confidence: 0.91,
    regulation: 'GDPR Art. 4 / FRCP 5.2 / HIPAA',
    captureGroup: 1,
    regex: /\b(?:Plaintiff|Defendant|Key\s*Witness|Witness|Client|Customer|Cardholder|Employee|Complainant|Counsel|Attending\s*Physician|Physician)\s*[:=-]\s*((?:Dr\.?\s+)?[A-Z](?:['’-][A-Z]|[a-z])+(?:\s+[A-Z]\.?)?\s+[A-Z](?:['’-][A-Z]|Mc[A-Z]|Mac[A-Z]|[a-z])+)\b/g,
    partialMask: (val) => val.replace(/^Dr\.?\s+/i, '').split(/\s+/).map((w) => `${w[0]}.`).join(' '),
  },
  {
    type: 'STREET_ADDRESS',
    category: 'HIPAA_PHI',
    severity: 'HIGH',
    confidence: 0.91,
    regulation: 'HIPAA 45 CFR 164.514(b)(2)(ii)',
    captureGroup: 1,
    regex: /\b(?:(?:Home|Mailing|Billing|Street|Patient)\s*Address)\s*[:=-]\s*([^\n;]{10,120})/gi,
  },
  {
    type: 'EMAIL_ADDRESS',
    category: 'LEGAL_PII',
    severity: 'HIGH',
    confidence: 0.99,
    regulation: 'HIPAA §164.514(b)(2)(vi) / GDPR',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    partialMask: (val) => {
      const [local, domain] = val.split('@');
      return `${local.slice(0, 2)}***@${domain}`;
    },
  },
  {
    type: 'PHONE_NUMBER',
    category: 'LEGAL_PII',
    severity: 'MEDIUM',
    confidence: 0.94,
    regulation: 'HIPAA §164.514(b)(2)(iv) / GDPR',
    regex: /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/g,
    validate: (val, fullText, startIdx) => {
      const d = digitsOnly(val);
      if (d.length < 10 || d.length > 13) return false;
      if (typeof startIdx === 'number' && fullText) {
        const prefix = fullText.slice(Math.max(0, startIdx - 28), startIdx);
        if (/\b(?:NHS|NPI|MRN|Account|Acct|Order|Tracking|Routing|IBAN|BSN|NIF)\b[^,\n;]*$/i.test(prefix)) {
          return false;
        }
      }
      return true;
    },
    partialMask: (val) => `***-***-${digitsOnly(val).slice(-4)}`,
  },
  {
    type: 'IP_ADDRESS',
    category: 'HIPAA_PHI',
    severity: 'MEDIUM',
    confidence: 0.95,
    regulation: 'HIPAA §164.514(b)(2)(xv) / GDPR',
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
    partialMask: (val) => {
      const parts = val.split('.');
      return `${parts[0]}.${parts[1]}.*.*`;
    },
  },
];

/**
 * Masks a raw sensitive value so logs, UI tables, and MCP scan responses NEVER leak plaintext PII.
 */
export function maskForDisplay(value, type) {
  const s = String(value || '');
  if (!s) return '***';
  if (type === 'CARD_CVV' || type === 'CARD_PIN' || type === 'PRIVATE_KEY_BLOCK' || type === 'PASSWORD_ASSIGNMENT') {
    return '•••••••• (PURGED)';
  }
  if (s.length <= 4) return '••••';
  if (s.length <= 8) return `${s[0]}${'•'.repeat(s.length - 2)}${s[s.length - 1]}`;
  return `${s.slice(0, 2)}${'•'.repeat(Math.min(10, s.length - 4))}${s.slice(-2)}`;
}

/**
 * Propagates already-discovered PERSON_NAME / PATIENT_NAME entities to all repeated literal
 * occurrences in the document (e.g. "Patient: Eleanor Vance" -> also catches "Eleanor Vance" in body).
 */
function findPropagatedNameMatches(text, existingMatches) {
  const propagated = [];
  const seenNames = new Map();
  for (const m of existingMatches) {
    if (m.type === 'PATIENT_NAME' || m.type === 'PERSON_NAME') {
      const clean = m.value.replace(/^Dr\.?\s+/i, '').trim();
      if (clean.length >= 5 && clean.includes(' ')) {
        seenNames.set(clean, m);
      }
    }
  }
  for (const [name, template] of seenNames.entries()) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`\\b${escaped}\\b`, 'g');
    let hit;
    while ((hit = re.exec(text)) !== null) {
      propagated.push({
        start: hit.index,
        end: hit.index + hit[0].length,
        value: hit[0],
        type: template.type,
        category: template.category,
        severity: template.severity,
        confidence: Math.max(0.89, template.confidence - 0.02),
        regulation: template.regulation,
        nonVaultable: false,
        partialMaskFn: template.partialMaskFn,
      });
    }
  }
  return propagated;
}

/**
 * Resolves overlapping spans deterministically:
 * Priority: higher confidence -> nonVaultable SAD -> longer span -> earlier index.
 */
function resolveOverlaps(candidates) {
  const sorted = [...candidates].sort((a, b) => {
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    if (Boolean(b.nonVaultable) !== Boolean(a.nonVaultable)) return b.nonVaultable ? 1 : -1;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const cand of sorted) {
    const overlaps = accepted.some((acc) => cand.start < acc.end && cand.end > acc.start);
    if (!overlaps) {
      accepted.push(cand);
    }
  }
  return accepted.sort((a, b) => a.start - b.start);
}

/**
 * Scans raw text under a chosen compliance profile and returns structured findings
 * WITHOUT exposing plaintext in safe summaries unless explicitly requested for local redaction.
 */
export function scanText(text, options = {}) {
  const input = String(text || '');
  const profile = getProfile(options.profile || 'strict');
  const allowedCategories = new Set(profile.categories);
  const rawCandidates = [];

  for (const spec of RULE_SPECS) {
    if (!allowedCategories.has(spec.category)) continue;
    const flags = spec.regex.flags.includes('g') ? spec.regex.flags : `${spec.regex.flags}g`;
    const re = new RegExp(spec.regex.source, flags);
    let match;
    while ((match = re.exec(input)) !== null) {
      let value = match[0];
      let start = match.index;
      if (spec.captureGroup && match[spec.captureGroup] !== undefined) {
        value = match[spec.captureGroup];
        const innerOffset = match[0].indexOf(value);
        if (innerOffset < 0) continue;
        start = match.index + innerOffset;
      }
      const end = start + value.length;
      if (!value || start === end) continue;
      // Idempotency guard: never re-flag already-redacted QingJiao tokens or PCI purge markers
      const trimmedVal = value.trim();
      if (/^\{\{[A-Z0-9_]+_\d{4}\}\}$/.test(trimmedVal) || /^\[(?:PURGED|REDACTED)_[A-Z0-9_.]+\]$/.test(trimmedVal)) {
        continue;
      }
      if (spec.validate && !spec.validate(value, input, start)) continue;

      rawCandidates.push({
        start,
        end,
        value,
        type: spec.type,
        category: spec.category,
        severity: spec.severity,
        confidence: spec.confidence,
        regulation: spec.regulation,
        nonVaultable: Boolean(spec.nonVaultable),
        partialMaskFn: spec.partialMask || null,
      });
    }
  }

  // Propagate labeled patient/person names across repeated occurrences in the document
  const propagated = findPropagatedNameMatches(input, rawCandidates);
  const resolved = resolveOverlaps([...rawCandidates, ...propagated]);

  // Assign deterministic coreference placeholders per unique (type, canonicalValue)
  const typeCounters = new Map();
  const canonicalToToken = new Map();

  const findings = resolved.map((item, idx) => {
    const canonicalKey = `${item.type}::${item.value.trim().toLowerCase()}`;
    let token;
    if (item.nonVaultable) {
      token = `[PURGED_${item.type}_PCI_3.3.1]`;
    } else if (canonicalToToken.has(canonicalKey)) {
      token = canonicalToToken.get(canonicalKey);
    } else {
      const nextNum = (typeCounters.get(item.type) || 0) + 1;
      typeCounters.set(item.type, nextNum);
      token = `{{${item.type}_${String(nextNum).padStart(4, '0')}}}`;
      canonicalToToken.set(canonicalKey, token);
    }

    const partialValue = item.nonVaultable
      ? token
      : item.partialMaskFn
        ? item.partialMaskFn(item.value)
        : maskForDisplay(item.value, item.type);

    return {
      id: `ent-${idx + 1}`,
      start: item.start,
      end: item.end,
      type: item.type,
      category: item.category,
      severity: item.severity,
      confidence: Number(item.confidence.toFixed(2)),
      regulation: item.regulation,
      nonVaultable: item.nonVaultable,
      token,
      maskedPreview: maskForDisplay(item.value, item.type),
      partialValue,
      // Internal plaintext value — MUST be stripped before sending to AI/MCP or UI audit logs
      _rawValue: item.value,
    };
  });

  // Compute aggregate risk score (0-100)
  let rawScore = 0;
  const byCategory = {};
  const byType = {};
  const regulations = new Set();

  for (const f of findings) {
    rawScore += SEVERITY_WEIGHT[f.severity] || 8;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    byType[f.type] = (byType[f.type] || 0) + 1;
    regulations.add(f.regulation);
  }
  const riskScore = Math.min(100, rawScore);
  const riskLevel =
    riskScore >= 75 ? 'CRITICAL' :
    riskScore >= 45 ? 'HIGH' :
    riskScore >= 20 ? 'MEDIUM' :
    riskScore > 0 ? 'LOW' : 'CLEAN';

  return {
    profile: profile.id,
    profileLabel: profile.label,
    riskScore,
    riskLevel,
    totalFindings: findings.length,
    nonVaultableCount: findings.filter((f) => f.nonVaultable).length,
    byCategory,
    byType,
    regulations: [...regulations],
    findings,
  };
}

/**
 * Applies redaction to text for the selected finding IDs (or all findings by default).
 * Returns:
 * - redactedText: Safe text ready for Jira/Confluence/AI/MCP
 * - vaultMapping: { token -> originalValue } (EXCLUDES nonVaultable PCI 3.3.1 SAD items!)
 * - purgedItems: count of irreversibly purged PCI SAD items
 * - appliedFindings: sanitized finding metadata (NO _rawValue)
 */
export function redactText(text, options = {}) {
  const input = String(text || '');
  const mode = options.mode || 'TOK'; // TOK | PART | IRR
  const scan = options.precomputedScan || scanText(input, options);
  const selectedIds = Array.isArray(options.selectedFindingIds)
    ? new Set(options.selectedFindingIds)
    : null;

  const activeFindings = scan.findings.filter(
    (f) => !selectedIds || selectedIds.has(f.id)
  );

  // Replace from right to left so indices stay exact
  let output = input;
  const vaultMapping = {};
  let purgedCount = 0;

  for (let i = activeFindings.length - 1; i >= 0; i -= 1) {
    const f = activeFindings[i];
    let replacement;
    if (f.nonVaultable || mode === 'IRR') {
      replacement = f.nonVaultable ? f.token : `[REDACTED_${f.type}]`;
      purgedCount += 1;
    } else if (mode === 'PART') {
      replacement = f.partialValue;
    } else {
      replacement = f.token;
      vaultMapping[f.token] = f._rawValue;
    }
    output = output.slice(0, f.start) + replacement + output.slice(f.end);
  }

  return {
    profile: scan.profile,
    mode,
    riskScore: scan.riskScore,
    riskLevel: scan.riskLevel,
    totalFindings: scan.totalFindings,
    appliedCount: activeFindings.length,
    vaultedTokenCount: Object.keys(vaultMapping).length,
    purgedCount,
    redactedText: output,
    vaultMapping,
    byCategory: scan.byCategory,
    byType: scan.byType,
    regulations: scan.regulations,
    findings: activeFindings.map(stripRawValue),
  };
}

export function stripRawValue(finding) {
  const { _rawValue, ...safe } = finding;
  return safe;
}

export function sanitizeScanResult(scan) {
  return {
    ...scan,
    findings: scan.findings.map(stripRawValue),
  };
}
