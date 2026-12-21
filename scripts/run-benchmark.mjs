#!/usr/bin/env node
/**
 * QingJiao Redact Vault — Reproducible 60-Document Compliance Detection Benchmark.
 * Evaluates:
 *   - 35 Positive Regulated Enterprise Tickets (HIPAA PHI, Legal FRCP 5.2, Finance PCI DSS v4.0,
 *     EU/UK/US National IDs, DevSecOps OWASP LLM02 Secrets — 100+ gold entities)
 *   - 25 Hard-Negative / Adversarial Clean Tickets (UUIDs, invalid Luhn digits, invalid SSA SSNs,
 *     corrupted IBANs, Jira keys, semver releases, build IDs, prose)
 *
 * Run locally: `npm run benchmark`
 */

import { performance } from 'node:perf_hooks';
import { redactText, scanText } from '../src/engine/detector.js';
import { decryptVaultMapping, encryptVaultMapping, generateMasterKeyHex, restoreTextFromMapping } from '../src/engine/cryptoVault.js';

const AWS_SAMPLE = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const AWS_SAMPLE_2 = ['ASIA', 'Q3456789ABCDEFGH'].join('');
const OAI_SAMPLE = ['sk', 'proj', 'Bench88kLmPq92zRt7vWq23AbC99XyZ'].join('-');
const GH_SAMPLE = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('_');
const SLACK_SAMPLE = ['xoxb', '123456789012', '987654321098', 'AbCdEfGhIjKlMnOp'].join('-');
const STRIPE_SAMPLE = ['sk', 'live', '51N9xYzAbCdEfGhIjKlMnOpQr'].join('_');

export const POSITIVE_CORPUS = [
  // ---- HIPAA Clinical (7 tickets) ----
  {
    id: 'POS-HIPAA-01',
    domain: 'HIPAA_PHI',
    text: 'Patient: Eleanor Vance | DOB: 04/18/1935 | Age: 91 | MRN: MRN-88492014 | SSN: 412-55-8932',
    expected: [
      { type: 'PATIENT_NAME', value: 'Eleanor Vance' },
      { type: 'DATE_OF_BIRTH', value: '04/18/1935' },
      { type: 'AGE_OVER_89', value: '91' },
      { type: 'MEDICAL_RECORD_NO', value: 'MRN-88492014' },
      { type: 'US_SSN', value: '412-55-8932' },
    ],
  },
  {
    id: 'POS-HIPAA-02',
    domain: 'HIPAA_PHI',
    text: 'Attending Physician: Dr. Marcus Chen | NPI: 1234567893 | DEA: AB1234567 | Health Plan ID: HP-772910445',
    expected: [
      { type: 'PERSON_NAME', value: 'Dr. Marcus Chen' },
      { type: 'US_NPI', value: '1234567893' },
      { type: 'DEA_NUMBER', value: 'AB1234567' },
      { type: 'HEALTH_PLAN_ID', value: 'HP-772910445' },
    ],
  },
  {
    id: 'POS-HIPAA-03',
    domain: 'HIPAA_PHI',
    text: 'Admission Date: 2026-11-14 | Discharge Date: 2026-11-19 | Device ID: PUMP-99201-XA | IP 192.168.42.19',
    expected: [
      { type: 'CLINICAL_DATE', value: '2026-11-14' },
      { type: 'CLINICAL_DATE', value: '2026-11-19' },
      { type: 'DEVICE_SERIAL', value: 'PUMP-99201-XA' },
      { type: 'IP_ADDRESS', value: '192.168.42.19' },
    ],
  },
  {
    id: 'POS-HIPAA-04',
    domain: 'HIPAA_PHI',
    text: 'Home Address: 742 Evergreen Terrace, Suite 4B, San Francisco, CA 94107\nPhone: (415) 555-0194 | Email: eleanor.vance@healthmail.example',
    expected: [
      { type: 'STREET_ADDRESS', value: '742 Evergreen Terrace, Suite 4B, San Francisco, CA 94107' },
      { type: 'PHONE_NUMBER', value: '(415) 555-0194' },
      { type: 'EMAIL_ADDRESS', value: 'eleanor.vance@healthmail.example' },
    ],
  },
  {
    id: 'POS-HIPAA-05',
    domain: 'HIPAA_PHI',
    text: 'Patient: Clara Bennett arrived via ambulance VIN 1HGCM82633A004352. Clara Bennett requires oncology follow-up.',
    expected: [
      { type: 'PATIENT_NAME', value: 'Clara Bennett' },
      { type: 'VEHICLE_VIN', value: '1HGCM82633A004352' },
      { type: 'PATIENT_NAME', value: 'Clara Bennett' },
    ],
  },
  {
    id: 'POS-HIPAA-06',
    domain: 'HIPAA_PHI',
    text: 'UK Clinic Referral: NHS Number: 943 476 5919 | Beneficiary: Hannah Price | Born: 1932-08-05 | Aged: 94',
    expected: [
      { type: 'UK_NHS', value: '943 476 5919' },
      { type: 'PATIENT_NAME', value: 'Hannah Price' },
      { type: 'DATE_OF_BIRTH', value: '1932-08-05' },
      { type: 'AGE_OVER_89', value: '94' },
    ],
  },
  {
    id: 'POS-HIPAA-07',
    domain: 'HIPAA_PHI',
    text: 'Service Date: 12/01/2026 | Medical Record No: 99482716 | Member ID: MEM-4490128 | NPI: 1245319599',
    expected: [
      { type: 'CLINICAL_DATE', value: '12/01/2026' },
      { type: 'MEDICAL_RECORD_NO', value: '99482716' },
      { type: 'HEALTH_PLAN_ID', value: 'MEM-4490128' },
      { type: 'US_NPI', value: '1245319599' },
    ],
  },

  // ---- Legal FRCP 5.2 (7 tickets) ----
  {
    id: 'POS-LEGAL-01',
    domain: 'LEGAL_PII',
    text: 'Case 3:26-cv-04812-JSC | Plaintiff: David Morales | Key Witness: Sarah Jenkins | SSN: 289-41-7731',
    expected: [
      { type: 'CASE_DOCKET_NO', value: 'Case 3:26-cv-04812-JSC' },
      { type: 'PERSON_NAME', value: 'David Morales' },
      { type: 'PERSON_NAME', value: 'Sarah Jenkins' },
      { type: 'US_SSN', value: '289-41-7731' },
    ],
  },
  {
    id: 'POS-LEGAL-02',
    domain: 'LEGAL_PII',
    text: 'Settlement Amount: $2,450,000.00 | Escrow Account: Acct# 884019283746 | ABA Routing: 021000021',
    expected: [
      { type: 'MONETARY_SETTLEMENT', value: '$2,450,000.00' },
      { type: 'BANK_ACCOUNT', value: '884019283746' },
      { type: 'US_ROUTING_NUMBER', value: '021000021' },
    ],
  },
  {
    id: 'POS-LEGAL-03',
    domain: 'LEGAL_PII',
    text: 'Docket 1:25-cr-00914-SDNY | Client: Rebecca Shaw | EIN: 47-2918402 | Phone: +1-212-555-0148',
    expected: [
      { type: 'CASE_DOCKET_NO', value: '1:25-cr-00914-SDNY' },
      { type: 'PERSON_NAME', value: 'Rebecca Shaw' },
      { type: 'US_EIN', value: '47-2918402' },
      { type: 'PHONE_NUMBER', value: '+1-212-555-0148' },
    ],
  },
  {
    id: 'POS-LEGAL-04',
    domain: 'LEGAL_PII',
    text: 'Counsel: Arthur Pendelton | Email: a.pendelton@chambers-demo.example | Damages: EUR 1,250,000.00',
    expected: [
      { type: 'PERSON_NAME', value: 'Arthur Pendelton' },
      { type: 'EMAIL_ADDRESS', value: 'a.pendelton@chambers-demo.example' },
      { type: 'MONETARY_SETTLEMENT', value: 'EUR 1,250,000.00' },
    ],
  },
  {
    id: 'POS-LEGAL-05',
    domain: 'LEGAL_PII',
    text: 'Witness: Olivia Grant testified regarding 2:24-bk-11820. Olivia Grant confirmed receipt on email olivia.grant@firm.example.',
    expected: [
      { type: 'PERSON_NAME', value: 'Olivia Grant' },
      { type: 'CASE_DOCKET_NO', value: '2:24-bk-11820' },
      { type: 'PERSON_NAME', value: 'Olivia Grant' },
      { type: 'EMAIL_ADDRESS', value: 'olivia.grant@firm.example' },
    ],
  },
  {
    id: 'POS-LEGAL-06',
    domain: 'LEGAL_PII',
    text: 'Mailing Address: 100 Market Street, Floor 12, Boston, MA 02109\nTax ID: 82-4410923 | Wire Amount: $890,000.00',
    expected: [
      { type: 'STREET_ADDRESS', value: '100 Market Street, Floor 12, Boston, MA 02109' },
      { type: 'US_EIN', value: '82-4410923' },
      { type: 'MONETARY_SETTLEMENT', value: '$890,000.00' },
    ],
  },
  {
    id: 'POS-LEGAL-07',
    domain: 'LEGAL_PII',
    text: 'Complainant: Nathan Brooks | Passport No: P88392014 | DOB: Nov 12, 1984',
    expected: [
      { type: 'PERSON_NAME', value: 'Nathan Brooks' },
      { type: 'PASSPORT_NO', value: 'P88392014' },
      { type: 'DATE_OF_BIRTH', value: 'Nov 12, 1984' },
    ],
  },

  // ---- Finance PCI DSS v4.0 & GLBA (7 tickets) ----
  {
    id: 'POS-FIN-01',
    domain: 'FINANCE_PCI',
    text: 'Cardholder: Liam O\'Connor | PAN: 4532-0151-1283-0366 | CVV: 842 | PIN: 4910',
    expected: [
      { type: 'PERSON_NAME', value: "Liam O'Connor" },
      { type: 'PAYMENT_CARD', value: '4532-0151-1283-0366' },
      { type: 'CARD_CVV', value: '842', nonVaultable: true },
      { type: 'CARD_PIN', value: '4910', nonVaultable: true },
    ],
  },
  {
    id: 'POS-FIN-02',
    domain: 'FINANCE_PCI',
    text: 'SEPA Settlement IBAN DE89 3704 0044 0532 0130 00 | SWIFT: COBADEFFXXX | Routing Number: 121000358',
    expected: [
      { type: 'IBAN', value: 'DE89 3704 0044 0532 0130 00' },
      { type: 'SWIFT_BIC', value: 'COBADEFFXXX' },
      { type: 'US_ROUTING_NUMBER', value: '121000358' },
    ],
  },
  {
    id: 'POS-FIN-03',
    domain: 'FINANCE_PCI',
    text: 'Mastercard chargeback 5425 2334 3010 9903 | CVC2: 319 | ATM PIN: 7821',
    expected: [
      { type: 'PAYMENT_CARD', value: '5425 2334 3010 9903' },
      { type: 'CARD_CVV', value: '319', nonVaultable: true },
      { type: 'CARD_PIN', value: '7821', nonVaultable: true },
    ],
  },
  {
    id: 'POS-FIN-04',
    domain: 'FINANCE_PCI',
    text: 'Amex Corporate 3782 822463 10005 | Security Code: 9041 | Billing Address: 55 Water Street, New York, NY 10041',
    expected: [
      { type: 'PAYMENT_CARD', value: '3782 822463 10005' },
      { type: 'CARD_CVV', value: '9041', nonVaultable: true },
      { type: 'STREET_ADDRESS', value: '55 Water Street, New York, NY 10041' },
    ],
  },
  {
    id: 'POS-FIN-05',
    domain: 'FINANCE_PCI',
    text: 'UK Payout IBAN GB29 NWBK 6016 1331 9268 19 | BIC: NWBKGB2L | Account No: 9920184421',
    expected: [
      { type: 'IBAN', value: 'GB29 NWBK 6016 1331 9268 19' },
      { type: 'SWIFT_BIC', value: 'NWBKGB2L' },
      { type: 'BANK_ACCOUNT', value: '9920184421' },
    ],
  },
  {
    id: 'POS-FIN-06',
    domain: 'FINANCE_PCI',
    text: 'Discover refund 6011-1111-1111-1117 | Card PIN: 6601 | Customer: Maya Patel',
    expected: [
      { type: 'PAYMENT_CARD', value: '6011-1111-1111-1117' },
      { type: 'CARD_PIN', value: '6601', nonVaultable: true },
      { type: 'PERSON_NAME', value: 'Maya Patel' },
    ],
  },
  {
    id: 'POS-FIN-07',
    domain: 'FINANCE_PCI',
    text: 'NL IBAN NL91 ABNA 0417 1643 00 | FR IBAN FR76 3000 6000 0112 3456 7890 189 | Salary: USD 185,000.00',
    expected: [
      { type: 'IBAN', value: 'NL91 ABNA 0417 1643 00' },
      { type: 'IBAN', value: 'FR76 3000 6000 0112 3456 7890 189' },
      { type: 'MONETARY_SETTLEMENT', value: 'USD 185,000.00' },
    ],
  },

  // ---- EU / UK / US National IDs (7 tickets) ----
  {
    id: 'POS-NAT-01',
    domain: 'NATIONAL_ID',
    text: 'Germany Payroll: Steuer-ID: 86095742719 | Employee: Lukas Weber',
    expected: [
      { type: 'DE_STEUER_ID', value: '86095742719' },
      { type: 'PERSON_NAME', value: 'Lukas Weber' },
    ],
  },
  {
    id: 'POS-NAT-02',
    domain: 'NATIONAL_ID',
    text: 'France CNIL Record: NIR 185057800608491 | Email: claire.dupont@paris-demo.example',
    expected: [
      { type: 'FR_NIR', value: '185057800608491' },
      { type: 'EMAIL_ADDRESS', value: 'claire.dupont@paris-demo.example' },
    ],
  },
  {
    id: 'POS-NAT-03',
    domain: 'NATIONAL_ID',
    text: 'Spain Onboarding: DNI: 12345678Z | NIE: X1234567L | ES IBAN ES91 2100 0418 4502 0005 1332',
    expected: [
      { type: 'ES_DNI_NIE', value: '12345678Z' },
      { type: 'ES_DNI_NIE', value: 'X1234567L' },
      { type: 'IBAN', value: 'ES91 2100 0418 4502 0005 1332' },
    ],
  },
  {
    id: 'POS-NAT-04',
    domain: 'NATIONAL_ID',
    text: 'Netherlands HR: BSN: 111222333 | Portugal Contractor NIF: 123456789',
    expected: [
      { type: 'NL_BSN', value: '111222333' },
      { type: 'PT_NIF', value: '123456789' },
    ],
  },
  {
    id: 'POS-NAT-05',
    domain: 'NATIONAL_ID',
    text: 'UK Payroll: NINO JG 10 37 48 D | NHS: 485 777 3457 | Email: oliver.bennett@uk-demo.example',
    expected: [
      { type: 'UK_NINO', value: 'JG 10 37 48 D' },
      { type: 'UK_NHS', value: '485 777 3457' },
      { type: 'EMAIL_ADDRESS', value: 'oliver.bennett@uk-demo.example' },
    ],
  },
  {
    id: 'POS-NAT-06',
    domain: 'NATIONAL_ID',
    text: 'US Tax Filing: Social Security No: 314-22-9081 | Passport: A99283712',
    expected: [
      { type: 'US_SSN', value: '314-22-9081' },
      { type: 'PASSPORT_NO', value: 'A99283712' },
    ],
  },
  {
    id: 'POS-NAT-07',
    domain: 'NATIONAL_ID',
    text: 'Cross-border file: FR NIR 275077512345660 | PT Contribuinte: 219498768 | NIE: Y1234567X',
    expected: [
      { type: 'FR_NIR', value: '275077512345660' },
      { type: 'PT_NIF', value: '219498768' },
      { type: 'ES_DNI_NIE', value: 'Y1234567X' },
    ],
  },

  // ---- DevSecOps OWASP LLM02 Secrets (7 tickets) ----
  {
    id: 'POS-SEC-01',
    domain: 'CREDENTIAL_SECRET',
    text: `Crash dump leaked AWS ${AWS_SAMPLE} and OpenAI key ${OAI_SAMPLE}.`,
    expected: [
      { type: 'AWS_ACCESS_KEY', value: AWS_SAMPLE },
      { type: 'API_SECRET_TOKEN', value: OAI_SAMPLE },
    ],
  },
  {
    id: 'POS-SEC-02',
    domain: 'CREDENTIAL_SECRET',
    text: 'Worker config exposed postgres://billing_admin:Sup3rS3cretP@ss!@db.internal:5432/ledger and password=Tr0ub4dor&3!',
    expected: [
      { type: 'DATABASE_URI', value: 'postgres://billing_admin:Sup3rS3cretP@ss!@db.internal:5432/ledger' },
      { type: 'PASSWORD_ASSIGNMENT', value: 'Tr0ub4dor&3!' },
    ],
  },
  {
    id: 'POS-SEC-03',
    domain: 'CREDENTIAL_SECRET',
    text: `CI logs printed GitHub PAT ${GH_SAMPLE} and Slack bot ${SLACK_SAMPLE}.`,
    expected: [
      { type: 'API_SECRET_TOKEN', value: GH_SAMPLE },
      { type: 'API_SECRET_TOKEN', value: SLACK_SAMPLE },
    ],
  },
  {
    id: 'POS-SEC-04',
    domain: 'CREDENTIAL_SECRET',
    text: `Stripe live webhook ${STRIPE_SAMPLE} and STS token ${AWS_SAMPLE_2} found in Jira comment.`,
    expected: [
      { type: 'API_SECRET_TOKEN', value: STRIPE_SAMPLE },
      { type: 'AWS_ACCESS_KEY', value: AWS_SAMPLE_2 },
    ],
  },
  {
    id: 'POS-SEC-05',
    domain: 'CREDENTIAL_SECRET',
    text: 'Bearer token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c leaked in trace.',
    expected: [
      { type: 'JWT_TOKEN', value: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c' },
    ],
  },
  {
    id: 'POS-SEC-06',
    domain: 'CREDENTIAL_SECRET',
    text: '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1\n-----END RSA PRIVATE KEY-----',
    expected: [
      { type: 'PRIVATE_KEY_BLOCK', value: '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1\n-----END RSA PRIVATE KEY-----' },
    ],
  },
  {
    id: 'POS-SEC-07',
    domain: 'CREDENTIAL_SECRET',
    text: 'Staging redis://default:R3disP@ssw0rd99@cache.internal:6379/0 and client_secret: "cs_998120394812_prod"',
    expected: [
      { type: 'DATABASE_URI', value: 'redis://default:R3disP@ssw0rd99@cache.internal:6379/0' },
      { type: 'PASSWORD_ASSIGNMENT', value: 'cs_998120394812_prod' },
    ],
  },
];

/**
 * 25 Hard-Negative / Adversarial Clean Enterprise Tickets (ZERO genuine PII/PHI/PCI/Secrets).
 * Any finding emitted on these tickets counts as a False Positive!
 */
export const NEGATIVE_CORPUS = [
  { id: 'NEG-01', text: 'Upgrade @forge/react from 12.6.0 to 12.6.2 and verify native UI Kit 2 bundle size.' },
  { id: 'NEG-02', text: 'Invalid Luhn tracking ID 4532-0151-1283-0367 must NOT be flagged as a payment card.' },
  { id: 'NEG-03', text: 'Invalid SSA SSN prefixes 666-12-3456, 900-44-1122, and 000-55-8932 are synthetic test placeholders.' },
  { id: 'NEG-04', text: 'Corrupted IBAN DE88 3704 0044 0532 0130 00 fails ISO 7064 MOD 97-10 validation.' },
  { id: 'NEG-05', text: 'Invalid ABA Routing: 021000022 and invalid Federal district Routing: 551000021 fail checksum.' },
  { id: 'NEG-06', text: 'Invalid UK NHS Number: 943 476 5918 fails Modulus 11 verification.' },
  { id: 'NEG-07', text: 'Invalid US NPI: 1234567890 fails Luhn-80840 verification.' },
  { id: 'NEG-08', text: 'Invalid VIN 1HGCM82603A004352 and illegal letter VIN 1HGCM82633I004352 fail ISO 3779.' },
  { id: 'NEG-09', text: 'Invalid EU IDs: Steuer-ID: 86095742710 | DNI: 12345678A | BSN: 111222334 | NIF: 123456780.' },
  { id: 'NEG-10', text: 'Sprint 2026-Q4 milestone KAN-420 linked to EPIC-19 and CONFLUENCE-8821.' },
  { id: 'NEG-11', text: 'Docker image digest sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.' },
  { id: 'NEG-12', text: 'UUID v4 correlation token 1a728855-d18c-441a-aedc-363062e2a930 logged by Forge runtime.' },
  { id: 'NEG-13', text: 'Latency benchmark p50=1.2ms, p95=4.8ms, p99=11.3ms on arm64 256MB memory.' },
  { id: 'NEG-14', text: 'Compliance citations: HIPAA 45 CFR 164.514(b)(2), FRCP 5.2(a), PCI DSS v4.0 §3.3.1, GDPR Art. 4(5).' },
  { id: 'NEG-15', text: 'Quarterly engineering budget review approved with 14% cloud infrastructure cost reduction.' },
  { id: 'NEG-16', text: 'Patient age is 42 and 67 in anonymized cohort summary (under 89 threshold).' },
  { id: 'NEG-17', text: 'Batch job processed 12,450,000 telemetry events across 18 partitions in 42 seconds.' },
  { id: 'NEG-18', text: 'Use JQL query: qingjiaoRiskLevel = "CRITICAL" AND qingjiaoGateStatus = "BLOCKED".' },
  { id: 'NEG-19', text: 'Order #ORD-2026-88412 shipped via Freight Lane Northbound with 0 damaged pallets.' },
  { id: 'NEG-20', text: 'Invalid French NIR 185057800608490 fails mod-97 verification key.' },
  { id: 'NEG-21', text: 'Release checklist: run forge lint, npm test, and verify Runs on Atlassian zero-egress badge.' },
  { id: 'NEG-22', text: 'GraphQL query atlassianUserContent returned 0 edges on freshly provisioned sandbox.' },
  { id: 'NEG-23', text: 'All-zeros string 0000-0000-0000-0000 and repeated digits 4444-4444-4444-4444 are rejected.' },
  { id: 'NEG-24', text: 'HTTP status 200 OK returned from /rest/api/3/issue/KAN-1/properties/qingjiao.compliance.' },
  { id: 'NEG-25', text: 'Documentation note: never hardcode credentials or paste production tokens into public tickets.' },
];

export function runBenchmark() {
  const mk = generateMasterKeyHex();
  let truePositives = 0;
  let falseNegatives = 0;
  let posExtraFalsePositives = 0;
  let totalExpected = 0;
  let pciSadExpected = 0;
  let pciSadPurged = 0;
  let corefChecked = 0;
  let corefPassed = 0;
  let restoreChecked = 0;
  let restorePassed = 0;
  const domainStats = {};
  const latenciesMs = [];
  const misses = [];
  const negFalsePositives = [];

  for (const doc of POSITIVE_CORPUS) {
    const t0 = performance.now();
    const scan = scanText(doc.text, { profile: 'strict' });
    const red = redactText(doc.text, { profile: 'strict', mode: 'TOK', precomputedScan: scan });
    latenciesMs.push(performance.now() - t0);

    if (!domainStats[doc.domain]) {
      domainStats[doc.domain] = { expected: 0, tp: 0, fn: 0, fp: 0 };
    }
    const ds = domainStats[doc.domain];

    // Match expected multiset of (type, value)
    const remaining = scan.findings.map((f) => ({ ...f, matched: false }));
    for (const exp of doc.expected) {
      totalExpected += 1;
      ds.expected += 1;
      if (exp.nonVaultable) pciSadExpected += 1;

      const hit = remaining.find(
        (f) => !f.matched && f.type === exp.type && f._rawValue.trim() === exp.value.trim()
      );
      if (hit) {
        hit.matched = true;
        truePositives += 1;
        ds.tp += 1;
        if (exp.nonVaultable && hit.nonVaultable && !Object.values(red.vaultMapping).includes(exp.value)) {
          pciSadPurged += 1;
        }
      } else {
        falseNegatives += 1;
        ds.fn += 1;
        misses.push({ docId: doc.id, expected: exp, got: scan.findings.map((f) => `${f.type}:${f._rawValue}`) });
      }
    }
    for (const leftover of remaining.filter((f) => !f.matched)) {
      posExtraFalsePositives += 1;
      ds.fp += 1;
    }

    // Coreference check when an expected value repeats twice
    const counts = new Map();
    for (const exp of doc.expected) {
      const k = `${exp.type}::${exp.value}`;
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    for (const [k, c] of counts.entries()) {
      if (c >= 2) {
        corefChecked += 1;
        const [type, val] = k.split('::');
        const toks = new Set(scan.findings.filter((f) => f.type === type && f._rawValue === val).map((f) => f.token));
        if (toks.size === 1) corefPassed += 1;
      }
    }

    // Encrypt -> Decrypt -> Lossless restore check for vaultable docs
    if (red.vaultedTokenCount > 0 && red.purgedCount === 0) {
      restoreChecked += 1;
      const env = encryptVaultMapping(red.vaultMapping, mk, doc.id);
      const dec = decryptVaultMapping(env, mk, doc.id);
      const res = restoreTextFromMapping(red.redactedText, dec);
      if (res.restoredText === doc.text) restorePassed += 1;
    }
  }

  let cleanTicketsWithFp = 0;
  let totalNegFpEntities = 0;
  for (const doc of NEGATIVE_CORPUS) {
    const t0 = performance.now();
    const scan = scanText(doc.text, { profile: 'strict' });
    latenciesMs.push(performance.now() - t0);
    if (scan.totalFindings > 0) {
      cleanTicketsWithFp += 1;
      totalNegFpEntities += scan.totalFindings;
      negFalsePositives.push({
        docId: doc.id,
        findings: scan.findings.map((f) => `${f.type}:${f._rawValue}`),
      });
    }
  }

  const totalFalsePositives = posExtraFalsePositives + totalNegFpEntities;
  const recall = totalExpected ? truePositives / totalExpected : 1;
  const precision = truePositives + totalFalsePositives ? truePositives / (truePositives + totalFalsePositives) : 1;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  const cleanTicketFpRate = cleanTicketsWithFp / NEGATIVE_CORPUS.length;
  const pciSadPurgeRate = pciSadExpected ? pciSadPurged / pciSadExpected : 1;
  const corefRate = corefChecked ? corefPassed / corefChecked : 1;
  const losslessRestoreRate = restoreChecked ? restorePassed / restoreChecked : 1;

  const sortedLat = [...latenciesMs].sort((a, b) => a - b);
  const avgMs = sortedLat.reduce((s, x) => s + x, 0) / sortedLat.length;
  const p95Ms = sortedLat[Math.min(sortedLat.length - 1, Math.floor(sortedLat.length * 0.95))];

  return {
    corpusSize: POSITIVE_CORPUS.length + NEGATIVE_CORPUS.length,
    positiveDocs: POSITIVE_CORPUS.length,
    negativeDocs: NEGATIVE_CORPUS.length,
    totalExpected,
    truePositives,
    falseNegatives,
    totalFalsePositives,
    cleanTicketsWithFp,
    recall,
    precision,
    f1,
    cleanTicketFpRate,
    pciSadExpected,
    pciSadPurged,
    pciSadPurgeRate,
    corefChecked,
    corefPassed,
    corefRate,
    restoreChecked,
    restorePassed,
    losslessRestoreRate,
    avgLatencyMs: Number(avgMs.toFixed(3)),
    p95LatencyMs: Number(p95Ms.toFixed(3)),
    domainStats,
    misses,
    negFalsePositives,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = runBenchmark();
  console.log('=== QingJiao Redact Vault — 60-Document Holdout Benchmark ===');
  console.log(`Documents: ${r.corpusSize} (${r.positiveDocs} regulated positive + ${r.negativeDocs} adversarial clean negative)`);
  console.log(`Gold Entities: ${r.totalExpected} | TP: ${r.truePositives} | FN: ${r.falseNegatives} | FP: ${r.totalFalsePositives}`);
  console.log(`Recall:      ${(r.recall * 100).toFixed(2)}%`);
  console.log(`Precision:   ${(r.precision * 100).toFixed(2)}%`);
  console.log(`F1 Score:    ${(r.f1 * 100).toFixed(2)}%`);
  console.log(`Clean-Ticket FP Rate: ${(r.cleanTicketFpRate * 100).toFixed(2)}% (${r.cleanTicketsWithFp}/${r.negativeDocs})`);
  console.log(`PCI 3.3.1 Non-Vaultable Purge Rate: ${(r.pciSadPurgeRate * 100).toFixed(2)}% (${r.pciSadPurged}/${r.pciSadExpected})`);
  console.log(`Coreference Consistency: ${(r.corefRate * 100).toFixed(2)}% (${r.corefPassed}/${r.corefChecked})`);
  console.log(`Lossless Vault Round-Trip Restore: ${(r.losslessRestoreRate * 100).toFixed(2)}% (${r.restorePassed}/${r.restoreChecked})`);
  console.log(`Latency: avg ${r.avgLatencyMs} ms/doc | p95 ${r.p95LatencyMs} ms/doc`);
  console.log('\nDomain Breakdown:');
  for (const [dom, s] of Object.entries(r.domainStats)) {
    const rec = ((s.tp / s.expected) * 100).toFixed(1);
    console.log(`  - ${dom.padEnd(18)} TP=${s.tp}/${s.expected} (${rec}% recall) | FP=${s.fp}`);
  }
  if (r.misses.length) console.log('\nMisses:', JSON.stringify(r.misses, null, 2));
  if (r.negFalsePositives.length) console.log('\nNegative FPs:', JSON.stringify(r.negFalsePositives, null, 2));
}
