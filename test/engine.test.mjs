import test from 'node:test';
import assert from 'node:assert/strict';

import {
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
} from '../src/engine/checksums.js';
import { DEMO_SAMPLES } from '../src/engine/profiles.js';
import { redactText, sanitizeScanResult, scanText } from '../src/engine/detector.js';
import {
  computeAuditHash,
  decryptVaultMapping,
  encryptVaultMapping,
  generateMasterKeyHex,
  restoreTextFromMapping,
  verifyAuditChain,
} from '../src/engine/cryptoVault.js';
import {
  extractTextFromAdf,
  extractTextFromConfluenceStorage,
  plainTextToAdf,
  plainTextToConfluenceStorage,
} from '../src/services/adfText.js';

test('Mathematical checksum validators accept valid IDs and reject invalid ones', () => {
  // Luhn PAN
  assert.equal(isValidLuhn('4532-0151-1283-0366'), true);
  assert.equal(isValidLuhn('4532-0151-1283-0367'), false);

  // IBAN (ISO 7064 MOD 97-10)
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(isValidIban('GB29 NWBK 6016 1331 9268 19'), true);
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 01'), false);

  // US SSN & ABA Routing
  assert.equal(isValidUsSsn('412-55-8932'), true);
  assert.equal(isValidUsSsn('666-55-8932'), false);
  assert.equal(isValidUsSsn('900-55-8932'), false);
  assert.equal(isValidAbaRouting('021000021'), true);
  assert.equal(isValidAbaRouting('021000022'), false);

  // Healthcare IDs: UK NHS & US NPI & VIN
  assert.equal(isValidUkNhs('943 476 5919'), true);
  assert.equal(isValidUkNhs('943 476 5910'), false);
  assert.equal(isValidUsNpi('1234567893'), true);
  assert.equal(isValidUsNpi('1234567890'), false);
  assert.equal(isValidVin('1HGCM82633A004352'), true);
  assert.equal(isValidVin('1HGCM82603A004352'), false);

  // EU National IDs
  assert.equal(isValidEsDniNie('12345678Z'), true);
  assert.equal(isValidEsDniNie('12345678A'), false);
  assert.equal(isValidNlBsn('111222333'), true);
  assert.equal(isValidNlBsn('111222334'), false);
  assert.equal(isValidPtNif('123456789'), true);
  assert.equal(isValidPtNif('123456780'), false);
  assert.equal(isValidFrNir('185057800608491'), true);
  assert.equal(isValidFrNir('185057800608437'), false);
  assert.equal(isValidDeSteuerId('86095742719'), true);
  assert.equal(isValidDeSteuerId('86095742710'), false);
});

test('HIPAA clinical sample detects Safe Harbor PHI and maintains consistent coreference', () => {
  const res = redactText(DEMO_SAMPLES.hipaa.text, { profile: 'strict', mode: 'TOK' });
  assert.equal(res.riskLevel, 'CRITICAL');
  assert.ok(res.appliedCount >= 10, `Expected >=10 PHI findings, got ${res.appliedCount}`);

  // Plaintext PII must NOT remain in redactedText
  assert.ok(!res.redactedText.includes('Eleanor Vance'));
  assert.ok(!res.redactedText.includes('412-55-8932'));
  assert.ok(!res.redactedText.includes('MRN-88492014'));
  assert.ok(!res.redactedText.includes('eleanor.vance@healthmail.example'));

  // Eleanor Vance appeared twice -> BOTH occurrences must reuse {{PATIENT_NAME_0001}}
  const matches = res.redactedText.match(/\{\{PATIENT_NAME_0001\}\}/g) || [];
  assert.equal(matches.length, 2, 'Repeated patient name must share deterministic coreference token');
});

test('PCI DSS v4.0 §3.3.1 strictly purges CVV & PIN and NEVER writes them into vaultMapping', () => {
  const res = redactText(DEMO_SAMPLES.finance.text, { profile: 'strict', mode: 'TOK' });
  assert.ok(res.purgedCount >= 2, `Expected >=2 purged PCI SAD items (CVV + PIN), got ${res.purgedCount}`);
  assert.ok(res.redactedText.includes('[PURGED_CARD_CVV_PCI_3.3.1]'));
  assert.ok(res.redactedText.includes('[PURGED_CARD_PIN_PCI_3.3.1]'));
  assert.ok(!res.redactedText.includes('4532-0151-1283-0366'));
  assert.ok(!res.redactedText.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!res.redactedText.includes('Sup3rS3cretP@ss!'));

  // Verify CVV "842" and PIN "4910" NEVER enter reversible vaultMapping
  const vaultedValues = Object.values(res.vaultMapping);
  assert.ok(!vaultedValues.includes('842'), 'CVV must NEVER enter reversible vault');
  assert.ok(!vaultedValues.includes('4910'), 'PIN must NEVER enter reversible vault');
  assert.ok(vaultedValues.includes('4532-0151-1283-0366'), 'PAN should be reversibly vaulted');
});

test('FRCP 5.2 / PCI 3.4.1 Partial Masking preserves compliant last-4 hints', () => {
  const res = redactText(DEMO_SAMPLES.legal.text, { profile: 'legal', mode: 'PART' });
  assert.ok(res.redactedText.includes('***-**-7731'), 'FRCP 5.2(a) SSN should retain last 4');
  assert.ok(!res.redactedText.includes('289-41-7731'));
  assert.ok(!res.redactedText.includes('DE89 3704 0044 0532 0130 00'));
});

test('sanitizeScanResult strips all plaintext _rawValue fields before MCP/UI emission', () => {
  const scan = sanitizeScanResult(scanText(DEMO_SAMPLES.hipaa.text, { profile: 'strict' }));
  for (const f of scan.findings) {
    assert.equal('_rawValue' in f, false, '_rawValue must be stripped');
    assert.ok(!f.maskedPreview.includes('412-55-8932'));
  }
});

test('AES-256-GCM Vault encrypts, rejects tampered AAD/ciphertext, and restores losslessly', () => {
  const masterKey = generateMasterKeyHex();
  const redacted = redactText(DEMO_SAMPLES.hipaa.text, { profile: 'strict', mode: 'TOK' });
  const envelope = encryptVaultMapping(redacted.vaultMapping, masterKey, 'MED-101');

  assert.equal(envelope.algorithm, 'AES-256-GCM');
  assert.equal(envelope.kdf, 'HKDF-SHA256');
  assert.ok(!envelope.ciphertextB64.includes('Eleanor'));

  // Wrong resourceId (AAD mismatch) MUST throw
  assert.throws(() => decryptVaultMapping(envelope, masterKey, 'MED-999'));

  // Valid decryption + AI draft re-hydration
  const decrypted = decryptVaultMapping(envelope, masterKey, 'MED-101');
  const aiSummary = 'Prior-auth approved for {{PATIENT_NAME_0001}} (MRN {{MEDICAL_RECORD_NO_0001}}, SSN {{US_SSN_0001}}).';
  const restored = restoreTextFromMapping(aiSummary, decrypted);
  assert.equal(restored.restoredCount, 3);
  assert.equal(
    restored.restoredText,
    'Prior-auth approved for Eleanor Vance (MRN MRN-88492014, SSN 412-55-8932).'
  );
});

test('SHA-256 Audit Ledger hash chain verifies valid blocks and detects tampering', () => {
  const e1 = {
    id: 'aud-1',
    timestamp: '2026-12-19T12:00:00.000Z',
    action: 'VAULT_AND_APPROVE_MCP',
    resourceId: 'MED-101',
    actorAccountId: 'acct-1',
    summary: 'Locked 12 tokens',
    fingerprint: 'abcd1234',
    prevHash: 'GENESIS',
  };
  e1.hash = computeAuditHash('GENESIS', e1);

  const e2 = {
    id: 'aud-2',
    timestamp: '2026-12-19T12:01:00.000Z',
    action: 'RESTORE_FROM_VAULT',
    resourceId: 'MED-101',
    actorAccountId: 'acct-1',
    summary: 'Restored 3 tokens',
    fingerprint: 'abcd1234',
    prevHash: e1.hash,
  };
  e2.hash = computeAuditHash(e1.hash, e2);

  assert.equal(verifyAuditChain([e1, e2]).valid, true);

  // Tamper summary in e1 -> verification must catch it
  const tampered = [{ ...e1, summary: 'Locked 0 tokens' }, e2];
  const check = verifyAuditChain(tampered);
  assert.equal(check.valid, false);
  assert.equal(check.brokenIndex, 0);
});

test('ADF and Confluence Storage converters preserve text cleanly', () => {
  const sample = 'Line one\nPatient: Jane Doe\nSSN: 412-55-8932';
  const adf = plainTextToAdf(sample);
  assert.equal(extractTextFromAdf(adf), sample);

  const html = plainTextToConfluenceStorage('Case & Review <Strict>\nLine 2');
  assert.equal(extractTextFromConfluenceStorage(html), 'Case & Review <Strict>\nLine 2');
});
