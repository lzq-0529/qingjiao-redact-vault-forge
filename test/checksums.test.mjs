import test from 'node:test';
import assert from 'node:assert/strict';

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
  shannonEntropy,
} from '../src/engine/checksums.js';
import {
  computeAuditHash,
  createApprovalCode,
  decryptVaultMapping,
  deriveDocumentKey,
  encryptVaultMapping,
  generateMasterKeyHex,
  restoreTextFromMapping,
  verifyAuditChain,
} from '../src/engine/cryptoVault.js';

// ---- 1. Luhn Payment Card PAN ----
const VALID_LUHN = [
  ['Visa 16-digit', '4532-0151-1283-0366'],
  ['Mastercard 16-digit', '5425 2334 3010 9903'],
  ['Amex 15-digit', '3782 822463 10005'],
  ['Discover 16-digit', '6011-1111-1111-1117'],
  ['Visa 13-digit', '4111111111119'],
];
for (const [label, val] of VALID_LUHN) {
  test(`Luhn accepts valid ${label}`, () => assert.equal(isValidLuhn(val), true));
}
const INVALID_LUHN = [
  ['corrupted check digit', '4532-0151-1283-0367'],
  ['all zeros repeated', '0000000000000000'],
  ['all nines repeated', '9999999999999999'],
  ['too short 12 digits', '453201511283'],
  ['too long 20 digits', '45320151128303661234'],
  ['transposed adjacent digits', '4532-0151-1238-0366'],
];
for (const [label, val] of INVALID_LUHN) {
  test(`Luhn rejects invalid PAN (${label})`, () => assert.equal(isValidLuhn(val), false));
}

// ---- 2. IBAN (ISO 7064 MOD 97-10) ----
const VALID_IBANS = [
  ['Germany DE', 'DE89 3704 0044 0532 0130 00'],
  ['United Kingdom GB', 'GB29 NWBK 6016 1331 9268 19'],
  ['France FR', 'FR76 3000 6000 0112 3456 7890 189'],
  ['Netherlands NL', 'NL91 ABNA 0417 1643 00'],
  ['Spain ES', 'ES91 2100 0418 4502 0005 1332'],
  ['Switzerland CH', 'CH93 0076 2011 6238 5295 7'],
];
for (const [label, val] of VALID_IBANS) {
  test(`IBAN accepts valid ${label}`, () => assert.equal(isValidIban(val), true));
}
const INVALID_IBANS = [
  ['bad check digits DE', 'DE88 3704 0044 0532 0130 00'],
  ['wrong country length DE', 'DE89 3704 0044 0532 0130'],
  ['bad check digits GB', 'GB29 NWBK 6016 1331 9268 18'],
  ['non-IBAN string', 'ORDER-2026-99881122'],
];
for (const [label, val] of INVALID_IBANS) {
  test(`IBAN rejects invalid (${label})`, () => assert.equal(isValidIban(val), false));
}

// ---- 3. US ABA Routing ----
test('ABA routing accepts valid Federal Reserve districts (02, 12, 26, 32)', () => {
  assert.equal(isValidAbaRouting('021000021'), true);
  assert.equal(isValidAbaRouting('121000358'), true);
  assert.equal(isValidAbaRouting('267084131'), true);
  assert.equal(isValidAbaRouting('322271627'), true);
});
test('ABA routing rejects invalid prefixes and corrupted checksums', () => {
  assert.equal(isValidAbaRouting('021000022'), false);
  assert.equal(isValidAbaRouting('551000021'), false); // invalid Fed district 55
  assert.equal(isValidAbaRouting('991000021'), false);
  assert.equal(isValidAbaRouting('12345678'), false);
});

// ---- 4. US SSN (SSA rules) ----
test('US SSN accepts valid ranges and rejects SSA impossible ranges', () => {
  assert.equal(isValidUsSsn('412-55-8932'), true);
  assert.equal(isValidUsSsn('289-41-7731'), true);
  assert.equal(isValidUsSsn('000-12-3456'), false); // area 000
  assert.equal(isValidUsSsn('666-12-3456'), false); // area 666
  assert.equal(isValidUsSsn('900-12-3456'), false); // area >= 900
  assert.equal(isValidUsSsn('987-65-4321'), false); // area >= 900
  assert.equal(isValidUsSsn('412-00-8932'), false); // group 00
  assert.equal(isValidUsSsn('412-55-0000'), false); // serial 0000
});

// ---- 5. Healthcare IDs: UK NHS MOD 11, US NPI, ISO 3779 VIN ----
test('UK NHS MOD 11 accepts valid numbers and rejects bad check digit / check=10', () => {
  assert.equal(isValidUkNhs('943 476 5919'), true);
  assert.equal(isValidUkNhs('485 777 3457'), true);
  assert.equal(isValidUkNhs('943 476 5918'), false);
  assert.equal(isValidUkNhs('123 456 789'), false);
});

test('US NPI validates 80840-prefixed Luhn and leading 1/2 rule', () => {
  assert.equal(isValidUsNpi('1234567893'), true);
  assert.equal(isValidUsNpi('1245319599'), true);
  assert.equal(isValidUsNpi('1234567890'), false);
  assert.equal(isValidUsNpi('3234567893'), false); // cannot start with 3
});

test('ISO 3779 VIN accepts valid 17-char VINs (including X check digit) and rejects I/O/Q', () => {
  assert.equal(isValidVin('1HGCM82633A004352'), true);
  assert.equal(isValidVin('1M8GDM9AXKP042788'), true); // check digit X
  assert.equal(isValidVin('1HGCM82603A004352'), false); // wrong check digit
  assert.equal(isValidVin('1HGCM82633I004352'), false); // illegal letter I
  assert.equal(isValidVin('1HGCM82633O004352'), false); // illegal letter O
  assert.equal(isValidVin('1HGCM82633Q004352'), false); // illegal letter Q
});

// ---- 6. EU National IDs (DE, FR including Corsica, ES DNI/NIE, NL BSN, PT NIF) ----
test('German Steuer-ID ISO 7064 MOD 11,10', () => {
  assert.equal(isValidDeSteuerId('86095742719'), true);
  assert.equal(isValidDeSteuerId('86095742710'), false);
  assert.equal(isValidDeSteuerId('06095742719'), false); // cannot start with 0
});

test('French INSEE/NIR validates mainland and rejects invalid month/key', () => {
  assert.equal(isValidFrNir('185057800608491'), true);
  assert.equal(isValidFrNir('275077512345660'), true);
  assert.equal(isValidFrNir('185057800608490'), false);
  assert.equal(isValidFrNir('185137800608491'), false); // invalid month 13
});

test('Spanish DNI and NIE (X/Y/Z prefixes) MOD 23 lookup', () => {
  assert.equal(isValidEsDniNie('12345678Z'), true);
  assert.equal(isValidEsDniNie('X1234567L'), true);
  assert.equal(isValidEsDniNie('Y1234567X'), true);
  assert.equal(isValidEsDniNie('Z1234567R'), true);
  assert.equal(isValidEsDniNie('12345678A'), false);
  assert.equal(isValidEsDniNie('X1234567A'), false);
});

test('Dutch BSN 11-proof and Portuguese NIF MOD 11', () => {
  assert.equal(isValidNlBsn('111222333'), true);
  assert.equal(isValidNlBsn('111222334'), false);
  assert.equal(isValidNlBsn('000000000'), false);
  assert.equal(isValidPtNif('123456789'), true);
  assert.equal(isValidPtNif('219498768'), true);
  assert.equal(isValidPtNif('123456780'), false);
  assert.equal(isValidPtNif('423456789'), false); // invalid leading digit 4
});

test('Utility helpers: digitsOnly and shannonEntropy', () => {
  assert.equal(digitsOnly('412-55-8932'), '412558932');
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaaaaa'), 0);
  assert.ok(shannonEntropy('sk-proj-Demo92kLmPq88zRt7vWq23AbC99XyZ') > 4.5);
});

// ---- 7. Cryptographic Vault & Audit Ledger Edge Cases ----
test('HKDF-SHA256 derives strictly distinct document keys for different resourceIds', () => {
  const mk = generateMasterKeyHex();
  const salt = '0123456789abcdef0123456789abcdef';
  const k1 = deriveDocumentKey(mk, 'KAN-1', salt);
  const k2 = deriveDocumentKey(mk, 'KAN-2', salt);
  assert.equal(k1.length, 32);
  assert.notEqual(k1.toString('hex'), k2.toString('hex'));
});

test('AES-256-GCM rejects tampered authTag, tampered ciphertext, wrong master key, and bad version', () => {
  const mk1 = generateMasterKeyHex();
  const mk2 = generateMasterKeyHex();
  const env = encryptVaultMapping({ '{{US_SSN_0001}}': '412-55-8932' }, mk1, 'KAN-7');

  assert.throws(() => decryptVaultMapping(env, mk2, 'KAN-7'), 'wrong master key must fail');
  assert.throws(() => decryptVaultMapping({ ...env, version: 'LEGACY-0' }, mk1, 'KAN-7'));

  // Flip 1 hex char in authTag
  const badTag = (env.authTagHex[0] === 'a' ? 'b' : 'a') + env.authTagHex.slice(1);
  assert.throws(() => decryptVaultMapping({ ...env, authTagHex: badTag }, mk1, 'KAN-7'));

  // Flip byte in ciphertext
  const ctBuf = Buffer.from(env.ciphertextB64, 'base64');
  ctBuf[0] ^= 0xff;
  assert.throws(() => decryptVaultMapping({ ...env, ciphertextB64: ctBuf.toString('base64') }, mk1, 'KAN-7'));
});

test('AES-256-GCM preserves Unicode / CJK / special symbols losslessly', () => {
  const mk = generateMasterKeyHex();
  const mapping = {
    '{{PERSON_NAME_0001}}': "Liam O'Connor — José García",
    '{{STREET_ADDRESS_0001}}': '742 Evergreen Terrace, Apt #4B',
  };
  const env = encryptVaultMapping(mapping, mk, 'UNI-1');
  const dec = decryptVaultMapping(env, mk, 'UNI-1');
  assert.deepEqual(dec, mapping);
  const restored = restoreTextFromMapping('Contact {{PERSON_NAME_0001}} at {{STREET_ADDRESS_0001}} and {{UNKNOWN_0001}}.', dec);
  assert.equal(restored.restoredCount, 2);
  assert.deepEqual(restored.missingTokens, ['{{UNKNOWN_0001}}']);
  assert.ok(restored.restoredText.includes("Liam O'Connor — José García"));
});

test('createApprovalCode generates unique QJA-12HEX one-time codes', () => {
  const c1 = createApprovalCode('KAN-2', 'abc123');
  const c2 = createApprovalCode('KAN-2', 'abc123');
  assert.match(c1, /^QJA-[0-9A-F]{12}$/);
  assert.match(c2, /^QJA-[0-9A-F]{12}$/);
  assert.notEqual(c1, c2);
});

test('verifyAuditChain detects prevHash break and handles empty chain cleanly', () => {
  assert.deepEqual(verifyAuditChain([]), { valid: true, checkedCount: 0, brokenIndex: -1 });
  const e1 = { id: '1', timestamp: '2026-12-21T00:00:00Z', action: 'SCAN', resourceId: 'K-1', actorAccountId: 'u1', summary: 'ok', fingerprint: '', prevHash: 'GENESIS' };
  e1.hash = computeAuditHash('GENESIS', e1);
  const e2 = { id: '2', timestamp: '2026-12-21T00:01:00Z', action: 'LOCK', resourceId: 'K-1', actorAccountId: 'u1', summary: 'ok', fingerprint: 'f1', prevHash: 'FORGED_PREV' };
  e2.hash = computeAuditHash('FORGED_PREV', e2);
  const check = verifyAuditChain([e1, e2]);
  assert.equal(check.valid, false);
  assert.equal(check.brokenIndex, 1);
  assert.equal(check.reason, 'prevHash mismatch');
});
