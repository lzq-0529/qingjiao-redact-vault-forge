/**
 * Zero-Egress AES-256-GCM Cryptographic Vault & SHA-256 Hash-Chained Audit Ledger.
 * Uses Node.js built-in Web/Node `crypto` — zero external dependencies, 100% Runs on Atlassian.
 */

import crypto from 'crypto';

const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;
const KEY_BYTES = 32;

/**
 * Generates a fresh 256-bit tenant master key (hex) to store in Forge Secret Storage.
 */
export function generateMasterKeyHex() {
  return crypto.randomBytes(KEY_BYTES).toString('hex');
}

/**
 * Derives a unique per-resource AES-256 key via HKDF-SHA256 so compromising one document's
 * derived key never affects any other Jira issue or Confluence page.
 */
export function deriveDocumentKey(masterKeyHex, resourceId, saltHex) {
  const ikm = Buffer.from(masterKeyHex, 'hex');
  const salt = Buffer.from(saltHex, 'hex');
  const info = Buffer.from(`qingjiao-redact-vault:v1:${resourceId}`, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, KEY_BYTES));
}

/**
 * Encrypts a reversible token-to-plaintext mapping object with AES-256-GCM + AAD binding.
 */
export function encryptVaultMapping(mappingObj, masterKeyHex, resourceId) {
  const saltHex = crypto.randomBytes(16).toString('hex');
  const iv = crypto.randomBytes(IV_BYTES);
  const docKey = deriveDocumentKey(masterKeyHex, resourceId, saltHex);
  const aad = Buffer.from(`aad:${resourceId}:v1`, 'utf8');

  const cipher = crypto.createCipheriv(ALGO, docKey, iv);
  cipher.setAAD(aad);

  const plaintext = Buffer.from(JSON.stringify(mappingObj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const fingerprint = crypto
    .createHash('sha256')
    .update(ciphertext)
    .digest('hex')
    .slice(0, 16);

  return {
    version: 'QJV-FORGE-1',
    algorithm: 'AES-256-GCM',
    kdf: 'HKDF-SHA256',
    saltHex,
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextB64: ciphertext.toString('base64'),
    fingerprint,
    tokenCount: Object.keys(mappingObj || {}).length,
  };
}

/**
 * Decrypts an AES-256-GCM vault envelope and verifies AAD + GCM authentication tag.
 */
export function decryptVaultMapping(envelope, masterKeyHex, resourceId) {
  if (!envelope || envelope.version !== 'QJV-FORGE-1') {
    throw new Error('Invalid or unsupported vault envelope version.');
  }
  const docKey = deriveDocumentKey(masterKeyHex, resourceId, envelope.saltHex);
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const authTag = Buffer.from(envelope.authTagHex, 'hex');
  const ciphertext = Buffer.from(envelope.ciphertextB64, 'base64');
  const aad = Buffer.from(`aad:${resourceId}:v1`, 'utf8');

  const decipher = crypto.createDecipheriv(ALGO, docKey, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

/**
 * Lossless re-hydration: replaces {{ENTITY_0001}} tokens inside redacted or AI-generated text
 * with original entities from a decrypted vault mapping.
 */
export function restoreTextFromMapping(redactedText, vaultMapping) {
  let output = String(redactedText || '');
  const restoredTokens = [];
  const missingTokens = [];

  const tokenMatches = output.match(/\{\{[A-Z0-9_]+_\d{4}\}\}/g) || [];
  const uniqueTokens = [...new Set(tokenMatches)];

  for (const token of uniqueTokens) {
    if (Object.prototype.hasOwnProperty.call(vaultMapping, token)) {
      output = output.split(token).join(vaultMapping[token]);
      restoredTokens.push(token);
    } else {
      missingTokens.push(token);
    }
  }

  return {
    restoredText: output,
    restoredCount: restoredTokens.length,
    restoredTokens,
    missingTokens,
  };
}

/**
 * Computes a deterministic SHA-256 hash-chain link for tamper-evident audit logging.
 */
export function computeAuditHash(prevHash, entryPayload) {
  const canonical = JSON.stringify({
    prevHash: prevHash || 'GENESIS',
    id: entryPayload.id,
    timestamp: entryPayload.timestamp,
    action: entryPayload.action,
    resourceId: entryPayload.resourceId,
    actorAccountId: entryPayload.actorAccountId,
    summary: entryPayload.summary,
    fingerprint: entryPayload.fingerprint || '',
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Verifies cryptographic integrity of the entire Compliance Audit Ledger.
 */
export function verifyAuditChain(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: true, checkedCount: 0, brokenIndex: -1 };
  }
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if ((entry.prevHash || 'GENESIS') !== expectedPrev) {
      return { valid: false, checkedCount: i + 1, brokenIndex: i, reason: 'prevHash mismatch' };
    }
    const recomputed = computeAuditHash(expectedPrev, entry);
    if (recomputed !== entry.hash) {
      return { valid: false, checkedCount: i + 1, brokenIndex: i, reason: 'hash tampered' };
    }
    expectedPrev = entry.hash;
  }
  return { valid: true, checkedCount: entries.length, brokenIndex: -1 };
}

/**
 * Creates an unguessable one-time approval digest (hex) for Zero-Trust MCP export/restore gates.
 */
export function createApprovalCode(resourceId, fingerprint) {
  const nonce = crypto.randomBytes(6).toString('hex');
  const digest = crypto
    .createHash('sha256')
    .update(`${resourceId}:${fingerprint}:${nonce}`)
    .digest('hex')
    .slice(0, 12)
    .toUpperCase();
  return `QJA-${digest}`;
}
