/**
 * Forge KVS Zero-Egress Vault & Tamper-Evident Audit Ledger Service.
 * All encrypted envelopes, tenant keys, and audit logs live strictly inside Atlassian Forge KVS.
 */

import { kvs } from '@forge/kvs';
import {
  computeAuditHash,
  createApprovalCode,
  decryptVaultMapping,
  encryptVaultMapping,
  generateMasterKeyHex,
  restoreTextFromMapping,
  verifyAuditChain,
} from '../engine/cryptoVault.js';

const MASTER_KEY_SECRET = 'qingjiao:master_key_v1';
const VAULT_INDEX_KEY = 'qingjiao:vault_index_v1';
const AUDIT_LEDGER_KEY = 'qingjiao:audit_ledger_v1';

const MAX_INDEX_ITEMS = 80;
const MAX_AUDIT_ENTRIES = 120;

function vaultStorageKey(resourceId) {
  const safe = String(resourceId || 'unknown')
    .replace(/[^a-zA-Z0-9:._-]/g, '_')
    .slice(0, 120);
  return `qj_vault:${safe}`;
}

function autoScanStorageKey(resourceId) {
  const safe = String(resourceId || 'unknown')
    .replace(/[^a-zA-Z0-9:._-]/g, '_')
    .slice(0, 120);
  return `qj_scan:${safe}`;
}

/**
 * Persists tamper-resistant scan compliance metadata in Forge KVS (authoritative source for
 * workflow validators and sidebar glance — immune to user-writable Jira issue property spoofing).
 */
export async function saveAutoScanState(resourceId, state) {
  if (!resourceId) return null;
  await kvs.set(autoScanStorageKey(resourceId), {
    resourceId: String(resourceId),
    riskLevel: String(state?.riskLevel || 'CLEAN'),
    riskScore: Number(state?.riskScore || 0),
    piiCount: Number(state?.piiCount || 0),
    pciSadCount: Number(state?.pciSadCount || 0),
    vaulted: String(state?.vaulted || 'NO'),
    gateStatus: String(state?.gateStatus || 'PASS'),
    profile: String(state?.profile || 'strict'),
    scannedAt: state?.scannedAt || new Date().toISOString(),
  });
  return state;
}

/**
 * Reads authoritative proactive scan compliance metadata from Forge KVS.
 */
export async function getAutoScanState(resourceId) {
  if (!resourceId) return null;
  return (await kvs.get(autoScanStorageKey(resourceId))) || null;
}

async function getOrCreateMasterKey() {
  let keyHex = await kvs.getSecret(MASTER_KEY_SECRET);
  if (!keyHex || typeof keyHex !== 'string' || keyHex.length !== 64) {
    keyHex = generateMasterKeyHex();
    await kvs.setSecret(MASTER_KEY_SECRET, keyHex);
  }
  return keyHex;
}

export async function appendAuditEntry({
  action,
  resourceId,
  actorAccountId,
  summary,
  fingerprint = '',
}) {
  const existing = (await kvs.get(AUDIT_LEDGER_KEY)) || [];
  const entries = Array.isArray(existing) ? [...existing] : [];
  const prevHash = entries.length > 0 ? entries[entries.length - 1].hash : 'GENESIS';

  const entry = {
    id: `aud-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    action,
    resourceId: String(resourceId || 'workspace'),
    actorAccountId: String(actorAccountId || 'system'),
    summary: String(summary || ''),
    fingerprint: String(fingerprint || ''),
    prevHash,
  };
  entry.hash = computeAuditHash(prevHash, entry);

  entries.push(entry);
  const trimmed = entries.length > MAX_AUDIT_ENTRIES
    ? entries.slice(entries.length - MAX_AUDIT_ENTRIES)
    : entries;

  // If trimmed dropped genesis, keep the chain consistent from the retained slice's head
  if (entries.length > MAX_AUDIT_ENTRIES && trimmed.length > 0) {
    trimmed[0] = { ...trimmed[0], prevHash: 'GENESIS' };
    trimmed[0].hash = computeAuditHash('GENESIS', trimmed[0]);
    for (let i = 1; i < trimmed.length; i += 1) {
      trimmed[i] = { ...trimmed[i], prevHash: trimmed[i - 1].hash };
      trimmed[i].hash = computeAuditHash(trimmed[i - 1].hash, trimmed[i]);
    }
  }

  await kvs.set(AUDIT_LEDGER_KEY, trimmed);
  return entry;
}

/**
 * Encrypts a redaction mapping into Forge KVS and updates the compliance index & audit chain.
 */
export async function saveVaultRecord({
  resourceId,
  resourceType = 'jira-issue',
  title = '',
  profile = 'strict',
  mode = 'TOK',
  redactedText = '',
  vaultMapping = {},
  riskScore = 0,
  riskLevel = 'CLEAN',
  appliedCount = 0,
  purgedCount = 0,
  byCategory = {},
  byType = {},
  regulations = [],
  mcpApproved = true,
  actorAccountId = 'unknown',
}) {
  const masterKeyHex = await getOrCreateMasterKey();
  const envelope = encryptVaultMapping(vaultMapping, masterKeyHex, resourceId);
  const approvalCode = createApprovalCode(resourceId, envelope.fingerprint);
  const now = new Date().toISOString();

  const record = {
    resourceId,
    resourceType,
    title: String(title || resourceId).slice(0, 180),
    profile,
    mode,
    riskScore,
    riskLevel,
    appliedCount,
    vaultedTokenCount: envelope.tokenCount,
    purgedCount,
    byCategory,
    byType,
    regulations,
    redactedText: String(redactedText || '').slice(0, 12000),
    mcpApproved: Boolean(mcpApproved),
    approvalCode,
    envelope,
    createdAt: now,
    updatedAt: now,
    updatedBy: actorAccountId,
  };

  await kvs.set(vaultStorageKey(resourceId), record);

  // Update lightweight tenant index (strictly metadata — zero plaintext PII)
  const rawIndex = (await kvs.get(VAULT_INDEX_KEY)) || [];
  const index = Array.isArray(rawIndex) ? rawIndex.filter((item) => item.resourceId !== resourceId) : [];
  index.unshift({
    resourceId: record.resourceId,
    resourceType: record.resourceType,
    title: record.title,
    profile: record.profile,
    mode: record.mode,
    riskScore: record.riskScore,
    riskLevel: record.riskLevel,
    appliedCount: record.appliedCount,
    vaultedTokenCount: record.vaultedTokenCount,
    purgedCount: record.purgedCount,
    byCategory: record.byCategory,
    mcpApproved: record.mcpApproved,
    fingerprint: envelope.fingerprint,
    updatedAt: now,
  });
  await kvs.set(VAULT_INDEX_KEY, index.slice(0, MAX_INDEX_ITEMS));

  await appendAuditEntry({
    action: mcpApproved ? 'VAULT_AND_APPROVE_MCP' : 'VAULT_LOCKED',
    resourceId,
    actorAccountId,
    summary: `Redacted ${appliedCount} entities (${envelope.tokenCount} vaulted AES-256-GCM, ${purgedCount} purged PCI/IRR) under ${profile.toUpperCase()}`,
    fingerprint: envelope.fingerprint,
  });

  return toPublicVaultSummary(record);
}

/**
 * Reads safe public vault metadata (never returns raw ciphertext or decrypted PII).
 */
export async function getVaultRecord(resourceId) {
  const record = await kvs.get(vaultStorageKey(resourceId));
  if (!record) return null;
  return toPublicVaultSummary(record);
}

/**
 * Toggles Human-in-the-Loop MCP authorization for a vaulted resource.
 */
export async function setMcpApproval(resourceId, approved, actorAccountId = 'unknown') {
  const key = vaultStorageKey(resourceId);
  const record = await kvs.get(key);
  if (!record) {
    throw new Error(`No encrypted vault found for ${resourceId}. Redact and vault it first.`);
  }
  record.mcpApproved = Boolean(approved);
  record.updatedAt = new Date().toISOString();
  record.updatedBy = actorAccountId;
  await kvs.set(key, record);

  const rawIndex = (await kvs.get(VAULT_INDEX_KEY)) || [];
  if (Array.isArray(rawIndex)) {
    const updatedIndex = rawIndex.map((item) =>
      item.resourceId === resourceId
        ? { ...item, mcpApproved: record.mcpApproved, updatedAt: record.updatedAt }
        : item
    );
    await kvs.set(VAULT_INDEX_KEY, updatedIndex);
  }

  await appendAuditEntry({
    action: approved ? 'MCP_ACCESS_APPROVED' : 'MCP_ACCESS_REVOKED',
    resourceId,
    actorAccountId,
    summary: approved
      ? 'Human reviewer approved Zero-Trust sanitized context access for Rovo & MCP clients.'
      : 'Human reviewer revoked Rovo & MCP sanitized context access.',
    fingerprint: record.envelope?.fingerprint || '',
  });

  return toPublicVaultSummary(record);
}

/**
 * Decrypts vault inside Atlassian Forge sandbox and restores placeholders inside text.
 */
export async function restoreFromVault({
  resourceId,
  redactedText,
  actorAccountId = 'unknown',
  requireApprovalCode = null,
}) {
  const record = await kvs.get(vaultStorageKey(resourceId));
  if (!record || !record.envelope) {
    throw new Error(`No encrypted vault exists for ${resourceId}.`);
  }
  if (requireApprovalCode && requireApprovalCode !== record.approvalCode) {
    throw new Error('Invalid vault approval code. Human authorization inside Atlassian is required.');
  }
  const masterKeyHex = await getOrCreateMasterKey();
  const mapping = decryptVaultMapping(record.envelope, masterKeyHex, resourceId);
  const targetText = redactedText || record.redactedText || '';
  const restored = restoreTextFromMapping(targetText, mapping);

  await appendAuditEntry({
    action: 'RESTORE_FROM_VAULT',
    resourceId,
    actorAccountId,
    summary: `Re-hydrated ${restored.restoredCount} tokens inside Atlassian tenant boundary (${restored.missingTokens.length} unmapped).`,
    fingerprint: record.envelope.fingerprint,
  });

  return {
    resourceId,
    restoredText: restored.restoredText,
    restoredCount: restored.restoredCount,
    restoredTokens: restored.restoredTokens,
    missingTokens: restored.missingTokens,
    fingerprint: record.envelope.fingerprint,
  };
}

/**
 * Deletes a vaulted document record permanently (right to erasure / vault wipe).
 */
export async function purgeVaultRecord(resourceId, actorAccountId = 'unknown') {
  const key = vaultStorageKey(resourceId);
  const existing = await kvs.get(key);
  await kvs.delete(key);

  const rawIndex = (await kvs.get(VAULT_INDEX_KEY)) || [];
  if (Array.isArray(rawIndex)) {
    await kvs.set(
      VAULT_INDEX_KEY,
      rawIndex.filter((item) => item.resourceId !== resourceId)
    );
  }

  await appendAuditEntry({
    action: 'VAULT_PURGED',
    resourceId,
    actorAccountId,
    summary: 'Permanently destroyed AES-256-GCM mapping envelope (irreversible erasure).',
    fingerprint: existing?.envelope?.fingerprint || '',
  });

  return { deleted: true, resourceId };
}

/**
 * Returns tenant-wide compliance stats, vaulted inventory, and verified audit ledger.
 */
export async function getDashboardData() {
  const rawIndex = (await kvs.get(VAULT_INDEX_KEY)) || [];
  const index = Array.isArray(rawIndex) ? rawIndex : [];
  const rawAudit = (await kvs.get(AUDIT_LEDGER_KEY)) || [];
  const auditEntries = Array.isArray(rawAudit) ? rawAudit : [];
  const integrity = verifyAuditChain(auditEntries);

  let totalEntitiesRedacted = 0;
  let totalTokensVaulted = 0;
  let totalSadPurged = 0;
  let mcpApprovedCount = 0;
  const categoryTotals = {
    HIPAA_PHI: 0,
    LEGAL_PII: 0,
    FINANCE_PCI: 0,
    NATIONAL_ID: 0,
    CREDENTIAL_SECRET: 0,
  };

  for (const item of index) {
    totalEntitiesRedacted += item.appliedCount || 0;
    totalTokensVaulted += item.vaultedTokenCount || 0;
    totalSadPurged += item.purgedCount || 0;
    if (item.mcpApproved) mcpApprovedCount += 1;
    for (const [cat, count] of Object.entries(item.byCategory || {})) {
      categoryTotals[cat] = (categoryTotals[cat] || 0) + count;
    }
  }

  return {
    zeroEgressGuaranteed: true,
    encryptionSpec: 'AES-256-GCM + HKDF-SHA256 (Forge KVS Secret)',
    totals: {
      vaultedDocuments: index.length,
      mcpApprovedCount,
      totalEntitiesRedacted,
      totalTokensVaulted,
      totalSadPurged,
    },
    categoryTotals,
    vaultedItems: index,
    auditIntegrity: integrity,
    recentAudit: [...auditEntries].reverse().slice(0, 30),
  };
}

function toPublicVaultSummary(record) {
  return {
    resourceId: record.resourceId,
    resourceType: record.resourceType,
    title: record.title,
    profile: record.profile,
    mode: record.mode,
    riskScore: record.riskScore,
    riskLevel: record.riskLevel,
    appliedCount: record.appliedCount,
    vaultedTokenCount: record.vaultedTokenCount,
    purgedCount: record.purgedCount,
    byCategory: record.byCategory,
    byType: record.byType,
    regulations: record.regulations,
    redactedText: record.redactedText,
    mcpApproved: record.mcpApproved,
    approvalCode: record.approvalCode,
    encryption: {
      version: record.envelope?.version || 'QJV-FORGE-1',
      algorithm: record.envelope?.algorithm || 'AES-256-GCM',
      kdf: record.envelope?.kdf || 'HKDF-SHA256',
      fingerprint: record.envelope?.fingerprint || '',
    },
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    updatedBy: record.updatedBy,
  };
}
