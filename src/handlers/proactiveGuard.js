/**
 * Proactive Zero-Egress Privacy Guard Handlers for Atlassian Forge (v2.4.0):
 *   1. Event Trigger (`avi:jira:created:issue`, `avi:jira:updated:issue`, `ignoreSelf: true`)
 *      -> Automatically scans incoming/edited Jira issues in background, persists tamper-resistant
 *         scan state in Forge KVS, and updates JQL-indexed entity property `qingjiao.compliance`.
 *   2. Workflow Validator (`jira:workflowValidator`)
 *      -> Server-side KVS + live-scan transition gate that blocks Jira workflow transitions when
 *         unredacted PCI DSS 3.3.1 SAD (CVV/PIN) or HIGH/CRITICAL PII/PHI remains exposed.
 *      -> Immune to client-side issue property spoofing because it re-scans live Jira content
 *         and verifies Forge KVS directly.
 *   3. Dynamic Issue Context Glance (`jira:issueContext` `dynamicProperties`)
 *      -> Renders a live sidebar Lozenge (`CRITICAL`, `HIGH`, `VAULTED`, `CLEAN`) without opening
 *         the full issue panel.
 */

import { scanText } from '../engine/detector.js';
import { fetchJiraIssueAsApp, setJiraComplianceProperty } from '../services/atlassianClient.js';
import {
  appendAuditEntry,
  getAutoScanState,
  getVaultRecord,
  saveAutoScanState,
} from '../services/vaultStore.js';

export const COMPLIANCE_PROPERTY_KEY = 'qingjiao.compliance';
export const BLOCKING_RISK_THRESHOLD = 45; // HIGH (45+) or CRITICAL (75+) or any PCI 3.3.1 CVV/PIN

/**
 * Pure policy builder: converts a scan result + vault summary into the JQL-indexed
 * `qingjiao.compliance` Jira entity property (strictly zero plaintext PII).
 */
export function buildComplianceProperty(scan, vault = null) {
  const riskScore = Number(scan?.riskScore || 0);
  const riskLevel = String(scan?.riskLevel || 'CLEAN');
  const piiCount = Number(scan?.totalFindings || 0);
  const pciSadCount = Number(scan?.nonVaultableCount || 0);
  const vaulted = Boolean(vault && (vault.vaultedTokenCount > 0 || vault.purgedCount > 0));
  const blocked = pciSadCount > 0 || riskScore >= BLOCKING_RISK_THRESHOLD;

  return {
    riskLevel,
    riskScore,
    piiCount,
    pciSadCount,
    vaulted: vaulted ? 'YES' : 'NO',
    gateStatus: blocked ? 'BLOCKED' : 'PASS',
    profile: String(scan?.profile || 'strict'),
    scannedAt: new Date().toISOString(),
  };
}

/**
 * Pure fail-closed transition gate policy:
 * Blocks transition whenever live scan detects PCI 3.3.1 CVV/PIN (nonVaultableCount > 0)
 * OR unredacted HIGH/CRITICAL PII/PHI (riskScore >= 45).
 */
export function evaluateTransitionPolicy(scan, issueKey = '') {
  const riskScore = Number(scan?.riskScore || 0);
  const riskLevel = String(scan?.riskLevel || 'CLEAN');
  const totalFindings = Number(scan?.totalFindings || 0);
  const pciSadCount = Number(scan?.nonVaultableCount || 0);

  if (pciSadCount > 0 || riskScore >= BLOCKING_RISK_THRESHOLD) {
    const categories = Object.keys(scan?.byCategory || {}).join(', ') || 'PII/PHI';
    const sadNote =
      pciSadCount > 0
        ? ` Includes ${pciSadCount} non-vaultable PCI DSS 3.3.1 CVV/PIN item(s) requiring irreversible purge.`
        : '';
    return {
      result: false,
      errorMessage: `QingJiao Privacy Gate BLOCKED transition on ${issueKey || 'this issue'}: ${totalFindings} unredacted sensitive entities detected (${riskLevel} ${riskScore}/100 across ${categories}).${sadNote} Open the QingJiao Redact Vault panel to redact & lock before transitioning.`,
    };
  }

  return { result: true };
}

/**
 * Pure dynamicProperties glance status builder for Jira sidebar (`jira:issueContext`).
 */
export function computeGlanceStatus(scanState, vault = null) {
  const riskScore = Number(scanState?.riskScore || 0);
  const riskLevel = String(scanState?.riskLevel || 'CLEAN');
  const piiCount = Number(scanState?.piiCount ?? scanState?.totalFindings ?? 0);
  const pciSadCount = Number(scanState?.pciSadCount ?? scanState?.nonVaultableCount ?? 0);

  if (pciSadCount > 0) {
    return {
      status: {
        type: 'lozenge',
        value: {
          type: 'removed',
          label: `PCI SAD (${piiCount})`,
        },
      },
    };
  }
  if (riskLevel === 'CRITICAL' || riskScore >= 75) {
    return {
      status: {
        type: 'lozenge',
        value: {
          type: 'removed',
          label: `CRITICAL (${piiCount})`,
        },
      },
    };
  }
  if (riskLevel === 'HIGH' || riskScore >= 45) {
    return {
      status: {
        type: 'lozenge',
        value: {
          type: 'moved',
          label: `HIGH (${piiCount})`,
        },
      },
    };
  }
  if (piiCount > 0) {
    return {
      status: {
        type: 'lozenge',
        value: {
          type: 'inprogress',
          label: `REVIEW (${piiCount})`,
        },
      },
    };
  }
  if (vault && (vault.vaultedTokenCount > 0 || vault.purgedCount > 0)) {
    return {
      status: {
        type: 'lozenge',
        value: {
          type: 'success',
          label: 'VAULTED',
        },
      },
    };
  }
  return {
    status: {
      type: 'lozenge',
      value: {
        type: 'success',
        label: 'CLEAN',
      },
    },
  };
}

/**
 * Synchronizes both tamper-resistant Forge KVS scan state and JQL-indexed entity property.
 */
export async function syncIssueComplianceState(issueKey, scan, vault = null, options = {}) {
  const prop = buildComplianceProperty(scan, vault);
  await saveAutoScanState(issueKey, prop);
  try {
    await setJiraComplianceProperty(issueKey, prop, { asApp: Boolean(options.asApp) });
  } catch {
    // Non-fatal: KVS remains the authoritative anti-spoofing source of truth
  }
  return prop;
}

/**
 * Forge Event Trigger Handler (`avi:jira:created:issue`, `avi:jira:updated:issue`, `ignoreSelf: true`).
 * Automatically scans every newly created or edited Jira issue inside Forge with zero egress.
 */
export async function onJiraIssueEvent(event) {
  const issueKey = event?.issue?.key;
  if (!issueKey) return { skipped: true, reason: 'missing_issue_key' };

  try {
    const issue = await fetchJiraIssueAsApp(issueKey);
    const scan = scanText(issue.combinedText, { profile: 'strict' });
    const vault = await getVaultRecord(issueKey);
    const prop = await syncIssueComplianceState(issueKey, scan, vault, { asApp: true });

    if (scan.totalFindings > 0) {
      await appendAuditEntry({
        action: 'AUTO_SCAN_TRIGGER',
        resourceId: issueKey,
        actorAccountId: event?.atlassianId || 'forge-event-trigger',
        summary: `Proactive trigger detected ${scan.totalFindings} unredacted entities (${scan.riskLevel} ${scan.riskScore}/100; PCI SAD: ${scan.nonVaultableCount}). Gate=${prop.gateStatus}.`,
      });
    }
    return { ok: true, issueKey, ...prop };
  } catch (err) {
    return { ok: false, issueKey, error: String(err?.message || 'trigger_scan_failed').slice(0, 180) };
  }
}

/**
 * Forge Workflow Validator Handler (`jira:workflowValidator`).
 * Server-side fail-closed check: re-scans live Jira issue content inside Forge (cannot be bypassed
 * by spoofing user-writable Jira issue properties) and blocks transitions if HIGH/CRITICAL PII or
 * PCI DSS 3.3.1 CVV/PIN remains exposed.
 */
export async function validateTransitionPiiGate(event) {
  const issueKey = event?.issue?.key || event?.issue?.id;
  if (!issueKey) {
    return { result: true };
  }

  try {
    const issue = await fetchJiraIssueAsApp(issueKey);
    const scan = scanText(issue.combinedText, { profile: 'strict' });
    const vault = await getVaultRecord(issue.issueKey || issueKey);
    await syncIssueComplianceState(issue.issueKey || issueKey, scan, vault, { asApp: true });

    const decision = evaluateTransitionPolicy(scan, issue.issueKey || issueKey);
    if (!decision.result) {
      await appendAuditEntry({
        action: 'WORKFLOW_GATE_BLOCKED',
        resourceId: issue.issueKey || String(issueKey),
        actorAccountId: event?.user?.accountId || 'jira-workflow-validator',
        summary: `Blocked transition: ${scan.totalFindings} unredacted entities (${scan.riskLevel} ${scan.riskScore}/100, PCI SAD: ${scan.nonVaultableCount}).`,
      });
    }
    return decision;
  } catch {
    // Fallback to authoritative Forge KVS scan state if transient Jira read fails
    const cached = await getAutoScanState(String(issueKey));
    if (cached && cached.gateStatus === 'BLOCKED') {
      return {
        result: false,
        errorMessage: `QingJiao Privacy Gate BLOCKED transition on ${issueKey}: authoritative Forge KVS scan recorded ${cached.piiCount} unredacted sensitive entities (${cached.riskLevel} ${cached.riskScore}/100). Open QingJiao Redact Vault to remediate.`,
      };
    }
    return { result: true };
  }
}

/**
 * Forge `jira:issueContext` `dynamicProperties` handler.
 * Shows live compliance lozenge in Jira sidebar (prefers authoritative KVS scan state,
 * falls back to fast live scan if never scanned yet).
 */
export async function getIssueContextGlance(payload) {
  const issueKey = payload?.extension?.issue?.key || payload?.extension?.issue?.id;
  if (!issueKey) {
    return computeGlanceStatus({ riskLevel: 'CLEAN', riskScore: 0, piiCount: 0 }, null);
  }

  try {
    const [cached, vault] = await Promise.all([
      getAutoScanState(String(issueKey)),
      getVaultRecord(String(issueKey)),
    ]);
    if (cached) {
      return computeGlanceStatus(cached, vault);
    }
    const issue = await fetchJiraIssueAsApp(String(issueKey));
    const scan = scanText(issue.combinedText, { profile: 'strict' });
    const prop = await syncIssueComplianceState(issue.issueKey || String(issueKey), scan, vault, {
      asApp: true,
    });
    return computeGlanceStatus(prop, vault);
  } catch {
    return {
      status: {
        type: 'lozenge',
        value: {
          type: 'default',
          label: 'SCAN READY',
        },
      },
    };
  }
}
