/**
 * QingJiao Redact Vault — Unified Forge Backend Entrypoint.
 * Exports:
 *   1. `handler` — UI Kit `@forge/resolver` for Jira Issue Panel, Confluence Byline, and Command Centers.
 *   2. Direct Rovo Agent / Rovo Skill / `rovo:mcp` Action functions.
 */

import Resolver from '@forge/resolver';
import { COMPLIANCE_PROFILES, DEMO_SAMPLES, OUTPUT_MODES } from './engine/profiles.js';
import { redactText, sanitizeScanResult, scanText } from './engine/detector.js';
import {
  addJiraComment,
  createDemoJiraIssue,
  fetchConfluencePage,
  fetchJiraIssue,
  getCallerIdentity,
  scanTeamworkGraphBlastRadius,
  updateConfluencePageBody,
  updateJiraIssueDescription,
} from './services/atlassianClient.js';
import {
  getDashboardData,
  getVaultRecord,
  purgeVaultRecord,
  restoreFromVault,
  saveVaultRecord,
  setMcpApproval,
} from './services/vaultStore.js';
import {
  auditGraphBlastRadius,
  getSanitizedContext,
  redactAndVaultItem,
  restoreFromVaultAction,
  scanWorkItemPii,
} from './actions/rovoActions.js';
import {
  getIssueContextGlance,
  onJiraIssueEvent,
  syncIssueComplianceState,
  validateTransitionPiiGate,
} from './handlers/proactiveGuard.js';

const resolver = new Resolver();

function callerFromReq(req) {
  return req?.context?.accountId || 'atlassian-user';
}

// ============================================================
// 1. Metadata & Compliance Profiles
// ============================================================
resolver.define('getConfig', async () => ({
  profiles: Object.values(COMPLIANCE_PROFILES),
  outputModes: Object.values(OUTPUT_MODES),
  demoSamples: Object.values(DEMO_SAMPLES),
}));

// ============================================================
// 2. Jira Issue Panel Resolvers
// ============================================================
resolver.define('scanJiraIssue', async (req) => {
  const issueKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const profile = req.payload?.profile || 'strict';
  const mode = req.payload?.mode || 'TOK';
  if (!issueKey) throw new Error('Missing Jira issue key in context.');

  const issue = await fetchJiraIssue(issueKey);
  const fullScan = scanText(issue.descriptionText || issue.combinedText, { profile });
  const previewRedacted = redactText(issue.descriptionText || issue.combinedText, {
    profile,
    mode,
    precomputedScan: fullScan,
  });
  const vault = await getVaultRecord(issue.issueKey);
  await syncIssueComplianceState(issue.issueKey, fullScan, vault, { asApp: false });

  return {
    issue: {
      issueKey: issue.issueKey,
      summary: issue.summary,
      status: issue.status,
      projectKey: issue.projectKey,
      commentCount: issue.comments.length,
      linkedIssueKeys: issue.linkedIssueKeys,
      hasDescription: Boolean(issue.descriptionText.trim()),
    },
    scan: sanitizeScanResult(fullScan),
    previewRedactedText: previewRedacted.redactedText,
    previewVaultedCount: previewRedacted.vaultedTokenCount,
    previewPurgedCount: previewRedacted.purgedCount,
    vault,
  };
});

resolver.define('vaultAndRedactJiraIssue', async (req) => {
  const issueKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const profile = req.payload?.profile || 'strict';
  const mode = req.payload?.mode || 'TOK';
  const selectedFindingIds = req.payload?.selectedFindingIds || null;
  const applyMode = req.payload?.applyMode || 'vault_only'; // vault_only | replace_description | post_comment
  const mcpApproved = req.payload?.mcpApproved !== false;
  if (!issueKey) throw new Error('Missing Jira issue key.');

  const issue = await fetchJiraIssue(issueKey);
  const actor = await getCallerIdentity(callerFromReq(req));
  const sourceText = issue.descriptionText || issue.combinedText;
  const redacted = redactText(sourceText, { profile, mode, selectedFindingIds });

  const vault = await saveVaultRecord({
    resourceId: issue.issueKey,
    resourceType: 'jira-issue',
    title: issue.summary || issue.issueKey,
    profile,
    mode,
    redactedText: redacted.redactedText,
    vaultMapping: redacted.vaultMapping,
    riskScore: redacted.riskScore,
    riskLevel: redacted.riskLevel,
    appliedCount: redacted.appliedCount,
    purgedCount: redacted.purgedCount,
    byCategory: redacted.byCategory,
    byType: redacted.byType,
    regulations: redacted.regulations,
    mcpApproved,
    actorAccountId: actor.accountId,
  });

  let actionMessage = `Encrypted ${vault.vaultedTokenCount} tokens in Forge AES-256-GCM Vault.`;
  if (applyMode === 'replace_description') {
    await updateJiraIssueDescription(issue.issueKey, redacted.redactedText);
    const postScan = scanText(redacted.redactedText, { profile });
    await syncIssueComplianceState(issue.issueKey, postScan, vault, { asApp: false });
    actionMessage = `Redacted Jira description in place & encrypted ${vault.vaultedTokenCount} tokens in Vault (reversible).`;
  } else if (applyMode === 'post_comment') {
    await addJiraComment(
      issue.issueKey,
      `[QingJiao Redact Vault — Zero-Egress AI-Safe Brief | Profile: ${profile.toUpperCase()} | Vault: ${vault.encryption.fingerprint}]\n\n${redacted.redactedText}`
    );
    actionMessage = `Posted AI-safe sanitized comment & locked ${vault.vaultedTokenCount} tokens in Vault.`;
  }

  return {
    vault,
    redactedText: redacted.redactedText,
    purgedCount: redacted.purgedCount,
    actionMessage,
  };
});

resolver.define('restoreJiraIssue', async (req) => {
  const issueKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const customText = req.payload?.customText || '';
  const writeToDescription = Boolean(req.payload?.writeToDescription);
  if (!issueKey) throw new Error('Missing Jira issue key.');

  const actor = await getCallerIdentity(callerFromReq(req));
  let textToRestore = customText;
  if (!textToRestore) {
    const issue = await fetchJiraIssue(issueKey);
    textToRestore = issue.descriptionText || '';
  }

  const restored = await restoreFromVault({
    resourceId: issueKey,
    redactedText: textToRestore,
    actorAccountId: actor.accountId,
  });

  if (writeToDescription) {
    await updateJiraIssueDescription(issueKey, restored.restoredText);
    const restoredScan = scanText(restored.restoredText, { profile: 'strict' });
    const vault = await getVaultRecord(issueKey);
    await syncIssueComplianceState(issueKey, restoredScan, vault, { asApp: false });
  }

  return {
    ...restored,
    wroteToDescription: writeToDescription,
  };
});

resolver.define('scanJiraBlastRadius', async (req) => {
  const issueKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const profile = req.payload?.profile || 'strict';
  if (!issueKey) throw new Error('Missing Jira issue key.');

  const issue = await fetchJiraIssue(issueKey);
  const actor = await getCallerIdentity(callerFromReq(req));

  return scanTeamworkGraphBlastRadius({
    sourceResourceId: issue.issueKey,
    sourceText: issue.combinedText,
    profile,
    accountId: actor.accountId,
    linkedIssueKeys: issue.linkedIssueKeys,
  });
});

// ============================================================
// 3. Confluence Byline Resolvers
// ============================================================
resolver.define('scanConfluencePage', async (req) => {
  const pageId = String(req.payload?.pageId || req.context?.extension?.content?.id || '');
  const profile = req.payload?.profile || 'strict';
  const mode = req.payload?.mode || 'TOK';
  if (!pageId) throw new Error('Missing Confluence content ID.');

  const page = await fetchConfluencePage(pageId);
  const fullScan = scanText(page.bodyText || page.combinedText, { profile });
  const previewRedacted = redactText(page.bodyText || page.combinedText, {
    profile,
    mode,
    precomputedScan: fullScan,
  });
  const vault = await getVaultRecord(`page:${page.pageId}`);

  return {
    page: {
      pageId: page.pageId,
      title: page.title,
      versionNumber: page.versionNumber,
      hasContent: Boolean(page.bodyText.trim()),
    },
    scan: sanitizeScanResult(fullScan),
    previewRedactedText: previewRedacted.redactedText,
    previewVaultedCount: previewRedacted.vaultedTokenCount,
    previewPurgedCount: previewRedacted.purgedCount,
    vault,
  };
});

resolver.define('vaultAndRedactConfluencePage', async (req) => {
  const pageId = String(req.payload?.pageId || req.context?.extension?.content?.id || '');
  const profile = req.payload?.profile || 'strict';
  const mode = req.payload?.mode || 'TOK';
  const selectedFindingIds = req.payload?.selectedFindingIds || null;
  const replacePageBody = Boolean(req.payload?.replacePageBody);
  const mcpApproved = req.payload?.mcpApproved !== false;
  if (!pageId) throw new Error('Missing Confluence content ID.');

  const page = await fetchConfluencePage(pageId);
  const actor = await getCallerIdentity(callerFromReq(req));
  const redacted = redactText(page.bodyText || page.combinedText, {
    profile,
    mode,
    selectedFindingIds,
  });

  const vault = await saveVaultRecord({
    resourceId: `page:${page.pageId}`,
    resourceType: 'confluence-page',
    title: page.title,
    profile,
    mode,
    redactedText: redacted.redactedText,
    vaultMapping: redacted.vaultMapping,
    riskScore: redacted.riskScore,
    riskLevel: redacted.riskLevel,
    appliedCount: redacted.appliedCount,
    purgedCount: redacted.purgedCount,
    byCategory: redacted.byCategory,
    byType: redacted.byType,
    regulations: redacted.regulations,
    mcpApproved,
    actorAccountId: actor.accountId,
  });

  let actionMessage = `Vaulted ${vault.vaultedTokenCount} tokens in Forge AES-256-GCM Vault.`;
  if (replacePageBody) {
    await updateConfluencePageBody(page.pageId, page.title, redacted.redactedText, page.versionNumber);
    actionMessage = `Redacted Confluence page in place & encrypted ${vault.vaultedTokenCount} tokens (reversible).`;
  }

  return {
    vault,
    redactedText: redacted.redactedText,
    purgedCount: redacted.purgedCount,
    actionMessage,
  };
});

resolver.define('restoreConfluencePage', async (req) => {
  const pageId = String(req.payload?.pageId || req.context?.extension?.content?.id || '');
  const customText = req.payload?.customText || '';
  const replacePageBody = Boolean(req.payload?.replacePageBody);
  if (!pageId) throw new Error('Missing Confluence content ID.');

  const page = await fetchConfluencePage(pageId);
  const actor = await getCallerIdentity(callerFromReq(req));
  const restored = await restoreFromVault({
    resourceId: `page:${page.pageId}`,
    redactedText: customText || page.bodyText,
    actorAccountId: actor.accountId,
  });

  if (replacePageBody) {
    await updateConfluencePageBody(page.pageId, page.title, restored.restoredText, page.versionNumber);
  }

  return {
    ...restored,
    replacedPageBody: replacePageBody,
  };
});

resolver.define('scanConfluenceBlastRadius', async (req) => {
  const pageId = String(req.payload?.pageId || req.context?.extension?.content?.id || '');
  const profile = req.payload?.profile || 'strict';
  if (!pageId) throw new Error('Missing Confluence content ID.');

  const page = await fetchConfluencePage(pageId);
  const actor = await getCallerIdentity(callerFromReq(req));

  return scanTeamworkGraphBlastRadius({
    sourceResourceId: `page:${page.pageId}`,
    sourceText: page.combinedText,
    profile,
    accountId: actor.accountId,
  });
});

// ============================================================
// 4. Shared Vault Controls & Command Center Playground
// ============================================================
resolver.define('toggleMcpApproval', async (req) => {
  const { resourceId, approved } = req.payload || {};
  if (!resourceId) throw new Error('Missing resourceId.');
  const actor = await getCallerIdentity(callerFromReq(req));
  return setMcpApproval(resourceId, Boolean(approved), actor.accountId);
});

resolver.define('purgeVault', async (req) => {
  const { resourceId } = req.payload || {};
  if (!resourceId) throw new Error('Missing resourceId.');
  const actor = await getCallerIdentity(callerFromReq(req));
  return purgeVaultRecord(resourceId, actor.accountId);
});

resolver.define('getDashboardData', async () => getDashboardData());

resolver.define('playgroundScanAndVault', async (req) => {
  const text = String(req.payload?.text || '');
  const profile = req.payload?.profile || 'strict';
  const mode = req.payload?.mode || 'TOK';
  const persistToVault = Boolean(req.payload?.persistToVault);
  const title = req.payload?.title || 'Interactive Sandbox Test';
  const resourceId = req.payload?.resourceId || `sandbox:${profile}`;

  const scan = scanText(text, { profile });
  const redacted = redactText(text, { profile, mode, precomputedScan: scan });
  let vault = null;

  if (persistToVault && redacted.appliedCount > 0) {
    const actor = await getCallerIdentity(callerFromReq(req));
    vault = await saveVaultRecord({
      resourceId,
      resourceType: 'playground-sample',
      title,
      profile,
      mode,
      redactedText: redacted.redactedText,
      vaultMapping: redacted.vaultMapping,
      riskScore: redacted.riskScore,
      riskLevel: redacted.riskLevel,
      appliedCount: redacted.appliedCount,
      purgedCount: redacted.purgedCount,
      byCategory: redacted.byCategory,
      byType: redacted.byType,
      regulations: redacted.regulations,
      mcpApproved: true,
      actorAccountId: actor.accountId,
    });
  }

  return {
    scan: sanitizeScanResult(scan),
    redactedText: redacted.redactedText,
    vaultedTokenCount: redacted.vaultedTokenCount,
    purgedCount: redacted.purgedCount,
    vault,
  };
});

resolver.define('playgroundRestore', async (req) => {
  const { resourceId, redactedText } = req.payload || {};
  if (!resourceId) throw new Error('Vault a sample first to obtain a resourceId.');
  const actor = await getCallerIdentity(callerFromReq(req));
  return restoreFromVault({ resourceId, redactedText, actorAccountId: actor.accountId });
});

resolver.define('seedDemoTicket', async (req) => {
  const sampleId = req.payload?.sampleId || 'hipaa';
  const sample = DEMO_SAMPLES[sampleId] || DEMO_SAMPLES.hipaa;
  return createDemoJiraIssue({
    title: `[Demo] ${sample.title}`,
    bodyText: sample.text,
  });
});

// UI Resolver export
export const handler = resolver.getDefinitions();

// Rovo Agent / Rovo Skill / rovo:mcp direct Action exports + Proactive v2.4.0 Guard exports
export {
  scanWorkItemPii,
  redactAndVaultItem,
  getSanitizedContext,
  auditGraphBlastRadius,
  restoreFromVaultAction,
  onJiraIssueEvent,
  validateTransitionPiiGate,
  getIssueContextGlance,
};
