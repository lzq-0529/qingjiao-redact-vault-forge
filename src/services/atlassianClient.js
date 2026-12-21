/**
 * Atlassian Product API & Teamwork Graph Client.
 * Executes strictly inside Atlassian Forge (`api.asUser()`) with ZERO external egress.
 */

import api, { route } from '@forge/api';
import {
  extractTextFromAdf,
  extractTextFromConfluenceStorage,
  plainTextToAdf,
  plainTextToConfluenceStorage,
} from './adfText.js';
import { scanText } from '../engine/detector.js';

/**
 * Reads caller accountId from Jira or Confluence.
 */
export async function getCallerIdentity(fallbackAccountId = 'unknown') {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/myself`);
    if (res.ok) {
      const data = await res.json();
      return {
        accountId: data.accountId || fallbackAccountId,
        displayName: data.displayName || 'Atlassian User',
      };
    }
  } catch {
    // Fallback to Confluence identity
  }
  try {
    const res = await api.asUser().requestConfluence(route`/wiki/rest/api/user/current`);
    if (res.ok) {
      const data = await res.json();
      return {
        accountId: data.accountId || fallbackAccountId,
        displayName: data.displayName || 'Atlassian User',
      };
    }
  } catch {
    // Ignore
  }
  return { accountId: fallbackAccountId, displayName: 'Atlassian User' };
}

/**
 * Fetches a Jira issue (summary + ADF description + comments) using an explicit caller principal
 * (`api.asUser()` for interactive requests or `api.asApp()` for background triggers/validators).
 */
async function fetchJiraIssueWithClient(client, issueKey) {
  const res = await client.requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,comment,status,issuetype,project,issuelinks`
  );

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to read Jira issue ${issueKey} (${res.status}): ${errText.slice(0, 200)}`);
  }

  const data = await res.json();
  const fields = data.fields || {};
  const summary = fields.summary || '';
  const descriptionText = extractTextFromAdf(fields.description);
  const comments = (fields.comment?.comments || []).map((c) => ({
    id: c.id,
    author: c.author?.displayName || 'User',
    text: extractTextFromAdf(c.body),
  }));

  const combinedSections = [
    `Summary: ${summary}`,
    descriptionText ? `\nDescription:\n${descriptionText}` : '',
    ...comments.map((c, i) => `\nComment #${i + 1} (${c.author}):\n${c.text}`),
  ].filter(Boolean);

  const linkedIssueKeys = (fields.issuelinks || [])
    .map((l) => l.outwardIssue?.key || l.inwardIssue?.key)
    .filter(Boolean);

  return {
    issueId: data.id,
    issueKey: data.key,
    summary,
    descriptionText,
    comments,
    combinedText: combinedSections.join('\n'),
    status: fields.status?.name || 'Unknown',
    projectKey: fields.project?.key || '',
    linkedIssueKeys,
  };
}

/**
 * Fetches a Jira issue (summary + ADF description + comments) and extracts clean text.
 */
export async function fetchJiraIssue(issueKey) {
  return fetchJiraIssueWithClient(api.asUser(), issueKey);
}

/**
 * Fetches a Jira issue as the Forge app (for background event triggers, workflow validators,
 * and dynamic issueContext glance rendering).
 */
export async function fetchJiraIssueAsApp(issueKey) {
  return fetchJiraIssueWithClient(api.asApp(), issueKey);
}

/**
 * Writes the JQL-indexed `qingjiao.compliance` Jira entity property (strictly zero plaintext PII).
 */
export async function setJiraComplianceProperty(issueKey, propertyPayload, { asApp = false } = {}) {
  const client = asApp ? api.asApp() : api.asUser();
  const res = await client.requestJira(
    route`/rest/api/3/issue/${issueKey}/properties/qingjiao.compliance`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(propertyPayload),
    }
  );
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to set compliance property on ${issueKey} (${res.status}): ${errText.slice(0, 160)}`);
  }
  return { updated: true, issueKey };
}

/**
 * Updates a Jira issue's description with clean redacted text (ADF format).
 */
export async function updateJiraIssueDescription(issueKey, newDescriptionText) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fields: {
        description: plainTextToAdf(newDescriptionText),
      },
    }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to update Jira issue ${issueKey} (${res.status}): ${errText.slice(0, 200)}`);
  }
  return { updated: true, issueKey };
}

/**
 * Adds a sanitized brief comment to a Jira issue.
 */
export async function addJiraComment(issueKey, commentText) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      body: plainTextToAdf(commentText),
    }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to add comment on ${issueKey} (${res.status}): ${errText.slice(0, 200)}`);
  }
  const created = await res.json();
  return { commentId: created.id, issueKey };
}

/**
 * Creates a synthetic HIPAA/Legal/PCI demo Jira issue in the user's first accessible project
 * so Codegeist judges can test end-to-end redaction in 1 click on an empty sandbox!
 */
export async function createDemoJiraIssue({ title, bodyText, projectKey }) {
  let targetProject = projectKey;
  if (!targetProject) {
    const pRes = await api.asUser().requestJira(route`/rest/api/3/project/search?maxResults=5`);
    if (pRes.ok) {
      const pData = await pRes.json();
      targetProject = pData.values?.[0]?.key;
    }
  }
  if (!targetProject) {
    throw new Error('No accessible Jira project found to create a demo ticket.');
  }

  const res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fields: {
        project: { key: targetProject },
        summary: title,
        issuetype: { name: 'Task' },
        description: plainTextToAdf(bodyText),
      },
    }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Could not create demo Jira issue (${res.status}): ${errText.slice(0, 220)}`);
  }
  const created = await res.json();
  return { issueKey: created.key, issueId: created.id, projectKey: targetProject };
}

/**
 * Fetches a Confluence page (v2 API storage format) and extracts clean readable text.
 */
export async function fetchConfluencePage(pageId) {
  const res = await api
    .asUser()
    .requestConfluence(route`/wiki/api/v2/pages/${pageId}?body-format=storage`);

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to read Confluence page ${pageId} (${res.status}): ${errText.slice(0, 200)}`);
  }

  const data = await res.json();
  const storageHtml = data.body?.storage?.value || '';
  const bodyText = extractTextFromConfluenceStorage(storageHtml);

  return {
    pageId: String(data.id),
    title: data.title || `Page ${pageId}`,
    spaceId: data.spaceId || '',
    versionNumber: data.version?.number || 1,
    storageHtml,
    bodyText,
    combinedText: `Title: ${data.title || ''}\n\n${bodyText}`,
  };
}

/**
 * Updates a Confluence page body (v2 API) with sanitized or restored content.
 */
export async function updateConfluencePageBody(pageId, title, newPlainText, currentVersion) {
  const res = await api.asUser().requestConfluence(route`/wiki/api/v2/pages/${pageId}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      id: String(pageId),
      status: 'current',
      title,
      body: {
        representation: 'storage',
        value: plainTextToConfluenceStorage(newPlainText),
      },
      version: {
        number: Number(currentVersion) + 1,
        message: 'Updated via QingJiao Redact Vault (Zero-Egress Compliance Firewall)',
      },
    }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to update Confluence page ${pageId} (${res.status}): ${errText.slice(0, 200)}`);
  }
  const updated = await res.json();
  return { updated: true, pageId: String(updated.id), versionNumber: updated.version?.number };
}

/**
 * Queries Atlassian Teamwork Graph (`api.asUser().requestTeamworkGraph`) to discover
 * cross-product Jira work items & Confluence pages connected to the current user/context,
 * then computes a live Privacy Blast Radius (overlapping + independent PII/PHI exposure).
 *
 * Gracefully falls back to Jira JQL / Confluence v2 listing if Teamwork Graph returns no edges
 * on a freshly created developer sandbox.
 */
export async function scanTeamworkGraphBlastRadius({
  sourceResourceId,
  sourceText = '',
  profile = 'strict',
  accountId = '',
  linkedIssueKeys = [],
}) {
  const sourceScan = scanText(sourceText, { profile });
  const sourceCanonicals = new Set(
    sourceScan.findings.map((f) => `${f.type}::${f._rawValue.trim().toLowerCase()}`)
  );

  const discoveredNodes = [];
  const seenKeys = new Set([String(sourceResourceId || '')]);
  let graphSource = 'teamwork-graph';
  let teamworkGraphStatus = 'CONNECTED';
  let graphDiagnostics = '';

  // 1. Primary path: Official Atlassian Teamwork Graph Curated Query (`atlassianUserContent`)
  const candidateUserAris = accountId.startsWith('ari:')
    ? [accountId]
    : [
        `ari:cloud:identity::user/${accountId}`,
        `ari:cloud:platform::user/${accountId}`,
      ];

  const twgQuery = `
    query QingJiaoPrivacyBlastRadius($userId: ID!) {
      atlassianUserContent(userId: $userId) {
        edges {
          node {
            __typename
            ... on JiraWorkItem {
              id
              key
              summary
              webUrl
            }
            ... on ConfluencePage {
              id
              title
              webUrl
            }
          }
        }
      }
    }
  `;

  for (const userAri of candidateUserAris) {
    try {
      const twgRes = await api.asUser().requestTeamworkGraph(twgQuery, { userId: userAri });
      const twgJson = await twgRes.json();

      if (twgJson?.errors?.length) {
        graphDiagnostics = twgJson.errors.map((e) => e.message).join('; ').slice(0, 180);
      }

      const edges = twgJson?.data?.atlassianUserContent?.edges || [];
      for (const edge of edges) {
        const node = edge?.node;
        if (!node) continue;
        if (node.__typename === 'JiraWorkItem' && node.key && !seenKeys.has(node.key)) {
          seenKeys.add(node.key);
          discoveredNodes.push({
            resourceId: node.key,
            resourceType: 'JiraWorkItem',
            title: node.summary || node.key,
            webUrl: node.webUrl || '',
            discoveredVia: 'Teamwork Graph',
          });
        } else if (node.__typename === 'ConfluencePage' && node.id && !seenKeys.has(`page:${node.id}`)) {
          const numericId = String(node.id).split('/').pop();
          seenKeys.add(`page:${numericId}`);
          discoveredNodes.push({
            resourceId: numericId,
            resourceType: 'ConfluencePage',
            title: node.title || `Page ${numericId}`,
            webUrl: node.webUrl || '',
            discoveredVia: 'Teamwork Graph',
          });
        }
      }
      if (discoveredNodes.length > 0) break;
    } catch (err) {
      teamworkGraphStatus = 'FALLBACK_ACTIVE';
      graphDiagnostics = String(err?.message || 'Teamwork Graph unavailable on this sandbox').slice(0, 180);
    }
  }

  // 2. Always include explicitly linked Jira issues from issue context
  for (const key of linkedIssueKeys || []) {
    if (key && !seenKeys.has(key)) {
      seenKeys.add(key);
      discoveredNodes.push({
        resourceId: key,
        resourceType: 'JiraWorkItem',
        title: key,
        webUrl: '',
        discoveredVia: 'Jira Issue Link',
      });
    }
  }

  // 3. Supplement via bounded Jira JQL Search & Confluence Pages APIs if TWG returned < 4 items
  if (discoveredNodes.length < 4) {
    if (discoveredNodes.length === 0) {
      graphSource = 'teamwork-graph+workspace-jql';
    }
    try {
      const boundedJql = 'updated >= -180d ORDER BY updated DESC';
      const jRes = await api
        .asUser()
        .requestJira(
          route`/rest/api/3/search/jql?jql=${boundedJql}&maxResults=8&fields=summary,description`
        );
      if (jRes.ok) {
        const jData = await jRes.json();
        for (const issue of jData.issues || []) {
          if (issue.key && !seenKeys.has(issue.key)) {
            seenKeys.add(issue.key);
            discoveredNodes.push({
              resourceId: issue.key,
              resourceType: 'JiraWorkItem',
              title: issue.fields?.summary || issue.key,
              webUrl: '',
              discoveredVia: 'Workspace Graph',
              prefetchedText: `${issue.fields?.summary || ''}\n${extractTextFromAdf(issue.fields?.description)}`,
            });
          }
        }
      }
    } catch {
      // Ignore if Jira not installed
    }

    try {
      const cRes = await api
        .asUser()
        .requestConfluence(route`/wiki/api/v2/pages?limit=5&sort=-modified-date&body-format=storage`);
      if (cRes.ok) {
        const cData = await cRes.json();
        for (const page of cData.results || []) {
          const pid = String(page.id);
          if (pid && !seenKeys.has(`page:${pid}`) && pid !== String(sourceResourceId)) {
            seenKeys.add(`page:${pid}`);
            discoveredNodes.push({
              resourceId: pid,
              resourceType: 'ConfluencePage',
              title: page.title || `Page ${pid}`,
              webUrl: '',
              discoveredVia: 'Workspace Discovery',
              prefetchedText: `${page.title || ''}\n${extractTextFromConfluenceStorage(page.body?.storage?.value || '')}`,
            });
          }
        }
      }
    } catch {
      // Ignore if Confluence not installed
    }
  }

  // 4. Scan up to 8 connected nodes strictly inside Forge sandbox (Zero Egress!)
  const targetNodes = discoveredNodes.slice(0, 8);
  const scannedResults = [];

  for (const node of targetNodes) {
    try {
      let textToScan = node.prefetchedText || '';
      let resolvedTitle = node.title;

      if (!textToScan) {
        if (node.resourceType === 'JiraWorkItem') {
          const issue = await fetchJiraIssue(node.resourceId);
          textToScan = issue.combinedText;
          resolvedTitle = issue.summary || node.resourceId;
        } else if (node.resourceType === 'ConfluencePage') {
          const page = await fetchConfluencePage(node.resourceId);
          textToScan = page.combinedText;
          resolvedTitle = page.title || node.resourceId;
        }
      }

      const nodeScan = scanText(textToScan, { profile });
      const sharedEntityTypes = [];
      let overlapCount = 0;

      for (const f of nodeScan.findings) {
        const canonical = `${f.type}::${f._rawValue.trim().toLowerCase()}`;
        if (sourceCanonicals.has(canonical)) {
          overlapCount += 1;
          if (!sharedEntityTypes.includes(f.type)) {
            sharedEntityTypes.push(f.type);
          }
        }
      }

      scannedResults.push({
        resourceId: node.resourceId,
        resourceType: node.resourceType,
        title: resolvedTitle,
        webUrl: node.webUrl,
        discoveredVia: node.discoveredVia,
        riskLevel: nodeScan.riskLevel,
        riskScore: nodeScan.riskScore,
        totalFindings: nodeScan.totalFindings,
        overlapCount,
        sharedEntityTypes,
        topTypes: Object.keys(nodeScan.byType).slice(0, 4),
      });
    } catch (err) {
      scannedResults.push({
        resourceId: node.resourceId,
        resourceType: node.resourceType,
        title: node.title,
        webUrl: node.webUrl,
        discoveredVia: node.discoveredVia,
        riskLevel: 'UNKNOWN',
        riskScore: 0,
        totalFindings: 0,
        overlapCount: 0,
        sharedEntityTypes: [],
        topTypes: [],
        note: 'Skipped (permission restricted)',
      });
    }
  }

  const exposedNodes = scannedResults.filter((n) => n.totalFindings > 0);
  const overlappingNodes = scannedResults.filter((n) => n.overlapCount > 0);

  return {
    sourceResourceId,
    profile,
    graphSource,
    teamworkGraphStatus,
    graphDiagnostics,
    scannedCount: scannedResults.length,
    exposedCount: exposedNodes.length,
    overlappingCount: overlappingNodes.length,
    nodes: scannedResults.sort((a, b) => b.overlapCount - a.overlapCount || b.riskScore - a.riskScore),
  };
}
