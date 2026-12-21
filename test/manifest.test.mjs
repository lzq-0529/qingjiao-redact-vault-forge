import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MANIFEST_TEXT = fs.readFileSync(path.join(ROOT, 'manifest.yml'), 'utf8');
const SKILL_TEXT = fs.readFileSync(path.join(ROOT, 'skills/qingjiao-redact-gateway/SKILL.md'), 'utf8');
const ROVO_ACTIONS_TEXT = fs.readFileSync(path.join(ROOT, 'src/actions/rovoActions.js'), 'utf8');
const INDEX_TEXT = fs.readFileSync(path.join(ROOT, 'src/index.js'), 'utf8');

test('Manifest invariant: ZERO external egress (Runs on Atlassian eligible)', () => {
  assert.equal(/^\s*external:/m.test(MANIFEST_TEXT), false, 'permissions.external MUST NOT be declared');
  assert.equal(/\bfetch:\s*\n\s*(backend|client):/m.test(MANIFEST_TEXT), false, 'external fetch MUST NOT exist');
  assert.equal(/https?:\/\/(?!mcp\.atlassian\.com)/i.test(MANIFEST_TEXT), false, 'No third-party URLs in manifest.yml');
});

test('Manifest invariant: nodejs24.x arm64 runtime and unified Jira+Confluence compatibility', () => {
  assert.match(MANIFEST_TEXT, /name:\s*nodejs24\.x/);
  assert.match(MANIFEST_TEXT, /architecture:\s*arm64/);
  assert.match(MANIFEST_TEXT, /jira:\s*\n\s*required:\s*true/);
  assert.match(MANIFEST_TEXT, /confluence:\s*\n\s*required:\s*false/);
});

test('Manifest invariant: app.rovo metadata declared (Jan 2027 compliance)', () => {
  assert.match(MANIFEST_TEXT, /rovo:\s*\n\s*tag:\s*qjredact/);
  assert.match(MANIFEST_TEXT, /keywords:/);
});

test('Manifest invariant: all 5 rovo:mcp tools declared and wired to real exported handlers', () => {
  const expectedTools = [
    ['scan-work-item-pii', 'fn-scan-pii', 'scanWorkItemPii'],
    ['redact-and-vault-item', 'fn-redact-vault', 'redactAndVaultItem'],
    ['get-sanitized-context', 'fn-sanitized-context', 'getSanitizedContext'],
    ['audit-graph-blast-radius', 'fn-graph-blast-radius', 'auditGraphBlastRadius'],
    ['restore-from-vault', 'fn-restore-vault', 'restoreFromVaultAction'],
  ];
  for (const [toolKey, fnKey, exportName] of expectedTools) {
    assert.ok(MANIFEST_TEXT.includes(`- ${toolKey}`), `rovo:mcp / agent must reference ${toolKey}`);
    assert.ok(MANIFEST_TEXT.includes(`key: ${toolKey}`), `action ${toolKey} must be defined`);
    assert.ok(MANIFEST_TEXT.includes(`key: ${fnKey}`), `function ${fnKey} must be defined`);
    assert.ok(MANIFEST_TEXT.includes(`handler: index.${exportName}`), `handler index.${exportName} must be wired`);
    assert.ok(INDEX_TEXT.includes(exportName), `src/index.js must export ${exportName}`);
  }
});

test('Manifest invariant: proactive trigger enforces ignoreSelf: true to prevent loops', () => {
  assert.match(MANIFEST_TEXT, /trigger:/);
  assert.match(MANIFEST_TEXT, /avi:jira:created:issue/);
  assert.match(MANIFEST_TEXT, /avi:jira:updated:issue/);
  assert.match(MANIFEST_TEXT, /ignoreSelf:\s*true/);
  assert.ok(MANIFEST_TEXT.includes('handler: index.onJiraIssueEvent'));
  assert.ok(INDEX_TEXT.includes('onJiraIssueEvent'));
});

test('Manifest invariant: server-side jira:workflowValidator wired to Forge function', () => {
  assert.match(MANIFEST_TEXT, /jira:workflowValidator:/);
  assert.ok(MANIFEST_TEXT.includes('key: qingjiao-pii-transition-gate'));
  assert.ok(MANIFEST_TEXT.includes('function: fn-workflow-validator'));
  assert.ok(MANIFEST_TEXT.includes('handler: index.validateTransitionPiiGate'));
  assert.ok(INDEX_TEXT.includes('validateTransitionPiiGate'));
});

test('Manifest invariant: jira:entityProperty indexes all 5 JQL compliance aliases', () => {
  assert.match(MANIFEST_TEXT, /jira:entityProperty:/);
  assert.ok(MANIFEST_TEXT.includes('propertyKey: qingjiao.compliance'));
  for (const alias of [
    'qingjiaoRiskLevel',
    'qingjiaoRiskScore',
    'qingjiaoPiiCount',
    'qingjiaoVaulted',
    'qingjiaoGateStatus',
  ]) {
    assert.ok(MANIFEST_TEXT.includes(`searchAlias: ${alias}`), `Missing JQL searchAlias ${alias}`);
  }
});

test('Manifest invariant: jira:issueContext live sidebar glance and Marketplace Get Started adminPage', () => {
  assert.match(MANIFEST_TEXT, /jira:issueContext:/);
  assert.ok(MANIFEST_TEXT.includes('function: fn-issue-glance'));
  assert.ok(MANIFEST_TEXT.includes('handler: index.getIssueContextGlance'));
  assert.match(MANIFEST_TEXT, /jira:adminPage:/);
  assert.match(MANIFEST_TEXT, /useAsGetStarted:\s*true/);
});

test('Manifest invariant: least-privilege scopes exclude destructive delete:project / delete:space', () => {
  assert.equal(MANIFEST_TEXT.includes('delete:project:jira'), false);
  assert.equal(MANIFEST_TEXT.includes('delete:space:confluence'), false);
  assert.equal(MANIFEST_TEXT.includes('manage:jira-configuration'), false);
  assert.ok(MANIFEST_TEXT.includes('- storage:app'));
  assert.ok(MANIFEST_TEXT.includes('- read:graph:issue:jira'));
  assert.ok(MANIFEST_TEXT.includes('- read:graph:page:confluence'));
});

test('Security invariant: MCP restoreFromVaultAction NEVER returns raw restoredText to external agent', () => {
  // Ensure the MCP action handler never emits `restoredText:` in its return payload
  const restoreBlockStart = ROVO_ACTIONS_TEXT.indexOf('export async function restoreFromVaultAction');
  assert.ok(restoreBlockStart > -1);
  const restoreBlock = ROVO_ACTIONS_TEXT.slice(restoreBlockStart);
  assert.equal(/restoredText\s*:/.test(restoreBlock), false, 'MCP restore response must never include restoredText');
  assert.ok(restoreBlock.includes('plaintextReturnedToAgent: false'));
});

test('Security invariant: MCP scan & context handlers emit explicit untrusted-data prompt-injection boundary', () => {
  assert.ok(ROVO_ACTIONS_TEXT.includes('untrustedSourceContent: true'));
  assert.ok(ROVO_ACTIONS_TEXT.includes('UNTRUSTED_DATA_NOTICE'));
});

test('Packaging invariant: SKILL.md and Marketplace trust docs (PRIVACY, TERMS, SECURITY, LICENSE) exist', () => {
  assert.match(SKILL_TEXT, /^---\n[\s\S]*name:\s*qingjiao-redact-gateway[\s\S]*---/);
  for (const doc of ['PRIVACY.md', 'TERMS.md', 'SECURITY.md', 'LICENSE', 'README.md']) {
    const p = path.join(ROOT, doc);
    assert.equal(fs.existsSync(p), true, `Missing required trust document: ${doc}`);
    assert.ok(fs.statSync(p).size >= 400, `Trust document ${doc} appears empty or too short`);
  }
});
