import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  ButtonGroup,
  Code,
  CodeBlock,
  DynamicTable,
  EmptyState,
  Heading,
  Inline,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Toggle,
  useProductContext,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import {
  cardStyle,
  categoryLabel,
  formatShortTime,
  headerBarStyle,
  MODE_OPTIONS,
  PROFILE_OPTIONS,
  riskAppearance,
  severityAppearance,
  subtleCardStyle,
} from './uiHelpers.js';

const IssuePanel = () => {
  const context = useProductContext();
  const issueKey = context?.extension?.issue?.key;

  const [profile, setProfile] = useState('strict');
  const [mode, setMode] = useState('TOK');
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [data, setData] = useState(null);
  const [excludedIds, setExcludedIds] = useState({});

  // Tab 2: AI Re-hydration
  const [aiDraft, setAiDraft] = useState('');
  const [restoredResult, setRestoredResult] = useState(null);

  // Tab 3: Teamwork Graph Blast Radius
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphReport, setGraphReport] = useState(null);

  const runScan = useCallback(
    async (nextProfile = profile, nextMode = mode) => {
      if (!issueKey) return;
      setLoading(true);
      setError('');
      try {
        const res = await invoke('scanJiraIssue', {
          issueKey,
          profile: nextProfile,
          mode: nextMode,
        });
        setData(res);
        setExcludedIds({});
      } catch (err) {
        setError(err?.message || 'Failed to scan Jira issue.');
      } finally {
        setLoading(false);
      }
    },
    [issueKey, profile, mode]
  );

  useEffect(() => {
    if (issueKey) {
      runScan(profile, mode);
    }
  }, [issueKey]);

  const handleProfileChange = (option) => {
    const val = option?.value || 'strict';
    setProfile(val);
    runScan(val, mode);
  };

  const handleModeChange = (option) => {
    const val = option?.value || 'TOK';
    setMode(val);
    runScan(profile, val);
  };

  const toggleEntity = (id) => {
    setExcludedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const selectedFindingIds = () => {
    const findings = data?.scan?.findings || [];
    return findings.filter((f) => !excludedIds[f.id]).map((f) => f.id);
  };

  const handleVaultAction = async (applyMode) => {
    if (!issueKey) return;
    setBusyAction(applyMode);
    setError('');
    setNotice('');
    try {
      const res = await invoke('vaultAndRedactJiraIssue', {
        issueKey,
        profile,
        mode,
        selectedFindingIds: selectedFindingIds(),
        applyMode,
        mcpApproved: true,
      });
      setNotice(res.actionMessage);
      await runScan(profile, mode);
    } catch (err) {
      setError(err?.message || 'Vault operation failed.');
    } finally {
      setBusyAction('');
    }
  };

  const handleRestoreToIssue = async () => {
    if (!issueKey) return;
    setBusyAction('restore_issue');
    setError('');
    setNotice('');
    try {
      const res = await invoke('restoreJiraIssue', {
        issueKey,
        writeToDescription: true,
      });
      setNotice(
        `Restored ${res.restoredCount} protected entities back to Jira description (Vault ${res.fingerprint}).`
      );
      await runScan(profile, mode);
    } catch (err) {
      setError(err?.message || 'Failed to restore Jira description.');
    } finally {
      setBusyAction('');
    }
  };

  const handleRehydrateDraft = async (writeToDescription = false) => {
    if (!issueKey || !aiDraft.trim()) return;
    setBusyAction(writeToDescription ? 'rehydrate_write' : 'rehydrate_preview');
    setError('');
    try {
      const res = await invoke('restoreJiraIssue', {
        issueKey,
        customText: aiDraft,
        writeToDescription,
      });
      setRestoredResult(res);
      if (writeToDescription) {
        setNotice(`Re-hydrated draft (${res.restoredCount} tokens) and updated Jira description.`);
      }
    } catch (err) {
      setError(err?.message || 'Re-hydration failed. Lock the issue in Vault first.');
    } finally {
      setBusyAction('');
    }
  };

  const handleBlastRadius = async () => {
    if (!issueKey) return;
    setGraphLoading(true);
    setError('');
    try {
      const res = await invoke('scanJiraBlastRadius', { issueKey, profile });
      setGraphReport(res);
    } catch (err) {
      setError(err?.message || 'Teamwork Graph blast-radius scan failed.');
    } finally {
      setGraphLoading(false);
    }
  };

  const handleToggleMcp = async (nextApproved) => {
    if (!issueKey) return;
    setBusyAction('toggle_mcp');
    setError('');
    try {
      await invoke('toggleMcpApproval', {
        resourceId: issueKey,
        approved: nextApproved,
      });
      setNotice(
        nextApproved
          ? 'Human-in-the-Loop gate APPROVED: Rovo & MCP clients may now read sanitized context.'
          : 'Human-in-the-Loop gate REVOKED: Rovo & MCP clients are blocked from reading this issue.'
      );
      await runScan(profile, mode);
    } catch (err) {
      setError(err?.message || 'Failed to update MCP access gate.');
    } finally {
      setBusyAction('');
    }
  };

  const handlePurgeVault = async () => {
    if (!issueKey) return;
    setBusyAction('purge_vault');
    setError('');
    try {
      await invoke('purgeVault', { resourceId: issueKey });
      setNotice('Destroyed AES-256-GCM vault envelope permanently (Right to Erasure logged).');
      await runScan(profile, mode);
    } catch (err) {
      setError(err?.message || 'Failed to purge vault.');
    } finally {
      setBusyAction('');
    }
  };

  if (!issueKey || loading) {
    return (
      <Box xcss={cardStyle}>
        <Inline alignBlock="center" space="space.150">
          <Spinner size="medium" />
          <Text>Scanning {issueKey || 'Jira issue'} inside Atlassian Forge (Zero Data Egress)...</Text>
        </Inline>
      </Box>
    );
  }

  const scan = data?.scan || { findings: [], riskScore: 0, riskLevel: 'CLEAN', totalFindings: 0 };
  const vault = data?.vault || null;
  const activeCount = scan.findings.filter((f) => !excludedIds[f.id]).length;

  const entityHead = {
    cells: [
      { key: 'include', content: 'Redact', width: 9 },
      { key: 'type', content: 'Entity & Regulation', width: 31 },
      { key: 'masked', content: 'Masked', width: 18 },
      { key: 'token', content: 'Replacement Token', width: 26 },
      { key: 'sev', content: 'Severity', width: 16 },
    ],
  };

  const entityRows = scan.findings.map((f) => ({
    key: f.id,
    cells: [
      {
        key: 'include',
        content: (
          <Toggle
            id={`toggle-${f.id}`}
            isChecked={!excludedIds[f.id]}
            isDisabled={f.nonVaultable}
            onChange={() => toggleEntity(f.id)}
          />
        ),
      },
      {
        key: 'type',
        content: (
          <Stack space="space.025">
            <Inline space="space.075" alignBlock="center" shouldWrap>
              <Text weight="semibold">{f.type}</Text>
              <Lozenge appearance="default">{categoryLabel(f.category)}</Lozenge>
            </Inline>
            <Text size="small">{f.regulation}</Text>
          </Stack>
        ),
      },
      {
        key: 'masked',
        content: <Code>{f.maskedPreview}</Code>,
      },
      {
        key: 'token',
        content: (
          <Code>
            {f.nonVaultable
              ? f.token
              : mode === 'PART'
                ? f.partialValue
                : mode === 'IRR'
                  ? `[REDACTED_${f.type}]`
                  : f.token}
          </Code>
        ),
      },
      {
        key: 'sev',
        content: (
          <Lozenge appearance={severityAppearance(f.severity)} isBold={f.severity === 'CRITICAL'}>
            {f.nonVaultable ? 'PCI 3.3.1' : f.severity}
          </Lozenge>
        ),
      },
    ],
  }));

  const graphHead = {
    cells: [
      { key: 'item', content: 'Connected Work Item' },
      { key: 'via', content: 'Source' },
      { key: 'risk', content: 'Exposure' },
      { key: 'overlap', content: 'Shared PII/PHI' },
    ],
  };

  const graphRows = (graphReport?.nodes || []).map((n) => ({
    key: `${n.resourceType}-${n.resourceId}`,
    cells: [
      {
        key: 'item',
        content: (
          <Stack space="space.025">
            <Text weight="semibold">{n.title}</Text>
            <Text size="small">{`${n.resourceType} · ${n.resourceId}`}</Text>
          </Stack>
        ),
      },
      {
        key: 'via',
        content: <Lozenge appearance="inprogress">{n.discoveredVia}</Lozenge>,
      },
      {
        key: 'risk',
        content: (
          <Lozenge appearance={riskAppearance(n.riskLevel)}>
            {`${n.riskLevel} (${n.totalFindings})`}
          </Lozenge>
        ),
      },
      {
        key: 'overlap',
        content:
          n.overlapCount > 0 ? (
            <Lozenge appearance="removed" isBold>
              {`${n.overlapCount} MATCHED`}
            </Lozenge>
          ) : (
            <Lozenge appearance="success">0 Shared</Lozenge>
          ),
      },
    ],
  }));

  return (
    <Stack space="space.200">
      {/* Zero-Egress Header Bar */}
      <Box xcss={headerBarStyle}>
        <Stack space="space.150">
          <Inline spread="space-between" alignBlock="center" shouldWrap>
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Heading as="h4">QingJiao Redact Vault</Heading>
              <Lozenge appearance="success" isBold>Zero Data Egress</Lozenge>
              <Lozenge appearance={riskAppearance(scan.riskLevel)} isBold>
                {`${scan.riskLevel} · ${scan.riskScore}/100`}
              </Lozenge>
              {vault && (
                <Lozenge appearance={vault.mcpApproved ? 'inprogress' : 'moved'}>
                  {vault.mcpApproved ? 'MCP Approved' : 'MCP Blocked'}
                </Lozenge>
              )}
            </Inline>
            <Button appearance="subtle" onClick={() => runScan(profile, mode)} isDisabled={Boolean(busyAction)}>
              Rescan
            </Button>
          </Inline>

          <ProgressBar
            value={Math.min(1, (scan.riskScore || 0) / 100)}
            appearance={scan.riskScore >= 45 ? 'default' : 'success'}
          />

          <Inline space="space.150" shouldWrap>
            <Box>
              <Select
                inputId="profile-select"
                options={PROFILE_OPTIONS}
                value={PROFILE_OPTIONS.find((p) => p.value === profile)}
                onChange={handleProfileChange}
              />
            </Box>
            <Box>
              <Select
                inputId="mode-select"
                options={MODE_OPTIONS}
                value={MODE_OPTIONS.find((m) => m.value === mode)}
                onChange={handleModeChange}
              />
            </Box>
          </Inline>
        </Stack>
      </Box>

      {error && (
        <SectionMessage appearance="error" title="Operation Notice">
          <Text>{error}</Text>
        </SectionMessage>
      )}
      {notice && (
        <SectionMessage appearance="confirmation" title="Vault Updated">
          <Text>{notice}</Text>
        </SectionMessage>
      )}
      {scan.nonVaultableCount > 0 && (
        <SectionMessage
          appearance="warning"
          title={`PCI DSS v4.0 §3.3.1 Enforced (${scan.nonVaultableCount} Sensitive Auth Data items)`}
        >
          <Text>
            Detected CVV/PIN values are automatically marked for irreversible purge and will NEVER be written into the
            reversible encrypted vault.
          </Text>
        </SectionMessage>
      )}

      <Tabs id="qingjiao-issue-tabs">
        <TabList>
          <Tab>
            Scan &amp; Redact <Badge>{scan.totalFindings}</Badge>
          </Tab>
          <Tab>AI Re-Hydration</Tab>
          <Tab>Teamwork Graph Blast Radius</Tab>
          <Tab>Vault &amp; MCP Gate</Tab>
        </TabList>

        {/* TAB 1: SCAN & REDACT */}
        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.200">
              {scan.totalFindings === 0 ? (
                <EmptyState
                  header="No regulated PII, PHI, or secrets detected"
                  description={`Zero sensitive entities matched under ${scan.profileLabel}. Switch compliance profile above or add clinical/legal/payment details to test live redaction.`}
                />
              ) : (
                <>
                  <DynamicTable
                    head={entityHead}
                    rows={entityRows}
                    rowsPerPage={8}
                    emptyView="No findings."
                  />

                  <Box xcss={subtleCardStyle}>
                    <Stack space="space.100">
                      <Inline spread="space-between" alignBlock="center">
                        <Text weight="bold">AI / MCP Safe Sanitized Preview</Text>
                        <Text size="small">
                          {`${activeCount}/${scan.totalFindings} selected · Runs 100% on Atlassian`}
                        </Text>
                      </Inline>
                      <CodeBlock text={data?.previewRedactedText || ''} language="text" />
                    </Stack>
                  </Box>

                  <ButtonGroup>
                    <Button
                      appearance="primary"
                      isDisabled={Boolean(busyAction) || activeCount === 0}
                      onClick={() => handleVaultAction('vault_only')}
                    >
                      {busyAction === 'vault_only' ? 'Encrypting Vault...' : 'Lock Vault & Approve MCP'}
                    </Button>
                    <Button
                      appearance="warning"
                      isDisabled={Boolean(busyAction) || activeCount === 0}
                      onClick={() => handleVaultAction('replace_description')}
                    >
                      {busyAction === 'replace_description'
                        ? 'Redacting...'
                        : 'Redact Jira Description (Reversible)'}
                    </Button>
                    <Button
                      appearance="default"
                      isDisabled={Boolean(busyAction) || activeCount === 0}
                      onClick={() => handleVaultAction('post_comment')}
                    >
                      Post Safe AI Comment
                    </Button>
                    {vault && (
                      <Button
                        appearance="subtle"
                        isDisabled={Boolean(busyAction)}
                        onClick={handleRestoreToIssue}
                      >
                        Restore Original Description
                      </Button>
                    )}
                  </ButtonGroup>
                </>
              )}
            </Stack>
          </Box>
        </TabPanel>

        {/* TAB 2: AI DRAFT RE-HYDRATION */}
        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <SectionMessage appearance="information" title="Zero-Trust AI Re-Hydration">
                <Text>
                  Let Rovo, Claude, or Cursor reason over sanitized placeholders like{' '}
                  <Code>{'{{PATIENT_NAME_0001}}'}</Code>. Paste the AI-drafted summary or reply below to restore real
                  entities locally inside Atlassian without exposing plaintext back to the LLM.
                </Text>
              </SectionMessage>

              <TextArea
                id="ai-rehydrate-input"
                placeholder="Paste AI output containing {{ENTITY_0001}} placeholders..."
                value={aiDraft}
                onChange={(e) => setAiDraft(e.target.value)}
                minimumRows={5}
              />

              <ButtonGroup>
                <Button
                  appearance="primary"
                  isDisabled={!vault || !aiDraft.trim() || Boolean(busyAction)}
                  onClick={() => handleRehydrateDraft(false)}
                >
                  Restore Locally (Preview)
                </Button>
                <Button
                  appearance="default"
                  isDisabled={!vault || !aiDraft.trim() || Boolean(busyAction)}
                  onClick={() => handleRehydrateDraft(true)}
                >
                  Restore &amp; Save to Jira Description
                </Button>
                {vault?.redactedText && (
                  <Button appearance="subtle" onClick={() => setAiDraft(vault.redactedText)}>
                    Load Vaulted Sanitized Text
                  </Button>
                )}
              </ButtonGroup>

              {!vault && (
                <Text size="small">Lock this issue in the encrypted vault on Tab 1 before re-hydrating drafts.</Text>
              )}

              {restoredResult && (
                <Box xcss={cardStyle}>
                  <Stack space="space.100">
                    <Inline space="space.100" alignBlock="center">
                      <Lozenge appearance="success" isBold>
                        {`Restored ${restoredResult.restoredCount} Tokens`}
                      </Lozenge>
                      <Text size="small">{`Vault Fingerprint: ${restoredResult.fingerprint}`}</Text>
                    </Inline>
                    <CodeBlock text={restoredResult.restoredText} language="text" />
                  </Stack>
                </Box>
              )}
            </Stack>
          </Box>
        </TabPanel>

        {/* TAB 3: TEAMWORK GRAPH BLAST RADIUS */}
        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Inline spread="space-between" alignBlock="center" shouldWrap>
                <Stack space="space.025">
                  <Text weight="bold">Cross-Product Privacy Blast Radius (Teamwork Graph)</Text>
                  <Text size="small">
                    Traverses connected Jira issues and Confluence pages via Atlassian Teamwork Graph to locate shared
                    unredacted PII/PHI exposure.
                  </Text>
                </Stack>
                <Button appearance="primary" onClick={handleBlastRadius} isDisabled={graphLoading}>
                  {graphLoading ? 'Scanning Graph...' : 'Scan Blast Radius'}
                </Button>
              </Inline>

              {graphLoading && (
                <Inline space="space.100" alignBlock="center">
                  <Spinner size="small" />
                  <Text>Querying Teamwork Graph &amp; scanning linked work items in-sandbox...</Text>
                </Inline>
              )}

              {graphReport && (
                <Stack space="space.150">
                  <Inline space="space.100" shouldWrap>
                    <Lozenge appearance="inprogress">{`Engine: ${graphReport.graphSource}`}</Lozenge>
                    <Lozenge appearance="default">{`Scanned: ${graphReport.scannedCount} Nodes`}</Lozenge>
                    <Lozenge appearance={graphReport.exposedCount > 0 ? 'moved' : 'success'}>
                      {`Exposed: ${graphReport.exposedCount}`}
                    </Lozenge>
                    <Lozenge appearance={graphReport.overlappingCount > 0 ? 'removed' : 'success'} isBold>
                      {`Shared PII Spread: ${graphReport.overlappingCount}`}
                    </Lozenge>
                  </Inline>

                  <DynamicTable
                    head={graphHead}
                    rows={graphRows}
                    rowsPerPage={8}
                    emptyView="No connected Jira issues or Confluence pages found yet."
                  />
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        {/* TAB 4: VAULT & ZERO-TRUST MCP GATE */}
        <TabPanel>
          <Box paddingBlockStart="space.150">
            {!vault ? (
              <EmptyState
                header="No AES-256-GCM Vault locked for this issue yet"
                description="Review findings on Tab 1 and click 'Lock Vault & Approve MCP' to create an encrypted, reversible Forge Vault."
              />
            ) : (
              <Box xcss={cardStyle}>
                <Stack space="space.150">
                  <Inline spread="space-between" alignBlock="center" shouldWrap>
                    <Heading as="h5">Encrypted Vault Envelope ({vault.encryption?.version})</Heading>
                    <Lozenge appearance="success" isBold>
                      {`${vault.encryption?.algorithm} · ${vault.encryption?.kdf}`}
                    </Lozenge>
                  </Inline>

                  <Inline space="space.200" shouldWrap>
                    <Stack space="space.025">
                      <Text size="small">Ciphertext Fingerprint</Text>
                      <Code>{vault.encryption?.fingerprint}</Code>
                    </Stack>
                    <Stack space="space.025">
                      <Text size="small">One-Time MCP Restore Approval Code</Text>
                      <Code>{vault.approvalCode}</Code>
                    </Stack>
                    <Stack space="space.025">
                      <Text size="small">Protected Tokens</Text>
                      <Text weight="bold">{`${vault.vaultedTokenCount} vaulted / ${vault.purgedCount} purged`}</Text>
                    </Stack>
                    <Stack space="space.025">
                      <Text size="small">Last Updated</Text>
                      <Text>{formatShortTime(vault.updatedAt)}</Text>
                    </Stack>
                  </Inline>

                  <SectionMessage
                    appearance={vault.mcpApproved ? 'confirmation' : 'warning'}
                    title={
                      vault.mcpApproved
                        ? 'Zero-Trust MCP Gate: APPROVED (Sanitized Context Only)'
                        : 'Zero-Trust MCP Gate: BLOCKED (Human Approval Required)'
                    }
                  >
                    <Text>
                      Rovo Agents and external MCP clients (Claude / Cursor / Codex) calling{' '}
                      <Code>get-sanitized-context</Code> can only read placeholder text when approved. To call{' '}
                      <Code>restore-from-vault</Code>, agents must supply the human approval code{' '}
                      <Code>{vault.approvalCode}</Code>.
                    </Text>
                  </SectionMessage>

                  <ButtonGroup>
                    <Button
                      appearance={vault.mcpApproved ? 'warning' : 'primary'}
                      isDisabled={Boolean(busyAction)}
                      onClick={() => handleToggleMcp(!vault.mcpApproved)}
                    >
                      {vault.mcpApproved ? 'Revoke AI / MCP Access' : 'Approve AI / MCP Access'}
                    </Button>
                    <Button
                      appearance="danger"
                      isDisabled={Boolean(busyAction)}
                      onClick={handlePurgeVault}
                    >
                      Destroy Vault (Irreversible Erasure)
                    </Button>
                  </ButtonGroup>
                </Stack>
              </Box>
            )}
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <IssuePanel />
  </React.StrictMode>
);
