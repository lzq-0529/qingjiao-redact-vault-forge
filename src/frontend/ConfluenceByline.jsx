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

const ConfluenceByline = () => {
  const context = useProductContext();
  const pageId = context?.extension?.content?.id ? String(context.extension.content.id) : '';

  const [profile, setProfile] = useState('strict');
  const [mode, setMode] = useState('TOK');
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [data, setData] = useState(null);
  const [excludedIds, setExcludedIds] = useState({});

  const [aiDraft, setAiDraft] = useState('');
  const [restoredResult, setRestoredResult] = useState(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphReport, setGraphReport] = useState(null);

  const runScan = useCallback(
    async (nextProfile = profile, nextMode = mode) => {
      if (!pageId) return;
      setLoading(true);
      setError('');
      try {
        const res = await invoke('scanConfluencePage', {
          pageId,
          profile: nextProfile,
          mode: nextMode,
        });
        setData(res);
        setExcludedIds({});
      } catch (err) {
        setError(err?.message || 'Failed to scan Confluence page.');
      } finally {
        setLoading(false);
      }
    },
    [pageId, profile, mode]
  );

  useEffect(() => {
    if (pageId) {
      runScan(profile, mode);
    }
  }, [pageId]);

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

  const selectedFindingIds = () => {
    const findings = data?.scan?.findings || [];
    return findings.filter((f) => !excludedIds[f.id]).map((f) => f.id);
  };

  const handleVaultPage = async (replacePageBody) => {
    if (!pageId) return;
    setBusyAction(replacePageBody ? 'replace_page' : 'vault_only');
    setError('');
    setNotice('');
    try {
      const res = await invoke('vaultAndRedactConfluencePage', {
        pageId,
        profile,
        mode,
        selectedFindingIds: selectedFindingIds(),
        replacePageBody,
        mcpApproved: true,
      });
      setNotice(res.actionMessage);
      await runScan(profile, mode);
    } catch (err) {
      setError(err?.message || 'Failed to vault Confluence page.');
    } finally {
      setBusyAction('');
    }
  };

  const handleRestorePage = async (replacePageBody = true) => {
    if (!pageId) return;
    setBusyAction('restore_page');
    setError('');
    setNotice('');
    try {
      const res = await invoke('restoreConfluencePage', {
        pageId,
        customText: replacePageBody ? '' : aiDraft,
        replacePageBody,
      });
      if (replacePageBody) {
        setNotice(`Restored ${res.restoredCount} protected entities back to Confluence page.`);
        await runScan(profile, mode);
      } else {
        setRestoredResult(res);
      }
    } catch (err) {
      setError(err?.message || 'Restore failed. Lock this page in Vault first.');
    } finally {
      setBusyAction('');
    }
  };

  const handleBlastRadius = async () => {
    if (!pageId) return;
    setGraphLoading(true);
    setError('');
    try {
      const res = await invoke('scanConfluenceBlastRadius', { pageId, profile });
      setGraphReport(res);
    } catch (err) {
      setError(err?.message || 'Blast-radius scan failed.');
    } finally {
      setGraphLoading(false);
    }
  };

  const handleToggleMcp = async (approved) => {
    if (!pageId) return;
    setBusyAction('toggle_mcp');
    try {
      await invoke('toggleMcpApproval', { resourceId: `page:${pageId}`, approved });
      setNotice(approved ? 'MCP & Rovo access APPROVED.' : 'MCP & Rovo access REVOKED.');
      await runScan(profile, mode);
    } catch (err) {
      setError(err?.message || 'Failed to update MCP access.');
    } finally {
      setBusyAction('');
    }
  };

  if (!pageId || loading) {
    return (
      <Box xcss={cardStyle}>
        <Inline alignBlock="center" space="space.150">
          <Spinner size="medium" />
          <Text>Scanning Confluence page strictly inside Atlassian Forge (Zero Egress)...</Text>
        </Inline>
      </Box>
    );
  }

  const scan = data?.scan || { findings: [], riskScore: 0, riskLevel: 'CLEAN', totalFindings: 0 };
  const vault = data?.vault || null;
  const activeCount = scan.findings.filter((f) => !excludedIds[f.id]).length;

  const entityHead = {
    cells: [
      { key: 'inc', content: 'On', width: 12 },
      { key: 'type', content: 'Entity & Severity', width: 42 },
      { key: 'masked', content: 'Masked → Token', width: 46 },
    ],
  };

  const entityRows = scan.findings.map((f) => ({
    key: f.id,
    cells: [
      {
        key: 'inc',
        content: (
          <Toggle
            id={`conf-toggle-${f.id}`}
            isChecked={!excludedIds[f.id]}
            isDisabled={f.nonVaultable}
            onChange={() => setExcludedIds((prev) => ({ ...prev, [f.id]: !prev[f.id] }))}
          />
        ),
      },
      {
        key: 'type',
        content: (
          <Stack space="space.025">
            <Inline space="space.050" alignBlock="center" shouldWrap>
              <Text weight="semibold">{f.type}</Text>
              <Lozenge appearance={severityAppearance(f.severity)} isBold={f.severity === 'CRITICAL'}>
                {f.nonVaultable ? 'PCI 3.3.1' : f.severity}
              </Lozenge>
            </Inline>
            <Text size="small">{categoryLabel(f.category)}</Text>
          </Stack>
        ),
      },
      {
        key: 'masked',
        content: (
          <Stack space="space.025">
            <Code>{f.maskedPreview}</Code>
            <Code>{f.nonVaultable ? f.token : mode === 'PART' ? f.partialValue : f.token}</Code>
          </Stack>
        ),
      },
    ],
  }));

  return (
    <Stack space="space.200">
      <Box xcss={headerBarStyle}>
        <Stack space="space.150">
          <Inline spread="space-between" alignBlock="center" shouldWrap>
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Heading as="h4">QingJiao Redact Vault</Heading>
              <Lozenge appearance="success" isBold>Zero Data Egress</Lozenge>
              <Lozenge appearance={riskAppearance(scan.riskLevel)} isBold>
                {`${scan.riskLevel} · ${scan.riskScore}/100`}
              </Lozenge>
            </Inline>
            <Button appearance="subtle" onClick={() => runScan(profile, mode)}>
              Rescan
            </Button>
          </Inline>
          <ProgressBar
            value={Math.min(1, (scan.riskScore || 0) / 100)}
            appearance={scan.riskScore >= 45 ? 'default' : 'success'}
          />
          <Inline space="space.100" shouldWrap>
            <Box>
              <Select
                inputId="conf-profile"
                options={PROFILE_OPTIONS}
                value={PROFILE_OPTIONS.find((p) => p.value === profile)}
                onChange={handleProfileChange}
              />
            </Box>
            <Box>
              <Select
                inputId="conf-mode"
                options={MODE_OPTIONS}
                value={MODE_OPTIONS.find((m) => m.value === mode)}
                onChange={handleModeChange}
              />
            </Box>
          </Inline>
        </Stack>
      </Box>

      {error && (
        <SectionMessage appearance="error" title="Error">
          <Text>{error}</Text>
        </SectionMessage>
      )}
      {notice && (
        <SectionMessage appearance="confirmation" title="Success">
          <Text>{notice}</Text>
        </SectionMessage>
      )}

      <Tabs id="qingjiao-confluence-tabs">
        <TabList>
          <Tab>
            Page Scan <Badge>{scan.totalFindings}</Badge>
          </Tab>
          <Tab>AI Re-Hydration</Tab>
          <Tab>Graph Blast Radius</Tab>
          <Tab>Vault Gate</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              {scan.totalFindings === 0 ? (
                <EmptyState
                  header="Page is privacy-clean"
                  description="No sensitive HIPAA PHI, Legal PII, PCI payment data, or secrets detected on this Confluence page."
                />
              ) : (
                <>
                  <DynamicTable head={entityHead} rows={entityRows} rowsPerPage={6} />
                  <Box xcss={subtleCardStyle}>
                    <Stack space="space.075">
                      <Text weight="bold">AI / MCP Safe Page Preview</Text>
                      <CodeBlock text={data?.previewRedactedText || ''} language="text" />
                    </Stack>
                  </Box>
                  <ButtonGroup>
                    <Button
                      appearance="primary"
                      isDisabled={Boolean(busyAction) || activeCount === 0}
                      onClick={() => handleVaultPage(false)}
                    >
                      Lock Vault &amp; Approve MCP
                    </Button>
                    <Button
                      appearance="warning"
                      isDisabled={Boolean(busyAction) || activeCount === 0}
                      onClick={() => handleVaultPage(true)}
                    >
                      Redact Page In-Place (Reversible)
                    </Button>
                    {vault && (
                      <Button appearance="subtle" onClick={() => handleRestorePage(true)}>
                        Restore Original Page
                      </Button>
                    )}
                  </ButtonGroup>
                </>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <TextArea
                id="conf-ai-draft"
                placeholder="Paste Rovo or external MCP AI output containing {{ENTITY_0001}} tokens..."
                value={aiDraft}
                onChange={(e) => setAiDraft(e.target.value)}
                minimumRows={4}
              />
              <ButtonGroup>
                <Button
                  appearance="primary"
                  isDisabled={!vault || !aiDraft.trim()}
                  onClick={() => handleRestorePage(false)}
                >
                  Restore Locally
                </Button>
                {vault?.redactedText && (
                  <Button appearance="subtle" onClick={() => setAiDraft(vault.redactedText)}>
                    Load Vaulted Text
                  </Button>
                )}
              </ButtonGroup>
              {restoredResult && <CodeBlock text={restoredResult.restoredText} language="text" />}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Button appearance="primary" onClick={handleBlastRadius} isDisabled={graphLoading}>
                {graphLoading ? 'Scanning Teamwork Graph...' : 'Run Teamwork Graph Blast Radius'}
              </Button>
              {graphReport && (
                <Stack space="space.100">
                  <Inline space="space.100" shouldWrap>
                    <Lozenge appearance="inprogress">{graphReport.graphSource}</Lozenge>
                    <Lozenge appearance="default">{`Nodes: ${graphReport.scannedCount}`}</Lozenge>
                    <Lozenge appearance={graphReport.overlappingCount > 0 ? 'removed' : 'success'} isBold>
                      {`Shared PII Spread: ${graphReport.overlappingCount}`}
                    </Lozenge>
                  </Inline>
                  <DynamicTable
                    head={{
                      cells: [
                        { key: 't', content: 'Connected Item' },
                        { key: 'r', content: 'Risk' },
                        { key: 'o', content: 'Shared PII' },
                      ],
                    }}
                    rows={(graphReport.nodes || []).map((n) => ({
                      key: `${n.resourceType}-${n.resourceId}`,
                      cells: [
                        { key: 't', content: `${n.title} (${n.resourceId})` },
                        {
                          key: 'r',
                          content: (
                            <Lozenge appearance={riskAppearance(n.riskLevel)}>
                              {`${n.riskLevel} (${n.totalFindings})`}
                            </Lozenge>
                          ),
                        },
                        {
                          key: 'o',
                          content: (
                            <Lozenge appearance={n.overlapCount > 0 ? 'removed' : 'success'}>
                              {n.overlapCount}
                            </Lozenge>
                          ),
                        },
                      ],
                    }))}
                  />
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            {!vault ? (
              <EmptyState
                header="No Vault record yet"
                description="Lock this Confluence page on Tab 1 to enable AES-256-GCM encrypted reversible storage and Human-in-the-Loop MCP approval."
              />
            ) : (
              <Box xcss={cardStyle}>
                <Stack space="space.100">
                  <Inline space="space.100" alignBlock="center" shouldWrap>
                    <Lozenge appearance="success" isBold>{vault.encryption?.algorithm}</Lozenge>
                    <Text size="small">{`Fingerprint: ${vault.encryption?.fingerprint}`}</Text>
                    <Text size="small">{`Updated: ${formatShortTime(vault.updatedAt)}`}</Text>
                  </Inline>
                  <Inline space="space.100" alignBlock="center">
                    <Text weight="semibold">MCP Restore Approval Code:</Text>
                    <Code>{vault.approvalCode}</Code>
                  </Inline>
                  <Button
                    appearance={vault.mcpApproved ? 'warning' : 'primary'}
                    onClick={() => handleToggleMcp(!vault.mcpApproved)}
                  >
                    {vault.mcpApproved ? 'Revoke AI / MCP Access' : 'Approve AI / MCP Access'}
                  </Button>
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
    <ConfluenceByline />
  </React.StrictMode>
);
