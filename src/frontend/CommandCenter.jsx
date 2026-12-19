import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  BarChart,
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
} from '@forge/react';
import { invoke } from '@forge/bridge';
import {
  cardStyle,
  categoryLabel,
  formatShortTime,
  headerBarStyle,
  kpiCardStyle,
  MODE_OPTIONS,
  PROFILE_OPTIONS,
  riskAppearance,
  severityAppearance,
  subtleCardStyle,
} from './uiHelpers.js';

const CommandCenter = () => {
  const [loading, setLoading] = useState(true);
  const [dashboard, setDashboard] = useState(null);
  const [demoSamples, setDemoSamples] = useState([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Interactive Playground state
  const [playProfile, setPlayProfile] = useState('hipaa');
  const [playMode, setPlayMode] = useState('TOK');
  const [playText, setPlayText] = useState('');
  const [playResult, setPlayResult] = useState(null);
  const [playRestoreText, setPlayRestoreText] = useState('');
  const [playRestored, setPlayRestored] = useState(null);
  const [busy, setBusy] = useState('');

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [cfg, dash] = await Promise.all([invoke('getConfig'), invoke('getDashboardData')]);
      setDemoSamples(cfg?.demoSamples || []);
      setDashboard(dash);
      if (!playText && cfg?.demoSamples?.[0]) {
        setPlayText(cfg.demoSamples[0].text);
        setPlayProfile(cfg.demoSamples[0].profile);
      }
    } catch (err) {
      setError(err?.message || 'Failed to load Command Center.');
    } finally {
      setLoading(false);
    }
  }, [playText]);

  useEffect(() => {
    loadAll();
  }, []);

  const loadSample = (sample) => {
    setPlayText(sample.text);
    setPlayProfile(sample.profile);
    setPlayResult(null);
    setPlayRestored(null);
    setNotice(`Loaded synthetic ${sample.title} test case.`);
  };

  const handlePlaygroundRun = async (persistToVault) => {
    if (!playText.trim()) return;
    setBusy(persistToVault ? 'vault' : 'scan');
    setError('');
    setNotice('');
    try {
      const res = await invoke('playgroundScanAndVault', {
        text: playText,
        profile: playProfile,
        mode: playMode,
        persistToVault,
        resourceId: `sandbox:${playProfile}`,
        title: `Playground (${playProfile.toUpperCase()})`,
      });
      setPlayResult(res);
      setPlayRestoreText(res.redactedText || '');
      setPlayRestored(null);
      if (persistToVault) {
        setNotice(
          `Locked ${res.vaultedTokenCount} reversible tokens in Forge AES-256-GCM Vault (${res.purgedCount} PCI SAD items purged irreversibly).`
        );
        const dash = await invoke('getDashboardData');
        setDashboard(dash);
      }
    } catch (err) {
      setError(err?.message || 'Playground scan failed.');
    } finally {
      setBusy('');
    }
  };

  const handlePlaygroundRestore = async () => {
    if (!playRestoreText.trim()) return;
    setBusy('restore');
    setError('');
    try {
      const res = await invoke('playgroundRestore', {
        resourceId: `sandbox:${playProfile}`,
        redactedText: playRestoreText,
      });
      setPlayRestored(res);
      const dash = await invoke('getDashboardData');
      setDashboard(dash);
    } catch (err) {
      setError(err?.message || 'Lock the sample into Vault first before restoring.');
    } finally {
      setBusy('');
    }
  };

  const handleSeedJiraTicket = async (sampleId) => {
    setBusy(`seed_${sampleId}`);
    setError('');
    setNotice('');
    try {
      const res = await invoke('seedDemoTicket', { sampleId });
      setNotice(
        `Created real demo Jira ticket ${res.issueKey} in project ${res.projectKey}! Open ${res.issueKey} to test the QingJiao Redact Vault Issue Panel, Teamwork Graph Blast Radius, and Rovo Agent.`
      );
    } catch (err) {
      setError(err?.message || 'Could not seed demo Jira ticket.');
    } finally {
      setBusy('');
    }
  };

  const handleInventoryToggle = async (resourceId, nextApproved) => {
    setBusy(`mcp_${resourceId}`);
    try {
      await invoke('toggleMcpApproval', { resourceId, approved: nextApproved });
      const dash = await invoke('getDashboardData');
      setDashboard(dash);
    } catch (err) {
      setError(err?.message || 'Failed to update MCP gate.');
    } finally {
      setBusy('');
    }
  };

  const handleInventoryPurge = async (resourceId) => {
    setBusy(`purge_${resourceId}`);
    try {
      await invoke('purgeVault', { resourceId });
      const dash = await invoke('getDashboardData');
      setDashboard(dash);
      setNotice(`Permanently erased encrypted vault for ${resourceId}.`);
    } catch (err) {
      setError(err?.message || 'Failed to purge vault.');
    } finally {
      setBusy('');
    }
  };

  if (loading && !dashboard) {
    return (
      <Box padding="space.300">
        <Inline space="space.150" alignBlock="center">
          <Spinner size="large" />
          <Text>Loading QingJiao Privacy Command Center (Zero-Egress Forge Storage)...</Text>
        </Inline>
      </Box>
    );
  }

  const totals = dashboard?.totals || {
    vaultedDocuments: 0,
    mcpApprovedCount: 0,
    totalEntitiesRedacted: 0,
    totalTokensVaulted: 0,
    totalSadPurged: 0,
  };
  const integrity = dashboard?.auditIntegrity || { valid: true, checkedCount: 0 };
  const categoryData = Object.entries(dashboard?.categoryTotals || {}).map(([cat, val]) => ({
    xAxis: categoryLabel(cat),
    value: val,
    category: categoryLabel(cat),
  }));

  return (
    <Box padding="space.300">
      <Stack space="space.300">
        {/* Executive Trust Header */}
        <Box xcss={headerBarStyle}>
          <Stack space="space.100">
            <Inline spread="space-between" alignBlock="center" shouldWrap>
              <Stack space="space.050">
                <Inline space="space.100" alignBlock="center" shouldWrap>
                  <Heading as="h2">QingJiao Privacy Command Center</Heading>
                  <Lozenge appearance="success" isBold>100% Runs on Atlassian</Lozenge>
                  <Lozenge appearance="inprogress" isBold>Zero Data Egress</Lozenge>
                  <Lozenge appearance={integrity.valid ? 'success' : 'removed'} isBold>
                    {integrity.valid
                      ? `Audit Chain Verified (${integrity.checkedCount})`
                      : 'Audit Chain Tamper Alert'}
                  </Lozenge>
                </Inline>
                <Text>
                  Reversible PII/PHI Firewall, AES-256-GCM Forge Vault, Teamwork Graph Blast-Radius Scanner &amp;
                  Zero-Trust Rovo MCP Gateway for Healthcare (HIPAA), Legal (FRCP 5.2), Finance (PCI DSS v4.0), and
                  DevSecOps.
                </Text>
              </Stack>
              <Button appearance="subtle" onClick={loadAll}>
                Refresh Telemetry
              </Button>
            </Inline>
          </Stack>
        </Box>

        {error && (
          <SectionMessage appearance="error" title="Action Error">
            <Text>{error}</Text>
          </SectionMessage>
        )}
        {notice && (
          <SectionMessage appearance="confirmation" title="Update">
            <Text>{notice}</Text>
          </SectionMessage>
        )}

        {/* Executive KPI Cards */}
        <Inline space="space.200" shouldWrap>
          <Box xcss={kpiCardStyle}>
            <Stack space="space.050">
              <Text size="small">Vaulted Documents</Text>
              <Heading as="h2">{String(totals.vaultedDocuments)}</Heading>
              <Lozenge appearance="inprogress">{`${totals.mcpApprovedCount} MCP Approved`}</Lozenge>
            </Stack>
          </Box>
          <Box xcss={kpiCardStyle}>
            <Stack space="space.050">
              <Text size="small">PII / PHI Neutralized</Text>
              <Heading as="h2">{String(totals.totalEntitiesRedacted)}</Heading>
              <Lozenge appearance="success">{`${totals.totalTokensVaulted} Reversible Tokens`}</Lozenge>
            </Stack>
          </Box>
          <Box xcss={kpiCardStyle}>
            <Stack space="space.050">
              <Text size="small">PCI 3.3.1 SAD Purged</Text>
              <Heading as="h2">{String(totals.totalSadPurged)}</Heading>
              <Lozenge appearance="moved">Never Stored in Vault</Lozenge>
            </Stack>
          </Box>
          <Box xcss={kpiCardStyle}>
            <Stack space="space.050">
              <Text size="small">Vault Cryptography</Text>
              <Heading as="h4">AES-256-GCM</Heading>
              <Lozenge appearance="success">HKDF-SHA256 · 0 Egress</Lozenge>
            </Stack>
          </Box>
        </Inline>

        <Tabs id="command-center-tabs">
          <TabList>
            <Tab>Interactive Playground &amp; 1-Click Demo</Tab>
            <Tab>
              Vaulted Inventory <Badge>{(dashboard?.vaultedItems || []).length}</Badge>
            </Tab>
            <Tab>
              Tamper-Evident Audit Chain <Badge>{(dashboard?.recentAudit || []).length}</Badge>
            </Tab>
            <Tab>Rovo Agent &amp; MCP (SKILL.md)</Tab>
          </TabList>

          {/* TAB 1: INTERACTIVE PLAYGROUND & 1-CLICK JIRA DEMO SEEDER */}
          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                <Box xcss={cardStyle}>
                  <Stack space="space.150">
                    <Heading as="h4">1-Click Specialized Industry Scenarios</Heading>
                    <Text size="small">
                      Load realistic synthetic HIPAA, FRCP 5.2 Legal, or PCI DSS v4.0 cases into the Zero-Egress
                      sandbox below — or seed a real Jira issue in one click to test the Issue Panel &amp; Teamwork
                      Graph.
                    </Text>

                    <Inline space="space.100" shouldWrap>
                      {demoSamples.map((sample) => (
                        <Button key={sample.id} appearance="subtle" onClick={() => loadSample(sample)}>
                          {`Load: ${sample.title}`}
                        </Button>
                      ))}
                    </Inline>

                    <Inline space="space.100" shouldWrap>
                      <Button
                        appearance="default"
                        isDisabled={Boolean(busy)}
                        onClick={() => handleSeedJiraTicket('hipaa')}
                      >
                        {busy === 'seed_hipaa' ? 'Creating...' : 'Seed Real HIPAA Jira Ticket'}
                      </Button>
                      <Button
                        appearance="default"
                        isDisabled={Boolean(busy)}
                        onClick={() => handleSeedJiraTicket('legal')}
                      >
                        {busy === 'seed_legal' ? 'Creating...' : 'Seed Real Legal Jira Ticket'}
                      </Button>
                      <Button
                        appearance="default"
                        isDisabled={Boolean(busy)}
                        onClick={() => handleSeedJiraTicket('finance')}
                      >
                        {busy === 'seed_finance' ? 'Creating...' : 'Seed Real PCI-DSS Jira Ticket'}
                      </Button>
                    </Inline>
                  </Stack>
                </Box>

                <Box xcss={cardStyle}>
                  <Stack space="space.150">
                    <Inline space="space.150" shouldWrap>
                      <Box>
                        <Select
                          inputId="play-profile"
                          options={PROFILE_OPTIONS}
                          value={PROFILE_OPTIONS.find((p) => p.value === playProfile)}
                          onChange={(opt) => setPlayProfile(opt?.value || 'strict')}
                        />
                      </Box>
                      <Box>
                        <Select
                          inputId="play-mode"
                          options={MODE_OPTIONS}
                          value={MODE_OPTIONS.find((m) => m.value === playMode)}
                          onChange={(opt) => setPlayMode(opt?.value || 'TOK')}
                        />
                      </Box>
                    </Inline>

                    <TextArea
                      id="playground-input"
                      value={playText}
                      onChange={(e) => setPlayText(e.target.value)}
                      minimumRows={7}
                      placeholder="Paste regulated clinical, legal, payment, or incident text here..."
                    />

                    <ButtonGroup>
                      <Button
                        appearance="primary"
                        isDisabled={Boolean(busy)}
                        onClick={() => handlePlaygroundRun(true)}
                      >
                        {busy === 'vault' ? 'Encrypting...' : 'Scan, Redact & Lock AES-256-GCM Vault'}
                      </Button>
                      <Button
                        appearance="default"
                        isDisabled={Boolean(busy)}
                        onClick={() => handlePlaygroundRun(false)}
                      >
                        Dry-Run Scan Only
                      </Button>
                    </ButtonGroup>

                    {playResult && (
                      <Stack space="space.150">
                        <Inline space="space.100" shouldWrap>
                          <Lozenge appearance={riskAppearance(playResult.scan.riskLevel)} isBold>
                            {`${playResult.scan.riskLevel} · ${playResult.scan.riskScore}/100`}
                          </Lozenge>
                          <Lozenge appearance="inprogress">
                            {`${playResult.scan.totalFindings} Entities Caught`}
                          </Lozenge>
                          <Lozenge appearance="success">
                            {`${playResult.vaultedTokenCount} Vaulted`}
                          </Lozenge>
                          {playResult.purgedCount > 0 && (
                            <Lozenge appearance="removed" isBold>
                              {`${playResult.purgedCount} PCI 3.3.1 Purged`}
                            </Lozenge>
                          )}
                        </Inline>

                        <DynamicTable
                          head={{
                            cells: [
                              { key: 'type', content: 'Entity & Severity', width: 28 },
                              { key: 'mask', content: 'Masked → Output Token', width: 44 },
                              { key: 'reg', content: 'Regulation', width: 28 },
                            ],
                          }}
                          rows={playResult.scan.findings.map((f) => ({
                            key: f.id,
                            cells: [
                              {
                                key: 'type',
                                content: (
                                  <Stack space="space.025">
                                    <Text weight="semibold">{f.type}</Text>
                                    <Inline space="space.050">
                                      <Lozenge appearance={severityAppearance(f.severity)}>
                                        {f.nonVaultable ? 'PCI 3.3.1 PURGE' : f.severity}
                                      </Lozenge>
                                    </Inline>
                                  </Stack>
                                ),
                              },
                              {
                                key: 'mask',
                                content: (
                                  <Stack space="space.025">
                                    <Code>{f.maskedPreview}</Code>
                                    <Code>{f.nonVaultable ? f.token : playMode === 'PART' ? f.partialValue : f.token}</Code>
                                  </Stack>
                                ),
                              },
                              { key: 'reg', content: <Text size="small">{f.regulation}</Text> },
                            ],
                          }))}
                          rowsPerPage={8}
                        />

                        <Box xcss={subtleCardStyle}>
                          <Stack space="space.100">
                            <Text weight="bold">AI / MCP Safe Output (Zero Raw PII/PHI)</Text>
                            <CodeBlock text={playResult.redactedText} language="text" />
                          </Stack>
                        </Box>

                        <Box xcss={subtleCardStyle}>
                          <Stack space="space.100">
                            <Text weight="bold">Test Lossless Restoration (Simulate AI Reply Re-Hydration)</Text>
                            <TextArea
                              id="playground-restore"
                              value={playRestoreText}
                              onChange={(e) => setPlayRestoreText(e.target.value)}
                              minimumRows={4}
                            />
                            <Button
                              appearance="primary"
                              isDisabled={Boolean(busy)}
                              onClick={handlePlaygroundRestore}
                            >
                              Decrypt Forge Vault &amp; Restore Placeholders
                            </Button>
                            {playRestored && (
                              <Stack space="space.075">
                                <Lozenge appearance="success" isBold>
                                  {`Restored ${playRestored.restoredCount} Tokens Locally (Notice PCI CVV/PIN remain permanently purged!)`}
                                </Lozenge>
                                <CodeBlock text={playRestored.restoredText} language="text" />
                              </Stack>
                            )}
                          </Stack>
                        </Box>
                      </Stack>
                    )}
                  </Stack>
                </Box>
              </Stack>
            </Box>
          </TabPanel>

          {/* TAB 2: VAULTED INVENTORY & CATEGORY CHART */}
          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                {totals.totalEntitiesRedacted > 0 && (
                  <Box xcss={cardStyle}>
                    <Stack space="space.100">
                      <Heading as="h5">Neutralized Entities by Regulatory Domain</Heading>
                      <BarChart
                        data={categoryData}
                        xAccessor="xAxis"
                        yAccessor="value"
                        colorAccessor="category"
                        height={240}
                      />
                    </Stack>
                  </Box>
                )}

                <DynamicTable
                  head={{
                    cells: [
                      { key: 'doc', content: 'Work Item / Document' },
                      { key: 'prof', content: 'Profile' },
                      { key: 'risk', content: 'Risk' },
                      { key: 'tok', content: 'Vaulted / Purged' },
                      { key: 'mcp', content: 'MCP Gate' },
                      { key: 'act', content: 'Controls' },
                    ],
                  }}
                  rows={(dashboard?.vaultedItems || []).map((item) => ({
                    key: item.resourceId,
                    cells: [
                      {
                        key: 'doc',
                        content: (
                          <Stack space="space.025">
                            <Text weight="semibold">{item.title}</Text>
                            <Text size="small">{`${item.resourceId} · fp:${item.fingerprint}`}</Text>
                          </Stack>
                        ),
                      },
                      { key: 'prof', content: <Lozenge>{item.profile.toUpperCase()}</Lozenge> },
                      {
                        key: 'risk',
                        content: (
                          <Lozenge appearance={riskAppearance(item.riskLevel)}>
                            {`${item.riskLevel} (${item.riskScore})`}
                          </Lozenge>
                        ),
                      },
                      {
                        key: 'tok',
                        content: <Text>{`${item.vaultedTokenCount} / ${item.purgedCount}`}</Text>,
                      },
                      {
                        key: 'mcp',
                        content: (
                          <Lozenge appearance={item.mcpApproved ? 'success' : 'moved'}>
                            {item.mcpApproved ? 'APPROVED' : 'BLOCKED'}
                          </Lozenge>
                        ),
                      },
                      {
                        key: 'act',
                        content: (
                          <ButtonGroup>
                            <Button
                              appearance="subtle"
                              onClick={() => handleInventoryToggle(item.resourceId, !item.mcpApproved)}
                            >
                              {item.mcpApproved ? 'Revoke' : 'Approve'}
                            </Button>
                            <Button
                              appearance="danger"
                              onClick={() => handleInventoryPurge(item.resourceId)}
                            >
                              Erase
                            </Button>
                          </ButtonGroup>
                        ),
                      },
                    ],
                  }))}
                  emptyView={
                    <EmptyState
                      header="No vaulted documents yet"
                      description="Use the Interactive Playground or open any Jira Issue / Confluence Page to lock your first AES-256-GCM Vault."
                    />
                  }
                />
              </Stack>
            </Box>
          </TabPanel>

          {/* TAB 3: TAMPER-EVIDENT AUDIT CHAIN */}
          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.150">
                <SectionMessage
                  appearance={integrity.valid ? 'confirmation' : 'error'}
                  title={
                    integrity.valid
                      ? `Cryptographic Hash-Chain Verified (${integrity.checkedCount} audit blocks intact)`
                      : `Audit Chain Tampering Detected at index ${integrity.brokenIndex}`
                  }
                >
                  <Text>
                    Every scan, redaction, MCP gate approval/revocation, restoration, and erasure is linked with
                    SHA-256 previous-hash pointers inside Forge Storage.
                  </Text>
                </SectionMessage>

                <DynamicTable
                  head={{
                    cells: [
                      { key: 'ts', content: 'Timestamp' },
                      { key: 'act', content: 'Action' },
                      { key: 'res', content: 'Resource' },
                      { key: 'sum', content: 'Summary' },
                      { key: 'hash', content: 'SHA-256 Block' },
                    ],
                  }}
                  rows={(dashboard?.recentAudit || []).map((entry) => ({
                    key: entry.id,
                    cells: [
                      { key: 'ts', content: <Text size="small">{formatShortTime(entry.timestamp)}</Text> },
                      { key: 'act', content: <Lozenge appearance="inprogress">{entry.action}</Lozenge> },
                      { key: 'res', content: <Code>{entry.resourceId}</Code> },
                      { key: 'sum', content: <Text size="small">{entry.summary}</Text> },
                      { key: 'hash', content: <Code>{String(entry.hash || '').slice(0, 14)}</Code> },
                    ],
                  }))}
                  rowsPerPage={12}
                  emptyView="No audit events logged yet."
                />
              </Stack>
            </Box>
          </TabPanel>

          {/* TAB 4: ROVO AGENT & EXTERNAL MCP (SKILL.md) */}
          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                <Box xcss={cardStyle}>
                  <Stack space="space.100">
                    <Heading as="h4">Atlassian MCP Server (`rovo:mcp`) + Rovo Agent (`QingJiao Privacy Guard`)</Heading>
                    <Text>
                      This Forge app exposes 5 Zero-Trust MCP tools via Atlassian MCP (`rovo:mcp`) AND ships an
                      embedded `rovo:skill` (`SKILL.md`) so both Atlassian Rovo and third-party agents (Claude Desktop,
                      Cursor, Codex, ChatGPT) can safely triage regulated Jira &amp; Confluence data without ever
                      receiving plaintext PII/PHI/Secrets.
                    </Text>
                    <CodeBlock
                      language="text"
                      text={`Exposed rovo:mcp Tools:
1. scan-work-item-pii         -> Masked risk assessment (HIPAA / Legal / PCI / Secrets)
2. redact-and-vault-item      -> Deterministic redaction + AES-256-GCM Forge Vault + PCI 3.3.1 purge
3. get-sanitized-context      -> Zero-Trust placeholder-only context reader (enforces Human Approval Gate)
4. audit-graph-blast-radius   -> Teamwork Graph cross-product PII spread scanner
5. restore-from-vault         -> Authorized re-hydration inside Atlassian (requires human QJA-... approvalCode)

Try asking Rovo ("QingJiao Privacy Guard"):
• "Scan PROJ-1 for HIPAA PHI and check its Teamwork Graph privacy blast radius."
• "Redact PROJ-1 into the encrypted vault and draft a safe clinical handoff summary."
• "Check if our latest legal ticket leaks SSNs or escrow accounts across Confluence pages."`}
                    />
                  </Stack>
                </Box>
              </Stack>
            </Box>
          </TabPanel>
        </Tabs>
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <CommandCenter />
  </React.StrictMode>
);
