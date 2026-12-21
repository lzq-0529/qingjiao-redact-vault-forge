import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BLOCKING_RISK_THRESHOLD,
  buildComplianceProperty,
  computeGlanceStatus,
  evaluateTransitionPolicy,
} from '../src/handlers/proactiveGuard.js';
import { redactText, scanText } from '../src/engine/detector.js';
import { DEMO_SAMPLES } from '../src/engine/profiles.js';

test('buildComplianceProperty produces clean PASS metadata for safe text', () => {
  const scan = scanText('Release v2.4.0 passed 120 unit tests with zero regressions.', { profile: 'strict' });
  const prop = buildComplianceProperty(scan, null);
  assert.equal(prop.riskLevel, 'CLEAN');
  assert.equal(prop.riskScore, 0);
  assert.equal(prop.piiCount, 0);
  assert.equal(prop.pciSadCount, 0);
  assert.equal(prop.vaulted, 'NO');
  assert.equal(prop.gateStatus, 'PASS');
});

test('buildComplianceProperty marks vaulted redacted issue as CLEAN + PASS + VAULTED=YES', () => {
  const red = redactText(DEMO_SAMPLES.hipaa.text, { profile: 'strict', mode: 'TOK' });
  const postScan = scanText(red.redactedText, { profile: 'strict' });
  const prop = buildComplianceProperty(postScan, { vaultedTokenCount: red.vaultedTokenCount, purgedCount: 0 });
  assert.equal(prop.riskLevel, 'CLEAN');
  assert.equal(prop.piiCount, 0);
  assert.equal(prop.vaulted, 'YES');
  assert.equal(prop.gateStatus, 'PASS');
});

test('evaluateTransitionPolicy blocks CRITICAL HIPAA PHI ticket with descriptive error', () => {
  const scan = scanText(DEMO_SAMPLES.hipaa.text, { profile: 'strict' });
  const decision = evaluateTransitionPolicy(scan, 'MED-42');
  assert.equal(decision.result, false);
  assert.ok(decision.errorMessage.includes('MED-42'));
  assert.ok(decision.errorMessage.includes('BLOCKED'));
  assert.ok(decision.errorMessage.includes('QingJiao Redact Vault'));
});

test('evaluateTransitionPolicy blocks Legal FRCP 5.2 ticket before redaction and passes after redaction', () => {
  const rawScan = scanText(DEMO_SAMPLES.legal.text, { profile: 'strict' });
  assert.equal(evaluateTransitionPolicy(rawScan, 'LEG-11').result, false);

  const redacted = redactText(DEMO_SAMPLES.legal.text, { profile: 'strict', mode: 'TOK' });
  const postScan = scanText(redacted.redactedText, { profile: 'strict' });
  assert.equal(evaluateTransitionPolicy(postScan, 'LEG-11').result, true);
});

test('evaluateTransitionPolicy fail-closes on ANY PCI DSS 3.3.1 CVV/PIN even if riskScore < threshold', () => {
  const onlyCvvScan = scanText('Quick note: CVV: 842', { profile: 'strict' });
  assert.equal(onlyCvvScan.nonVaultableCount, 1);
  assert.ok(onlyCvvScan.riskScore < BLOCKING_RISK_THRESHOLD);
  const decision = evaluateTransitionPolicy(onlyCvvScan, 'FIN-9');
  assert.equal(decision.result, false, 'Single PCI CVV must ALWAYS block workflow transition');
  assert.ok(decision.errorMessage.includes('PCI DSS 3.3.1'));
});

test('evaluateTransitionPolicy fail-closes on single CARD_PIN even with low total riskScore', () => {
  const onlyPinScan = scanText('Reset ATM PIN: 4910 immediately', { profile: 'strict' });
  assert.equal(onlyPinScan.nonVaultableCount, 1);
  const decision = evaluateTransitionPolicy(onlyPinScan, 'FIN-10');
  assert.equal(decision.result, false);
  assert.ok(decision.errorMessage.includes('PCI DSS 3.3.1'));
});

test('evaluateTransitionPolicy allows LOW/MEDIUM non-SAD findings below HIGH threshold', () => {
  const lowScan = scanText('Server endpoint logged internal node 10.20.30.40 during deploy.', { profile: 'strict' });
  assert.equal(lowScan.nonVaultableCount, 0);
  assert.ok(lowScan.riskScore < BLOCKING_RISK_THRESHOLD);
  assert.equal(evaluateTransitionPolicy(lowScan, 'OPS-3').result, true);
});

test('evaluateTransitionPolicy allows completely clean engineering ticket', () => {
  const cleanScan = scanText('Upgrade @forge/react to 12.6.2 and verify native UI Kit build.', { profile: 'strict' });
  assert.equal(evaluateTransitionPolicy(cleanScan, 'ENG-101').result, true);
});

test('computeGlanceStatus returns removed PCI SAD lozenge when CVV/PIN exists', () => {
  const glance = computeGlanceStatus({ riskLevel: 'HIGH', riskScore: 60, piiCount: 3, pciSadCount: 1 }, null);
  assert.equal(glance.status.type, 'lozenge');
  assert.equal(glance.status.value.type, 'removed');
  assert.equal(glance.status.value.label, 'PCI SAD (3)');
});

test('computeGlanceStatus returns removed CRITICAL lozenge for score >= 75', () => {
  const glance = computeGlanceStatus({ riskLevel: 'CRITICAL', riskScore: 100, piiCount: 11, pciSadCount: 0 }, null);
  assert.equal(glance.status.value.type, 'removed');
  assert.equal(glance.status.value.label, 'CRITICAL (11)');
});

test('computeGlanceStatus returns moved HIGH lozenge for score 45..74', () => {
  const glance = computeGlanceStatus({ riskLevel: 'HIGH', riskScore: 54, piiCount: 3, pciSadCount: 0 }, null);
  assert.equal(glance.status.value.type, 'moved');
  assert.equal(glance.status.value.label, 'HIGH (3)');
});

test('computeGlanceStatus returns inprogress REVIEW lozenge for low/medium findings', () => {
  const glance = computeGlanceStatus({ riskLevel: 'LOW', riskScore: 10, piiCount: 1, pciSadCount: 0 }, null);
  assert.equal(glance.status.value.type, 'inprogress');
  assert.equal(glance.status.value.label, 'REVIEW (1)');
});

test('computeGlanceStatus returns success VAULTED lozenge when clean and encrypted vault exists', () => {
  const glance = computeGlanceStatus(
    { riskLevel: 'CLEAN', riskScore: 0, piiCount: 0, pciSadCount: 0 },
    { vaultedTokenCount: 9, purgedCount: 2 }
  );
  assert.equal(glance.status.value.type, 'success');
  assert.equal(glance.status.value.label, 'VAULTED');
});

test('computeGlanceStatus returns success CLEAN lozenge when clean and no vault exists', () => {
  const glance = computeGlanceStatus({ riskLevel: 'CLEAN', riskScore: 0, piiCount: 0, pciSadCount: 0 }, null);
  assert.equal(glance.status.value.type, 'success');
  assert.equal(glance.status.value.label, 'CLEAN');
});

test('buildComplianceProperty contains ZERO plaintext PII fields', () => {
  const scan = scanText(DEMO_SAMPLES.finance.text, { profile: 'strict' });
  const propJson = JSON.stringify(buildComplianceProperty(scan, null));
  assert.equal(propJson.includes('4532-0151-1283-0366'), false);
  assert.equal(propJson.includes('842'), false);
  assert.equal(propJson.includes('AKIAIOSFODNN7EXAMPLE'), false);
  assert.equal(propJson.includes('Sup3rS3cretP@ss!'), false);
});
