import test from 'node:test';
import assert from 'node:assert/strict';

import { NEGATIVE_CORPUS, POSITIVE_CORPUS, runBenchmark } from '../scripts/run-benchmark.mjs';
import { scanText } from '../src/engine/detector.js';

const summary = runBenchmark();

test('60-document benchmark achieves >= 98% Recall and >= 98% Precision across all 5 regulated domains', () => {
  assert.equal(summary.corpusSize, 60);
  assert.ok(summary.totalExpected >= 100, `Expected >=100 gold entities, got ${summary.totalExpected}`);
  assert.ok(summary.recall >= 0.98, `Recall ${(summary.recall * 100).toFixed(2)}% below 98% floor; misses=${JSON.stringify(summary.misses)}`);
  assert.ok(summary.precision >= 0.98, `Precision ${(summary.precision * 100).toFixed(2)}% below 98% floor; negFPs=${JSON.stringify(summary.negFalsePositives)}`);
  assert.ok(summary.f1 >= 0.98, `F1 ${(summary.f1 * 100).toFixed(2)}% below 98% floor`);
});

test('Adversarial clean enterprise corpus achieves 0% false positives across all 25 look-alike tickets', () => {
  assert.equal(summary.cleanTicketsWithFp, 0, `Unexpected false positives: ${JSON.stringify(summary.negFalsePositives)}`);
  assert.equal(summary.cleanTicketFpRate, 0);
});

test('PCI DSS v4.0 §3.3.1 achieves 100% irreversible purge (0 CVV/PIN ever vaulted)', () => {
  assert.ok(summary.pciSadExpected >= 6);
  assert.equal(summary.pciSadPurgeRate, 1);
});

test('Coreference pseudonymization and AES-256-GCM round-trip restore achieve 100% fidelity', () => {
  assert.equal(summary.corefRate, 1);
  assert.equal(summary.losslessRestoreRate, 1);
  assert.ok(summary.restoreChecked >= 25);
});

test('Per-document detection p95 latency stays under 25ms for Forge runtime responsiveness', () => {
  assert.ok(summary.p95LatencyMs < 25, `p95 latency too high: ${summary.p95LatencyMs}ms`);
});

// Individual clean-ticket regression assertions so every adversarial case appears in test output
for (const neg of NEGATIVE_CORPUS) {
  test(`Zero false positives on adversarial clean ticket ${neg.id}`, () => {
    const scan = scanText(neg.text, { profile: 'strict' });
    assert.equal(
      scan.totalFindings,
      0,
      `Expected 0 findings on ${neg.id}, got ${scan.findings.map((f) => `${f.type}:${f._rawValue}`).join(', ')}`
    );
  });
}

// Per-domain recall verification across all 35 positive regulated tickets
for (const pos of POSITIVE_CORPUS) {
  test(`Regulated ticket ${pos.id} (${pos.domain}) detects all ${pos.expected.length} expected entities`, () => {
    const scan = scanText(pos.text, { profile: 'strict' });
    for (const exp of pos.expected) {
      const hit = scan.findings.find((f) => f.type === exp.type && f._rawValue.trim() === exp.value.trim());
      assert.ok(hit, `Missing ${exp.type}:${exp.value} in ${pos.id}`);
    }
  });
}
