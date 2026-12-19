import { xcss } from '@forge/react';

export const cardStyle = xcss({
  backgroundColor: 'elevation.surface.raised',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  borderRadius: 'border.radius.200',
  padding: 'space.200',
});

export const subtleCardStyle = xcss({
  backgroundColor: 'elevation.surface.sunken',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  borderRadius: 'border.radius.200',
  padding: 'space.150',
});

export const kpiCardStyle = xcss({
  backgroundColor: 'elevation.surface.raised',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  borderRadius: 'border.radius.200',
  padding: 'space.200',
  minWidth: '170px',
});

export const headerBarStyle = xcss({
  backgroundColor: 'elevation.surface.sunken',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  borderRadius: 'border.radius.200',
  padding: 'space.200',
});

export const PROFILE_OPTIONS = [
  { label: 'All-in-One Enterprise Zero-Trust', value: 'strict' },
  { label: 'Healthcare — HIPAA Safe Harbor', value: 'hipaa' },
  { label: 'Legal — FRCP 5.2 & Privilege', value: 'legal' },
  { label: 'Finance — PCI DSS v4.0 & GLBA', value: 'finance' },
  { label: 'DevSecOps — OWASP LLM02 Secrets', value: 'devsecops' },
];

export const MODE_OPTIONS = [
  { label: 'Reversible {{TOKEN}} (AI / MCP Safe)', value: 'TOK' },
  { label: 'Partial Mask (FRCP 5.2 / PCI 3.4.1)', value: 'PART' },
  { label: 'Irreversible Purge (DSAR / Public)', value: 'IRR' },
];

export function riskAppearance(level) {
  switch (level) {
    case 'CRITICAL':
      return 'removed';
    case 'HIGH':
      return 'moved';
    case 'MEDIUM':
      return 'inprogress';
    case 'LOW':
      return 'default';
    case 'CLEAN':
      return 'success';
    default:
      return 'default';
  }
}

export function severityAppearance(severity) {
  if (severity === 'CRITICAL') return 'removed';
  if (severity === 'HIGH') return 'moved';
  if (severity === 'MEDIUM') return 'inprogress';
  return 'default';
}

export function categoryLabel(cat) {
  const map = {
    HIPAA_PHI: 'HIPAA PHI',
    LEGAL_PII: 'Legal PII',
    FINANCE_PCI: 'Finance / PCI',
    NATIONAL_ID: 'National ID',
    CREDENTIAL_SECRET: 'Secret / Key',
  };
  return map[cat] || cat;
}

export function formatShortTime(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return String(iso);
  }
}
