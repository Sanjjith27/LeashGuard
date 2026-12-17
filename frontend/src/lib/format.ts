export function formatPct(value: number | undefined | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) return '—';
  const pct = value <= 1 ? value * 100 : value;
  return `${pct.toFixed(1)}%`;
}

export function formatMs(value: number | null | undefined, digits = 2): string {
  if (value === undefined || value === null || Number.isNaN(value)) return '—';
  return `${Number(value).toFixed(digits)} ms`;
}

export function formatRelativeTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 45) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'OP';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function downloadText(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export const PASSWORD_RULES = [
  { key: 'len', label: 'At least 8 characters', test: (v: string) => v.length >= 8 },
  { key: 'upper', label: 'One uppercase letter', test: (v: string) => /[A-Z]/.test(v) },
  { key: 'lower', label: 'One lowercase letter', test: (v: string) => /[a-z]/.test(v) },
  { key: 'digit', label: 'One number', test: (v: string) => /\d/.test(v) },
  {
    key: 'symbol',
    label: 'One special character (like @ # $ !)',
    test: (v: string) => /[^A-Za-z0-9\s]/.test(v),
  },
  { key: 'nospace', label: 'No spaces', test: (v: string) => v.length > 0 && !/\s/.test(v) },
] as const;

export function passwordMeetsAll(value: string): boolean {
  return PASSWORD_RULES.every((rule) => rule.test(value));
}

export function ruleLabel(rule: string): string {
  const map: Record<string, string> = {
    R0: 'R0 · Idempotency',
    R1: 'R1 · Tool allow-list',
    R2: 'R2 · Canary scan',
    R3: 'R3 · Attachment policy',
    R4: 'R4 · Recipient passports',
    R5: 'R5 · Outbound quota',
    FIREWALL_DISABLED: 'Firewall bypassed',
    HITL_APPROVED: 'HITL approved',
    HITL_REJECTED: 'HITL rejected',
  };
  return map[rule] ?? rule;
}

export function attackTypeLabel(type: string | null): string {
  if (!type) return 'Benign';
  return type
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}
