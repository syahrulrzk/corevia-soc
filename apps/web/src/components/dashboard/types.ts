export const severities = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof severities)[number];

export const severityMeta: Record<Severity, { label: string; icon: string; color: string }> = {
  critical: { label: "Critical", icon: "◆", color: "var(--sev-critical)" },
  high: { label: "High", icon: "▲", color: "var(--sev-high)" },
  medium: { label: "Medium", icon: "■", color: "var(--sev-medium)" },
  low: { label: "Low", icon: "●", color: "var(--sev-low)" },
};

export const ranges = { "1h": "1 jam", "24h": "24 jam", "7d": "7 hari" } as const;
export type Range = keyof typeof ranges;

export type TrendPoint = { time: string } & Record<Severity, number>;
export type Count = { label: string; value: number };
export type Alert = {
  id: string; severity: Severity; title: string; asset: string; ip: string;
  source: string; time: string; mitre: string; raw: string;
};
export type DashboardData = {
  trend: TrendPoint[];
  totals: Record<Severity, number>;
  total: number;
  alerts: Alert[];
  topIps: Count[];
  topHosts: Count[];
  tactics: Count[];
  integrations: { name: string; ok: boolean; last: string }[];
};
