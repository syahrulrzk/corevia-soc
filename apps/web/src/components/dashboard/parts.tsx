import { ArrowUpRight, CircleCheck, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { severityMeta, type Severity } from "./types";

export function Panel({ title, icon: Icon, description, action, className = "", children }: {
  title: string; icon?: LucideIcon; description?: string; action?: React.ReactNode; className?: string; children: React.ReactNode;
}) {
  return (
    <section className={`min-w-0 rounded-2xl border bg-card p-5 shadow-sm shadow-black/[0.03] ${className}`}>
      <header className="mb-4 flex items-start justify-between gap-3">
        <div className="flex items-center gap-3">
          {Icon && (
            <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-muted text-secondary">
              <Icon className="size-4" aria-hidden="true" />
            </span>
          )}
          <div>
            <h2 className="font-heading text-lg leading-tight font-semibold">{title}</h2>
            {description && <p className="mt-0.5 text-xs text-muted-foreground">{description}</p>}
          </div>
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

export function Sparkline({ values, color }: { values: number[]; color: string }) {
  const w = 88, h = 30;
  const max = Math.max(1, ...values);
  const step = w / Math.max(1, values.length - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(h - 2 - (v / max) * (h - 4)).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true" className="h-[30px] w-14 min-w-0 shrink sm:w-[88px]">
      <polygon points={`0,${h} ${pts} ${w},${h}`} fill={color} opacity={0.14} />
      <polyline points={pts} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

export function StatCard({ label, value, icon: Icon, color, spark, href, hint, locale = "id-ID" }: {
  locale?: string; label: string; value: string | number; icon?: LucideIcon; color?: string; spark?: number[]; href?: string; hint?: string;
}) {
  const body = (
    <>
      <span className="flex items-center justify-between gap-2 text-sm text-muted-foreground">
        <span className="flex items-center gap-2">
          {color && <span className="size-2 rounded-full" style={{ background: color }} />}
          {label}
        </span>
        {href ? <ArrowUpRight className="size-4 opacity-0 transition group-hover:opacity-100" aria-hidden="true" />
          : Icon && <Icon className="size-4" aria-hidden="true" />}
      </span>
      <span className="mt-2 flex items-end justify-between gap-3">
        <span className="text-2xl font-semibold tracking-tight tabular-nums sm:text-3xl">{typeof value === "number" ? value.toLocaleString(locale) : value}</span>
        {spark && spark.length > 1 && <Sparkline values={spark} color={color ?? "var(--secondary)"} />}
      </span>
      {hint && <span className="mt-1 block text-xs text-muted-foreground">{hint}</span>}
    </>
  );
  const box = "group block rounded-2xl border bg-card p-4 shadow-sm shadow-black/[0.03] transition";
  return href
    ? <Link href={href} className={`${box} hover:-translate-y-0.5 hover:border-primary/50 hover:shadow-md`}>{body}</Link>
    : <div className={box}>{body}</div>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const m = severityMeta[severity];
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border bg-background/60 px-1.5 py-0.5 text-xs font-medium">
      <span aria-hidden="true" style={{ color: m.color }}>{m.icon}</span>
      {m.label}
    </span>
  );
}

export function BarList({ items, href, color = "var(--secondary)", empty, locale }: {
  items: { label: string; value: number }[]; href?: (label: string) => string; color?: string; empty: string; locale: string;
}) {
  if (items.length === 0) return <EmptyState text={empty} />;
  const max = Math.max(...items.map((i) => i.value));
  return (
    <ul className="space-y-3">
      {items.map((i) => (
        <li key={i.label}>
          <div className="flex justify-between gap-2 text-sm">
            {href ? <Link href={href(i.label)} className="truncate font-mono hover:text-link hover:underline">{i.label}</Link>
              : <span className="truncate font-mono">{i.label}</span>}
            <span className="tabular-nums text-muted-foreground">{i.value.toLocaleString(locale)}</span>
          </div>
          <div className="mt-1.5 h-1.5 rounded-full bg-muted">
            <div className="h-full rounded-full" style={{ width: `${(i.value / max) * 100}%`, background: color }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function EmptyState({ text }: { text: string }) {
  return <p className="rounded-xl border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">{text}</p>;
}

export function ComingSoon({ icon: Icon, phase, summary, features, heading }: {
  icon: LucideIcon; phase: string; summary: string; features: string[]; heading: string;
}) {
  return (
    <div className="grid gap-5 lg:grid-cols-3">
      <section className="relative overflow-hidden rounded-2xl border bg-card p-8 lg:col-span-2">
        <div aria-hidden="true" className="pointer-events-none absolute -top-20 -right-20 size-72 rounded-full bg-primary/15 blur-3xl" />
        <div aria-hidden="true" className="pointer-events-none absolute -bottom-24 left-10 size-60 rounded-full bg-secondary/15 blur-3xl" />
        <span className="relative grid size-14 place-items-center rounded-2xl bg-primary/12 text-primary">
          <Icon className="size-7" aria-hidden="true" />
        </span>
        <span className="relative mt-6 inline-block rounded-full border bg-background/70 px-3 py-1 text-xs font-medium">{phase}</span>
        <p className="relative mt-4 max-w-2xl text-lg leading-relaxed">{summary}</p>
      </section>
      <section className="rounded-2xl border bg-card p-6">
        <h2 className="font-heading text-lg font-semibold">{heading}</h2>
        <ul className="mt-4 space-y-3 text-sm">
          {features.map((f) => (
            <li key={f} className="flex gap-2.5">
              <CircleCheck className="mt-0.5 size-4 shrink-0 text-secondary" aria-hidden="true" />{f}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

export function RangeTabs({ options, value, href, label }: {
  options: Record<string, string>; value: string; href: (range: string) => string; label: string;
}) {
  return (
    <div role="group" aria-label={label} className="flex rounded-xl border bg-card p-1">
      {Object.entries(options).map(([k, label]) => (
        <Link key={k} href={href(k)} aria-current={k === value ? "true" : undefined}
          className={`rounded-lg px-3 py-1 text-sm ${k === value ? "bg-primary font-medium text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}>
          {label}
        </Link>
      ))}
    </div>
  );
}
