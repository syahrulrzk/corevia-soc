import { statusColor, type Status } from "@/lib/incidents";

export function StatusBadge({ status, label }: { status: Status; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border bg-background/60 px-2 py-0.5 text-xs font-medium">
      <span aria-hidden="true" className="size-1.5 rounded-full" style={{ background: statusColor[status] }} />
      {label}
    </span>
  );
}

export function FormError({ message }: { message?: string }) {
  if (!message) return null;
  return <p role="alert" className="rounded-xl border border-(--sev-critical)/50 bg-(--sev-critical)/8 px-4 py-3 text-sm">{message}</p>;
}
