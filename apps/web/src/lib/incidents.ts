export const statuses = ["new", "open", "investigating", "resolved", "closed"] as const;
export type Status = (typeof statuses)[number];
export const activeStatuses: Status[] = ["new", "open", "investigating"];
export const statusColor: Record<Status, string> = {
  new: "var(--primary)", open: "var(--sev-medium)", investigating: "var(--secondary)", resolved: "var(--status-good)", closed: "var(--sev-low)",
};
