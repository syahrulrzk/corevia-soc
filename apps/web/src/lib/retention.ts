// Harus sama dengan CHECK di migrations/005_retention.sql.
export const retentionOptions = [7, 14, 30, 60, 90, 180, 365] as const;
export const isRetention = (n: number) => (retentionOptions as readonly number[]).includes(n);
