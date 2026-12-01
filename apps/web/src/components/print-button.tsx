"use client";

import { Printer } from "lucide-react";

/** Cetak halaman; "Save as PDF" di dialog cetak browser menghasilkan PDF. */
export function PrintButton({ label, className }: { label: string; className?: string }) {
  return (
    <button type="button" onClick={() => window.print()} className={className}>
      <Printer className="size-4" aria-hidden="true" />{label}
    </button>
  );
}
