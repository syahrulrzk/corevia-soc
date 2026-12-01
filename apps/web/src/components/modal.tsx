"use client";

import { X } from "lucide-react";
import { useEffect, useRef } from "react";
import type { LucideIcon } from "lucide-react";

/**
 * Modal berbasis <dialog> bawaan browser: fokus terkunci di dalam, Esc menutup, latar tidak bisa diklik.
 * Isi panjang menggulir di dalam; header dan footer tetap terlihat.
 */
export function Modal({ open, onClose, title, description, icon: Icon, size = "lg", footer, children, closeLabel = "Tutup" }: {
  open: boolean; onClose: () => void; title: string; description?: string; icon?: LucideIcon;
  size?: "md" | "lg" | "xl"; footer?: React.ReactNode; children: React.ReactNode; closeLabel?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  const width = { md: "max-w-lg", lg: "max-w-2xl", xl: "max-w-3xl" }[size];
  return (
    <dialog
      ref={ref}
      onCancel={(e) => { e.preventDefault(); onClose(); }}
      onClick={(e) => { if (e.target === ref.current) onClose(); }}
      aria-labelledby="modal-title"
      className={`m-auto w-[calc(100%-2rem)] ${width} max-h-[min(90dvh,860px)] overflow-hidden rounded-2xl border bg-card p-0 text-foreground shadow-2xl
        backdrop:bg-black/55 backdrop:backdrop-blur-[2px] open:flex open:flex-col`}
    >
      <header className="flex items-start gap-3 border-b px-6 py-5">
        {Icon && <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-primary/12 text-primary"><Icon className="size-5" aria-hidden="true" /></span>}
        <div className="min-w-0 flex-1">
          <h2 id="modal-title" className="font-heading text-xl font-semibold leading-tight">{title}</h2>
          {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
        </div>
        <button type="button" onClick={onClose} aria-label={closeLabel}
          className="-mr-2 grid size-9 place-items-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary">
          <X className="size-5" aria-hidden="true" />
        </button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto px-6 py-5">{children}</div>
      {footer && <footer className="border-t bg-muted/30 px-6 py-4">{footer}</footer>}
    </dialog>
  );
}
