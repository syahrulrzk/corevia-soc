import Link from "next/link";
import { Fragment, type ReactNode } from "react";

/**
 * Markdown sederhana untuk jawaban AI, dirender sebagai elemen React (tanpa HTML mentah):
 * isi jawaban bisa memuat potongan log yang dikendalikan penyerang.
 * Didukung: heading, daftar, **tebal**, _miring_, `kode`, blok ```kode```, paragraf.
 * event_id (64 hex) dalam backtick menjadi tautan "jadikan insiden" untuk tenant aktif.
 */
export function Markdown({ text, tenantId, eventTitle }: { text: string; tenantId?: string; eventTitle?: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const out: ReactNode[] = [];
  let list: { ordered: boolean; items: ReactNode[] } | null = null;
  let para: string[] = [];
  let code: string[] | null = null;

  const inline = (s: string, key: string): ReactNode => {
    const parts = s.split(/(`[^`]+`|\*\*[^*]+\*\*|(?<![\w])_[^_]+_(?![\w]))/g);
    return parts.map((p, i) => {
      const k = `${key}-${i}`;
      if (p.startsWith("`") && p.endsWith("`") && p.length > 2) {
        const v = p.slice(1, -1);
        if (tenantId && /^[0-9a-f]{64}$/.test(v)) {
          return (
            <Link key={k} href={`/incidents/new?tenant=${tenantId}&event=${v}`} title={eventTitle}
              className="rounded bg-muted px-1 py-0.5 font-mono text-[0.8em] break-all text-primary hover:underline">{v.slice(0, 12)}…</Link>
          );
        }
        return <code key={k} className="rounded bg-muted px-1 py-0.5 font-mono text-[0.85em] break-all">{v}</code>;
      }
      if (p.startsWith("**") && p.endsWith("**") && p.length > 4) return <strong key={k}>{p.slice(2, -2)}</strong>;
      if (p.startsWith("_") && p.endsWith("_") && p.length > 2) return <em key={k}>{p.slice(1, -1)}</em>;
      return <Fragment key={k}>{p}</Fragment>;
    });
  };
  const flushPara = () => {
    if (para.length) out.push(<p key={`p${out.length}`} className="leading-relaxed">{inline(para.join(" "), `p${out.length}`)}</p>);
    para = [];
  };
  const flushList = () => {
    if (!list) return;
    const Tag = list.ordered ? "ol" : "ul";
    out.push(<Tag key={`l${out.length}`} className={`space-y-1 pl-5 ${list.ordered ? "list-decimal" : "list-disc"}`}>{list.items}</Tag>);
    list = null;
  };

  lines.forEach((line, n) => {
    if (code) {
      if (line.trim().startsWith("```")) {
        out.push(<pre key={`c${n}`} className="overflow-x-auto rounded-lg bg-muted p-3 font-mono text-xs">{code.join("\n")}</pre>);
        code = null;
      } else code.push(line);
      return;
    }
    if (line.trim().startsWith("```")) {
      flushPara(); flushList();
      code = [];
      return;
    }
    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    if (h) {
      flushPara(); flushList();
      const cls = h[1].length <= 2 ? "mt-4 font-heading text-base font-semibold first:mt-0" : "mt-3 text-sm font-semibold first:mt-0";
      out.push(<h3 key={`h${n}`} className={cls}>{inline(h[2], `h${n}`)}</h3>);
      return;
    }
    const li = /^\s*([-*•]|\d+[.)])\s+(.*)$/.exec(line);
    if (li) {
      flushPara();
      const ordered = /\d/.test(li[1]);
      if (!list || list.ordered !== ordered) { flushList(); list = { ordered, items: [] }; }
      list.items.push(<li key={`i${n}`}>{inline(li[2], `i${n}`)}</li>);
      return;
    }
    if (!line.trim()) { flushPara(); flushList(); return; }
    if (list) flushList();
    para.push(line.trim());
  });
  if (code) out.push(<pre key="c-end" className="overflow-x-auto rounded-lg bg-muted p-3 font-mono text-xs">{(code as string[]).join("\n")}</pre>);
  flushPara(); flushList();
  return <div className="space-y-2 text-sm">{out}</div>;
}
