"use client";

import { Bot, ChevronRight, CircleAlert, LoaderCircle, SendHorizontal, Wrench } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useLayoutEffect, useRef, useState, useTransition } from "react";
import { ask } from "@/app/ai/actions";
import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";
import type { AIStep, AIUsage } from "@/lib/server/ai";

export type ChatEntry = { question: string; answer: string; steps: AIStep[]; status: string; model: string; usage: AIUsage };

function Steps({ steps }: { steps: AIStep[] }) {
  const a = useT().ai;
  if (steps.length === 0) return null;
  return (
    <details className="group rounded-lg border bg-muted/30 text-xs">
      <summary className="flex cursor-pointer list-none items-center gap-1.5 px-3 py-2 text-muted-foreground select-none">
        <ChevronRight className="size-3.5 transition group-open:rotate-90" aria-hidden="true" />
        <Wrench className="size-3.5" aria-hidden="true" />{a.steps(steps.length)}
      </summary>
      {/* Parameter pencarian yang dipakai AI ditampilkan apa adanya (PRD 6.3). */}
      <ol className="space-y-1.5 border-t px-3 py-2">
        {steps.map((s, i) => (
          <li key={i} className="grid gap-0.5">
            <span>
              <span className="font-mono font-medium">{s.tool}</span>
              <span className={s.error ? "text-destructive" : "text-muted-foreground"}> — {s.error ? `${a.stepError}: ` : ""}{s.summary}</span>
            </span>
            <code className="font-mono break-all text-muted-foreground">{JSON.stringify(s.input)}</code>
          </li>
        ))}
      </ol>
    </details>
  );
}

export function AIChat({ tenantId, conversationId, initial, quota }: {
  tenantId: string; conversationId?: string; initial: ChatEntry[]; quota: { used: number; limit: number };
}) {
  const t = useT();
  const a = t.ai;
  const router = useRouter();
  const [entries, setEntries] = useState(initial);
  const [question, setQuestion] = useState("");
  const [pendingQ, setPendingQ] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [conv, setConv] = useState(conversationId);
  const [pending, start] = useTransition();
  const box = useRef<HTMLDivElement>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number | null>(null);
  const L = t.localeTag;

  // Tinggi chat = sisa layar dari posisinya sampai bawah viewport; daftar pesan menggulir di dalam,
  // kotak input selalu terlihat di bawah. Diukur ulang saat ukuran jendela berubah.
  useLayoutEffect(() => {
    const fit = () => {
      if (!box.current) return;
      const top = box.current.getBoundingClientRect().top + window.scrollY;
      setHeight(Math.max(420, Math.floor(window.innerHeight - top - 24)));
    };
    fit();
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, []);

  // Gulir ke pesan terbaru (hanya di dalam area chat, halaman tidak ikut bergeser).
  useEffect(() => {
    const el = scroller.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  }, [entries.length, pendingQ]);

  function send(q: string) {
    const text = q.trim();
    if (text.length < 2 || pending) return;
    setError(null);
    setPendingQ(text);
    setQuestion("");
    start(async () => {
      const r = await ask(tenantId, text, conv);
      setPendingQ(null);
      if (!r.ok) {
        setError(a.errors[r.error] ?? a.errors.invalid);
        setQuestion(text);
        return;
      }
      setEntries((list) => [...list, { question: text, answer: r.answer, steps: r.steps, status: r.status, model: r.model, usage: r.usage }]);
      if (!conv) {
        setConv(r.conversation_id);
        router.replace(`/ai?tenant=${tenantId}&c=${r.conversation_id}`, { scroll: false });
      }
      router.refresh();
    });
  }

  return (
    <div ref={box} style={height ? { height } : undefined} className="flex min-h-[420px] flex-col overflow-hidden rounded-2xl border bg-card">
      <div ref={scroller} className="min-h-0 flex-1 space-y-6 overflow-y-auto overscroll-contain p-5">
        {entries.length === 0 && !pendingQ && (
          <div className="space-y-4 py-6 text-center">
            <span className="mx-auto grid size-12 place-items-center rounded-2xl bg-primary/12 text-primary"><Bot className="size-6" aria-hidden="true" /></span>
            <div className="mx-auto flex max-w-2xl flex-wrap justify-center gap-2">
              {a.examples.map((ex) => (
                <button key={ex} type="button" onClick={() => send(ex)} disabled={pending}
                  className="rounded-full border px-3 py-1.5 text-sm hover:border-primary hover:bg-primary/5">{ex}</button>
              ))}
            </div>
          </div>
        )}
        {entries.map((e, i) => (
          <div key={i} className="space-y-3">
            <div className="ml-auto w-fit max-w-[85%] rounded-2xl rounded-br-sm bg-primary/10 px-4 py-2.5 text-sm whitespace-pre-wrap">{e.question}</div>
            <div className="space-y-2">
              <Steps steps={e.steps} />
              {e.status !== "ok" && <p className="flex items-center gap-1.5 text-xs font-medium text-destructive"><CircleAlert className="size-3.5" aria-hidden="true" />{a.status[e.status] ?? e.status}</p>}
              <Markdown text={e.answer} tenantId={tenantId} eventTitle={t.incidents.createFromEvent} />
              <p className="text-[11px] text-muted-foreground">
                {e.model}{e.usage?.input_tokens ? ` · ${a.tokens(e.usage.input_tokens.toLocaleString(L), e.usage.output_tokens.toLocaleString(L))}` : ""}
              </p>
            </div>
          </div>
        ))}
        {pendingQ && (
          <div className="space-y-3">
            <div className="ml-auto w-fit max-w-[85%] rounded-2xl rounded-br-sm bg-primary/10 px-4 py-2.5 text-sm whitespace-pre-wrap">{pendingQ}</div>
            <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><LoaderCircle className="size-4 animate-spin" aria-hidden="true" />{a.thinking}</p>
          </div>
        )}
      </div>
      <form onSubmit={(e) => { e.preventDefault(); send(question); }} className="shrink-0 space-y-2 border-t bg-card p-3">
        {error && <p role="alert" className="flex items-center gap-1.5 text-sm text-destructive"><CircleAlert className="size-4" aria-hidden="true" />{error}</p>}
        <div className="flex items-end gap-2">
          <textarea value={question} onChange={(e) => setQuestion(e.target.value)} rows={2} maxLength={4000} placeholder={a.placeholder} aria-label={a.placeholder}
            disabled={pending} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send(question); } }}
            className="min-h-11 flex-1 resize-y rounded-lg border bg-background px-3 py-2 text-sm outline-none focus:border-primary focus:ring-3 focus:ring-primary/20" />
          <Button type="submit" size="lg" disabled={pending || question.trim().length < 2} aria-busy={pending}>
            {pending ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : <SendHorizontal aria-hidden="true" />}{a.send}
          </Button>
        </div>
        <p className="flex flex-wrap justify-between gap-2 text-[11px] text-muted-foreground">
          <span>{a.disclaimer}</span><span>{a.quota(quota.used, quota.limit)}</span>
        </p>
      </form>
    </div>
  );
}
