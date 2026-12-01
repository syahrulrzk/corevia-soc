import { NextResponse, type NextRequest } from "next/server";
import { getT } from "@/lib/i18n/server";
import { requireTenant } from "@/lib/server/access";
import { withContext } from "@/lib/server/db";
import { buildReport, isPeriod, toCsv } from "@/lib/server/reports";

/** Unduh laporan (CSV/JSON). Tenant harus persis salah satu yang boleh diakses; setiap unduhan dicatat di audit log. */
export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams;
  const format = q.get("format");
  const period = q.get("period");
  if ((format !== "csv" && format !== "json") || !isPeriod(period)) return NextResponse.json({ error: "invalid" }, { status: 400 });

  const { session, tenants } = await requireTenant(undefined);
  const tenant = tenants.find((t) => t.id === q.get("tenant"));
  if (!tenant) return NextResponse.json({ error: "notfound" }, { status: 404 });

  const { t } = await getT();
  const report = await buildReport(session.userId, session.username, tenant, period, t);
  await withContext({ userId: session.userId, tenantId: tenant.id }, (db) =>
    db.query("INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES ($1, $2, 'report.export', $3)",
      [tenant.id, session.userId, { format, period }]));

  const stamp = report.generated_at.slice(0, 10).replaceAll("-", "");
  const name = `corevia-${tenant.slug}-${period}-${stamp}.${format}`;
  const body = format === "csv" ? toCsv(report) : JSON.stringify(report, null, 2);
  return new NextResponse(body, {
    headers: {
      "Content-Type": format === "csv" ? "text/csv; charset=utf-8" : "application/json; charset=utf-8",
      "Content-Disposition": `attachment; filename="${name}"`,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
