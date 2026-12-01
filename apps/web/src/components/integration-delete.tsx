"use client";

import { removeIntegration } from "@/app/integrations/actions";
import { ConfirmDelete, type DeleteLabels } from "@/components/confirm-delete";

export function DeleteIntegration({ tenantId, id, name, labels, errors }: { tenantId: string; id: string; name: string; labels: DeleteLabels; errors: Record<string, string> }) {
  return <ConfirmDelete expected={name} labels={labels} errors={errors} action={(c) => removeIntegration(tenantId, id, c)} done={`/integrations?tenant=${tenantId}&deleted=1`} />;
}
