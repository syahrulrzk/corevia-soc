import type { WazuhLabels } from "@/components/wazuh-form";
import type { TenantLabels } from "@/components/tenant-modals";
import type { Dict } from "@/lib/i18n/dictionaries";
import { retentionOptions } from "@/lib/retention";

// Komponen client hanya menerima string; fungsi terjemahan diselesaikan di server.

export function wazuhLabels(t: Dict): WazuhLabels {
  const w = t.wazuh;
  return {
    title: w.title, editTitle: w.editTitle, description: w.description, editDescription: w.editDescription, name: w.name,
    namePlaceholder: w.namePlaceholder, indexer: w.indexer, indexerHint: w.indexerHint, url: w.url, username: w.username,
    password: w.password, keepPassword: w.keepPassword, show: w.show, hide: w.hide, indexPattern: w.indexPattern, interval: w.interval,
    advanced: w.advanced, advancedHint: w.advancedHint, caPem: w.caPem, caHint: w.caHint, caKeep: w.caKeep, caClear: w.caClear,
    insecure: w.insecure, api: w.api, apiHint: w.apiHint, apiConnect: w.apiConnect, apiKeep: w.apiKeep, apiReplace: w.apiReplace,
    apiRemove: w.apiRemove, mapping: w.mapping, mappingHint: w.mappingHint, mappingAll: w.mappingAll, mappingAllDesc: w.mappingAllDesc,
    mappingGroup: w.mappingGroup, mappingGroupDesc: w.mappingGroupDesc, mappingIds: w.mappingIds, mappingIdsDesc: w.mappingIdsDesc,
    group: w.group, groupHint: w.groupHint, ids: w.ids, idsPlaceholder: w.idsPlaceholder, submit: w.submit, editSubmit: w.editSubmit,
    saving: w.saving, cancel: w.cancel, loading: w.loading, close: w.close, add: t.integrations.add.replace(/^\+\s*/, ""), edit: w.edit,
    errors: w.errors, history: w.history, historyHint: w.historyHint,
    historyOptions: ([0, 1, 7, 30, 90] as const).map((n) => [n, w.historyOption(n)] as [number, string]),
  };
}

export function tenantLabels(t: Dict): TenantLabels {
  const f = t.tenantForm;
  return {
    add: f.add, addTitle: f.title, addDescription: f.description, edit: f.edit, editTitle: f.editTitle, name: f.name,
    namePlaceholder: f.namePlaceholder, slug: f.slug, slugHint: f.slugHint, retention: f.retention, submit: f.submit, save: f.save,
    saving: f.saving, cancel: f.cancel, close: f.close, days: retentionOptions.map((n) => t.tenants.days(n)), errors: f.errors, remove: f.remove,
  };
}
