/** Maps a live event to the query keys it makes stale. */
import type { QueryKey } from '@tanstack/react-query';
import { qk } from '@/api/keys';
import type { LiveEvent } from './stream';

function str(data: unknown, ...keys: string[]): string | null {
  if (!data || typeof data !== 'object') return null;
  const rec = data as Record<string, unknown>;
  for (const k of keys) {
    const v = rec[k];
    if (typeof v === 'string' && v !== '') return v;
  }
  for (const nestedKey of ['ref', 'refs', 'subject', 'resource']) {
    const nested = rec[nestedKey];
    if (nested && typeof nested === 'object') {
      const found = str(nested, ...keys);
      if (found) return found;
    }
  }
  return null;
}

const OVERVIEW: QueryKey = ['overview'];

/** The stream sends `change` events: `{seq, kind: "finding.updated", subject_type: "finding", subject_id, revision, ...}`. */
export function changeArea(event: LiveEvent): string {
  const subjectType = str(event.data, 'subject_type');
  if (subjectType) return subjectType;
  const kind = str(event.data, 'kind') ?? event.type;
  return kind.split('.')[0] ?? kind;
}

export function invalidationsFor(event: LiveEvent): QueryKey[] {
  const area = changeArea(event);
  const keys: QueryKey[] = [];
  switch (area) {
    case 'finding':
    case 'findings': {
      keys.push(qk.findings.lists, OVERVIEW);
      const id = str(event.data, 'subject_id', 'finding_id', 'id');
      if (id) keys.push(qk.findings.detail(id));
      keys.push(qk.deliveries.all, qk.incidents.all, qk.cases.all);
      break;
    }
    case 'delivery':
    case 'deliveries':
      keys.push(qk.deliveries.all, qk.outputs.all, OVERVIEW);
      {
        const fid = str(event.data, 'finding_id');
        if (fid) keys.push(qk.findings.detail(fid));
      }
      break;
    case 'source':
    case 'sources':
    case 'coverage':
      keys.push(qk.sources.all, qk.packs.all, qk.monitors.all, OVERVIEW);
      break;
    case 'pack':
    case 'packs':
      keys.push(qk.packs.all, OVERVIEW);
      break;
    case 'monitor':
    case 'monitors':
      keys.push(qk.monitors.all, qk.packs.all, OVERVIEW);
      break;
    case 'investigation':
    case 'investigations': {
      keys.push(qk.investigations.all, qk.cases.all, [...qk.knowledge.all, 'facts'], OVERVIEW);
      const fid = str(event.data, 'finding_id');
      if (fid) keys.push(qk.findings.detail(fid));
      break;
    }
    case 'escalation':
    case 'escalations':
      keys.push(qk.approvals, qk.investigations.all, OVERVIEW);
      break;
    case 'inference':
      keys.push(qk.inference.all, OVERVIEW);
      break;
    case 'output':
    case 'outputs':
      keys.push(qk.outputs.all, OVERVIEW);
      break;
    case 'health':
    case 'runtime':
      keys.push(qk.health, OVERVIEW);
      break;
    case 'incident':
    case 'incidents':
      keys.push(qk.incidents.all, qk.findings.lists);
      break;
    case 'knowledge':
      keys.push(qk.knowledge.all);
      break;
    case 'case':
    case 'cases':
      keys.push(qk.cases.all);
      break;
    case 'config':
      keys.push(qk.config.all, qk.sources.all, qk.packs.all, qk.monitors.all, qk.outputs.all);
      break;
    case 'entity':
    case 'entities':
      keys.push(qk.entities.all);
      break;
    case 'user':
    case 'users':
      keys.push(qk.users);
      break;
    case 'token':
    case 'tokens':
      keys.push(qk.tokens);
      break;
    case 'audit':
      keys.push(qk.audit.all);
      break;
    default:
      keys.push(OVERVIEW);
  }
  return keys;
}
