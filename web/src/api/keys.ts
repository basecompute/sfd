/** TanStack Query key conventions. */
export const qk = {
  session: ['session'] as const,
  setup: ['setup'] as const,
  overview: (params: object) => ['overview', params] as const,
  findings: {
    all: ['findings'] as const,
    lists: ['findings', 'list'] as const,
    list: (params: object) => ['findings', 'list', params] as const,
    detail: (id: string) => ['findings', 'detail', id] as const,
    revisions: (id: string) => ['findings', 'detail', id, 'revisions'] as const,
    timeline: (id: string) => ['findings', 'detail', id, 'timeline'] as const,
  },
  evidence: (id: string) => ['evidence', id] as const,
  entities: {
    all: ['entities'] as const,
    list: (params: object) => ['entities', 'list', params] as const,
    detail: (type: string, id: string) => ['entities', 'detail', type, id] as const,
  },
  sources: {
    all: ['sources'] as const,
    detail: (id: string) => ['sources', 'detail', id] as const,
  },
  packs: { all: ['packs'] as const, detail: (id: string) => ['packs', 'detail', id] as const },
  monitors: { all: ['monitors'] as const, detail: (id: string) => ['monitors', 'detail', id] as const },
  outputs: { all: ['outputs'] as const, detail: (id: string) => ['outputs', 'detail', id] as const },
  deliveries: { all: ['deliveries'] as const, list: (params: object) => ['deliveries', 'list', params] as const },
  investigations: {
    all: ['investigations'] as const,
    list: (params: object) => ['investigations', 'list', params] as const,
    detail: (id: string) => ['investigations', 'detail', id] as const,
  },
  approvals: ['escalations', 'pending'] as const,
  inference: {
    all: ['inference'] as const,
    usage: (params: object) => ['inference', 'usage', params] as const,
  },
  incidents: {
    all: ['incidents'] as const,
    list: ['incidents', 'list'] as const,
    detail: (id: string) => ['incidents', 'detail', id] as const,
  },
  knowledge: {
    all: ['knowledge'] as const,
    sources: ['knowledge', 'sources'] as const,
    facts: (status: string) => ['knowledge', 'facts', status] as const,
  },
  cases: {
    all: ['cases'] as const,
    list: ['cases', 'list'] as const,
    detail: (id: string) => ['cases', 'detail', id] as const,
  },
  health: ['health'] as const,
  users: ['users'] as const,
  tokens: ['tokens'] as const,
  config: {
    all: ['config'] as const,
    revisions: (params: object) => ['config', 'revisions', params] as const,
    revision: (id: string) => ['config', 'revision', id] as const,
  },
  audit: {
    all: ['audit'] as const,
    list: (params: object) => ['audit', 'list', params] as const,
    verify: ['audit', 'verify'] as const,
  },
} as const;
