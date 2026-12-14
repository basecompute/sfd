/** Routes (TanStack Router, code-based). */
import type { QueryClient } from '@tanstack/react-query';
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  redirect,
} from '@tanstack/react-router';
import { z } from 'zod';
import { sessionQuery, setupQuery } from './auth';
import { AppLayout } from './layout';
import { NotFoundPage, RouteErrorPage } from './route-states';
import {
  entitiesSearchSchema,
  findingsSearchSchema,
  investigationsSearchSchema,
  liveSearchSchema,
  overviewSearchSchema,
  settingsAuditSearchSchema,
  signInSearchSchema,
} from './search';

export type RouterContext = { queryClient: QueryClient };

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: Outlet,
  notFoundComponent: NotFoundPage,
  errorComponent: RouteErrorPage,
});

const setupRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/setup',
  component: lazyRouteComponent(() => import('@/pages/setup'), 'SetupPage'),
});

const signInRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/sign-in',
  validateSearch: signInSearchSchema,
  beforeLoad: async ({ context }) => {
    const setup = await context.queryClient.query({ ...setupQuery, staleTime: 'static' }).catch(() => null);
    if (setup && !setup.setup_complete) throw redirect({ to: '/setup' });
  },
  component: lazyRouteComponent(() => import('@/pages/sign-in'), 'SignInPage'),
});

const appRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'app',
  beforeLoad: async ({ context, location }) => {
    const session = await context.queryClient.query({ ...sessionQuery, staleTime: 'static' });
    if (!session) {
      const setup = await context.queryClient.query({ ...setupQuery, staleTime: 'static' }).catch(() => null);
      if (setup && !setup.setup_complete) throw redirect({ to: '/setup' });
      throw redirect({ to: '/sign-in', search: { redirect: location.href } });
    }
    return { session };
  },
  component: AppLayout,
});

const overviewRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/',
  validateSearch: overviewSearchSchema,
  component: lazyRouteComponent(() => import('@/pages/overview'), 'OverviewPage'),
});

const findingsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/findings',
  validateSearch: findingsSearchSchema,
  component: lazyRouteComponent(() => import('@/pages/findings/inbox'), 'FindingsInboxPage'),
});

const findingRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/findings/$findingId',
  component: lazyRouteComponent(() => import('@/pages/findings/detail'), 'FindingDetailPage'),
});

const investigationsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/investigations',
  validateSearch: investigationsSearchSchema,
  component: lazyRouteComponent(() => import('@/pages/investigations/list'), 'InvestigationsPage'),
});

const approvalsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/investigations/approvals',
  component: lazyRouteComponent(() => import('@/pages/investigations/approvals'), 'ApprovalsPage'),
});

const investigationRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/investigations/$investigationId',
  component: lazyRouteComponent(() => import('@/pages/investigations/detail'), 'InvestigationDetailPage'),
});

const incidentsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/incidents',
  component: lazyRouteComponent(() => import('@/pages/incidents'), 'IncidentsPage'),
});

const incidentRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/incidents/$incidentId',
  component: lazyRouteComponent(() => import('@/pages/incidents'), 'IncidentDetailPage'),
});

const knowledgeRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/knowledge',
  component: lazyRouteComponent(() => import('@/pages/knowledge'), 'KnowledgePage'),
});

const casesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/knowledge/cases',
  component: lazyRouteComponent(() => import('@/pages/cases'), 'CasesPage'),
});

const caseRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/knowledge/cases/$caseId',
  component: lazyRouteComponent(() => import('@/pages/cases'), 'CaseDetailPage'),
});

const inferenceRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/inference',
  component: lazyRouteComponent(() => import('@/pages/inference'), 'InferencePage'),
});

const entitiesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/entities',
  validateSearch: entitiesSearchSchema,
  component: lazyRouteComponent(() => import('@/pages/entities'), 'EntitiesPage'),
});

const entityRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/entities/$entityType/$entityId',
  component: lazyRouteComponent(() => import('@/pages/entities'), 'EntityDetailPage'),
});

const sourcesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/sources',
  component: lazyRouteComponent(() => import('@/pages/sources'), 'SourcesPage'),
});

const sourceRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/sources/$sourceId',
  validateSearch: z.object({ tab: z.enum(['overview', 'live']).optional().catch(undefined) }),
  component: lazyRouteComponent(() => import('@/pages/sources'), 'SourceDetailPage'),
});

const packsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/packs',
  component: lazyRouteComponent(() => import('@/pages/packs'), 'PacksPage'),
});

const packRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/packs/$packId',
  component: lazyRouteComponent(() => import('@/pages/packs'), 'PackDetailPage'),
});

const monitorRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/monitors/$monitorId',
  component: lazyRouteComponent(() => import('@/pages/packs'), 'MonitorDetailPage'),
});

const integrationsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/integrations',
  validateSearch: z.object({ output: z.string().optional().catch(undefined) }),
  component: lazyRouteComponent(() => import('@/pages/integrations'), 'IntegrationsPage'),
});

const liveRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/live',
  validateSearch: liveSearchSchema,
  component: lazyRouteComponent(() => import('@/pages/live-events'), 'LiveEventsPage'),
});

const runtimeRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/runtime',
  component: lazyRouteComponent(() => import('@/pages/runtime'), 'RuntimePage'),
});

const settingsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/settings',
  component: lazyRouteComponent(() => import('@/pages/settings'), 'SettingsLayout'),
});

const settingsIndexRoute = createRoute({
  getParentRoute: () => settingsRoute,
  path: '/',
  component: lazyRouteComponent(() => import('@/pages/settings'), 'SettingsIndex'),
});

const settingsUsersRoute = createRoute({
  getParentRoute: () => settingsRoute,
  path: '/users',
  component: lazyRouteComponent(() => import('@/pages/settings/users'), 'UsersPage'),
});

const settingsTokensRoute = createRoute({
  getParentRoute: () => settingsRoute,
  path: '/tokens',
  component: lazyRouteComponent(() => import('@/pages/settings/tokens'), 'TokensPage'),
});

const settingsConfigRoute = createRoute({
  getParentRoute: () => settingsRoute,
  path: '/configuration',
  validateSearch: z.object({ revision: z.coerce.number().int().positive().optional().catch(undefined) }),
  component: lazyRouteComponent(() => import('@/pages/settings/configuration'), 'ConfigurationPage'),
});

const settingsEgressRoute = createRoute({
  getParentRoute: () => settingsRoute,
  path: '/egress',
  component: lazyRouteComponent(() => import('@/pages/settings/egress'), 'EgressPage'),
});

const settingsAuditRoute = createRoute({
  getParentRoute: () => settingsRoute,
  path: '/audit',
  validateSearch: settingsAuditSearchSchema,
  component: lazyRouteComponent(() => import('@/pages/settings/audit'), 'AuditPage'),
});

const accountRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/account',
  component: lazyRouteComponent(() => import('@/pages/account'), 'AccountPage'),
});

const gettingStartedRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/getting-started',
  component: lazyRouteComponent(() => import('@/pages/getting-started'), 'GettingStartedPage'),
});

const routeTree = rootRoute.addChildren([
  setupRoute,
  signInRoute,
  appRoute.addChildren([
    overviewRoute,
    findingsRoute,
    findingRoute,
    investigationsRoute,
    approvalsRoute,
    investigationRoute,
    incidentsRoute,
    incidentRoute,
    knowledgeRoute,
    casesRoute,
    caseRoute,
    entitiesRoute,
    entityRoute,
    sourcesRoute,
    sourceRoute,
    packsRoute,
    packRoute,
    monitorRoute,
    integrationsRoute,
    inferenceRoute,
    liveRoute,
    runtimeRoute,
    settingsRoute.addChildren([settingsIndexRoute, settingsUsersRoute, settingsTokensRoute, settingsConfigRoute, settingsEgressRoute, settingsAuditRoute]),
    accountRoute,
    gettingStartedRoute,
  ]),
]);

export function makeRouter(queryClient: QueryClient) {
  return createRouter({
    routeTree,
    context: { queryClient },
    defaultPreload: 'intent',
    defaultPreloadStaleTime: 0,
    scrollRestoration: true,
    defaultPendingMs: 300,
  });
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof makeRouter>;
  }
}
