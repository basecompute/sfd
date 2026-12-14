import '@/lib/zod-config';
import { QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider } from '@tanstack/react-router';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { ApiError } from '@/api/errors';
import { HostGate } from '@/app/host-refused';
import { makeRouter } from '@/app/router';
import { applyTheme, ThemeProvider } from '@/app/theme';
import './styles.css';

applyTheme();

const queryClient = new QueryClient({
  queryCache: new QueryCache(),
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      gcTime: 5 * 60_000,
      refetchOnWindowFocus: true,
      refetchOnReconnect: true,
      retry: (failureCount, error) => {
        if (error instanceof ApiError && !['network', 'server', 'unavailable'].includes(error.kind)) return false;
        return failureCount < 2;
      },
      retryDelay: (attempt) => Math.min(1000 * 2 ** attempt, 8000),
    },
    mutations: { retry: false },
  },
});

const router = makeRouter(queryClient);

const root = document.getElementById('root');
if (!root) throw new Error('missing #root');
createRoot(root).render(
  <StrictMode>
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <HostGate>
          <RouterProvider router={router} />
        </HostGate>
      </QueryClientProvider>
    </ThemeProvider>
  </StrictMode>,
);
