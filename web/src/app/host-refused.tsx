/** Full-page explanation when the server refuses the name this page was opened with (421). */
import { ServerCrash } from 'lucide-react';
import * as React from 'react';
import { hostNotAllowed } from '@/api/client';

export function HostGate({ children }: { children: React.ReactNode }) {
  const refused = React.useSyncExternalStore(hostNotAllowed.subscribe, hostNotAllowed.get, hostNotAllowed.get);
  if (!refused) return <>{children}</>;
  return (
    <main className="flex min-h-screen items-center justify-center p-6" data-testid="host-not-allowed">
      <div className="max-w-lg space-y-3 rounded-lg border border-border bg-surface p-6">
        <h1 className="flex items-center gap-2 text-lg font-semibold">
          <ServerCrash aria-hidden="true" className="size-5" /> This address is not an allowed name for this server
        </h1>
        <p className="text-sm">
          The server refused <code>{window.location.host}</code>: it only answers to the host names it is configured for (a protection against DNS
          rebinding). Open the dashboard with the address your administrator gave you, or ask them to add this name to the server&apos;s allowed hosts.
        </p>
      </div>
    </main>
  );
}
