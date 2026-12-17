import * as React from 'react';

/** Sets the document title (WCAG 2.4.2). */
export function useDocumentTitle(title: string | null | undefined): void {
  React.useEffect(() => {
    document.title = title ? `${title.slice(0, 120)} · Superfluid Defence` : 'Base Compute · Superfluid Defence';
  }, [title]);
}
