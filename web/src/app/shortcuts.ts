/** Keyboard shortcuts. */
import * as React from 'react';

export type ShortcutDef = { keys: string; description: string; group: string };

/** The documented shortcut set (shown by "?" and in the README). */
export const SHORTCUTS: ShortcutDef[] = [
  { group: 'Anywhere', keys: '?', description: 'Show keyboard shortcuts' },
  { group: 'Anywhere', keys: '/', description: 'Focus search on the current page' },
  { group: 'Anywhere', keys: '[', description: 'Collapse or expand the sidebar (wide screens)' },
  { group: 'Anywhere', keys: 'g o', description: 'Go to Overview' },
  { group: 'Anywhere', keys: 'g f', description: 'Go to Findings' },
  { group: 'Anywhere', keys: 'g c', description: 'Go to Incidents' },
  { group: 'Anywhere', keys: 'g v', description: 'Go to Investigations' },
  { group: 'Anywhere', keys: 'g k', description: 'Go to Knowledge' },
  { group: 'Anywhere', keys: 'g a', description: 'Go to the approvals queue (operators)' },
  { group: 'Anywhere', keys: 'g e', description: 'Go to Entities' },
  { group: 'Anywhere', keys: 'g s', description: 'Go to Sources' },
  { group: 'Anywhere', keys: 'g p', description: 'Go to Packs and monitors' },
  { group: 'Anywhere', keys: 'g i', description: 'Go to Integrations' },
  { group: 'Anywhere', keys: 'g n', description: 'Go to Inference' },
  { group: 'Anywhere', keys: 'g l', description: 'Go to Live events' },
  { group: 'Anywhere', keys: 'g r', description: 'Go to Runtime' },
  { group: 'Findings inbox', keys: 'j / ↓', description: 'Next finding' },
  { group: 'Findings inbox', keys: 'k / ↑', description: 'Previous finding' },
  { group: 'Findings inbox', keys: 'Page Up / Page Down', description: 'Move ten findings' },
  { group: 'Findings inbox', keys: 'Home / End', description: 'First / last loaded finding' },
  { group: 'Findings inbox', keys: 'Enter / o', description: 'Open the selected finding' },
  { group: 'Findings inbox', keys: 'a', description: 'Acknowledge the selected finding' },
  { group: 'Findings inbox', keys: 'r', description: 'Resolve the selected finding' },
  { group: 'Findings inbox', keys: 'u', description: 'Reopen the selected finding' },
  { group: 'Findings inbox', keys: 'f', description: 'Mark the selected finding false positive (asks to confirm)' },
  { group: 'Findings inbox', keys: 's', description: 'Suppress the selected finding (asks to confirm)' },
  { group: 'Findings inbox', keys: 'n', description: 'Show new findings that arrived (keeps your place otherwise)' },
  { group: 'Finding detail', keys: 'a / r / u', description: 'Acknowledge / resolve / reopen' },
  { group: 'Finding detail', keys: 'Esc', description: 'Back to the inbox' },
];

export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (tag === 'INPUT') {
    const type = (target as HTMLInputElement).type;
    return !['checkbox', 'radio', 'button', 'submit', 'reset'].includes(type);
  }
  return false;
}

function modalOpen(): boolean {
  return document.querySelector('dialog[open]') !== null;
}

/** Calls `handler(key)` for unmodified key presses outside text fields and dialogs. */
export function useKeys(handler: (key: string, event: KeyboardEvent) => boolean | undefined, enabled = true): void {
  const ref = React.useRef(handler);
  ref.current = handler;
  React.useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
      if (isTypingTarget(e.target) || modalOpen()) return;
      if (ref.current(e.key, e) === true) e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [enabled]);
}

/** "g" then a letter, within 1.5 s. */
export function useGoShortcuts(go: (letter: string) => boolean): void {
  const pending = React.useRef<number | null>(null);
  useKeys((key) => {
    const now = Date.now();
    if (pending.current !== null && now - pending.current < 1500) {
      pending.current = null;
      return go(key.toLowerCase());
    }
    if (key === 'g') {
      pending.current = now;
      return true;
    }
    pending.current = null;
    return false;
  });
}
