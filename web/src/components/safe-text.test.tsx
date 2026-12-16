import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '@/test/hostile';
import { hasSuspiciousCharacters, neutralize } from '@/lib/text';
import { safeExternalUrl, safeReturnPath } from '@/lib/url';
import { LongText, SafeLink, SafeText } from './safe-text';
import { initials } from './ui/avatar';

declare global {
  interface Window {
    __pwned?: boolean;
  }
}

describe('neutralize', () => {
  it('makes bidi overrides and zero-width characters visible', () => {
    expect(neutralize(HOSTILE.bidiOverride)).toBe('invoice⟨U+202E⟩txt.exe');
    expect(neutralize(HOSTILE.zeroWidth)).toBe('host⟨U+200B⟩_042');
    expect(neutralize('a\u2066b\u2069c\uFEFF')).toBe('a⟨U+2066⟩b⟨U+2069⟩c⟨U+FEFF⟩');
    expect(hasSuspiciousCharacters('plain host_042')).toBe(false);
    expect(hasSuspiciousCharacters(HOSTILE.lookalike)).toBe(true);
  });

  it('keeps ordinary text, including non-Latin scripts, untouched', () => {
    const s = 'Ünïcödé 数据 العربية עברית';
    expect(neutralize(s)).toBe(s);
  });

  it('collapses line breaks for single-line values and marks control characters', () => {
    expect(neutralize('a\nb\r\nc', { singleLine: true })).toBe('a b c');
    expect(neutralize('bell\u0007')).toBe('bell⟨U+0007⟩');
  });
});

describe('safeExternalUrl', () => {
  it('accepts http and https only', () => {
    expect(safeExternalUrl('https://tickets.example.com/INC-1')?.href).toBe('https://tickets.example.com/INC-1');
    expect(safeExternalUrl('http://10.0.0.5:8080/x')?.href).toBe('http://10.0.0.5:8080/x');
    expect(safeExternalUrl(HOSTILE.javascriptUrl)).toBeNull();
    expect(safeExternalUrl(HOSTILE.dataUrl)).toBeNull();
    expect(safeExternalUrl(HOSTILE.tabbedJavascriptUrl)).toBeNull();
    expect(safeExternalUrl(' JAVASCRIPT:alert(1)')).toBeNull();
    expect(safeExternalUrl('//evil.example.com')).toBeNull();
    expect(safeExternalUrl('/relative')).toBeNull();
    expect(safeExternalUrl('https://user:pass@example.com')).toBeNull();
    expect(safeExternalUrl('file:///etc/passwd')).toBeNull();
    expect(safeExternalUrl(42)).toBeNull();
  });

  it('only accepts same-origin return paths', () => {
    expect(safeReturnPath('/findings?status=open')).toBe('/findings?status=open');
    expect(safeReturnPath('//evil.example.com')).toBe('/');
    expect(safeReturnPath('https://evil.example.com')).toBe('/');
    expect(safeReturnPath('/\\evil.example.com')).toBe('/');
    expect(safeReturnPath('/sign-in')).toBe('/');
  });
});

describe('SafeText', () => {
  it('renders markup as inert text', () => {
    const { container } = render(<SafeText value={HOSTILE.script} />);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(container.textContent).toContain('<script>');
    expect(window.__pwned).toBeUndefined();
  });

  it('marks and isolates bidi spoofing attempts', () => {
    const { container } = render(<SafeText value={HOSTILE.bidiOverride} />);
    expect(container.textContent).toContain('invoice⟨U+202E⟩txt.exe');
    expect(container.textContent).not.toContain('\u202E');
    expect(screen.getByText('(contains hidden or direction-changing characters)')).toBeInTheDocument();
    expect(container.querySelector('.untrusted')).not.toBeNull();
  });

  it('truncates megabyte strings and reveals the full value on demand', async () => {
    const { container } = render(<SafeText value={HOSTILE.megabyte} max={100} />);
    expect(container.textContent.length).toBeLessThan(400);
    await userEvent.click(screen.getByRole('button', { name: /show full/ }));
    expect(container.textContent.length).toBeGreaterThan(100_000);
  });

  it('renders objects as JSON text', () => {
    const { container } = render(<SafeText value={{ a: '<b>x</b>' }} />);
    expect(container.querySelector('b')).toBeNull();
  });
});

describe('avatar initials', () => {
  it('keeps ordinary names as before', () => {
    expect(initials('alice')).toBe('AL');
    expect(initials('alice.smith')).toBe('AS');
    expect(initials('')).toBe('?');
  });

  it('drops hidden and direction-changing characters and never splits a character', () => {
    expect(initials('\u202Eadmin')).toBe('AD');
    expect(initials('\u200B\u200Bbob')).toBe('BO');
    expect(initials('\u202E\u200B')).toBe('?');
    expect(initials('😀x')).toBe('😀X');
  });
});

describe('LongText', () => {
  it('bounds very large excerpts and never renders HTML', async () => {
    const value = HOSTILE.script + HOSTILE.megabyte;
    const { container } = render(<LongText value={value} max={1000} label="Excerpt" />);
    const pre = screen.getByLabelText('Excerpt');
    expect(pre.textContent.length).toBeLessThan(1100);
    expect(container.querySelector('script, img')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: /Show full value/ }));
    expect(pre.textContent.length).toBeGreaterThan(1_000_000);
  });
});

describe('SafeLink', () => {
  it('links http(s) with noopener noreferrer and a visible destination', () => {
    render(<SafeLink href="https://tickets.example.com/INC-7" label="Ticket" />);
    const a = screen.getByRole('link');
    expect(a).toHaveAttribute('href', 'https://tickets.example.com/INC-7');
    expect(a).toHaveAttribute('rel', 'noopener noreferrer');
    expect(a).toHaveAttribute('target', '_blank');
    expect(within(a).getByText('https://tickets.example.com/INC-7')).toBeInTheDocument();
  });

  it.each([HOSTILE.javascriptUrl, HOSTILE.dataUrl, HOSTILE.tabbedJavascriptUrl])('renders %s as inert text', (href) => {
    const { container } = render(<SafeLink href={href} />);
    expect(container.querySelector('a')).toBeNull();
    expect(screen.getByText(/not a web link/)).toBeInTheDocument();
  });

  it('shows the real destination even when the label pretends otherwise', () => {
    render(<SafeLink href="https://evil.example.net/login" label="https://bank.example.com" />);
    expect(screen.getByRole('link')).toHaveTextContent('https://evil.example.net/login');
  });
});
