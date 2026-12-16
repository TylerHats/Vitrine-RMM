/** Reads `?reset_token=` or `?invite_token=` from the browser address bar. */
export function getPasswordLinkTokenFromUrl(): { token: string; kind: 'reset' | 'invite' } | null {
  const p = new URLSearchParams(window.location.search);
  const reset = p.get('reset_token');
  if (reset) return { token: reset, kind: 'reset' };
  const invite = p.get('invite_token');
  if (invite) return { token: invite, kind: 'invite' };
  return null;
}
