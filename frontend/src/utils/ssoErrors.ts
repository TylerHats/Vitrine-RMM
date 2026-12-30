export const SSO_ERROR_MESSAGES: Record<string, string> = {
  access_denied: 'Single sign-on was cancelled or denied by your identity provider.',
  invalid_request: 'Invalid single sign-on request. Check your OIDC provider configuration and try again.',
  unauthorized_client: 'This client is not authorized for SSO sign-in. Verify the Client ID and grant settings in your identity provider.',
  invalid_client: 'Single sign-on Client ID or secret was rejected by your identity provider. Verify your OIDC credentials in Settings.',
  invalid_scope: 'Your identity provider rejected the requested scopes (openid, profile, email).',
  invalid_state: 'Your sign-in session expired or did not match. Please try signing in again.',
  missing_code: 'Your identity provider did not return a valid sign-in response.',
  rate_limited: 'Too many single sign-on attempts. Please wait a moment and try again.',
  oidc_disabled: 'Single sign-on is currently disabled by your administrator.',
  oidc_not_configured: 'Single sign-on is not yet configured on this server.',
  discovery_failed: 'Unable to reach your identity provider OpenID Connect discovery endpoint. Contact your administrator.',
  issuer_mismatch: 'The identity provider issuer URL did not match the configured OIDC Issuer URL in Settings.',
  token_exchange_failed: 'Unable to complete sign-in with your identity provider. Verify Client ID, Client Secret, and Redirect URI.',
  invalid_id_token: 'Your identity provider returned an unrecognized or invalid sign-in token.',
  email_unverified: 'Your identity provider did not mark your email address as verified (email_verified=true is required).',
  account_already_linked: 'This Vitrine account is already linked to a different SSO identity. Contact your administrator.',
  user_not_provisioned: 'No matching Vitrine user account exists for your verified SSO email. Contact your administrator.',
  user_disabled: 'Your user account has been disabled. Contact your administrator.',
  role_mapping_denied: 'Your identity provider account is not allowed to sign in under the configured SSO role mapping rules.',
  stepup_sso_only: 'Confirming with your identity provider is only available for accounts signed in with SSO.',
  stepup_session_changed: 'Your Vitrine session changed while confirming with your identity provider. Please try again.',
  stepup_account_mismatch: 'The account you confirmed with does not match the account currently signed in to Vitrine.',
  stepup_missing_auth_time: 'Your identity provider did not report when you signed in (auth_time), so the sensitive action remains locked.',
  stepup_reused_session: 'Your identity provider reused an earlier sign-in instead of prompting you again. Please try again.',
  server_error: 'Your identity provider encountered an error. Please try again shortly.',
  temporarily_unavailable: 'Your identity provider is temporarily unavailable.',
  sso_failed: 'Single sign-on failed. Please try again or use your local username and password.'
};

export function formatSsoErrorCode(code?: string | null): string {
  const normalized = String(code || '').trim().toLowerCase();
  if (!normalized) return SSO_ERROR_MESSAGES.sso_failed;
  return SSO_ERROR_MESSAGES[normalized] || SSO_ERROR_MESSAGES.sso_failed;
}
