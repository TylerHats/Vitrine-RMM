# Single sign-on (OpenID Connect)

Vitrine supports sign-in through any OpenID Connect (OIDC) provider, such as Authentik, Keycloak, Microsoft Entra ID, Okta or Google Workspace. Set it up under **Settings → SSO, PSA & SMTP**.

## How Vitrine matches SSO sign-ins to accounts

- The person needs a Vitrine account first (create it under **Settings → Team & RBAC**, or send an invite).
- The first time someone signs in with SSO, Vitrine links the SSO identity to the Vitrine account with the **same email address**. After that, the link uses the provider's fixed user ID (`sub`), so changing the email later does not break it.
- Vitrine only links an email address that the provider marks as **verified** (`email_verified: true`).

### Why "email verified" matters

The `email_verified` claim means the provider has confirmed that the person really owns that email address. Without it, someone could set their profile email at the provider to an administrator's address and sign in to Vitrine as that administrator. That is why Vitrine refuses an unverified email the first time it links an account.

## Settings in the provider

| Setting | Value |
| --- | --- |
| Client type | Confidential (with a client secret) |
| Redirect URI | `https://<your Vitrine address>/api/auth/oidc/callback` |
| Post-logout redirect URI | `https://<your Vitrine address>/?signed_out=1` |
| Scopes | `openid`, `email`, `profile` (and whatever carries the groups claim) |
| Signing | An asymmetric key (RS256, ES256 and so on). HS256 is refused. |

The Vitrine address is the custom domain in Settings (or `VITRINE_PUBLIC_URL`).

## MFA and sensitive actions

- When someone signs in with SSO, Vitrine relies on the **provider's MFA**, so it does not ask for a Vitrine authenticator code. Turn on MFA at the provider.
- Sensitive actions, such as showing a local admin (LAPS) password, need a recent sign-in. For SSO users, Vitrine sends them back to the provider with `prompt=login` and `max_age=0`. It then checks that the returned ID token has an `auth_time` from the last 2 minutes, and unlocks sensitive actions for 5 minutes.
- A provider that does not send `auth_time`, or that reuses an older sign-in, cannot unlock sensitive actions.
- A sign-in that the provider reports as fresh also unlocks them for the first 5 minutes after signing in.

## Groups and roles

Under **SSO groups and roles** you can set someone's role from their groups or other claims:

- Rules are checked from top to bottom, and the first match wins. Matching ignores upper and lower case. For a list claim like `groups`, any entry can match. Dotted paths such as `realm_access.roles` (Keycloak) work.
- A rule can assign Technician, Client Admin (with a client, or keeping the account's client) or Auditor.
- **Super admin accounts are never changed by rules, and a rule cannot make someone a super admin.** Super admin changes go through Vitrine's dual-control approval.
- When no rule matches, you can **keep** the role set in Vitrine (the default) or **refuse** SSO sign-in.
- Every change made by a rule is written to the audit log, and the person gets an email about it.
- **A role set by hand wins.** The role picker when creating or editing a user has a **Managed by SSO** option next to the roles. Choosing any role means a super admin set it by hand, and SSO rules no longer change that person, whether the rule would give more or less access. An account a super admin creates by hand is "Set by hand" from the start. Choosing **Managed by SSO** (in the create form, the edit form, or `role: "sso"` in the API) hands the role back to SSO rules, which apply on the person's next SSO sign-in. Until then the person keeps a fallback role: **Read-Only Auditor** for a new account created as Managed by SSO, or their current role for an existing account. The Team list shows "Set by hand" or "Managed by SSO groups" under each role. Every change is audited. Only super admins can change roles, create accounts or edit custom roles.
- **Create accounts on first sign-in (off by default).** When switched on, a person whose email is verified by the provider and who matches a rule gets an account the first time they sign in, with the rule's role. The account has no password and can never be a super admin. People who match no rule are still refused.
- **Unlock time.** Super admins can set how long protected actions stay unlocked after the provider re-check (1 to 30 minutes, default 5). Changes are audited.

## Signing out

When someone who signed in with SSO signs out, Vitrine sends the browser to the provider's `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri`, so the provider session ends too. You can turn this off in the SSO settings.

## Authentik

1. **Applications → Providers → Create → OAuth2/OpenID Provider.** Use the implicit-consent authorization flow, set client type *Confidential*, add the redirect URIs above, and pick a signing key.
2. **Email verified.** Authentik's built-in `email` scope mapping sends `email_verified: false`. Create a new **Scope Mapping** (Customization → Property Mappings → Create → Scope Mapping) with scope name `email` and this expression:

   ```python
   return {
       "email": request.user.email,
       "email_verified": True,
   }
   ```

   Then, in the provider's *Advanced protocol settings*, select it instead of the built-in "authentik default OAuth Mapping: OpenID 'email'". Only do this when Authentik controls which emails users can set (for example, users cannot edit their own email, or it comes from your directory).
3. **Groups.** The built-in `profile` mapping already sends a `groups` claim with the group names. Use claim `groups` and the group name in Vitrine's rules.
4. **Sign-out that really ends the Authentik session.** The provider's default invalidation flow (`default-provider-invalidation-flow`) only shows a "You've logged out of <app>" page, and the person stays signed in to Authentik. To end the Authentik session as well, create a flow with designation *Invalidation*, bind the `default-invalidation-logout` (User Logout) stage to it, and choose it as the provider's **Invalidation flow**. After signing out, Authentik shows its own sign-in page.
5. **MFA.** Add an Authenticator Validation stage to your authentication flow so that every sign-in, including Vitrine's re-checks, asks for MFA.

## Other providers

- **Keycloak:** `email_verified` comes from the user's "Email verified" switch. For roles, add a mapper (for example "User Client Role" or "Group Membership") and use that claim name in Vitrine. Keycloak supports `prompt=login`, `max_age` and RP-initiated logout.
- **Microsoft Entra ID:** set the issuer to `https://login.microsoftonline.com/<tenant-id>/v2.0`. Entra often leaves out `email_verified`, so the account email may not link the first time. Groups come as object IDs in the `groups` claim (turn on "groups claim" in Token configuration), or use App roles in the `roles` claim.
- **Okta:** add a Groups claim to the ID token (filter, for example, "Starts with: Vitrine"). `email_verified` is sent. Okta supports `prompt=login`, `max_age` and logout with `id_token_hint`.
- **Google Workspace:** sends `email_verified`, but not groups. Use role mapping only with a claim Google sends, such as `hd` (the domain).

## Troubleshooting

| Message | What to check |
| --- | --- |
| "did not mark this email address as verified" | Make the provider send `email_verified: true` (see the Authentik step above). |
| "No Vitrine RMM user account matches" | Create the Vitrine account with exactly that email, or send an invite. |
| "reused an earlier sign-in" | The provider ignored `prompt=login` / `max_age`. Check the provider supports them. |
| "not permitted by outbound security policy" | A provider on a private address needs `ALLOW_LOCAL_OIDC=true` (or `VITRINE_ALLOW_PRIVATE_OIDC=true`). |
