# HTTP API

- **Base URL:** `https://<server>/api/v1`.
- **Contract:** the server serves its OpenAPI 3.1 document at
  `/api/openapi.json`. `termoak-server openapi` prints it too, which is handy
  to generate Swift or Kotlin clients if you don't use the FFI library.
- **Format:** everything is JSON, except SFTP downloads and uploads and
  session recordings.
- **Authentication:** send `Authorization: Bearer <access_token>` with every
  request. On WebSockets, if the client cannot set headers,
  `?access_token=<token>` works too. The access token lasts 60 minutes and
  the refresh token 90 days by default (both configurable in `[server]`).
- **Errors:** see [Errors](#errors).

## Compatibility

The server, the CLI, the desktop app and the mobile apps are released
separately, and every user updates whenever they want. A client from months
ago must keep working with a new server, so `/api/v1` only grows:

- Routes, response fields and optional request fields can be added: clients
  ignore fields they don't know.
- A route or field cannot be removed or renamed, an optional field cannot
  become required, and the meaning of a field or an error code cannot change.
- Values cannot be added to an enum that clients already receive
  (`SessionStatus`, `EntityKind`, `TeamRole`, `SharePermission`...): current
  clients don't recognize them and the whole response fails to parse. To
  allow it later, the enum first needs a catch-all variant
  (`#[serde(other)]`) shipped in every client. New entity kinds (`network`,
  0.7) are only sent to clients that ask for them (`kinds` in sync v2);
  the legacy sync never sends them.
- A field that older clients do not know and drop when they edit an item
  must survive their edits: `settings.network_id` of hosts and groups
  (0.7), `tailscale.ephemeral` of networks and `security_key` of keys
  (0.7.0-next.4) are always written by newer cores (`null` when empty), so a
  PUT or a sync push **without the key** keeps the stored value, and `null`
  clears it. Clients must send the whole object they read. Also
  `settings.auth` of hosts and groups (0.7.0-next.8).
- Clients declare what they understand in the `X-Termoak-Features` header
  (comma list; cores from 0.7.0-next.8 send `roles_v2,policies,certificates,
  recording`). Without `roles_v2` the role `connect_only` is shown as
  `use_only` everywhere (vaults, members, sync v2, events); without
  `policies` vaults come without `policy`; without `recording` no
  just-in-time credentials or certificates are given for hosts whose
  sessions must be recorded (`recording_required`). Cores from
  0.7.0-next.10 add `e2ee`: without it, end-to-end encrypted vaults do not
  exist for the client (vault lists, sync v2, entity routes, pushes), and an
  E2EE personal vault makes the legacy sync answer `e2ee_client_required`.

An incompatible change goes into a new API (`/api/v2`) that lives alongside
the old one while clients still use it. One deliberate exception: since
server 0.3, `control` on a session share means "can ask for the keyboard"
(one person types at a time) instead of "can always type"; older clients
keep a compatible behaviour, described in
[WEBSOCKET-PROTOCOL.md](WEBSOCKET-PROTOCOL.md#older-clients).

`GET /info` returns the server version.

## Errors

Every API error has the same shape, with the matching HTTP status:

```json
{"error": {"code": "plan_limit", "message": "your plan allows at most 3 teams", "limit": "max_teams", "max": 3}}
```

- `code` is a stable snake_case identifier. Clients use it to decide what to
  do and to show their own translation (`error.<code>`, see
  [I18N.md](https://github.com/TermoakSSH/core/blob/main/docs/I18N.md)).
- `message` is English, meant for logs and as a fallback when a client has
  no translation.
- Some errors add extra fields next to `code` and `message` (the
  placeholders of the translation). They are listed below.

A `401` always means the session is not valid (missing, expired or revoked
token). When the password asked to confirm an action is wrong (changing the
password or the email, disabling two-step verification, deleting the
account), the answer is `403` with `invalid_password`, and the session stays
valid.

A body that is not valid JSON, or that misses a required field, is rejected
before reaching the API with a plain-text `400`, `415` or `422`.

### Error codes

Generic codes, used when there is no more specific one:

| Code | Status | Meaning |
|---|---|---|
| `bad_request` | 400 | Invalid request |
| `unauthorized` | 401 | Missing, invalid, expired or revoked token |
| `forbidden` | 403 | You are not allowed to do this (also: the monthly AI budget is spent) |
| `not_found` | 404 | The resource does not exist, or is not yours |
| `conflict` | 409 | Conflicts with the current state |
| `internal` | 500 | Unexpected server error |
| `unavailable` | 503 | The session holder is not responding; try again in a few seconds |

Accounts and sign-in:

| Code | Status | Meaning |
|---|---|---|
| `invalid_credentials` | 401 | Wrong email or password |
| `totp_required` | 401 | The account has two-step verification: repeat the request with the code |
| `totp_invalid` | 401 | The two-step verification code is not correct |
| `too_many_attempts` | 429 | Too many failed attempts (or emails requested too often); wait a few minutes. Extra field when asking for emails too often (`/auth/resend-code`, `/me/verify-email`): `retry_after` (seconds) |
| `invalid_password` | 403 | The password (or code) asked to confirm the action is not correct |
| `registration_closed` | 403 | Registration is closed: an invitation is needed |
| `invalid_invite` | 403, 404 | The invitation is invalid, used, revoked or expired |
| `invite_email_mismatch` | 403 | The invitation is for another email address |
| `invalid_email` | 400 | The email address is not valid |
| `password_too_short` | 400 | The password is too short. Extra field: `min` |
| `email_taken` | 409 | An account with that email already exists |
| `same_email` | 400 | The new email is the current one |
| `email_already_verified` | 400 | The email is already verified |
| `email_not_verified` | 403 | The server requires a verified email to use the account. Extra fields: `email` (the account's address) and `verification` (`["code", "link"]`): show the screen to enter the code from the email. See [Email verification](#email-verification) |
| `invalid_code` | 400 | The email verification code is wrong, has expired or was used up (five wrong tries); the same answer whether or not the account exists |
| `email_disabled` | 400 | The server does not send emails |
| `email_failed` | 502 | The email could not be sent; try again later |
| `invalid_link` | 400, 401, 404 | The link (email link or session share link) is invalid or has expired |
| `invalid_locale` | 400 | The server does not have that language (see `GET /locales`) |
| `terms_not_accepted` | 400 | Registration sent `accept_terms: false` on a server with terms of use |
| `invalid_terms_version` | 400 | `terms_version` is longer than 16 characters or has control characters |
| `last_admin` | 409 | You are the only administrator: appoint another one first |
| `last_team_owner` | 409 | A team would be left without an owner. Extra field when deleting the account: `teams` (names of those teams) |
| `plan_limit` | 403 | Your plan does not allow more. Extra fields: `limit` (`max_teams`, `max_team_members`, `max_server_sessions` or `max_networks`) and `max` |

Administration:

| Code | Status | Meaning |
|---|---|---|
| `admin_only` | 403 | Only for server administrators |
| `cannot_modify_self` | 400 | You cannot disable yourself or remove your own administrator role |
| `unknown_plan` | 400 | The plan does not exist (or is a team plan, when assigned to an account) |

Teams:

| Code | Status | Meaning |
|---|---|---|
| `team_owner_only` | 403 | Only a team owner can do this |
| `team_admin_only` | 403 | Only team owners and admins can do this |
| `user_not_found` | 404 | There is no user with that email on this server |
| `account_disabled` | 400 | That account is disabled |
| `already_member` | 409 | Already a member of the team |
| `not_team_member` | 403 | You can only share with teams you belong to |

Server sessions:

| Code | Status | Meaning |
|---|---|---|
| `session_owner_only` | 403 | Only the owner of the session can do this |
| `session_limit` | 409 | You reached the maximum number of active sessions (`[sessions] max_per_user`) |
| `session_connecting` | 409 | The session is still connecting and its input buffer is full |
| `session_ended` | 404 | The session is no longer active (also when sharing a session that just ended) |
| `recording_not_found` | 404 | The session has no recording |
| `title_required` | 400 | The title cannot be empty |
| `cannot_invite_self` | 400 | You cannot share a session with yourself |
| `share_revoked` | 409 | The invitation was revoked: it cannot be changed |
| `invalid_control_minutes` | 400 | A timed grant of the keyboard (`control_minutes`) must be 1 to 240 minutes |

The terminal WebSocket has its own codes (`revoked`, `kicked`, `expired`,
`session_ended`, `join_denied`, `forbidden`, `signed_out`), see
[WEBSOCKET-PROTOCOL.md](WEBSOCKET-PROTOCOL.md#errors-and-close-codes).

SSH and SFTP:

| Code | Status | Meaning |
|---|---|---|
| `ssh_auth_failed` | 502 | SSH authentication failed |
| `host_key_unknown` | 409 | The host key is not known yet |
| `host_key_changed` | 409 | The host key changed (the connection is always refused) |
| `host_key_rejected` | 409 | The host key was rejected |
| `ssh_timeout` | 504 | The SSH connection timed out |
| `ssh_error` | 502 | Other SSH error |
| `telnet_not_supported` | 422 | The host is a Telnet host: the server does not open sessions to it (`POST /sessions`) nor test it; the apps connect to Telnet hosts themselves |
| `protocol_not_supported` | 422 | The host uses a protocol this server does not know (from a later app). Extra field: `protocol` |
| `not_supported` | 422 | Not available for this host: SFTP or jumps through a Telnet host (`/exec` reports it in that host's `error`) |
| `invalid_path` | 400 | Invalid path |
| `invalid_mode` | 400 | Invalid mode (use octal, for example `644`) |
| `cannot_delete_root` | 400 | The root directory cannot be deleted |
| `runbook_empty` | 400 | `POST /ai/tasks/{id}/runbook`: the task ran no commands to save |
| `invalid_snippet` | 400 | `POST`/`PUT /snippets`: the script has malformed variable tags (`{{select:Env}}` without options, `{{secret:X\|default}}`, an empty label, the same label with two kinds, more than 50 variables). Extra field: `issues` (`[{start, end, tag, message}]`, offsets in characters). See [Snippets](#snippets) |

FIDO2 security keys (connections made by the server with an `sk-*` key:
sessions, host tests, `/exec`, SFTP, AI; the signature is forwarded to your
devices, see [WEBSOCKET-PROTOCOL.md](WEBSOCKET-PROTOCOL.md#security-keys)).
Sessions report them in their closing `reason`; `POST /hosts/{id}/test` in
`error_code`:

| Code | Status | Meaning |
|---|---|---|
| `security_key_required` | 409 | The key is a security key and this connection cannot ask for it |
| `security_key_no_device` | 409 | None of your devices that can sign is online (a Termoak app open and signed in, with security keys) |
| `security_key_timeout` | 504 | Nobody touched the key in time (`[sessions] security_key_timeout_secs`, 60 s) |
| `security_key_cancelled` | 409 | You cancelled on the device |
| `security_key_not_found` | 409 | The device does not have this key |
| `security_key_pin_required` / `security_key_pin_invalid` | 409 | The key needs its PIN / wrong PIN |
| `security_key_wrong_key` | 409 | The signature does not match the key (another device answered) |
| `security_key_unsupported` | 422 | The device cannot do it |
| `security_key_invalid` | 400 | Malformed answer or key file |
| `security_key_failed` | 502 | Other error from the device |

Sync, AI, push notifications and updates:

| Code | Status | Meaning |
|---|---|---|
| `too_many_changes` | 400 | Too many changes in a single sync request (maximum 5000) |
| `vault_not_found` | 404 | The vault does not exist or you cannot see it |
| `vault_read_only` | 403 | You can use the items of this vault (Use-only) but not change them |
| `vault_manager_only` | 403 | Only the vault's managers (owner, team owners and admins) can do this |
| `secret_hidden` | 403 | Use-only members never see the secrets of the vault |
| `vault_personal` | 409 | The personal vault cannot be shared, deleted or left (and only its name, color and icon change) |
| `use_transfer` | 409 | The item is in another vault: move it with `POST /vaults/{target}/transfer` |
| `cross_vault_reference` | 422 | A reference points to an item of another vault. Extra field: `field` (`group_id`, `settings.key_id`...) |
| `still_referenced` | 409 | You are moving a key or identity that other items still use (`force: true` detaches them). Extra field: `used_by` (`[{kind, id, field}]`) |
| `use_only_strict` | 403 | Strict vault: Use-only members only connect through the server (no `/credentials`) |
| `invalid_role` | 400 | Grantable roles: `connect_only`, `use_only`, `editor` and `manager` (the role of plain team members cannot be `manager`) |
| `member_exists` | 409 | That user or team already has access to the vault |
| `id_in_use` | 409 | The id belongs to an item you cannot see |
| `not_team_member` | 403 | You can only share a vault with a team you belong to |
| `confirmation_required` | 400 | Deleting a vault needs `?confirm=<its name>` |
| `shared_vaults` | 409 | Deleting the account would delete your shared vaults with members: confirm with `delete_shared_vaults: true`. Extra field: `vaults` (`[{id, name, member_count}]`) |
| `rate_limited` | 429 | Too many requests (`/hosts/{id}/credentials`: 30 per minute). Extra field: `retry_ms` |
| `network_unavailable` | 503 | Private networks are not available: the server has no `termoak-netd` (or it is down), or it cannot join that kind of network |
| `network_not_found` | 404 | The host (or its group) uses a private network that is not in its vault. Extra field: `network_id` |
| `network_dial_failed` | 502 | The network could not reach the host. Extra fields: `netd_code` (`dial_failed`, `needs_auth`, `timeout`, `network_error`, `limit`...) and, with `needs_auth` (a Tailscale node), `auth`: `login` (log the node in: the network's status has the URL) or `approval` (approve the device in the tailnet's admin console) |
| `not_in_network` | 422 | `/hosts/{id}/relay` for a host without a private network: connect to it directly |
| `relay_limit` | 429 | Too many relays open (`[networks] max_relays_per_user`). Extra field: `max` |
| `connect_only` | 403 | Connect only members get no just-in-time credentials (they connect through the server or with team certificates) |
| `secret_reveal_forbidden` | 403 | The team does not allow Editors to reveal, export or take out the secrets of this vault |
| `vault_owner_only` | 403 | Only the vault's owner (or the team's owners and admins) can delete it: an explicit Admin grant cannot |
| `access_approval_required` | 403 | The host needs an approved access window. Extra fields: `host_id`, `policy_id`, `target_kind`, `target_id`, `max_minutes` |
| `access_request_exists` | 409 | You already have a pending request for this. Extra field: `id` |
| `access_request_not_needed` | 409 | The target has no approval policy, or you are a manager exempt from it |
| `access_request_closed` | 409 | The request is no longer pending (or the window ended). Extra field: `status` |
| `access_duration_too_long` | 400 | More minutes than the policy allows (or, approving, than were asked). Extra field: `max_minutes` |
| `not_an_approver` | 403 | You cannot decide this request |
| `self_approval_forbidden` | 403 | You cannot approve your own request (unless the policy has `allow_self_approval`) |
| `ca_not_configured` | 404 | The vault's owner has no SSH certificate authority |
| `ca_exists` | 409 | There is already an active certificate authority (rotate it instead) |
| `certificate_key_not_owned` | 403 | The key is not one you may use (another vault, Connect only, Strict), or `public_key` does not match `key_id` |
| `certificate_key_revoked` | 403 | That public key was revoked by the certificate authority |
| `certificate_proof_invalid` | 403 | The proof of possession does not verify, or its timestamp is more than 5 minutes off |
| `certificate_no_principals` | 400 | No valid principal for the certificate (the host has no username for `{login}`) |
| `team_2fa_required` | 409 | A team you belong to requires two-step verification (you cannot turn it off) |
| `policy_requires_2fa` | 409 | Turn on two-step verification for yourself before requiring it from the team |
| `networks_forbidden_by_policy` | 403 | The team does not allow private networks in this vault |
| `recording_required` | 403 | Sessions on this host must be recorded and this client does not record: update the app or open a server session |
| `e2ee_locked` | 409 | The secret is end-to-end encrypted: the server cannot reveal it (devices: unlock E2EE) |
| `e2ee_unlock_required` | 409 | A server session or test needs credentials of an E2EE vault: send them in `unlock` |
| `e2ee_vault` | 409 | The server cannot do this for an E2EE vault (just-in-time credentials, moving or copying items with secrets) |
| `e2ee_plaintext_rejected` | 409 | A plaintext secret for an E2EE vault: send `sealed` |
| `e2ee_key_outdated` | 409 | The secret is sealed with another key version. Extra field: `key_version` |
| `e2ee_not_enabled` / `e2ee_already_enabled` | 409 | The vault is not / already end-to-end encrypted |
| `e2ee_incomplete` | 409 | Turning on or rotating must cover every item with a secret (`missing_items`, `unexpected`) and the members who keep the key (`missing_wraps`) |
| `e2ee_stale` | 409 | The vault key changed meanwhile. Extra field: `key_version` or `next_version` |
| `e2ee_wrap_invalid` | 400 | A wrap for someone who may not hold the key, or for an old E2EE key of theirs |
| `e2ee_not_set_up` / `e2ee_key_exists` | 409 | You have no E2EE key yet / you already have one |
| `e2ee_key_mismatch` | 409 | A key that does not match the published one |
| `e2ee_client_required` | 409 | This client does not declare `e2ee` |
| `e2ee_pairing_closed` | 409 | The pairing was decided, expired, or too many are waiting |
| `sso_required` | 403 | The email's team signs in through single sign-on. Extra fields: `team_id`, `team_name` |
| `sso_not_configured` | 404/503 | No SSO for this team or email (503: the server has no `public_url`) |
| `sso_issuer_invalid` | 400 | The provider's discovery cannot be read, its issuer differs, or it is on a private address not allowed by `[sso] allowed_issuers` |
| `sso_redirect_invalid` / `sso_pkce_invalid` | 400 | The app's callback is not a loopback URL, `termoak://sso` or this server's `/app/sso`; the PKCE challenge or verifier is malformed |
| `sso_code_invalid` | 400 | The one-time code expired, was used, or the verifier does not match |
| `sso_domain_taken` / `sso_domain_unverified` | 409 | Another team claimed the domain / enforcing SSO needs a verified domain |
| `sso_only_account` | 409 | The account has no password of its own: it cannot unlink its SSO identity |
| `audit_sink_invalid` | 400 | A sink's target, name, actions or CA is not acceptable (private targets need `[audit] allowed_targets`) |
| `invalid_format` / `invalid_retention` | 400 | Export format other than csv/json/ndjson; retention outside 1..`max` days |
| `ai_not_configured` | 503 | The AI provider is not configured |
| `ai_key_required` | 403 | The plan does not include the server's AI and you have no API key of your own that can be used: add one in Settings → AI (`PUT /me/ai/keys/{provider}`) |
| `ai_budget_exceeded` | 403 | This month's AI credit for the server's providers is spent (your own API keys keep working) |
| `unknown_provider` | 400 | The provider does not exist or does not accept your own API key. Extra field: `provider` |
| `ai_error` | 502 | The AI provider failed |
| `cloud_disabled` | 404 | This server has no cloud integrations |
| `cloud_unauthorized` | 400 | The provider refused the token |
| `cloud_unreachable` | 400 | The provider did not answer, or not as expected |
| `cloud_tls_untrusted` | 400 | The certificate of the Proxmox server is not trusted. Extra field: `fingerprint` (its SHA-256) |
| `cloud_sync_failed` | 400 | The provider answered with another error |
| `sync_running` | 409 | That integration is being synced now |
| `invalid_network` | 400 | The private network is of another vault, or the provider does not use one |
| `invalid_url` | 400 | The URL of the Proxmox server is not acceptable (private addresses need a private network or `[cloud] allowed_endpoints`) |
| `invalid_action` / `invalid_id` | 400 | Unknown action / malformed container or unit name |
| `push_disabled` | 400 | The server has no push notifications configured (or not for this device's platform) |
| `push_endpoint_not_allowed` | 400 | The Web Push endpoint is not `https://` on a public address (and not in `[push.webpush] allowed_endpoints`) |
| `push_not_registered` | 400 | This device has no push notifications enabled |
| `push_failed` | 502 | The notification could not be sent |
| `updates_disabled` | 404 | This server does not serve updates |
| `updates_upstream` | 502 | GitHub could not be reached or answered with an error |

`POST /hosts/{id}/test` does not fail when the connection fails: it answers
`200` with `ok: false`, the `error` text and an `error_code`
(`host_key_unknown`, `host_key_changed`, `auth_failed`, `timeout`,
`network_unavailable`, `network_dial_failed` or `connect_failed`).

## Authentication and account

| Method | Route | Description |
|---|---|---|
| GET | `/info` | Server version, registration state (`open`/`closed`), `needs_setup`, `features`, contact links and `environment` (e.g. `preprod` on a test server, `null` in production: show a banner when set) |
| GET | `/locales` | Languages the server has for emails and notifications: `{default, locales: [{code, name}]}`. No authentication |
| POST | `/auth/register` | `{email, name, password, device_name, platform, invite?, locale?, accept_terms?, terms_version?}` → `{user, tokens, verification_required}`. The first user becomes an administrator; with registration closed an invitation is needed. See [Terms of use](#terms-of-use) and [Email verification](#email-verification) |
| POST | `/auth/login` | `{email, password, device_name, platform, totp_code?}` → `{user, tokens, verification_required}` |
| POST | `/auth/verify-code` | `{email, code, device_name?, platform?, totp_code?}` → `{user, tokens, verification_required: false}`. Verifies the email with the six-digit code and signs in. No authentication. See [Email verification](#email-verification) |
| POST | `/auth/resend-code` | `{email}` → `{ok: true, resend_after: 60}`. Emails a new code. No authentication |
| POST | `/auth/refresh` | `{refresh_token}` → new tokens. Both rotate |
| POST | `/auth/logout` | Revokes the current device |
| GET | `/me` | `{user, device, plan, verification_required}` |
| PATCH | `/me` | `{name?, locale?}` → the updated `User` |
| DELETE | `/me` | `{password, totp_code?}`. Deletes the account and all its data |
| POST | `/me/password` | `{current_password, new_password}` |
| GET | `/me/2fa` | `{enabled, recovery_codes_left}` |
| POST | `/me/2fa/setup` | → `{secret, otpauth_url, qr_svg}`. A new secret, not enabled yet |
| POST | `/me/2fa/enable` | `{code}` → `{recovery_codes}` (10 single-use codes, shown only now) |
| POST | `/me/2fa/disable` | `{password, code}` (current code or recovery code) |
| GET | `/devices` | Sessions and devices: `{current, devices: [Device]}`. See [Sessions and devices](#sessions-and-devices) |
| POST | `/devices/sign-out-all` | `{include_current?}` → `{revoked}`. Signs out every other device (all of them with `include_current: true`) |
| DELETE | `/devices/{id}` | Signs a device out (this one too, if it is the current one) |
| GET | `/invites/{token}` | Public data of an invitation (no authentication): `{email, team, expires_at}` |

### Sessions and devices

Every sign-in is a device with its own tokens. `GET /devices` lists them,
most recently used first; `current` is the id of the device making the
request. Each `Device` has `id`, `name` and `platform` (as sent on sign-in),
`created_at` (signed in since), `last_seen_at`, `access_expires_at`,
`refresh_expires_at`, `push` (`webpush`/`apns`/`fcm` when it receives notifications)
and:

- `last_ip`: the last address it was used from: the connection's or, with
  `trust_forwarded_for`, the last one in `X-Forwarded-For` (the same one the
  sign-in limits use).
- `user_agent`: a short description of the client from its `User-Agent`
  (`Firefox 131 on Linux`, `Safari 18 on iOS`, `Termoak 0.4.0`...).

Both are recorded on sign-in and on refresh and, while the device is used,
with `last_seen_at` (at most once a minute). They are `null` for devices
signed in before the server recorded them, until they are used again.

Signing a device out (`DELETE /devices/{id}`, `POST /auth/logout`, `POST
/devices/sign-out-all`, a password reset, an administrator) takes effect at
once: its access token gets `401` from the next request (not when it
expires), its refresh token stops working, its push registration goes away
and its WebSockets (events, terminal, sharing) close with `signed_out`
(close code 4007). `POST /devices/sign-out-all` writes one audit entry
`auth.devices_revoked` with `{count, include_current}`; signing out one
device writes `auth.device_revoked`.

### Language

Every user has a `locale` (BCP 47, `en` by default). The server uses it for
emails and push notifications; apps can use it as the account's language.

- On registration, `locale` is optional. Without it, or if the server does
  not have that language, the server picks the best match from the
  `Accept-Language` header, and otherwise `en`.
- `PATCH /me` with `{"locale": "es"}` changes it. A language the server
  doesn't have is rejected with `invalid_locale`. Regional variants are
  normalized (`es-ES` → `es`).
- `GET /locales` lists the available languages.

### Terms of use

`GET /info` returns the server's `terms_url` and `privacy_url` (`null` when
not configured, `[web]` in the configuration). Clients that show them at
sign-up send, with the registration:

- `accept_terms`: `true` when the person ticked "I have read and accept the
  terms of use and the privacy policy".
- `terms_version`: the version of the documents they accepted (`"1.0"`), at
  most 16 characters (`invalid_terms_version` otherwise).

Both are optional, so apps that predate them can still sign up. With
`accept_terms: true`, the acceptance is recorded in the audit entry of the
registration (`auth.register`, readable in `GET /audit` and
`GET /admin/audit`):

```json
{"platform": "web", "invite": null, "terms": {"accepted": true, "version": "1.0"}}
```

On a server with `terms_url`, `accept_terms: false` is rejected with `400`
`terms_not_accepted`. Without `accept_terms`, nothing is recorded.

### Email, forgotten password and plans

| Method | Route | Description |
|---|---|---|
| POST | `/me/verify-email` | Sends the verification email again (once per minute; with a new code too when the server requires verification) |
| POST | `/auth/verify-email` | `{token}` from the email. No authentication |
| POST | `/me/email` | `{email, password}`. With email configured, the change stays pending (`{pending: true}`) until confirmed from the new address |
| POST | `/auth/confirm-email` | `{token}` from the email-change email. No authentication |
| POST | `/auth/forgot-password` | `{email}`. Same answer whether the account exists or not. No authentication |
| POST | `/auth/reset-password` | `{token, password}`. Signs out every device. No authentication |
| GET | `/plans` | Plan catalog `{default, plans}` (no authentication) |
| GET | `/me/plan` | Your plan, its limits and your usage: `{plan, usage: {teams_owned, server_sessions, ai_spent_usd, ai_credit_usd}}` |
| GET | `/downloads` | Files of the latest release of each component. No authentication. See [Updates and downloads](#updates-and-downloads) |

If the server requires a verified email (`[email] require_verification`), an
unverified account can only use `/me*`, `/auth/*` and `/devices*`; everything
else answers `403` with `email_not_verified`. See
[Email verification](#email-verification).

### Email verification

On a server that requires a verified email (`[email] require_verification`
with email configured; `GET /info` says `features.email_verification: true`,
and `features.email_verification_code: true` when the routes below exist),
new accounts confirm their address with a **six-digit code** sent by email.
Accounts created from an invitation sent to their own email, and the first
account of the server, are verified from the start.

1. `POST /auth/register` answers as always, plus `verification_required`:

   ```json
   {"user": {"email": "ana@example.com", "email_verified": false, ...},
    "tokens": {...}, "verification_required": true}
   ```

   The email (subject `Your Termoak code: 123456`, in the account's
   language) carries the code and, for older apps, the verification link.
   While `verification_required` is `true`, the tokens only reach the
   account itself (`/me*`, `/auth/*`, `/devices*`); clients should show a
   "check your email" screen instead of the app. The web app discards them
   (`POST /auth/logout`) and signs in with the tokens of step 2.
2. `POST /auth/verify-code` with `{"email": "ana@example.com", "code": "123456",
   "device_name": "Ana's iPhone", "platform": "ios"}` (`device` is accepted as
   another name for `device_name`; spaces and dashes in the code are
   ignored) verifies the email and signs in: the same response as the login,
   with `verification_required: false`. Errors:
   - `400 invalid_code`: wrong, expired, already used, or invalidated after
     five wrong tries; the same answer when there is no such unverified
     account.
   - `429 too_many_attempts`: too many failures for that email or IP (they
     count together with failed sign-ins: 10 per email or 30 per IP in 10
     minutes).
   - `401 totp_required` / `totp_invalid`: only if the account already has
     two-step verification; repeat with `totp_code`.
3. `POST /auth/resend-code` with `{"email": "ana@example.com"}` emails a new
   code (and link), which replaces the previous one. It always answers
   `{"ok": true, "resend_after": 60}`, whether or not the account exists or
   needs it, except when asked too often: at most once a minute and five
   times an hour per address, and thirty times an hour per IP, counting
   every request, answered with `429 too_many_attempts` and `retry_after`
   (seconds). Registration counts as the first email.

Codes last 15 minutes. Signing in to an unverified account
(`POST /auth/login`) still works and answers `verification_required: true`;
if the last code can no longer be used (expired, used up, invalidated), it
emails a new one, within the same limits. The link in the email
(`POST /auth/verify-email`, 48 hours) keeps working and then invalidates
the code. Any other route answers `403 email_not_verified` with the
account's `email` and `"verification": ["code", "link"]`, so clients can open
the code screen from anywhere.

Plans have a stable `id` (`free`, `pro`), English `name` and `description`,
`price_cents` (`0` = free, `null` = not published yet), `currency`,
`available` (`false` = coming soon), `for_teams`, `highlight`, `features` and
`limits`. `features` are stable ids (`encrypted_sync`, `ai_own_keys`,
`ai_credit`...), not display text: clients translate `plans.<id>.name`,
`plans.<id>.description` and `plans.feature.<feature>`, and fall back to the
English texts and the raw id. The built-in catalog has **Free** (everything
included; AI runs with your own API keys) and **Pro** (coming soon: priority
support and Termoak AI credit).

Plan limits (teams owned, members per team, open server sessions, private
networks: `max_networks`, 10 when not set) answer `403` with `plan_limit`.
Server administrators have no limits.

Plans also decide the AI (see [AI with your own keys and AI credit](#ai-with-your-own-keys-and-ai-credit)):
`limits.server_ai` (can use the server's AI providers; `true` when not set)
and `limits.ai_credit_usd` (their monthly credit; when not set, `[ai]
monthly_budget_usd`, and without it no cap). The built-in Free plan has
`server_ai: false`; Pro has `server_ai: true` and `ai_credit_usd: 5`. In
`/me/plan`, `usage.ai_spent_usd` is what you spent this month (UTC) on the
server's providers and `usage.ai_credit_usd` your credit (`null` = none or
no cap).

### Push notifications

| Method | Route | Description |
|---|---|---|
| POST | `/push/register` | Binds a push registration to the device of the session (see below). Answers `{ok, server_enabled}` |
| DELETE | `/push/register` | Stops sending notifications to this device (its preferences stay) |
| GET | `/push` | `{registered, platform, endpoint, sandbox, preferences, server: {webpush, apns, fcm, vapid_public_key}, kinds}` |
| PUT | `/push/preferences` | `{kinds: {<kind>: bool}, when_online?: bool}` → `{ok, preferences}` (every kind listed; unknown kinds: 400) |
| POST | `/push/test` | Sends a test notification to this device (5 a minute: `429 rate_limited`) |

Registrations (one per device; register once per account):

- **Web Push / UnifiedPush** (0.7): `{platform: "webpush", endpoint,
  keys: {p256dh, auth}}` — the shape of a browser's
  `PushSubscription.toJSON()` and of what a UnifiedPush distributor (ntfy,
  NextPush...) gives. `unifiedpush` is accepted as the platform too. The
  endpoint must be `https://` on a public address unless it starts with one
  of `[push.webpush] allowed_endpoints` (`400 push_endpoint_not_allowed`);
  `p256dh` is the P-256 public key (65 bytes) and `auth` the 16-byte secret,
  base64url. Payloads are encrypted for the device (RFC 8291 `aes128gcm`)
  and signed with the server's VAPID key (RFC 8292; public key in
  `/info` `features.push.vapid_public_key`).
- **APNs** (iOS): `{platform: "apns", token, sandbox?}`.
- **FCM** (Android builds with Firebase): `{platform: "fcm", token}`.

`preferences` may come with the registration too. `server_enabled` says
whether the server can send to that platform now (`/info`
`features.push`). An endpoint or token that answers 404/410 (APNs:
`Unregistered`...) is forgotten.

**Payload** (`termoak_core::push::Payload`, the same JSON in every
platform: the Web Push message; under `termoak` in APNs, flattened to
strings with the ids at the top level; FCM's `data`):

```json
{"v":1,"type":"ai_approval","title":"Approval pending","body":"An AI task wants…",
 "collapse":"approval-<id>","data":{"task_id":"…","approval_id":"…"},
 "server":"<instance_id>","user":"<user id>","sent_at":1791198108458,"expires_at":null}
```

`type` (the kinds of `kinds`): `ai_approval`, `ai_finished`,
`session_shared`, `session_prompt`, `join_request`, `control_request`,
`team_added`, `security_key_request` (`request_id`, `expires_at`; see
WEBSOCKET-PROTOCOL.md, Security keys), `access_request` (0.7 phase 4b),
plus `test` and `resolved` (always delivered: withdraw the notification
with that `collapse`; sent when an AI approval is decided or a security key
request ends). The ids: `task_id`, `approval_id`, `session_id`,
`prompt_id`, `participant`, `team_id`, `request_id`, `status`. The texts
are generic and in the recipient's language unless `[push] detailed =
true`; nothing secret is ever sent, and apps fetch the details over the API.
`session_prompt`, `join_request` and `control_request` are only sent when
you are not watching that session. A device whose events WebSocket is open
gets nothing (it shows the events itself) unless `when_online` is true.
Web Push requests carry `TTL` and `Urgency` per kind and `Topic` (from the
collapse key); APNs alerts `apns-collapse-id`, `aps.category`
(`TERMOAK_APPROVAL`, `TERMOAK_SECURITY_KEY`) and `thread-id`; `resolved`
goes to APNs as a background push. At most `[push] max_per_minute` (30)
notifications per device and minute.

### Single sign-on (0.7.0-next.10)

Design: [E2EE-SSO-AUDIT.md](E2EE-SSO-AUDIT.md) §3. `/info features.sso`
(needs `public_url`).

| Method | Route | Who | Body / result |
|---|---|---|---|
| GET | `/auth/sso/discover?email=` | public | `{sso, enforced, team_id, team_name}` |
| POST | `/auth/sso/start` | public | `{email \| team_id, redirect_uri, state?, code_challenge, code_challenge_method: "S256", device_name?, platform?}` → `{authorize_url, expires_at}` |
| GET | `/auth/sso/callback` | the identity provider | Redirects the browser to `redirect_uri?code=<one-time>&state=…` (or `error=<code>&error_description=…`) |
| POST | `/auth/sso/exchange` | public | `{code, code_verifier, totp_code?}` → the sign-in answer (`totp_required` first when the account has 2FA and the team does not count SSO as 2FA) |
| GET | `/me/sso` | you | Linked identities (`issuer`, `subject`, `team_id`, `team_name`, `email`, `created_at`, `last_login_at`) |
| POST | `/me/sso/link` | you | Same body as start with `team_id`: links the identity the flow signs in |
| DELETE | `/me/sso/{team_id}` | you | Unlinks (`sso_only_account` for accounts without a password) |
| GET, PUT, DELETE | `/teams/{id}/sso` | members read, owners/admins | `{config: SsoConfig, client_secret?}` → `{config, redirect_uri, domains}` |
| GET, POST | `/teams/{id}/domains` | owners/admins | `{domain}` → `TeamDomain` with `record_name`/`record_value` (TXT) |
| POST | `/teams/{id}/domains/{domain}/verify` | owners/admins | Checks the TXT record now |
| DELETE | `/teams/{id}/domains/{domain}` | owners/admins | |

With `enforce`, password sign-in, sign-up and password reset of the team's
verified domains answer `sso_required` (the team owner keeps a password
when `owner_password_allowed`; server administrators always).

### Two-step verification

If the account has 2FA and the login has no `totp_code`, the answer is `401`
with `totp_required`; if the code is wrong, `totp_invalid`. The client asks
for the code and repeats the login. Both the 6-digit code of the
authenticator app (TOTP, RFC 6238, 30-second steps) and a recovery code
work. Each TOTP code is accepted only once.

After 10 failed attempts for the same email, or 30 from the same IP, within
10 minutes, the login answers `429` (`too_many_attempts`).

### Administration

Server administrators only.

| Method | Route | Description |
|---|---|---|
| GET, POST | `/admin/users` | Lists users or creates one `{email, name, password, is_admin}` |
| PATCH | `/admin/users/{id}` | `{name?, is_admin?, disabled?, plan?, email_verified?}`. Disabling signs the user out everywhere |
| POST | `/admin/teams/{id}/plan` | `{plan}`. Plan of a team |
| POST | `/admin/users/{id}/password` | `{password}`. Sets a new password and signs the user out |
| POST | `/admin/users/{id}/2fa/reset` | Removes two-step verification |
| GET | `/admin/users/{id}/devices` | The user's devices (with `last_ip` and `user_agent`) |
| DELETE | `/admin/users/{id}/devices/{device_id}` | Signs out one of the user's devices |
| GET, POST | `/admin/invites` | Lists or creates invitations `{email?, team_id?, team_role?, is_admin, expires_in_hours?, send_email?}` → `{invite, token, server, url, web_url, emailed}` |
| DELETE | `/admin/invites/{id}` | Revokes an unused invitation |
| GET | `/admin/audit` | Audit log of the whole server (filters: [Audit](#audit)) |
| POST | `/admin/teams/{id}/domains/{domain}/verify` | Vouches for a team's domain without DNS (internal domains) |

An invitation lets someone sign up even when registration is closed. It can
be bound to an email, make the account an administrator and add it to a
team. It expires after 7 days unless told otherwise (`0` = never). The
`token` is only shown when it is created; `url` is the
`termoak://invite?server=…&token=…` link that opens the app.

## Teams

| Method | Route | Description |
|---|---|---|
| GET, POST | `/teams` | Your teams (all of them, for server administrators), or creates one `{name}` (you become its owner) |
| GET, PATCH, DELETE | `/teams/{id}` | Shows, renames `{name}` or deletes it. Deleting it revokes what was shared with it |
| GET, POST | `/teams/{id}/members` | Members, or adds one `{email, role}` |
| PATCH, DELETE | `/teams/{id}/members/{user_id}` | Changes the role `{role}` and/or the member's certificate principal `{principal}` (empty clears it), or removes the member. Removing yourself leaves the team (and revokes your unexpired certificates of the team's CA) |
| GET, POST | `/teams/{id}/invites` | Pending invitations, or invites by email `{email, role}`: someone who already has an account joins directly (`{added: true}`); otherwise they get an invitation to sign up (`{added: false, token, url, web_url, emailed}`) |
| DELETE | `/teams/{id}/invites/{invite_id}` | Revokes a team invitation |

Roles: `member` (sees what is shared with the team), `admin` (also manages
members and invitations and renames the team) and `owner` (also deletes the
team and appoints or removes owners). A team always keeps at least one
owner. Whoever leaves a team immediately loses access to the sessions shared
with it, and to its vaults (their server sessions on those hosts close).
Deleting a team deletes its vaults with their items (`GET /vaults` shows the
item counts first).

### Team security (0.7.0-next.8)

Design and rules: [TEAMS-SECURITY.md](TEAMS-SECURITY.md). `/info`
`features.teams_security` says the server has them.

| Method | Route | Description |
|---|---|---|
| GET, POST, DELETE | `/teams/{id}/ca` | The team's SSH CA (`{ca, previous, keys_file, sshd_config, sshd_config_optional, urls, policy, can_manage}`; members read), creates it `{algorithm?: "ed25519" \| "ecdsa-p256"}` or retires it `?confirm=<team name>` (owners and admins) |
| POST | `/teams/{id}/ca/rotate` | New CA; the old one stays published `{overlap_hours?: 1-720}` (24) |
| GET | `/teams/{id}/ca/install.sh` | Host install script (`sh`, public data): `?krl=1` (`RevokedKeys`), `principals=1` (`AuthorizedPrincipalsFile`), `refresh=1` (cron refresh from the public URLs) |
| GET | `/teams/{id}/ca/krl` | The KRL (binary) |
| GET | `/teams/{id}/ca/certificates` | Issued certificates (`?user_id=&active=1&limit=`) |
| POST | `/teams/{id}/ca/revoke` | `{serial}` \| `{user_id}` \| `{public_key}` + `reason?` → `{revoked: [serials]}` (a key stays revoked: no new certificates, listed in the KRL) |
| | `/me/ca…` | The same routes for your personal CA (confirm with `personal`) |
| GET | `/ssh-ca/{owner}/keys`, `/ssh-ca/{owner}/krl` | Public: the `TrustedUserCAKeys` file (active and retiring keys) and the KRL of a CA owner (team or user id) |
| GET, PUT | `/teams/{id}/policy` | The team's `TeamPolicy` (members read; owners and admins replace it): `require_2fa`, `grace_days`, `allow_reveal`, `ai {allowed, approval}`, `networks_allowed`, `record_sessions`, `ca {default_ttl_minutes, max_ttl_minutes, principals, extensions, source_address}`, `notifications` |
| GET | `/teams/{id}/compliance` | `{require_2fa, grace_days, members: [{user_id, email, name, role, totp_enabled, deadline, blocked, principal}]}` (owners and admins) |

`POST /auth/login` and `GET /me` include `team_2fa: [{team_id, team_name,
deadline, blocked}]` when a team requires 2FA and the account does not have
it; after the grace period the team's vaults are hidden until it does.

## Vaults

A **vault** is the unit of ownership, sharing and sync of entities (hosts,
groups, identities, keys, snippets, forwards, known hosts, memories). Every
item is in exactly one vault (`vault_id`).

- Every user has a **personal** vault whose id is the user id. It cannot be
  shared, deleted or left.
- Users create **shared** vaults (they own them) and team owners and admins
  create **team** vaults (the team owns them).
- **Roles:** `connect_only` < `use_only` < `editor` < `manager` (UI: Connect
  only, Use, Edit, Admin). `manager` is the owner of a shared vault, the
  owners and admins of the team of a team vault, or (0.7.0-next.8) an
  explicit grant, which manages members, settings and access policies but
  cannot delete the vault (`vault_owner_only`). Grants give `connect_only`,
  `use_only`, `editor` or `manager` to a user or to a team (you must belong
  to it). `connect_only` members never get secrets, not even just in time
  (`connect_only`): they use the server or team certificates. Plain members of the owning team get the vault's
  `team_member_role` (default `editor`; `null`: no access). The effective
  role is the maximum of every grant.
- **Use-only** members use the items (server sessions, SFTP, exec, the AI,
  `/hosts/{id}/test`) but never see their secrets: no `secret` in sync,
  `secret_hidden: true` in listings, `GET /{col}/{id}/secret` answers
  `secret_hidden`. For connections from their own device the app asks for
  just-in-time credentials (`POST /hosts/{id}/credentials`), unless the
  vault is **Strict** (`settings.use_only_local: false`): then they only
  connect through the server.
- References (`group_id`, `parent_id`, `settings.identity_id`,
  `settings.key_id`, `settings.jump_host_ids`, `settings.startup_snippet_id`,
  an identity's `key_id`, `host_id` of forwards and memories) stay inside a
  vault: REST refuses others (`cross_vault_reference`) and the server
  resolves a reference outside the host's vault as missing.
- Secrets are encrypted with a key per vault, wrapped with the server's
  master key; deleting a vault deletes its key.

| Method | Route | Who | Description |
|---|---|---|---|
| GET | `/vaults` | any | Vaults you can access (personal first) with `role`, `owner_name`, `member_count` and `item_counts` |
| POST | `/vaults` | any (team: owners, admins) | `{name, description?, color?, icon?, team_id?, team_member_role?, settings?}` → `Vault` |
| GET | `/vaults/{id}` | member | `Vault` |
| PATCH | `/vaults/{id}` | manager | `{name?, description?, color?, icon?, team_member_role?, settings?}` (`null` clears `color`, `icon`, `team_member_role`). Personal: only name, color, icon |
| DELETE | `/vaults/{id}?confirm=<name>` | manager | Deletes it with its items and keys. Members lose access (`vault/access` with `reason: deleted`) |
| POST | `/vaults/{id}/leave` | member with a direct grant | Gives up your own grant |
| GET | `/vaults/{id}/members` | member | `[VaultMember]`: implicit ones first (`implicit: true`: the owner or the team's owners and admins as managers, and the owning team with `team_member_role`), then the grants |
| POST | `/vaults/{id}/members` | manager | `{email, role}` or `{team_id, role}` → `VaultMember`. Unknown email: `user_not_found` |
| PATCH | `/vaults/{id}/members/{member_id}` | manager | `{role}` |
| DELETE | `/vaults/{id}/members/{member_id}` | manager | Revokes the grant |
| POST | `/vaults/{id}/transfer` | see below | Moves or copies items into this vault |
| GET | `/vaults/{id}/audit` | manager | The vault's audit (`vault.*`, `secret.reveal`, `secret.use`, sessions, `e2ee.*`...); filters in [Audit](#audit) |

`Vault`: `{id, kind: personal|shared|team, name, description, color, icon,
owner_user_id, owner_team_id, team_member_role, crypto: server, key_version,
settings: {use_only_local}, rev, created_by, created_at, updated_at, role,
owner_name, member_count, item_counts}`. New enum values may appear later:
`kind`, `role` and `crypto` decode unknown values as `unknown` (a role
`unknown` gives no access).

When access is revoked (a grant removed, a vault or team deleted, a team
member removed, an account disabled or deleted) the user's server sessions
on hosts of that vault close (`session_closed` with reason
`vault_access_revoked`) and the server drops its pooled connections. A
downgrade to Use-only keeps the sessions running. Session shares are
independent of vaults: sharing a terminal never grants its vault.

### Access policies and temporary access (0.7.0-next.8)

| Method | Route | Description |
|---|---|---|
| GET, PUT | `/vaults/{id}/access-policies` | Policies of a vault (members), or sets one `{target_kind: "host" \| "group" \| "vault", target_id, policy}` (managers; upsert per target) |
| DELETE | `/vaults/{id}/access-policies/{policy_id}` | Deletes one (managers) |
| GET | `/hosts/{id}/access` | `HostAccess`: `mode`, `policy` (the one that applies and its target), `exempt`, `allowed`, `grant`, `pending`, `can_request`, `max_minutes`, `certificates`, `team_certificate`, `record_required`, `ai_allowed`, `reveal_allowed` |
| GET, POST | `/access-requests` | Requests (`?scope=mine` (default) \| `approvals` \| `vault&vault_id=`, `status=`), or asks `{host_id \| group_id \| vault_id, minutes, reason}` |
| GET | `/access-requests/{id}` | One request (requester, approvers, managers); `can_decide` says whether you may decide it |
| POST | `/access-requests/{id}/approve` | `{minutes?, reason?}` (a shorter window only); `self_approval_forbidden` for your own unless the policy allows it |
| POST | `/access-requests/{id}/deny`, `/revoke` | `{reason?}`; revoke ends an active window (and revokes its certificates) |
| POST | `/access-requests/{id}/cancel` | The requester cancels (or ends their window) |
| POST, GET | `/certificates` | A certificate for one of your keys `{host_id, key_id}` or `{host_id, public_key, proof, timestamp}` (+ `ttl_minutes?`) → `{certificate, serial, key_id, principals, valid_after, valid_before, ca_fingerprint, request_id, extensions, record_required}`; GET: your recent ones. 60 per minute |
| POST | `/recordings?host_id=&started_at=&title=` | Uploads the asciicast of a local session (≤ 64 MiB) → `{id}` |
| GET | `/vaults/{id}/recordings`, `/vaults/{id}/recordings/{session_id}` | Recorded sessions of the vault and their download (managers) |

Policies: `{mode: "direct" | "approval", approvers, max_minutes,
request_ttl_minutes, allow_self_approval, require_for_managers, principals,
cert_ttl_minutes, extensions, source_address, force_command,
record_sessions}`. A host's policy is its own, else its nearest group's,
else the vault's. Windows gate everything the server hands out for those
hosts: certificates, just-in-time credentials, server sessions, SFTP, exec,
the AI and relays (`access_approval_required`). Requests are pushed to the
approvers (`access_request`, withdrawn with `resolved` when decided) and the
requester gets `access_decided`.

Proof of possession: an SSHSIG (`ssh-keygen -Y sign -n
termoak-cert@termoak.com`) over
`termoak-cert-request\n<instance_id>\n<user id>\n<key type> <base64>\n<timestamp ms>`.

### Move and copy

```
POST /vaults/{target}/transfer
{"mode": "move" | "copy", "items": [{"kind": "host", "id": "…"}],
 "dependencies": "auto" | "none", "dry_run": false, "force": false}
→ {"moved": [{"kind", "id"}], "copied": [{"kind", "from", "to"}], "reused": [{"kind", "from", "to"}],
   "detached": [{"kind", "id", "field"}], "warnings": [{"code", "kind", "id"}], "rev": 1234, "dry_run": false}
```

- A group brings its subgroups and their hosts; a host brings its forwards,
  its memories and (copy; move if nothing else uses them) its known hosts.
- `dependencies: auto`: the identity, key, jump hosts and startup snippet of
  each host (from its effective settings). A move moves a dependency when
  everything that uses it moves too, otherwise copies it (new id) and
  rewrites the references; a copy copies it (a key with the same fingerprint
  in the target is reused). `none` clears those references (`detached`).
- An item that leaves its group behind gets the inherited settings written
  into its own (`group_id: null`), so it connects the same way.
- Moving a key or identity explicitly while items that stay still use it:
  `still_referenced`, unless `force: true` (their references are detached).
- Move: Editor on the source and target vaults; the ids are kept and the
  source vault gets a departure (sync v2 `removed`, a deletion for old apps).
  Copy: Editor on the target and the source (Use-only members can copy
  snippets only); a copy never carries secrets out of a vault where you are
  not Editor. Audited as `vault.transfer` in every vault involved.
- `dry_run: true` answers the same without writing (for the confirmation).

## Entities

All of them follow the same CRUD pattern:

| Collection | Route |
|---|---|
| Hosts | `/hosts` |
| Groups | `/groups` |
| Identities | `/identities` |
| SSH keys | `/keys` |
| Snippets | `/snippets` |
| Port forwards | `/forwards` |
| Known hosts | `/known-hosts` |
| AI memories | `/memories` |
| Private networks (0.7) | `/networks` |

| Method | Route | Description |
|---|---|---|
| GET | `/{col}` | List, from every vault you can use (`?vault_id=` for one). Each item has `vault_id`, `updated_by` and `secret_hidden`. Never includes secrets |
| POST | `/{col}` | Create. The body is the entity plus `secret` (optional), `sync_mode` (`synced` or `device_only`) and `vault_id` (default: your personal vault; Editor) |
| GET | `/{col}/{id}` | One entity. Without access to its vault: `404` |
| PUT | `/{col}/{id}` | Update (Editor). Without `secret` the current one is kept, `"secret": null` deletes it and an object replaces it. Another `vault_id`: `use_transfer` |
| DELETE | `/{col}/{id}` | Delete (Editor; leaves a tombstone for sync) |
| GET | `/{col}/{id}/secret` | Reveals the secret (Editor; Use-only: `secret_hidden`). Audited as `secret.reveal` with the vault |

Hosts have `protocol` (`"ssh"` or `"telnet"`; left out for SSH, so SSH
hosts look the same to older apps; a value from a later version is kept as
it is) and `icon` (the logo id the apps show: `ubuntu`, `debian`, `server`,
`router`...; left out or `null` = automatic). Both are stored and returned
as sent. Telnet hosts have no keys, jump hosts, SFTP or tunnels and their
default port is 23 (written out by the apps). The server does not open
sessions to them (`telnet_not_supported`): the apps connect to them
themselves, and `/hosts/{id}/credentials` gives them the username and
password for the automatic login.

Hosts and groups have `settings.network_id` (0.7): the private network
(of the same vault) their first connection goes through, inherited from the
groups like `proxy`; `null` is direct. A PUT without the key keeps the
stored value (see [Compatibility](#compatibility)).

SSH keys (`/keys`) have `security_key` (0.7.0-next.4) when they are FIDO2
security keys (`algorithm` `sk-ssh-ed25519@openssh.com` or
`sk-ecdsa-sha2-nistp256@openssh.com`): `{application, user, touch_required,
verify_required, resident, device}` (`null` for other keys). Their secret
`private_key` is the OpenSSH sk file (`id_ed25519_sk`): it holds the key
handle, not a secret key, and is treated like any private key.
`/keys/import` accepts those files and fills `security_key`; the server
cannot generate them (that needs the device: the apps do it).

<a id="snippets"></a>Snippets (`/snippets`) are `{name, script, description,
tags}`; the script may use variables: built-ins filled per host (`{{host}}`
= address, `{{label}}`, `{{user}}`, `{{port}}`, `{{group}}`, `{{date}}`,
`{{time}}`, `{{datetime}}`, `{{timestamp}}`), `{{name}}` and
`{{prompt:Label|default}}` (text), `{{select:Label|a|b}}` and
`{{secret:Label}}`; `\{{` is a literal `{{`; anything else between `{{` and
`}}` stays literal. `POST`/`PUT` refuse malformed tags (`invalid_snippet`);
sync pushes are not checked. Rules: SSH-PRO.md §7 in the core repository.

Private networks (`/networks`) are `{name, kind: "wireguard" | "tailscale" |
"zerotier", description, wireguard?: {addresses, dns, mtu, peers:
[{public_key, endpoint, allowed_ips, persistent_keepalive}], public_key},
tailscale?: {control_url, hostname, tags, ephemeral}, zerotier?: {network_id,
central_url}}` with the secret `{private_key?, preshared_key?, auth_key?,
api_token?}`. Creating one checks `max_networks` (see
[Private networks](#private-networks)). Tailscale/Headscale (since
0.7.0-next.3): `control_url` http(s) without user, query or fragment
(`null`: Tailscale), `hostname` a DNS label (default
`termoak-<last 8 hex digits of the id>`), `tags` `tag:name` (at most 20;
empty: the auth key's tags), `ephemeral` (`null`: yes with an auth key, no
without one), `auth_key` printable ASCII without spaces; anything else is
`400` (REST) or rejected `invalid` (sync), never echoing the key.

Other entity routes:

| Method | Route | Description |
|---|---|---|
| POST | `/keys/generate` | `{label, key_type, comment?, passphrase?, store_passphrase?, vault_id?}`. Generates the key on the server |
| POST | `/keys/import` | `{label, private_key, passphrase?, store_passphrase?, certificate?, sync_mode?, vault_id?}` |
| POST | `/hosts/{id}/test` | Tests the connection (any role); returns the detected OS (saved by Editors only) and the latency. `?trust=true` accepts a new host key: it is saved in the host's vault if you are Editor there, otherwise in your personal vault. SSH only: a Telnet host answers `{ok: false, error_code: "telnet_not_supported"}` |
| GET | `/hosts/{id}/effective` | Effective settings after applying groups and identity (any role) |
| POST | `/hosts/{id}/credentials` | Just-in-time credentials for a connection from this device (below) |
| POST | `/exec` | `{host_ids, command \| snippet_id + variables, timeout_secs?}`. Runs in parallel; any role, each host checked on its own. A snippet is rendered per host (its built-ins come from each host; `variables` are keyed by label and a value given for a built-in wins); a prompt or secret without a value is a `400` before anything runs. The audit (`exec.batch`) keeps the snippet's script, never the values |
| POST | `/sync` | Legacy sync (below) |
| POST | `/vaults/sync` | Sync v2 (below) |
| GET | `/audit` | Your account's log; filters in [Audit](#audit) |

### Just-in-time credentials

`POST /hosts/{id}/credentials {purpose: "ssh" | "sftp" | "forward" | "telnet"}` →
`{vault_id, expires_at, hops: [{host_id, address, port, username, password?,
key?: {private_key, passphrase?, certificate?}, proxy_password?}]}` with the
jumps first and the host last. Editors always; Use-only members only if the
vault is not Strict (`use_only_strict`). The answer has `Cache-Control:
no-store`; the app keeps it in memory only until authentication ends and
never stores or logs it. Limited to 30 per minute per user (`rate_limited`)
and audited as `secret.use` (device and purpose) in the vault. This is
interface protection plus auditing, not cryptography: anyone with the token
can call it, which is what Strict vaults are for. Telnet hosts follow the
same rules (apps may send `ssh` or `telnet` as the purpose): the hop has the
username and password, never a key.

### Sync v2

`POST /vaults/sync` (when `/info` has `features.sync_v2`):

```json
{"vaults": [{"vault_id": "…", "cursor": 1234, "role": "editor"}],
 "changes": [SyncRecord],
 "limit": 2000,
 "kinds": ["group", "host", "identity", "key", "snippet", "forward",
           "known_host", "memory", "network"]}
```

→

```json
{"vaults": [Vault], "cursors": [{"vault_id", "cursor", "role"}],
 "changes": [SyncRecord], "removed": [{"id", "vault_id", "kind", "rev"}],
 "accepted": ["…"], "rejected": [{"id", "code", "message"}],
 "warnings": [{"id", "code", "field"}], "resync": ["…"], "more": false}
```

- `vaults` is **authoritative**: a vault the store has that is not listed
  was lost (revoked or deleted): delete its rows (no tombstones) and count
  its unsynced changes as discarded.
- Cursors are per vault: "the highest revision received for that vault"
  (revisions are global to the server, so a newly granted vault starts at
  0 without touching the others). Keep the returned `cursors`.
- Pushed records carry `vault_id` (missing: the personal vault). Last writer
  wins by `updated_at`. An item moved meanwhile is changed where it is now
  if you are Editor there. Rejections: `vault_read_only`, `vault_not_found`,
  `id_in_use` (an item you cannot see) and `invalid` (keep it dirty). A
  reference to another vault is accepted with a `warnings` entry. A push
  older than the server's version is accepted and the server's version comes
  back in `changes`. `base_rev` (optional) is logged when the client
  overwrites a newer revision.
- `changes` always have `vault_id`. In Use-only vaults the `secret` is
  withheld and `has_secret: true` says there is one.
- `removed`: items that left a vault (moved): delete the local row where
  `vault_id` matches.
- `resync`: your role changed between Use-only and Editor in these vaults:
  drop their local rows (secrets must come, or go). Their `changes` in this
  response already start from 0.
- `more: true`: the limit (default 2000, max 5000) cut the answer; call
  again with the new cursors.
- `kinds`: the entity kinds the client understands. Records and departures
  of other kinds are left out of `changes` and `removed`. Without it, only
  the kinds every core knows (everything but `network`). A client that
  starts asking for a new kind downloads everything again once (its
  cursors advanced without it). New networks over the plan come back in
  `rejected` with `plan_limit`.
- Sync on the `vault/changed` and `vault/access` events, after local saves,
  periodically and after a `vault_read_only` from REST.
- End-to-end encrypted vaults (clients with `e2ee`): records carry
  `sealed: {key_version, blob_b64}` instead of `secret` both ways;
  plaintext is rejected (`e2ee_plaintext_rejected`), so is another key
  version (`e2ee_key_outdated`); keep such records dirty and push them again
  sealed. `e2ee_locked: true` marks secrets the reader has not opened.

### End-to-end encrypted vaults (0.7.0-next.10)

Design, formats and rules: [E2EE-SSO-AUDIT.md](E2EE-SSO-AUDIT.md) §2.
`/info features.e2ee`; only clients with `e2ee` in `X-Termoak-Features` see
such vaults. Vaults carry `crypto: "e2ee"` and `e2ee: {key_version,
may_hold_key, wrap?, key_id?, rekey_needed, pending: [E2eeRecipient],
without_key}`.

| Method | Route | Who | Body / result |
|---|---|---|---|
| GET | `/me/e2ee` | you | `{key: UserKeyInfo?, seals: [KeySeal], pairings: [E2eePairing]}` |
| PUT | `/me/e2ee` | you | `{key_id, public_key, seals}` (a `recovery` seal required) → `UserKeyInfo`. Once (`e2ee_key_exists`) |
| DELETE | `/me/e2ee` | you | `?confirm=reset` forgets your key, seals, pairings and wraps → `{reset, orphaned_vaults}`; without it only lists the vaults nobody else could open |
| PUT | `/me/e2ee/seals` | you | `{key_id, seal}`: a new passphrase or recovery key |
| DELETE | `/me/e2ee/passphrase` | you | Removes the passphrase seal |
| POST | `/me/e2ee/rotate` | you | `{old_key_id, key_id, public_key, seals, wraps: [{vault_id, version, wrapped}]}` (every vault key the old key holds) |
| GET, POST | `/me/e2ee/pairings` | your devices | Pending pairings / a new device asks `{public_key, device_name?}` |
| GET | `/me/e2ee/pairings/{id}` | your devices | The pairing; the device that asked gets `sealed` once after approval |
| POST | `/me/e2ee/pairings/{id}/decide` | your other devices | `{approve, sealed?}` |
| GET | `/vaults/{id}/e2ee` | key holders | `{crypto, key_version, next_version, recipients, without_key, items, rekey_needed}` |
| POST | `/vaults/{id}/e2ee/enable` | managers | `{version: next_version, wraps: [{user_id, key_id, wrapped}], items: [{id, kind, blob_b64}]}` |
| POST | `/vaults/{id}/e2ee/rotate` | key holders | `{from_version, wraps, items}` |
| POST | `/vaults/{id}/e2ee/disable` | managers | `{items: [{id, kind, secret}]}` (plaintext over TLS) |
| POST | `/vaults/{id}/e2ee/wraps` | key holders | `{version, wraps}`: gives the key to pending members |

Entity routes accept `sealed` instead of `secret` on create/update for E2EE
vaults. `GET /{col}/{id}/secret` answers `e2ee_locked`; `POST
/hosts/{id}/credentials` answers `e2ee_vault` unless the hops need no
secret (team certificates). `POST /sessions` and `POST /hosts/{id}/test`
take `unlock: {hops: [{host_id, password?, key?: {private_key,
passphrase?}, proxy_password?}]}` with the credentials of the host and its
jumps for that connection only (audited `e2ee.unlock`); without it a hop
that needs a locked secret fails with `e2ee_unlock_required`.

### Legacy sync

`POST /sync {since, changes: [SyncRecord]}` → `{rev, changes, accepted}` is
what apps before vaults use. On a server with vaults it serves **only the
personal vault**: `changes` are the personal vault's records after `since`,
and items that left it (moved to another vault) come as deletions
(`deleted: true`), so an old app drops them. Pushes land in the personal
vault; an existing item that is now in another vault where you are Editor
is changed there (and stays out of the answer). `rev` is the server's
current revision. Only the kinds every core knows travel here: private
networks are never sent, and pushed ones are ignored.

## Private networks

Since 0.7 the server can reach hosts in private networks (WireGuard,
Tailscale/Headscale, ZeroTier) through `termoak-netd`, a separate service
(`[networks] netd_socket`; design, protocol and security model in
[NETWORKS.md](NETWORKS.md)). `/info` has `features.networks: true` when it is configured and
answering; otherwise hosts with a network fail with `network_unavailable`
(the server never connects to them directly). `features.network_kinds`
lists the kinds netd can join (`["wireguard"]`, `["wireguard",
"tailscale"]` with the Tailscale build; empty without netd): apps offer a
kind only when it is listed (another kind answers `network_unavailable`
with `netd_code: unsupported_kind`).

- **Server sessions, tests, `/exec`, SFTP and the AI** dial the first hop
  (the first jump host, or the host) through its network.
- **Apps** (local terminals, SFTP, tunnels) open the relay below and run
  SSH inside it, end to end.
- **Plan:** `limits.max_networks` (10 when not set) counts the networks of
  the vaults you own and of the team vaults of the teams you own (the
  team's first owner pays). `GET /me/plan` has `usage.networks`.

| Method | Route | Description |
|---|---|---|
| GET | `/hosts/{id}/relay` | WebSocket relay to the host's first hop through its network (below) |
| GET | `/networks/{id}/status` | State in netd: `{state: down \| starting \| needs_auth \| up \| error, message, node: {name, addresses, public_key, node_id, auth_url, dns_name}, revision, since, last_used_at, rx_bytes, tx_bytes, last_handshake_at, streams, dials, dials_failed}` (any member). `last_handshake_at` (ms, WireGuard) is missing until the peer answered: check its endpoint and that it has the server's public key. Tailscale adds `auth` (`login` \| `approval` with `needs_auth`), `control_url`, `tailnet`, `magic_dns_suffix`, `peer_count`, `ephemeral` and `last_error`; `node.auth_url` (the login URL) only for Editors |
| POST | `/networks/{id}/up` | Brings it up now and returns its state (Editor; audited `network.up`) |
| POST | `/networks/{id}/down` | Takes it down (Editor; audited `network.down`) |
| GET | `/networks/{id}/peers` | Devices of the network `[{name, dns_name, addresses, os, online, last_seen, public_key, endpoint, tags, routes, id}]` to import as hosts (Editor). WireGuard: its configured peers, `online` when their last handshake is under 3 minutes old. Tailscale: the devices the server's node sees (the ACLs decide), with their MagicDNS name, 100.x addresses, OS, tags and the subnets they route; it needs the node up (`needs_auth` → `502 network_dial_failed`) |
| POST | `/networks/{id}/wireguard/key` | `{replace?}` → `{public_key, network}`: the server generates the network's WireGuard private key (stored as its secret, never shown unless an Editor reveals the secret) and returns the public key to add as a peer on the other side. A network with a private key already needs `replace: true` (`409 key_exists`); other kinds `422 not_wireguard`. Audited `network.key_generated` (Editor) |

- **WireGuard public key:** `wireguard.public_key` is always the public
  key of the network's private key: the server fills it in when a network
  is saved (REST or sync v2 push) with a private key, whatever the client
  sent, and clears it without one. Show it in the network view ("add this
  key as a peer").
- **netd follows the vaults:** when a network is deleted (also with its
  vault, team or account) or its configuration or secret changes, the
  server tells netd `down`, so an old key or endpoint stops at once (a
  rename does not: the revision only covers the kind, the configuration
  without the public key and the secret). The next use brings it up again.
  A deleted network's `down` also has `forget`: netd logs a persistent
  Tailscale node out and removes its state.
- **Host test:** `POST /hosts/{id}/test` of a host with a network dials
  through it and says so in `network: {id, name, kind}`; `latency_ms` is
  measured through the network ("via Office · 23 ms").

### Relay

`GET /hosts/{id}/relay` with a WebSocket upgrade (`Authorization` or
`?access_token=`). It is by host, not by address: the server dials the
host's first hop as its vault defines it, so nobody reaches other addresses
of a network, and Use-only members only reach the hosts an Editor added.

- Access: Editors; Use-only members unless the vault is Strict
  (`use_only_strict`), like `/credentials`.
- Everything is checked and dialed **before** the upgrade, so failures are
  normal JSON errors: `network_unavailable`, `network_not_found`,
  `network_dial_failed`, `not_in_network`, `relay_limit`, `not_found`.
- Then binary frames carry the bytes both ways (text frames are ignored).
  The server pings every 30 s; it closes with `1000` when the host closes
  (`host_closed`) or after `[networks] relay_idle_minutes` without bytes
  (`idle`), and with `4007` (`signed_out`) when the device is signed out.
- Audited in the vault as `relay.open` (network, address, port, device) and
  `relay.close` (also `bytes_up`, `bytes_down`, `duration_ms`, `reason`).
- At most `[networks] max_relays_per_user` open per user (default 16).

## SFTP

All routes live under `/hosts/{id}/sftp/`:

| Method | Route | Parameters |
|---|---|---|
| GET | `home` | — |
| GET | `list` | `?path=` |
| GET | `stat` | `?path=` |
| GET | `download` | `?path=`. Streamed response |
| POST | `upload` | `?path=`. The body is the content, streamed, with no size limit |
| POST | `mkdir` | `{path, parents?}` |
| POST | `rename` | `{from, to}` |
| POST | `delete` | `{path, recursive?}` |
| POST | `chmod` | `{path, mode}` |

## Operations of a host (0.8)

What a host is doing and the usual actions on it, over the same SSH
connections as SFTP: nothing is installed on the host. A server that has them
says `features.ops: true` in `GET /info`. They need the *Use* permission on
the host, are not available for Telnet hosts, and in end-to-end encrypted
vaults they answer the same errors as SFTP.

| Method | Route (`/hosts/{id}/…`) | Description |
|---|---|---|
| GET | `metrics` | CPU, memory, disks, network and uptime |
| GET | `ops` | `{docker, systemd, ports, firewall, cron}`, all at once |
| GET | `ops/ports`, `ops/firewall`, `ops/cron` | One part alone |
| POST | `ops/docker/{container}/{action}` | `start`, `stop`, `restart`, `pause` or `unpause` |
| GET | `ops/docker/{container}/logs` | `?tail=` lines (150 by default) |
| POST | `ops/systemd/{unit}/{action}` | `start`, `stop`, `restart` or `reload`. Body (optional): `{sudo?}` |
| GET | `ops/systemd/{unit}/logs` | `?tail=` lines of its journal |
| GET | `logs/tail` | `?path=&lines=` (200 by default), and `&from=` to follow the file |

- Every part has `available` and, when it could not be read, `error`: a host
  without Docker is `available: false`; one whose user may not use it has an
  `error`. `docker.sudo` tells that it was read with `sudo -n`, which the
  actions use too. `firewall.needs_root` tells that its rules can only be read
  by root: it is not a host without a firewall.
- Actions answer `200` with `{ok, exit_code, stdout, stderr, timed_out}`. With
  `ok: false`, `stderr` says why. `timed_out: true` means there was no answer
  in 100 seconds: the action may still finish, so read the state again.
- Logs answer `{target, lines, error?}`. `logs/tail` also has `next_offset`:
  send it as `from` to get only what was written since. `reset: true` means
  the file was rotated or cut and `lines` starts again.
- The actions and the files read are in the vault's audit: `host.ops.docker`,
  `host.ops.systemd` and `host.ops.tail` (once per file followed).

## Cloud integrations (0.8)

The servers of a Hetzner Cloud, DigitalOcean or Vultr account, or of a Proxmox
VE cluster, as hosts of a vault. `features.cloud: true` in `GET /info`.

| Method | Route (`/cloud/integrations…`) | Description |
|---|---|---|
| GET | — | `{providers, integrations}`: yours. Never the tokens: `hint` is their last 4 characters |
| POST | — | `{provider, name, token, vault_id?, endpoint?, default_user?, tag_prefix?, network_id?, tls_fingerprint?, auto_sync_minutes?}`. Editor in the vault (default: your personal one) |
| PATCH | `/{id}` | The same fields except `provider` and `vault_id`; those left out do not change. An empty text clears an optional one and `network_id: null` removes the network |
| DELETE | `/{id}` | Deletes it and its token; the hosts stay |
| POST | `/{id}/sync` | Syncs now → `{discovered, created, updated, ignored, skipped, missing, hosts}` |
| GET | `/{id}/hosts` | `[{external_id, host_id, label, address, missing_since}]` |

- A sync respects what people do: a field of a host is updated only while it
  has the value of the last sync, so a name, an address or a tag changed by
  hand stays. A host deleted from the vault does not come back (`ignored`).
  A server that the provider no longer lists is reported in `missing`; its
  host is never deleted.
- `skipped`: servers without a host, with `reason` `no_address` (off, or a
  Proxmox VM without the guest agent) or `invalid`.
- `auto_sync_minutes`: 0 (off) or 15 to 10080. Automatic syncs run with the
  owner's access: they stop if the owner can no longer edit the vault. The
  result is in `last_sync_at`, `last_count` and `last_error`.
- Proxmox: `endpoint` is `https://host:8006` and `token`, an API token
  (`user@realm!name=secret`; the *PVEAuditor* role is enough). `network_id`, a
  private network of the same vault, reaches a cluster that is not on the
  Internet; its new hosts use that network too. A self-signed certificate
  answers `cloud_tls_untrusted` with its SHA-256 in `fingerprint`: once
  checked, send it as `tls_fingerprint`.
- Audited in the vault as `cloud.integration.*`.

## Server sessions

| Method | Route | Description |
|---|---|---|
| GET | `/sessions` | `{active, shared, recent}` |
| POST | `/sessions` | `{host_id, cols, rows, title?, record?, unlock?}`. Opens a session that lives on the server (SSH hosts only: `422 telnet_not_supported` for a Telnet host). `unlock` (0.7.0-next.10): the credentials of a host of an end-to-end encrypted vault for this session only, see [End-to-end encrypted vaults](#end-to-end-encrypted-vaults-070-next10) |
| GET | `/sessions/{id}` | State, size, `participants` and `driver` (see below) |
| PATCH | `/sessions/{id}` | `{title}` |
| DELETE | `/sessions/{id}` | Closes the session |
| GET | `/sessions/{id}/ws` | Terminal WebSocket. See [WEBSOCKET-PROTOCOL.md](WEBSOCKET-PROTOCOL.md) |
| GET | `/sessions/{id}/recording` | asciicast v2 recording (`.cast`). Owner only. See [Who typed what](#who-typed-what) |
| GET | `/sessions/{id}/recording/authors` | Owner only. Who typed in the recording: `{started_at, authors: [{time, participant?, name, kind}]}` (see below) |
| GET | `/sessions/{id}/shares` | Owner. Every share (also revoked and expired ones), with `user_email`/`user_name` or `team_name`, `active` (not revoked nor expired) and `participants` (people inside with it now) |
| POST | `/sessions/{id}/shares` | Owner. `{email? \| team_id? \| link: true, permission: view\|control, expires_in_minutes?, require_approval?, auto_grant?, control_minutes?}`. Returns `{share, token?, link?, app_link?}` (the token only once). `404 session_ended` if the session already ended |
| DELETE | `/sessions/{id}/shares` | Owner. Stops sharing: revokes every share and sends everyone but the owner away (`revoked`). Returns `{ok, revoked}` (shares that were active) |
| PATCH | `/sessions/{id}/shares/{share_id}` | Owner. `{permission?, expires_in_minutes?, expires_at?, no_expiry?, require_approval?, auto_grant?, control_minutes?, no_control_limit?}`. Applied live to whoever uses it; returns the share as in the list |
| DELETE | `/sessions/{id}/shares/{share_id}` | Owner. Revokes the share; whoever joined with it leaves, unless they have another valid share |
| POST | `/relay` | `{title, cols, rows, host_id?}`. Shares a local terminal. Returns `host_ws_path` |
| GET | `/join/{token}` | Public data of a link share (no authentication): `{session: {id, title, kind, state, created_at, cols, rows, access, participants}, owner, permission, require_approval, expires_at, ws_path}`. `participants` is a count: it never lists who is inside |

#### Sharing

A session can be shared with users of the server (`email`), with every
member of a team (`team_id`) or with a link (`link: true`, anyone who has it,
no account needed; signed-in users can use links too). One person drives at
a time: the owner always can, everyone else joins read-only and the share's
`permission` is the most the owner can hand over (`view`: only watch;
`control`: can ask for the keyboard). Details in
[WEBSOCKET-PROTOCOL.md](WEBSOCKET-PROTOCOL.md#participants-and-the-keyboard).

| Field | Default | Meaning |
|---|---|---|
| `permission` | `view` | `view` or `control` |
| `expires_in_minutes` | none | Expiry. It also sends away whoever is already inside when it passes |
| `require_approval` | `true` for links, `false` otherwise | Whoever joins waits until the owner lets them in |
| `auto_grant` | `false` | Requests for the keyboard are granted without asking the owner |
| `control_minutes` | none | With `auto_grant`: each automatic grant lasts at most this many minutes (1-240), then the keyboard goes back to the owner. `PATCH` with `no_control_limit: true` removes it |

`PATCH` changes a share live: going down to `view` takes the keyboard away
at once; `expires_at` (ms) or `expires_in_minutes` set a new expiry and
`no_expiry: true` removes it; turning `require_approval` off lets in whoever
is waiting with that share. A revoked share cannot be changed
(`409 share_revoked`).

When a share is revoked or changed, a team share is revoked, a member
leaves a team or an account is deleted or disabled, the server checks again
everyone affected: whoever has another valid share keeps the best one, the
rest leave with `revoked` (or `expired`). The best share is the one with the
highest permission, then one without a waiting room, then a direct one.

`participants` in a session (`GET /sessions`, `GET /sessions/{id}`, the
WebSocket `hello`) lists people, not sockets (see
[Participant](WEBSOCKET-PROTOCOL.md#participant)); `driver` is the
participant with the keyboard (`null`: the owner) and `driver_until` (ms,
only while it is a timed grant) when the keyboard goes back to the owner.
The owner can hand it over for a while: `control_grant` with `minutes`
over the WebSocket. Only the owner sees user
ids and share ids, in `participants` and in the old `viewers` list.

Everything is audited in the owner's log (`/audit`): `session.join` (once
per person, not per reconnect; guests with their name, actor
`guest:<participant>`), `session.leave`, `session.join_requested`,
`session.join_allowed`, `session.join_denied`, `session.control_requested`,
`session.control_granted`, `session.control_released`,
`session.control_taken`, `session.control_denied`,
`session.control_expired` (a timed grant ended), `session.control_period`
(see below), `session.kicked` (with `reason`: `kicked`, `revoked` or
`expired`), `session.share`, `session.share_changed`,
`session.share_revoked` and `session.sharing_stopped`.

#### Who typed what

One person drives at a time, so every input that reaches the terminal has
an author: the owner, the driver, or the AI (on the owner's behalf).

- **Audit**: each period someone other than the owner had the keyboard is
  one `session.control_period` entry when it ends (not one per keystroke),
  with actor `user:<id>` or `guest:<participant>` and `detail`
  `{participant, name, kind, from, to, until?, bytes, owner_bytes, reason}`:
  `from`/`to` in ms, `until` the end of a timed grant, `bytes` what they
  typed, `owner_bytes` what the owner typed meanwhile, and `reason` why it
  ended (`released`, `taken`, `granted` to someone else, `expired`, `left`,
  `removed`, `permission` (their share went down to `view`) or
  `session_ended`).
- **Recordings** (sessions with `record`): the `.cast` file keeps the
  standard asciicast v2 events and adds an author mark each time the author
  changes, right before their input: an event of type `a` whose data is
  the author as a JSON string,
  `[12.5, "a", "{\"participant\":\"…\",\"name\":\"Zoe\",\"kind\":\"guest\"}"]`
  (`kind`: `owner`, `user`, `guest` or `ai`; no `participant` for the AI).
  It applies to all the input that follows until the next mark. Players
  that do not know it skip it (asciinema ignores unknown event types). The
  marks are written even when the input itself is not recorded
  (`[sessions] record_input = false`, the default): they say who typed and
  when, not what. `GET /sessions/{id}/recording/authors` returns them
  already parsed: `{"started_at": 1791198048000, "authors": [{"time": 12.5,
  "participant": "…", "name": "Zoe", "kind": "guest"}]}` (`time`: seconds
  since `started_at`). Sessions kept by a session holder older than the
  server have no marks until the holder is restarted.

### Files through the server

SFTP downloads (`/hosts/{id}/sftp/download`) and recordings
(`/sessions/{id}/recording`) are streamed; uploads
(`/hosts/{id}/sftp/upload?path=`) carry the file as the body. The mobile
library writes them straight to disk with progress.

## AI

| Method | Route | Description |
|---|---|---|
| GET | `/ai/providers` | Providers, models and whether they are available (`reason_code` and `reason` when not; see below) |
| GET | `/ai/tasks` | `?limit=` |
| POST | `/ai/tasks` | `{prompt, title?, mode?, provider?, host_ids?, session_id?, effort?, group_id?, tag?, fan_out?, plan_first?}` (see [Multi-host tasks](#multi-host-tasks-plans-and-runbooks)) |
| GET | `/ai/tasks/{id}` | The task and its messages, `pending_approvals` (each with its `preview`), `steps` and, for a multi-host task, `hosts` |
| DELETE | `/ai/tasks/{id}` | Deletes the task |
| POST | `/ai/tasks/{id}/messages` | `{text, provider?, effort?}`. Continues the conversation. `provider` (`key` or `key::model`) and `effort` (`low` to `max`) switch the model from this message on (0.8); `""` goes back to the default one, and left out they do not change |
| POST | `/ai/tasks/{id}/retry` | `{provider?, effort?}`. Answers the last message again, as above (0.8) |
| POST | `/ai/tasks/{id}/cancel` | Cancels the task |
| POST | `/ai/tasks/{id}/mode` | `{mode: read_only\|ask\|confirm\|auto}` (also while the task is stopped: it applies to the next messages) |
| GET | `/ai/tasks/{id}/events` | `?after=<seq>`. Stored events, to catch up |
| POST | `/ai/tasks/{id}/approvals/{approval_id}` | `{approve, always?, edited?, reason?}` (see [Approvals](#approvals)) |
| GET | `/ai/tasks/{id}/runbook` | `{name, description, script, variables, steps}`: the commands the task ran, as a snippet to review |
| POST | `/ai/tasks/{id}/runbook` | `{name?, vault_id?}` (optional body) → the saved snippet (as in `/snippets`). Saved in `vault_id` (default: your personal vault; Editor there) with the tags `ai` and `runbook`; `runbook_empty` if the task ran no commands. Audited as `ai.task.runbook` in the vault |
| GET | `/ai/approvals` | Pending approvals of all your tasks (each with its `preview`) |
| POST | `/ai/suggest` | `{request, context?, provider?}` → suggested command |
| POST | `/ai/explain` | `{text, question?, context?, provider?}` → explanation of an output or an error |
| POST | `/mcp` | MCP server (JSON-RPC 2.0, HTTP transport). See [AI.md](https://github.com/TermoakSSH/core/blob/main/docs/AI.md) |
| GET | `/me/ai/keys` | Your own API keys: `[{provider, label, model, hint, created_at, updated_at}]`. Never the keys: `hint` is their last 4 characters |
| PUT | `/me/ai/keys/{provider}` | `{key?, model?, base_url?}` → the saved key (same shape as above). With `key`, replaces the one you had. Without it, only changes the model of the saved key (`model` absent or `null` = the provider's default); `404` if you have none |
| DELETE | `/me/ai/keys/{provider}` | → `{ok: true, deleted}` |
| POST | `/me/ai/keys/{provider}/test` | `{key?, base_url?}` (optional body) → `{ok, error, status}`. Checks the key in the body, or the saved one, with a call to the provider that spends nothing. At most 10 per minute (`429`, `too_many_attempts`) |
| POST | `/me/ai/keys/{provider}/models` | `{key?, base_url?}` (optional body) → `{models}`: what the key in the body, or the saved one, can use (0.8) |
| GET | `/me/ai/access` | `{own_keys, server_ai, credit_usd, spent_usd, remaining_usd, providers}`. See below |

### Approvals

Every approval (in `pending_approvals`, `GET /ai/approvals` and the
`approval_requested` event) has a `preview` with what it is about:

```json
{"kind": "command", "host": "web-1", "command": "rm -rf /var/cache/app/*",
 "risk": "high", "reasons": [{"code": "rm_rf", "text": "recursive forced delete"}],
 "explanation": "Free disk space", "editable": true}
```

`kind` is `command` (run_command), `terminal` (send_to_terminal), `file`
(write_file: `path`, a unified `diff` of the current file capped at 64 KB
with `diff_truncated`, `added`, `removed`, `new_file` or `diff_error`),
`plan` (`plan`: the numbered plan of a `plan_first` task) or `other`.
`risk` is `low`, `medium` or `high`; `reasons[].code` are stable for
translations. Fields that are empty or false are left out; approvals saved
by servers before 0.6 have no `preview`.

The answer is `{approve, always?, edited?, reason?}`:

- `edited` (with `approve: true`, for previews with `editable: true`): the
  command or plan to use instead of the model's. It is what runs, and the
  model is told.
- `reason`: why it was denied (sent to the model, which does not retry the
  same action in another form), or a note with an approval.

Both are optional (`{approve}` alone works as before) and are recorded in
the audit entry (`ai.approval.approved` / `ai.approval.denied`, with
`edited` capped at 4000 characters and `reason`). The `approval_decided`
event has them too.

### Multi-host tasks, plans and runbooks

- `host_ids`, `group_id` (the group and its subgroups) or `tag` choose the
  hosts. With several hosts and `fan_out: true` the task becomes the parent
  of one conversation per host (the same request, `[ai]
  fan_out_concurrency` at a time, at most `max_fan_out_hosts` hosts): the
  parent's `GET` has `hosts` (`[{host_id, label, task_id, status, summary?,
  error?, duration_ms?, cost_micros, pending_approvals}]`) and each host's
  task has `parent_id`. A message to the parent goes to every host. Push
  notifications: approvals come from each host's task; only the parent
  notifies that it finished.
- `plan_first: true`: the model first writes a numbered plan without
  tools, approved (or edited, or denied with a reason so it proposes
  another) as an approval with `tool: "plan"`; the task's `plan` is
  `{text, approved, edited?}`.
- `steps`: the commands and file writes the task ran, in order (`{call_id,
  tool, host?, command?, path?, ok, edited?, explanation?, at}`).
- Runbook: `GET /ai/tasks/{id}/runbook` builds a snippet from the
  successful steps (the host's name becomes `{{host}}` when the task used
  one host; for a multi-host task, the first host that ran commands) and
  `POST` saves it.
- With `[ai] redact_secrets` (default on) passwords, tokens and keys in tool
  results and terminal context are hidden before they reach the provider.

### AI with your own keys and AI credit

Who pays for the AI depends on the plan:

- With your **own API key** for a provider, that provider uses it instead
  of the server's key, with the model you chose (or the provider's
  default). It never uses the plan's credit. Providers that accept your key:
  `claude` (Anthropic), `gpt` (OpenAI), `openrouter`, `opencode-api`
  (OpenCode Go) and, since 0.8, `gemini`, `deepseek`, `mistral`, `groq`,
  `xai` and `custom`. The CLI-based ones (`codex`, `opencode`) and `local` are
  server-only.
- The **server's providers** (its API keys, the Codex subscription...) are
  only used when your plan has `server_ai`, within its monthly credit.
  Once it is spent, they answer `403` with `ai_budget_exceeded`, unless you
  have a key of your own.
- Without either, AI requests (tasks, messages, `/ai/suggest`,
  `/ai/explain`) answer `403` with `ai_key_required`: clients show "add your
  API key in Settings → AI".

The provider chain of a request is: the requested provider (with your key
if you have one), then the providers you have a key for, then (if your plan
allows it and there is credit left) the server's chain. Your own keys go
first even without asking for them.

Keys are stored encrypted with the server's master key and are never
returned. `unknown_provider` (400) means the provider does not accept your
key. The key must be 1 to 512 printable characters without spaces; the
model, at most 128.

`custom` (0.8) is any OpenAI-compatible endpoint: `base_url` is required and
the key, optional. The URL must be `https://` on a public address, unless the
server allows it in `[ai] allowed_custom_urls` (e.g. an Ollama next to it).
Clients show a provider that this list does not have by its `label`.

`GET /me/ai/access` explains your situation:

```json
{
  "own_keys": ["claude"],
  "server_ai": true,
  "credit_usd": 5.0,
  "spent_usd": 1.25,
  "remaining_usd": 3.75,
  "providers": [{"provider": "claude", "label": "Claude", "default_model": "claude-opus-5", "models": ["claude-opus-5", "..."]}]
}
```

`credit_usd` and `remaining_usd` are `null` without credit (no server AI,
or no cap). `spent_usd` only counts the server's providers, this month
(UTC), by their credit cost: what they cost the server or, for the server's
subscriptions (Codex with ChatGPT, OpenCode Go...) and providers without a
price, their tokens at a reference price (see `docs/AI.md`, "Cost").
`providers` are the ones that accept your own key.

In `GET /ai/providers`, `available` already takes your plan and your keys
into account; `accepts_own_key` and `uses_own_key` tell which providers
accept your key and which ones run with it. When a provider is not
available, `reason_code` says why (clients translate it):

| `reason_code` | Meaning |
|---|---|
| `not_configured` | The server's provider cannot run (missing key, executable, login...) |
| `own_key_required` | Your plan does not include the server's AI; add your own key for it |
| `plan` | Not included in your plan (and it does not accept your own key) |

`reason` is a short English text. For `not_configured` it is the detailed
cause (paths, environment variables...) only for administrators; everybody
else gets `"not available on this server"`. Task `usage` events carry
`cost_micros` (real cost), `credit_micros` (taken from your credit; 0 with
your own key) and `own_key`. A task's `cost_micros` is its real cost.

## Updates and downloads

No authentication. They only exist when the server has `[updates]
github_repo` or `[updates.repos]` configured (see
[DEPLOYMENT.md](DEPLOYMENT.md)). The desktop app, the server, the CLI and
the mobile apps are released separately (`desktop-vX.Y.Z`, `server-vX.Y.Z`,
`cli-vX.Y.Z`, `android-vX.Y.Z`, `ios-vX.Y.Z`), each from its own repository
or all from one; for each one, the latest release is used, skipping drafts
and pre-releases.

| Method | Route | Description |
|---|---|---|
| GET | `/updates/latest.json` | Signed manifest of the latest desktop release, with the downloads pointing to this server. `404` if there is none |
| GET | `/updates/download/{file}` | A file of the latest release of a component, streamed |
| GET | `/api/v1/downloads` | What can be downloaded, for a downloads page |

`/api/v1/downloads` answers:

```json
{
  "version": "0.2.0",
  "tag": "desktop-v0.2.0",
  "components": {
    "desktop": {"version": "0.2.0", "tag": "desktop-v0.2.0"},
    "server": {"version": "0.3.1", "tag": "server-v0.3.1"},
    "cli": {"version": "0.2.0", "tag": "cli-v0.2.0"}
  },
  "files": [
    {"name": "Termoak-linux-x86_64.AppImage", "size": 21936632, "os": "linux",
     "kind": "app", "component": "desktop", "url": "https://…/updates/download/Termoak-linux-x86_64.AppImage"}
  ]
}
```

`version` and `tag` are the desktop ones (`null` if none is published).
`components` may also include `android`. `os` is `windows`, `macos`,
`linux`, `android` or `any`. `kind` is `app` (installer or APK), `update`
(the macOS `.app` used to update), `app-archive` (standalone desktop
binary), `manifest`, `server`, `cli` or `other`. In old `vX.Y.Z` releases,
the same `termoak-vX.Y.Z-…` archive carries both the server and the CLI.

## Audit

`GET /audit` (your account), `/vaults/{id}/audit` (managers),
`/teams/{id}/audit` (team owners and admins) and `/admin/audit`
(administrators) take `action` (comma list; `access.*` matches a prefix),
`actor` (`user:<id>` or a user id), `vault_id`, `target`, `since`/`until`
(ms), `q` (text anywhere), `before` (newest first, the default) or `after`
(oldest first) and `limit` (default 100, max 1000), and answer an array of
`AuditEntry` (`team_id` since 0.7.0-next.10). `…/audit/export?format=csv|
json|ndjson&<filters>` downloads the matches (at most `[audit]
max_export_rows`; audited `audit.export`).

| Method | Route | Who | Body / result |
|---|---|---|---|
| GET, PUT | `/teams/{id}/audit/settings` | owners/admins | `{retention_days?}` (1 to the server's max; `null`: the default) |
| GET, POST | `/teams/{id}/audit/sinks` | owners/admins | `{kind: "webhook" \| "syslog", name, config: {url} \| {host, port?, transport?: "tls" \| "tcp", ca_pem?, facility?, app_name?}, actions?}` → `{sink, secret?}` (a webhook's `whsec_…` secret, shown once) |
| PATCH, DELETE | `/teams/{id}/audit/sinks/{sink}` | owners/admins | `{name?, config?, actions?, enabled?}` |
| POST | `/teams/{id}/audit/sinks/{sink}/test` | owners/admins | Sends an `audit.test` event now → `{ok, error?}` |
| … | `/admin/audit/sinks…` | administrators | The same for server-wide sinks |

Webhooks: `POST` of `{sink_id, server, events: [...]}` with
`X-Termoak-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`,
`X-Termoak-Timestamp` and `X-Termoak-Event-Id`. Syslog: RFC 5424 with
octet counting (RFC 6587), structured data `[termoak@32473 id actor team
vault target]` and the event as JSON. Events: `{id, time, created_at,
action, actor, owner_id, team_id, vault_id, target, detail, server}`.

## Events

`GET /events/ws` is a WebSocket with the user's notices, including vault
changes and access changes (`{"type":"vault",...}`). See
[WEBSOCKET-PROTOCOL.md](WEBSOCKET-PROTOCOL.md).
