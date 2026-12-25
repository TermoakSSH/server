//! OpenAPI 3.1 contract of the API (`GET /api/openapi.json`).
//!
//! Built in code from a table of endpoints and the schemas derived from the
//! real types, so it cannot drift. The iOS (Swift) and Android (Kotlin)
//! clients are generated from it.

use std::collections::BTreeMap;

use termoak_core::model::*;
use utoipa::openapi::path::{
    HttpMethod, OperationBuilder, ParameterBuilder, ParameterIn, PathItemBuilder,
};
use utoipa::openapi::request_body::RequestBodyBuilder;
use utoipa::openapi::response::ResponseBuilder;
use utoipa::openapi::schema::{AllOfBuilder, ArrayBuilder, ComponentsBuilder, ObjectBuilder, Type};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme};
use utoipa::openapi::tag::TagBuilder;
use utoipa::openapi::{
    ContentBuilder, InfoBuilder, OpenApi, OpenApiBuilder, PathsBuilder, Ref, RefOr, Required,
    Schema,
};

use crate::auth::*;
use crate::routes::ai::{
    AiAccess, AiKeyProvider, AiKeyTestResult, AiKeyView, ApprovalPreview, Decision, ExecutedStep,
    ExplainReq, HostRun, NewTask, PendingApproval, RiskReasonDoc, RunbookView, SaveRunbook,
    SetAiKey, SetMode, SuggestReq, TaskMessage, TaskPlan, TaskViewDoc, TestAiKey,
};
use crate::routes::entities::{
    CredentialHop, CredentialKey, Credentials, CredentialsRequest, ExecRequest, ExecResult,
    GenerateKey, HostTest, ImportKey, SyncRequest, SyncResponse,
};
use crate::routes::sessions::{
    CreateShare, OpenRelay, OpenSession, RecordingAuthor, RecordingAuthors, RenameSession,
    SessionList, UpdateShare,
};
use crate::routes::sftp::{ChmodReq, DeleteReq, MkdirReq, RenameReq};
use crate::routes::teams::{AddMember, CreateTeam, SetPlan, SetRole, TeamInviteRequest};
use crate::routes::vaults::{
    AddVaultMember, CreateVault, RemovedRecord, SetVaultMemberRole, SyncV2Request, SyncV2Response,
    UpdateVault, VaultCursor,
};

/// Filters of the audit searches (0.7 phase 5a).
const AUDIT_QUERY: &[&str] = &[
    "action", "actor", "vault_id", "target", "since", "until", "q", "before", "after", "limit",
];

/// Shape of a request or response body.
#[derive(Clone, Copy)]
enum Body {
    None,
    Ref(&'static str),
    List(&'static str),
    /// Entity with metadata (`Record<T>`).
    Record(&'static str),
    RecordList(&'static str),
    Object,
    Binary,
}

struct Ep {
    method: HttpMethod,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    req: Body,
    resp: Body,
    auth: bool,
    query: &'static [&'static str],
}

const fn ep(
    method: HttpMethod,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    req: Body,
    resp: Body,
) -> Ep {
    Ep {
        method,
        path,
        tag,
        summary,
        req,
        resp,
        auth: true,
        query: &[],
    }
}

fn endpoints() -> Vec<Ep> {
    use Body::*;
    use HttpMethod::*;
    let mut v = vec![
        Ep {
            auth: false,
            ..ep(
                Get,
                "/api/v1/info",
                "system",
                "Server information",
                None,
                Object,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Get,
                "/api/v1/locales",
                "system",
                "Languages the server has for emails and notifications: \
                 {\"default\": \"en\", \"locales\": [{\"code\", \"name\"}]}",
                None,
                Object,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/register",
                "auth",
                "Create an account (the first user becomes an administrator). \
                 `locale` defaults to the best match of `Accept-Language`, else `en`. \
                 `accept_terms: true` (and `terms_version`) records the acceptance of the \
                 server's terms (`terms_url`, `privacy_url` in `/info`) in the audit log; \
                 `false` is rejected with `terms_not_accepted` when the server has terms. \
                 With `verification_required: true` the email has a six-digit code for \
                 `/auth/verify-code` and the tokens only reach the account itself",
                Ref("RegisterRequest"),
                Ref("AuthResponse"),
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/login",
                "auth",
                "Sign in (issues tokens for this device). With `verification_required: true` \
                 the tokens only reach the account itself until the email is verified \
                 (`/auth/verify-code`); a new code is emailed if the last one expired",
                Ref("LoginRequest"),
                Ref("AuthResponse"),
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/refresh",
                "auth",
                "Renew tokens with the refresh token",
                Ref("RefreshRequest"),
                Ref("TokenPair"),
            )
        },
        ep(
            Post,
            "/api/v1/auth/logout",
            "auth",
            "Sign out this device",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/me",
            "auth",
            "Current user (including `locale`), device and plan",
            None,
            Object,
        ),
        ep(
            Patch,
            "/api/v1/me",
            "auth",
            "Update the profile: `name` and/or `locale` (unknown locale: 400 `invalid_locale`)",
            Ref("UpdateMe"),
            Ref("User"),
        ),
        ep(
            Post,
            "/api/v1/me/password",
            "auth",
            "Change the password",
            Ref("ChangePassword"),
            Object,
        ),
        ep(
            Get,
            "/api/v1/devices",
            "auth",
            "Sessions and devices: `{current, devices: [Device]}` (with `last_ip` and `user_agent`)",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/devices/sign-out-all",
            "auth",
            "Sign out every other device (or all, with `include_current`) and close their WebSockets: `{revoked}`",
            Ref("SignOutAll"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/devices/{id}",
            "auth",
            "Sign out a device (its token stops working and its WebSockets close at once)",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/admin/users",
            "admin",
            "List users",
            None,
            List("User"),
        ),
        ep(
            Post,
            "/api/v1/admin/users",
            "admin",
            "Create a user",
            Ref("CreateUser"),
            Ref("User"),
        ),
        ep(
            Patch,
            "/api/v1/admin/users/{id}",
            "admin",
            "Update a user",
            Ref("UpdateUser"),
            Ref("User"),
        ),
        ep(
            Get,
            "/api/v1/me/2fa",
            "auth",
            "Two-factor authentication status",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/2fa/setup",
            "auth",
            "Generate the two-factor secret and QR code",
            None,
            Ref("TotpSetup"),
        ),
        ep(
            Post,
            "/api/v1/me/2fa/enable",
            "auth",
            "Enable two-factor authentication (returns the recovery codes)",
            Ref("TotpCode"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/2fa/disable",
            "auth",
            "Disable two-factor authentication",
            Ref("TotpDisable"),
            Object,
        ),
        Ep {
            auth: false,
            ..ep(
                Get,
                "/api/v1/invites/{token}",
                "auth",
                "Public details of an invitation",
                None,
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/admin/users/{id}/password",
            "admin",
            "Set a new password (signs out all their devices)",
            Ref("ResetPassword"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/admin/users/{id}/2fa/reset",
            "admin",
            "Remove two-factor authentication from a user",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/admin/users/{id}/devices",
            "admin",
            "Devices of a user",
            None,
            List("Device"),
        ),
        ep(
            Delete,
            "/api/v1/admin/users/{id}/devices/{device_id}",
            "admin",
            "Sign out a device of a user",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/admin/invites",
            "admin",
            "List invitations",
            None,
            List("Invite"),
        ),
        ep(
            Post,
            "/api/v1/admin/invites",
            "admin",
            "Create an invitation (sign-up while registration is closed)",
            Ref("CreateInvite"),
            Ref("CreatedInvite"),
        ),
        ep(
            Delete,
            "/api/v1/admin/invites/{id}",
            "admin",
            "Revoke an invitation",
            None,
            Object,
        ),
        Ep {
            query: AUDIT_QUERY,
            ..ep(
                Get,
                "/api/v1/admin/audit",
                "admin",
                "Audit log of the whole server",
                None,
                List("AuditEntry"),
            )
        },
        ep(
            Get,
            "/api/v1/teams",
            "teams",
            "My teams",
            None,
            List("Team"),
        ),
        ep(
            Post,
            "/api/v1/teams",
            "teams",
            "Create a team",
            Ref("CreateTeam"),
            Ref("Team"),
        ),
        ep(
            Get,
            "/api/v1/teams/{id}",
            "teams",
            "Team with its members",
            None,
            Object,
        ),
        ep(
            Patch,
            "/api/v1/teams/{id}",
            "teams",
            "Rename a team",
            Ref("CreateTeam"),
            Ref("Team"),
        ),
        ep(
            Delete,
            "/api/v1/teams/{id}",
            "teams",
            "Delete a team",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/teams/{id}/members",
            "teams",
            "Members",
            None,
            List("TeamMember"),
        ),
        ep(
            Post,
            "/api/v1/teams/{id}/members",
            "teams",
            "Add a member",
            Ref("AddMember"),
            List("TeamMember"),
        ),
        ep(
            Patch,
            "/api/v1/teams/{id}/members/{user_id}",
            "teams",
            "Change the role of a member",
            Ref("SetRole"),
            List("TeamMember"),
        ),
        ep(
            Delete,
            "/api/v1/teams/{id}/members/{user_id}",
            "teams",
            "Remove a member or leave the team",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/teams/{id}/invites",
            "teams",
            "Pending invitations of the team",
            None,
            List("Invite"),
        ),
        ep(
            Post,
            "/api/v1/teams/{id}/invites",
            "teams",
            "Invite by email (joins directly if they already have an account)",
            Ref("TeamInviteRequest"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/teams/{id}/invites/{invite_id}",
            "teams",
            "Revoke a team invitation",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/admin/teams/{id}/plan",
            "admin",
            "Change the plan of a team",
            Ref("SetPlan"),
            Ref("Team"),
        ),
        ep(
            Delete,
            "/api/v1/me",
            "account",
            "Delete the account and all its data",
            Ref("DeleteAccount"),
            Object,
        ),
        Ep {
            auth: false,
            ..ep(
                Get,
                "/api/v1/plans",
                "account",
                "Plan catalog",
                None,
                Object,
            )
        },
        ep(
            Get,
            "/api/v1/me/plan",
            "account",
            "Your plan, its limits and your usage (`usage.ai_spent_usd`: this month's \
             spending on the server's AI providers; `usage.ai_credit_usd`: your credit)",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/verify-email",
            "account",
            "Resend the verification email",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/email",
            "account",
            "Change the email (confirmed from the new address)",
            Ref("ChangeEmail"),
            Object,
        ),
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/verify-email",
                "account",
                "Confirm the email with the token from the message",
                Ref("TokenRequest"),
                Object,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/verify-code",
                "account",
                "Verify the email with the six-digit code from the message and sign in \
                 (same response as the login). Errors: `invalid_code` (wrong, expired or \
                 used up: 5 wrong tries invalidate a code), `too_many_attempts`, and \
                 `totp_required`/`totp_invalid` if the account has two-step verification",
                Ref("VerifyCode"),
                Ref("AuthResponse"),
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/resend-code",
                "account",
                "Email a new verification code: `{ok, resend_after}`, the same whether or \
                 not the account exists. At most once a minute and five times an hour per \
                 address (`429 too_many_attempts` with `retry_after` in seconds)",
                Ref("ResendCode"),
                Object,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/confirm-email",
                "account",
                "Confirm an email change",
                Ref("TokenRequest"),
                Object,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/forgot-password",
                "account",
                "Request a link to set a new password",
                Ref("ForgotPassword"),
                Object,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/reset-password",
                "account",
                "Set a new password with the token from the email",
                Ref("ResetWithToken"),
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/push/register",
            "account",
            "Enable push notifications on this device",
            Ref("RegisterPush"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/push/register",
            "account",
            "Disable push notifications on this device",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/push",
            "account",
            "This device's push registration, preferences and what the server can send",
            None,
            Object,
        ),
        ep(
            Put,
            "/api/v1/push/preferences",
            "account",
            "Choose which notifications this device gets ({kinds: {kind: bool}, when_online})",
            Object,
            Object,
        ),
        ep(
            Post,
            "/api/v1/push/test",
            "account",
            "Send a test notification to this device",
            None,
            Object,
        ),
        Ep {
            auth: false,
            ..ep(
                Get,
                "/api/v1/downloads",
                "account",
                "Files of the latest release (apps and server)",
                None,
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/keys/generate",
            "keychain",
            "Generate an SSH key",
            Ref("GenerateKey"),
            Record("SshKey"),
        ),
        ep(
            Post,
            "/api/v1/keys/import",
            "keychain",
            "Import an SSH key",
            Ref("ImportKey"),
            Record("SshKey"),
        ),
        Ep {
            query: &["trust"],
            ..ep(
                Post,
                "/api/v1/hosts/{id}/test",
                "hosts",
                "Test the connection from the server",
                None,
                Ref("HostTest"),
            )
        },
        ep(
            Get,
            "/api/v1/hosts/{id}/effective",
            "hosts",
            "Effective settings (with group inheritance)",
            None,
            Ref("HostSettings"),
        ),
        ep(
            Post,
            "/api/v1/hosts/{id}/credentials",
            "hosts",
            "Just-in-time credentials of a host and its jumps for a connection from this \
             device (keep them in memory only). Editors; Use-only members unless the vault \
             is Strict (`use_only_strict`). `Cache-Control: no-store`, 30 per minute, \
             audited as `secret.use`",
            Ref("CredentialsRequest"),
            Ref("Credentials"),
        ),
        Ep {
            query: &["access_token"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/relay",
                "networks",
                "Server relay (WebSocket) to a host reached through a private network: the \
                 server dials the host's first hop (its first jump host, or the host) through \
                 the network with termoak-netd and pipes the bytes both ways as binary frames; \
                 SSH runs inside, end to end. Editors; Use-only members unless the vault is \
                 Strict. Errors before the upgrade: `network_unavailable` (503, no netd), \
                 `network_not_found` (404), `network_dial_failed` (502), `not_in_network` \
                 (422), `relay_limit` (429), `use_only_strict` (403). Closes on idle \
                 (`[networks] relay_idle_minutes`) and when the device is signed out (4007). \
                 Audited as `relay.open` / `relay.close` (bytes, duration)",
                None,
                None,
            )
        },
        ep(
            Get,
            "/api/v1/networks/{id}/status",
            "networks",
            "State of a network in termoak-netd (any member of its vault); \
             `network_unavailable` without netd",
            None,
            Ref("NetworkStatus"),
        ),
        ep(
            Post,
            "/api/v1/networks/{id}/up",
            "networks",
            "Bring a network up now (Editor): to test it or see the server's node (public \
             key, node id, authorization URL). Audited as `network.up`",
            None,
            Ref("NetworkStatus"),
        ),
        ep(
            Post,
            "/api/v1/networks/{id}/down",
            "networks",
            "Take a network down (Editor). Audited as `network.down`",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/networks/{id}/peers",
            "networks",
            "Devices of a network, to import them as hosts (Editor). WireGuard: its \
             configured peers (online when their last handshake is under 3 minutes old)",
            None,
            List("NetworkPeer"),
        ),
        ep(
            Post,
            "/api/v1/networks/{id}/wireguard/key",
            "networks",
            "Generate the server's WireGuard private key for a network (Editor): it is stored \
             as the network's secret and the public key is returned (also in \
             `wireguard.public_key`) to add as a peer on the other side. A network that \
             already has a private key needs `replace: true` (409 `key_exists`); not a \
             WireGuard network: 422 `not_wireguard`. Audited as `network.key_generated`",
            Ref("GenerateWireguardKey"),
            Ref("GeneratedWireguardKey"),
        ),
        ep(
            Post,
            "/api/v1/sync",
            "sync",
            "Legacy sync (apps before vaults): only the personal vault; items that left it \
             come as deletions (last writer wins)",
            Ref("SyncRequest"),
            Ref("SyncResponse"),
        ),
        ep(
            Post,
            "/api/v1/vaults/sync",
            "sync",
            "Sync v2: per-vault cursors, the authoritative list of vaults, departures, \
             rejections, resync and paging (`more`)",
            Ref("SyncV2Request"),
            Ref("SyncV2Response"),
        ),
        ep(
            Get,
            "/api/v1/vaults",
            "vaults",
            "Vaults you can access, with your role, owner, members and item counts",
            None,
            List("Vault"),
        ),
        ep(
            Post,
            "/api/v1/vaults",
            "vaults",
            "Create a shared vault, or a team vault with `team_id` (team owners and admins)",
            Ref("CreateVault"),
            Ref("Vault"),
        ),
        ep(
            Get,
            "/api/v1/vaults/{id}",
            "vaults",
            "A vault you can access",
            None,
            Ref("Vault"),
        ),
        ep(
            Patch,
            "/api/v1/vaults/{id}",
            "vaults",
            "Change a vault (managers; personal vault: only name, color and icon)",
            Ref("UpdateVault"),
            Ref("Vault"),
        ),
        Ep {
            query: &["confirm"],
            ..ep(
                Delete,
                "/api/v1/vaults/{id}",
                "vaults",
                "Delete a vault with its items and keys (managers; `?confirm=<name>`)",
                None,
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/vaults/{id}/leave",
            "vaults",
            "Give up your own direct access",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/vaults/{id}/members",
            "vaults",
            "Members, including the implicit ones (owner, team admins: `implicit`)",
            None,
            List("VaultMember"),
        ),
        ep(
            Post,
            "/api/v1/vaults/{id}/members",
            "vaults",
            "Share with a user (`email`) or a team you belong to (`team_id`) as `editor` or \
             `use_only` (managers)",
            Ref("AddVaultMember"),
            Ref("VaultMember"),
        ),
        ep(
            Patch,
            "/api/v1/vaults/{id}/members/{member_id}",
            "vaults",
            "Change the role of a member (managers)",
            Ref("SetVaultMemberRole"),
            Ref("VaultMember"),
        ),
        ep(
            Delete,
            "/api/v1/vaults/{id}/members/{member_id}",
            "vaults",
            "Revoke a member's access (managers): their server sessions on its hosts close",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/vaults/{id}/transfer",
            "vaults",
            "Move or copy items into this vault (with their dependencies; `dry_run` plans)",
            Ref("TransferRequest"),
            Ref("TransferResult"),
        ),
        Ep {
            query: AUDIT_QUERY,
            ..ep(
                Get,
                "/api/v1/vaults/{id}/audit",
                "vaults",
                "Audit of a vault (managers)",
                None,
                List("AuditEntry"),
            )
        },
        Ep {
            query: AUDIT_QUERY,
            ..ep(
                Get,
                "/api/v1/audit",
                "audit",
                "Audit log",
                None,
                List("AuditEntry"),
            )
        },
        ep(
            Post,
            "/api/v1/exec",
            "hosts",
            "Run a command or snippet on several hosts (a snippet is rendered per host: its built-ins come from each host)",
            Ref("ExecRequest"),
            List("ExecResult"),
        ),
        ep(
            Get,
            "/api/v1/sessions",
            "sessions",
            "Own sessions, sessions shared with me and history",
            None,
            Ref("SessionList"),
        ),
        ep(
            Post,
            "/api/v1/sessions",
            "sessions",
            "Open a persistent terminal on the server",
            Ref("OpenSession"),
            Object,
        ),
        ep(
            Get,
            "/api/v1/sessions/{id}",
            "sessions",
            "Status of a session",
            None,
            Object,
        ),
        ep(
            Patch,
            "/api/v1/sessions/{id}",
            "sessions",
            "Rename a session",
            Ref("RenameSession"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/sessions/{id}",
            "sessions",
            "Close a session",
            None,
            Object,
        ),
        Ep {
            query: &[
                "access_token",
                "share_token",
                "role",
                "proto",
                "name",
                "guest",
            ],
            ..ep(
                Get,
                "/api/v1/sessions/{id}/ws",
                "sessions",
                "Terminal WebSocket (see docs/WEBSOCKET-PROTOCOL.md)",
                None,
                None,
            )
        },
        ep(
            Get,
            "/api/v1/sessions/{id}/recording",
            "sessions",
            "Download the recording (asciicast v2)",
            None,
            Binary,
        ),
        ep(
            Get,
            "/api/v1/sessions/{id}/recording/authors",
            "sessions",
            "Who typed in the recording (its author marks, in order)",
            None,
            Ref("RecordingAuthors"),
        ),
        ep(
            Get,
            "/api/v1/sessions/{id}/shares",
            "sessions",
            "Invitations of a session",
            None,
            List("SessionShare"),
        ),
        ep(
            Post,
            "/api/v1/sessions/{id}/shares",
            "sessions",
            "Share with a user or with a link",
            Ref("CreateShare"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/sessions/{id}/shares",
            "sessions",
            "Stop sharing: revoke every invitation and send everyone but the owner away",
            None,
            Object,
        ),
        ep(
            Patch,
            "/api/v1/sessions/{id}/shares/{share_id}",
            "sessions",
            "Change an invitation live (permission, expiry, waiting room, automatic keyboard)",
            Ref("UpdateShare"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/sessions/{id}/shares/{share_id}",
            "sessions",
            "Revoke an invitation (whoever has no other valid one leaves)",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/relay",
            "sessions",
            "Create a relay session to share a local terminal",
            Ref("OpenRelay"),
            Object,
        ),
        Ep {
            auth: false,
            ..ep(
                Get,
                "/api/v1/join/{token}",
                "sessions",
                "Details of a link invitation",
                None,
                Object,
            )
        },
        ep(
            Get,
            "/api/v1/hosts/{id}/sftp/home",
            "sftp",
            "Home directory",
            None,
            Object,
        ),
        Ep {
            query: &["path"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/sftp/list",
                "sftp",
                "List a directory",
                None,
                Object,
            )
        },
        Ep {
            query: &["path"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/sftp/stat",
                "sftp",
                "File details",
                None,
                Object,
            )
        },
        Ep {
            query: &["path"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/sftp/download",
                "sftp",
                "Download (streaming)",
                None,
                Binary,
            )
        },
        Ep {
            query: &["path"],
            ..ep(
                Post,
                "/api/v1/hosts/{id}/sftp/upload",
                "sftp",
                "Upload (the body is the file)",
                Binary,
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/hosts/{id}/sftp/mkdir",
            "sftp",
            "Create a directory",
            Ref("MkdirReq"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/hosts/{id}/sftp/rename",
            "sftp",
            "Rename or move",
            Ref("RenameReq"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/hosts/{id}/sftp/delete",
            "sftp",
            "Delete a file or directory",
            Ref("DeleteReq"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/hosts/{id}/sftp/chmod",
            "sftp",
            "Change permissions",
            Ref("ChmodReq"),
            Object,
        ),
        ep(
            Get,
            "/api/v1/ai/providers",
            "ai",
            "AI providers and models, with `available` for you (your plan and own keys) and, \
             if not, `reason_code` (`not_configured`, `own_key_required`, `plan`) and `reason` \
             (detailed only for administrators)",
            None,
            Object,
        ),
        Ep {
            query: &["limit"],
            ..ep(
                Get,
                "/api/v1/ai/tasks",
                "ai",
                "AI tasks",
                None,
                List("TaskView"),
            )
        },
        ep(
            Post,
            "/api/v1/ai/tasks",
            "ai",
            "Create a background task (on one host, several, a group or a tag; `fan_out`: one \
             conversation per host; `plan_first`: a plan to approve first)",
            Ref("NewTask"),
            Ref("TaskView"),
        ),
        Ep {
            query: &["messages"],
            ..ep(
                Get,
                "/api/v1/ai/tasks/{id}",
                "ai",
                "Task (with the conversation, the pending approvals with their preview and, \
                 for a multi-host task, the per-host table)",
                None,
                Ref("TaskView"),
            )
        },
        ep(
            Delete,
            "/api/v1/ai/tasks/{id}",
            "ai",
            "Delete a task",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/ai/tasks/{id}/messages",
            "ai",
            "Continue the conversation",
            Ref("TaskMessage"),
            Ref("TaskView"),
        ),
        ep(
            Post,
            "/api/v1/ai/tasks/{id}/cancel",
            "ai",
            "Cancel",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/ai/tasks/{id}/mode",
            "ai",
            "Change the permission mode",
            Ref("SetMode"),
            Object,
        ),
        Ep {
            query: &["after"],
            ..ep(
                Get,
                "/api/v1/ai/tasks/{id}/events",
                "ai",
                "Stored events of a task",
                None,
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/ai/tasks/{id}/approvals/{approval_id}",
            "ai",
            "Approve or deny an action (`edited`: approve an edited command or plan; \
             `reason`: why it was denied, sent to the model)",
            Ref("Decision"),
            Object,
        ),
        ep(
            Get,
            "/api/v1/ai/tasks/{id}/runbook",
            "ai",
            "Runbook of a task: the commands it ran as a snippet, to review",
            None,
            Ref("RunbookView"),
        ),
        ep(
            Post,
            "/api/v1/ai/tasks/{id}/runbook",
            "ai",
            "Save the runbook of a task as a snippet (in a vault you can edit)",
            Ref("SaveRunbook"),
            Record("Snippet"),
        ),
        ep(
            Get,
            "/api/v1/ai/approvals",
            "ai",
            "Pending approvals (with their preview)",
            None,
            List("PendingApproval"),
        ),
        ep(
            Post,
            "/api/v1/ai/suggest",
            "ai",
            "From natural language to a command",
            Ref("SuggestReq"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/ai/explain",
            "ai",
            "Explain an output or an error",
            Ref("ExplainReq"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/mcp",
            "ai",
            "MCP server (JSON-RPC 2.0)",
            Object,
            Object,
        ),
        ep(
            Get,
            "/api/v1/me/ai/keys",
            "ai",
            "Your own AI API keys (never the keys: provider, model, last 4 characters)",
            None,
            List("AiKeyView"),
        ),
        ep(
            Put,
            "/api/v1/me/ai/keys/{provider}",
            "ai",
            "Save your own API key for `claude`, `gpt`, `openrouter` or `opencode-api` \
             (`unknown_provider` otherwise). It replaces the server's key for that provider \
             and does not use your plan's AI credit. Without `key`, only the model of the \
             saved key changes (404 if there is none)",
            Ref("SetAiKey"),
            Ref("AiKeyView"),
        ),
        ep(
            Delete,
            "/api/v1/me/ai/keys/{provider}",
            "ai",
            "Delete one of your own API keys: {\"ok\": true, \"deleted\": bool}",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/ai/keys/{provider}/test",
            "ai",
            "Check a key with its provider (a call that spends nothing): the one in the \
             body, or the saved one. 10 checks per minute",
            Ref("TestAiKey"),
            Ref("AiKeyTestResult"),
        ),
        ep(
            Get,
            "/api/v1/me/ai/access",
            "ai",
            "Your AI situation: own keys, whether your plan includes the server's AI, \
             its credit and this month's spending",
            None,
            Ref("AiAccess"),
        ),
        Ep {
            query: &["access_token", "features"],
            ..ep(
                Get,
                "/api/v1/events/ws",
                "events",
                "User events WebSocket",
                None,
                None,
            )
        },
    ];
    v.extend(security_endpoints());
    v.extend(phase5a_endpoints());
    v.extend(operations_endpoints());
    for (name, schema) in [
        ("hosts", "Host"),
        ("groups", "Group"),
        ("identities", "Identity"),
        ("keys", "SshKey"),
        ("snippets", "Snippet"),
        ("forwards", "PortForward"),
        ("known-hosts", "KnownHost"),
        ("memories", "Memory"),
        ("networks", "Network"),
    ] {
        let list: &'static str = Box::leak(format!("/api/v1/{name}").into_boxed_str());
        let item: &'static str = Box::leak(format!("/api/v1/{name}/{{id}}").into_boxed_str());
        let secret: &'static str =
            Box::leak(format!("/api/v1/{name}/{{id}}/secret").into_boxed_str());
        v.push(ep(
            Get,
            list,
            name_tag(name),
            "List",
            None,
            RecordList(schema),
        ));
        v.push(ep(
            Post,
            list,
            name_tag(name),
            "Create (fields + optional `secret` + `sync_mode` + `vault_id`, default your \
             personal vault; Editor)",
            Ref(schema),
            Record(schema),
        ));
        v.push(ep(Get, item, name_tag(name), "Get", None, Record(schema)));
        v.push(ep(
            Put,
            item,
            name_tag(name),
            "Replace (`secret`: absent=keep, null=clear)",
            Ref(schema),
            Record(schema),
        ));
        v.push(ep(Delete, item, name_tag(name), "Delete", None, Object));
        v.push(ep(
            Get,
            secret,
            name_tag(name),
            "Reveal the secret (Editors; Use-only: `secret_hidden`; audited)",
            None,
            Object,
        ));
    }
    v
}

fn name_tag(name: &str) -> &'static str {
    match name {
        "hosts" => "hosts",
        "groups" => "groups",
        "identities" => "identities",
        "keys" => "keychain",
        "snippets" => "snippets",
        "forwards" => "tunnels",
        "known-hosts" => "known hosts",
        "networks" => "networks",
        _ => "memories",
    }
}

fn method_name(m: &HttpMethod) -> &'static str {
    match m {
        HttpMethod::Get => "get",
        HttpMethod::Post => "post",
        HttpMethod::Put => "put",
        HttpMethod::Delete => "delete",
        HttpMethod::Patch => "patch",
        HttpMethod::Head => "head",
        HttpMethod::Options => "options",
        HttpMethod::Trace => "trace",
    }
}

fn schema_for(body: Body) -> Option<RefOr<Schema>> {
    let r = |n: &str| RefOr::Ref(Ref::from_schema_name(n));
    match body {
        Body::None | Body::Binary => None,
        Body::Ref(n) => Some(r(n)),
        Body::List(n) => Some(ArrayBuilder::new().items(r(n)).build().into()),
        Body::Record(n) => Some(RefOr::T(Schema::AllOf(
            AllOfBuilder::new().item(r(n)).item(r("RecordMeta")).build(),
        ))),
        Body::RecordList(n) => Some(
            ArrayBuilder::new()
                .items(RefOr::T(Schema::AllOf(
                    AllOfBuilder::new().item(r(n)).item(r("RecordMeta")).build(),
                )))
                .build()
                .into(),
        ),
        Body::Object => Some(
            ObjectBuilder::new()
                .schema_type(Type::Object)
                .build()
                .into(),
        ),
    }
}

/// 0.8: monitoring and operations of a host, cloud integrations and the new
/// AI endpoints.
fn operations_endpoints() -> Vec<Ep> {
    use Body::*;
    use HttpMethod::*;
    vec![
        ep(
            Get,
            "/api/v1/hosts/{id}/metrics",
            "operations",
            "CPU, memory, disks, network and uptime of a host, read over SSH",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/hosts/{id}/ops",
            "operations",
            "Containers, systemd services, listening ports, firewall and scheduled jobs of a host",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/hosts/{id}/ops/ports",
            "operations",
            "Listening ports",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/hosts/{id}/ops/firewall",
            "operations",
            "Firewall and its rules (`needs_root`: the user of the host cannot read them)",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/hosts/{id}/ops/cron",
            "operations",
            "Scheduled jobs: crontabs and systemd timers",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/hosts/{id}/ops/docker/{container}/{action}",
            "operations",
            "`start`, `stop`, `restart`, `pause` or `unpause` a Docker / Podman container",
            None,
            Object,
        ),
        Ep {
            query: &["tail"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/ops/docker/{container}/logs",
                "operations",
                "Last lines of a container",
                None,
                Object,
            )
        },
        ep(
            Post,
            "/api/v1/hosts/{id}/ops/systemd/{unit}/{action}",
            "operations",
            "`start`, `stop`, `restart` or `reload` a systemd unit (`{\"sudo\": true}`: with sudo)",
            Object,
            Object,
        ),
        Ep {
            query: &["tail"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/ops/systemd/{unit}/logs",
                "operations",
                "Last lines of the journal of a unit",
                None,
                Object,
            )
        },
        Ep {
            query: &["path", "lines", "from"],
            ..ep(
                Get,
                "/api/v1/hosts/{id}/logs/tail",
                "operations",
                "Last lines of a file, or what was written since `from` (`next_offset` of the previous answer)",
                None,
                Object,
            )
        },
        ep(
            Get,
            "/api/v1/cloud/integrations",
            "cloud",
            "Your cloud integrations and the providers there are: {\"providers\", \"integrations\"}",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/cloud/integrations",
            "cloud",
            "Add an account of a cloud provider or a Proxmox VE cluster",
            Ref("CreateIntegration"),
            Ref("CloudIntegration"),
        ),
        ep(
            Patch,
            "/api/v1/cloud/integrations/{id}",
            "cloud",
            "Change an integration (the fields left out keep their value)",
            Ref("UpdateIntegration"),
            Ref("CloudIntegration"),
        ),
        ep(
            Delete,
            "/api/v1/cloud/integrations/{id}",
            "cloud",
            "Delete an integration and its token; its hosts stay",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/cloud/integrations/{id}/sync",
            "cloud",
            "Sync its servers into the vault now",
            None,
            Ref("SyncReport"),
        ),
        ep(
            Get,
            "/api/v1/cloud/integrations/{id}/hosts",
            "cloud",
            "Its servers, the host of each one and since when a server is missing",
            None,
            List("CloudServer"),
        ),
        ep(
            Post,
            "/api/v1/ai/tasks/{id}/retry",
            "ai",
            "Answer the last message again, with another model or effort if given",
            Ref("RetryTask"),
            Ref("TaskView"),
        ),
        ep(
            Post,
            "/api/v1/me/ai/keys/{provider}/models",
            "ai",
            "Models a key can use (the one in the body, or the saved one): {\"models\": [...]}",
            Ref("TestAiKey"),
            Object,
        ),
    ]
}

/// End-to-end encrypted vaults, SSO and the extended audit (0.7 phase 5a,
/// docs/E2EE-SSO-AUDIT.md §6).
fn phase5a_endpoints() -> Vec<Ep> {
    use Body::*;
    use HttpMethod::*;
    let mut v = vec![
        ep(
            Get,
            "/api/v1/me/e2ee",
            "e2ee",
            "Your E2EE key, its sealed copies and pending pairings",
            None,
            Ref("E2eeStatus"),
        ),
        ep(
            Put,
            "/api/v1/me/e2ee",
            "e2ee",
            "Publish your E2EE key with its sealed copies (once)",
            Ref("SetupE2ee"),
            Ref("UserKeyInfo"),
        ),
        Ep {
            query: &["confirm"],
            ..ep(
                Delete,
                "/api/v1/me/e2ee",
                "e2ee",
                "Forget your E2EE key (?confirm=reset; without it, the vaults nobody else could open)",
                None,
                Object,
            )
        },
        ep(
            Put,
            "/api/v1/me/e2ee/seals",
            "e2ee",
            "Add or replace a sealed copy (new passphrase or recovery key)",
            Ref("SetSeal"),
            Object,
        ),
        ep(
            Delete,
            "/api/v1/me/e2ee/passphrase",
            "e2ee",
            "Remove the passphrase seal",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/e2ee/rotate",
            "e2ee",
            "Replace your E2EE key, wrapping again every vault key it holds",
            Ref("RotateUserKey"),
            Ref("UserKeyInfo"),
        ),
        ep(
            Get,
            "/api/v1/me/e2ee/pairings",
            "e2ee",
            "Your devices waiting for the key",
            None,
            List("E2eePairing"),
        ),
        ep(
            Post,
            "/api/v1/me/e2ee/pairings",
            "e2ee",
            "New device: ask your other devices for the key",
            Ref("CreatePairing"),
            Ref("E2eePairing"),
        ),
        ep(
            Get,
            "/api/v1/me/e2ee/pairings/{id}",
            "e2ee",
            "A pairing (the asking device gets the sealed key once)",
            None,
            Ref("E2eePairing"),
        ),
        ep(
            Post,
            "/api/v1/me/e2ee/pairings/{id}/decide",
            "e2ee",
            "Approve (with the sealed key) or deny a pairing",
            Ref("DecidePairing"),
            Ref("E2eePairing"),
        ),
        ep(
            Get,
            "/api/v1/vaults/{id}/e2ee",
            "e2ee",
            "What a conversion or rotation must cover (key holders)",
            None,
            Ref("E2eeVaultState"),
        ),
        ep(
            Post,
            "/api/v1/vaults/{id}/e2ee/enable",
            "e2ee",
            "Turn end-to-end encryption on (managers)",
            Ref("EnableE2ee"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/vaults/{id}/e2ee/rotate",
            "e2ee",
            "Rotate the vault key (key holders)",
            Ref("RotateE2ee"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/vaults/{id}/e2ee/disable",
            "e2ee",
            "Turn end-to-end encryption off (managers)",
            Ref("DisableE2ee"),
            Object,
        ),
        ep(
            Post,
            "/api/v1/vaults/{id}/e2ee/wraps",
            "e2ee",
            "Give the vault key to waiting members",
            Ref("AddWraps"),
            Object,
        ),
        Ep {
            query: &["email"],
            auth: false,
            ..ep(
                Get,
                "/api/v1/auth/sso/discover",
                "sso",
                "Whether an email signs in through its team's SSO",
                None,
                Ref("SsoDiscovery"),
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/sso/start",
                "sso",
                "Start a single sign-on (PKCE)",
                Ref("SsoStart"),
                Ref("SsoStarted"),
            )
        },
        Ep {
            query: &["code", "state", "error", "error_description"],
            auth: false,
            ..ep(
                Get,
                "/api/v1/auth/sso/callback",
                "sso",
                "The identity provider's redirect (browser)",
                None,
                None,
            )
        },
        Ep {
            auth: false,
            ..ep(
                Post,
                "/api/v1/auth/sso/exchange",
                "sso",
                "Exchange the one-time code and PKCE verifier for tokens",
                Ref("SsoExchange"),
                Ref("AuthResponse"),
            )
        },
        ep(
            Get,
            "/api/v1/me/sso",
            "sso",
            "Identities linked to your account",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/me/sso/link",
            "sso",
            "Link your account to its identity at a team's provider",
            Ref("SsoStart"),
            Ref("SsoStarted"),
        ),
        ep(
            Delete,
            "/api/v1/me/sso/{team_id}",
            "sso",
            "Unlink a team's identity",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/teams/{id}/sso",
            "sso",
            "A team's SSO settings and domains",
            None,
            Ref("TeamSso"),
        ),
        ep(
            Put,
            "/api/v1/teams/{id}/sso",
            "sso",
            "Save a team's SSO settings (owners/admins)",
            Ref("SetTeamSso"),
            Ref("TeamSso"),
        ),
        ep(
            Delete,
            "/api/v1/teams/{id}/sso",
            "sso",
            "Remove a team's SSO",
            None,
            Object,
        ),
        ep(
            Get,
            "/api/v1/teams/{id}/domains",
            "sso",
            "A team's domains",
            None,
            List("TeamDomain"),
        ),
        ep(
            Post,
            "/api/v1/teams/{id}/domains",
            "sso",
            "Claim a domain (DNS TXT proof)",
            Ref("AddDomain"),
            Ref("TeamDomain"),
        ),
        ep(
            Post,
            "/api/v1/teams/{id}/domains/{domain}/verify",
            "sso",
            "Check a domain's TXT record",
            None,
            Ref("TeamDomain"),
        ),
        ep(
            Delete,
            "/api/v1/teams/{id}/domains/{domain}",
            "sso",
            "Remove a domain",
            None,
            Object,
        ),
        ep(
            Post,
            "/api/v1/admin/teams/{id}/domains/{domain}/verify",
            "admin",
            "Vouch for a team's domain (administrators)",
            None,
            Ref("TeamDomain"),
        ),
        Ep {
            query: AUDIT_QUERY,
            ..ep(
                Get,
                "/api/v1/teams/{id}/audit",
                "audit",
                "A team's audit (owners/admins)",
                None,
                List("AuditEntry"),
            )
        },
        ep(
            Get,
            "/api/v1/teams/{id}/audit/settings",
            "audit",
            "A team's audit retention",
            None,
            Ref("AuditSettingsView"),
        ),
        ep(
            Put,
            "/api/v1/teams/{id}/audit/settings",
            "audit",
            "Set a team's audit retention",
            Ref("AuditSettings"),
            Ref("AuditSettingsView"),
        ),
    ];
    for base in [
        "/api/v1/audit",
        "/api/v1/vaults/{id}/audit",
        "/api/v1/teams/{id}/audit",
        "/api/v1/admin/audit",
    ] {
        let path: &'static str = Box::leak(format!("{base}/export").into_boxed_str());
        let mut q = vec!["format"];
        q.extend_from_slice(AUDIT_QUERY);
        v.push(Ep {
            query: Box::leak(q.into_boxed_slice()),
            ..ep(
                Get,
                path,
                "audit",
                "Export the matching entries (csv, json or ndjson)",
                None,
                Binary,
            )
        });
    }
    for (base, who) in [
        ("/api/v1/teams/{id}/audit/sinks", "a team's"),
        ("/api/v1/admin/audit/sinks", "the server's"),
    ] {
        let at = |suffix: &str| -> &'static str {
            Box::leak(format!("{base}{suffix}").into_boxed_str())
        };
        let text = |t: String| -> &'static str { Box::leak(t.into_boxed_str()) };
        v.push(ep(
            Get,
            at(""),
            "audit",
            text(format!("SIEM sinks of {who} audit")),
            None,
            List("AuditSink"),
        ));
        v.push(ep(
            Post,
            at(""),
            "audit",
            text(format!("Create a sink for {who} audit (webhook or syslog)")),
            Ref("CreateSink"),
            Ref("CreatedSink"),
        ));
        v.push(ep(
            Patch,
            at("/{sink}"),
            "audit",
            "Change a sink",
            Ref("UpdateSink"),
            Ref("AuditSink"),
        ));
        v.push(ep(
            Delete,
            at("/{sink}"),
            "audit",
            "Delete a sink",
            None,
            Object,
        ));
        v.push(ep(
            Post,
            at("/{sink}/test"),
            "audit",
            "Send a test event to a sink",
            None,
            Object,
        ));
    }
    v
}

/// Builds the OpenAPI document.
/// Teams security (0.7 phase 4b, docs-next/TEAMS-SECURITY.md §7).
fn security_endpoints() -> Vec<Ep> {
    use Body::*;
    use HttpMethod::*;
    let mut v = Vec::new();
    for (base, who) in [
        ("/api/v1/teams/{id}/ca", "a team's"),
        ("/api/v1/me/ca", "your personal"),
    ] {
        let at = |suffix: &str| -> &'static str {
            Box::leak(format!("{base}{suffix}").into_boxed_str())
        };
        let text = |t: String| -> &'static str { Box::leak(t.into_boxed_str()) };
        v.push(ep(
            Get,
            at(""),
            "teams",
            text(format!(
                "SSH CA of {who}: keys, sshd_config lines, URLs, policy"
            )),
            None,
            Object,
        ));
        v.push(ep(
            Post,
            at(""),
            "teams",
            text(format!("Create {who} SSH CA (owners/admins)")),
            Ref("CreateCa"),
            Object,
        ));
        v.push(Ep {
            query: &["confirm"],
            ..ep(
                Delete,
                at(""),
                "teams",
                text(format!(
                    "Disable {who} SSH CA (?confirm=<team name|personal>)"
                )),
                None,
                Object,
            )
        });
        v.push(ep(
            Post,
            at("/rotate"),
            "teams",
            text(format!("Rotate {who} SSH CA with an overlap")),
            Ref("RotateCa"),
            Object,
        ));
        v.push(Ep {
            query: &["krl", "principals", "refresh"],
            ..ep(
                Get,
                at("/install.sh"),
                "teams",
                text(format!(
                    "Install script trusting {who} CA (sh, public data)"
                )),
                None,
                Binary,
            )
        });
        v.push(ep(
            Get,
            at("/krl"),
            "teams",
            text(format!("KRL (RevokedKeys) of {who} CA")),
            None,
            Binary,
        ));
        v.push(Ep {
            query: &["user_id", "active", "limit"],
            ..ep(
                Get,
                at("/certificates"),
                "teams",
                text(format!("Certificates issued by {who} CA")),
                None,
                List("IssuedCertificate"),
            )
        });
        v.push(ep(
            Post,
            at("/revoke"),
            "teams",
            text(format!(
                "Revoke certificates of {who} CA (serial, user or key)"
            )),
            Ref("RevokeCerts"),
            Object,
        ));
        // Host certificates (0.8).
        v.push(ep(
            Get,
            at("/host"),
            "teams",
            text(format!(
                "Host CA of {who}: keys, known_hosts lines, valid certificates"
            )),
            None,
            Object,
        ));
        v.push(ep(
            Post,
            at("/host"),
            "teams",
            text(format!("Create {who} host CA (owners/admins)")),
            Ref("CreateCa"),
            Object,
        ));
        v.push(Ep {
            query: &["confirm"],
            ..ep(
                Delete,
                at("/host"),
                "teams",
                text(format!(
                    "Disable {who} host CA (?confirm=<team name|personal>)"
                )),
                None,
                Object,
            )
        });
        v.push(ep(
            Post,
            at("/host/rotate"),
            "teams",
            text(format!("Rotate {who} host CA with an overlap (720 h)")),
            Ref("RotateCa"),
            Object,
        ));
        v.push(Ep {
            query: &["active", "limit"],
            ..ep(
                Get,
                at("/host/certificates"),
                "teams",
                text(format!("Host certificates signed by {who} CA")),
                None,
                List("IssuedCertificate"),
            )
        });
        v.push(ep(
            Post,
            at("/host/revoke"),
            "teams",
            text(format!(
                "Revoke host certificates of {who} CA (serial or host key)"
            )),
            Ref("RevokeHostCert"),
            Object,
        ));
    }
    v.push(ep(
        Get,
        "/api/v1/hosts/{id}/host-certificate",
        "hosts",
        "The host's certificate from its vault's host CA",
        None,
        Ref("HostCertificateInfo"),
    ));
    v.push(ep(
        Post,
        "/api/v1/hosts/{id}/host-certificate",
        "hosts",
        "Sign the host's key (who manages the CA) and, optionally, install it",
        Ref("SignHost"),
        Ref("SignedHost"),
    ));
    v.push(Ep {
        auth: false,
        ..ep(
            Get,
            "/api/v1/ssh-ca/{owner}/keys",
            "teams",
            "TrustedUserCAKeys file of a CA owner (public)",
            None,
            Binary,
        )
    });
    v.push(Ep {
        auth: false,
        ..ep(
            Get,
            "/api/v1/ssh-ca/{owner}/krl",
            "teams",
            "KRL of a CA owner (public)",
            None,
            Binary,
        )
    });
    v.push(ep(
        Get,
        "/api/v1/teams/{id}/policy",
        "teams",
        "A team's security policy",
        None,
        Ref("TeamPolicy"),
    ));
    v.push(ep(
        Put,
        "/api/v1/teams/{id}/policy",
        "teams",
        "Replace a team's security policy (owners/admins)",
        Ref("TeamPolicy"),
        Ref("TeamPolicy"),
    ));
    v.push(ep(
        Get,
        "/api/v1/teams/{id}/compliance",
        "teams",
        "Members and their 2FA state (owners/admins)",
        None,
        Object,
    ));
    v.push(ep(
        Get,
        "/api/v1/vaults/{id}/access-policies",
        "vaults",
        "Access policies of a vault",
        None,
        List("AccessPolicyRecord"),
    ));
    v.push(ep(
        Put,
        "/api/v1/vaults/{id}/access-policies",
        "vaults",
        "Set the policy of a host, group or the vault (managers)",
        Ref("SetAccessPolicy"),
        Ref("AccessPolicyRecord"),
    ));
    v.push(ep(
        Delete,
        "/api/v1/vaults/{id}/access-policies/{policy_id}",
        "vaults",
        "Delete an access policy (managers)",
        None,
        Object,
    ));
    v.push(ep(
        Get,
        "/api/v1/hosts/{id}/access",
        "hosts",
        "What you can do with a host now (mode, window, request, recording)",
        None,
        Ref("HostAccess"),
    ));
    v.push(Ep {
        query: &["scope", "status", "vault_id", "limit"],
        ..ep(
            Get,
            "/api/v1/access-requests",
            "vaults",
            "Access requests (mine, to approve, of a vault)",
            None,
            List("AccessRequest"),
        )
    });
    v.push(ep(
        Post,
        "/api/v1/access-requests",
        "vaults",
        "Ask for temporary access to a host, group or vault",
        Ref("CreateAccessRequest"),
        Ref("AccessRequest"),
    ));
    v.push(ep(
        Get,
        "/api/v1/access-requests/{id}",
        "vaults",
        "An access request",
        None,
        Ref("AccessRequest"),
    ));
    v.push(ep(
        Post,
        "/api/v1/access-requests/{id}/approve",
        "vaults",
        "Approve (optionally a shorter window)",
        Ref("DecideRequest"),
        Ref("AccessRequest"),
    ));
    v.push(ep(
        Post,
        "/api/v1/access-requests/{id}/deny",
        "vaults",
        "Deny",
        Ref("DecideRequest"),
        Ref("AccessRequest"),
    ));
    v.push(ep(
        Post,
        "/api/v1/access-requests/{id}/cancel",
        "vaults",
        "Cancel your request (or end your window)",
        None,
        Ref("AccessRequest"),
    ));
    v.push(ep(
        Post,
        "/api/v1/access-requests/{id}/revoke",
        "vaults",
        "End a window early (approvers, managers)",
        Ref("DecideRequest"),
        Ref("AccessRequest"),
    ));
    v.push(ep(
        Post,
        "/api/v1/certificates",
        "keychain",
        "A short-lived SSH certificate for one of your keys",
        Ref("CertificateRequest"),
        Ref("IssuedCert"),
    ));
    v.push(ep(
        Get,
        "/api/v1/certificates",
        "keychain",
        "Your recent certificates",
        None,
        List("IssuedCertificate"),
    ));
    v.push(Ep {
        query: &["host_id", "started_at", "title"],
        ..ep(
            Post,
            "/api/v1/recordings",
            "sessions",
            "Upload the recording (asciicast) of a local session",
            Binary,
            Object,
        )
    });
    v.push(ep(
        Get,
        "/api/v1/vaults/{id}/recordings",
        "vaults",
        "Recorded sessions of a vault (managers)",
        None,
        Object,
    ));
    v.push(ep(
        Get,
        "/api/v1/vaults/{id}/recordings/{session_id}",
        "vaults",
        "Download a recording of a vault (managers)",
        None,
        Binary,
    ));
    v
}

pub fn document() -> OpenApi {
    let mut items: BTreeMap<&'static str, PathItemBuilder> = BTreeMap::new();
    for e in endpoints() {
        let mut op = OperationBuilder::new()
            .tag(e.tag)
            .summary(Some(e.summary))
            .operation_id(Some(format!(
                "{}_{}",
                method_name(&e.method),
                e.path
                    .trim_start_matches("/api/v1/")
                    .replace(['/', '-'], "_")
                    .replace(['{', '}'], "")
            )));
        for segment in e.path.split('/') {
            if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                op = op.parameter(
                    ParameterBuilder::new()
                        .name(name)
                        .parameter_in(ParameterIn::Path)
                        .required(Required::True)
                        .schema(Some(ObjectBuilder::new().schema_type(Type::String).build())),
                );
            }
        }
        for q in e.query {
            op = op.parameter(
                ParameterBuilder::new()
                    .name(*q)
                    .parameter_in(ParameterIn::Query)
                    .required(Required::False)
                    .schema(Some(ObjectBuilder::new().schema_type(Type::String).build())),
            );
        }
        match e.req {
            Body::None => {}
            Body::Binary => {
                op = op.request_body(Some(
                    RequestBodyBuilder::new()
                        .content("application/octet-stream", ContentBuilder::new().build())
                        .build(),
                ))
            }
            other => {
                op = op.request_body(Some(
                    RequestBodyBuilder::new()
                        .content(
                            "application/json",
                            ContentBuilder::new().schema(schema_for(other)).build(),
                        )
                        .required(Some(Required::True))
                        .build(),
                ))
            }
        }
        let ok = match e.resp {
            Body::None => ResponseBuilder::new()
                .description("Switch to WebSocket")
                .build(),
            Body::Binary => ResponseBuilder::new()
                .description("Binary content")
                .content("application/octet-stream", ContentBuilder::new().build())
                .build(),
            other => ResponseBuilder::new()
                .description("OK")
                .content(
                    "application/json",
                    ContentBuilder::new().schema(schema_for(other)).build(),
                )
                .build(),
        };
        op = op
            .response(
                if matches!(e.resp, Body::None) {
                    "101"
                } else {
                    "200"
                },
                ok,
            )
            .response(
                "default",
                ResponseBuilder::new()
                    .description(
                        "Error: {\"error\": {\"code\", \"message\", ...}}. `code` is stable \
                         (clients translate `error.<code>`); `message` is English.",
                    )
                    .build(),
            );
        if e.auth {
            op = op.security(SecurityRequirement::new("bearer", Vec::<String>::new()));
        }
        let entry = items.remove(e.path).unwrap_or_default();
        items.insert(e.path, entry.operation(e.method, op.build()));
    }
    let mut paths = PathsBuilder::new();
    for (path, item) in items {
        paths = paths.path(path, item.build());
    }

    let components = ComponentsBuilder::new()
        .security_scheme(
            "bearer",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        )
        .schema_from::<Host>()
        .schema_from::<Group>()
        .schema_from::<Identity>()
        .schema_from::<SshKey>()
        .schema_from::<termoak_core::model::SecurityKeyInfo>()
        .schema_from::<Snippet>()
        .schema_from::<PortForward>()
        .schema_from::<KnownHost>()
        .schema_from::<Memory>()
        .schema_from::<Network>()
        .schema_from::<NetworkSecret>()
        .schema_from::<WireguardConfig>()
        .schema_from::<WireguardPeer>()
        .schema_from::<TailscaleConfig>()
        .schema_from::<ZerotierConfig>()
        .schema_from::<crate::netd::NetworkStatus>()
        .schema_from::<crate::netd::NetworkNode>()
        .schema_from::<crate::netd::NetworkPeer>()
        .schema_from::<crate::routes::networks::GenerateWireguardKey>()
        .schema_from::<crate::routes::networks::GeneratedWireguardKey>()
        .schema_from::<crate::routes::entities::HostTestNetwork>()
        .schema_from::<HostSettings>()
        .schema_from::<ProxySettings>()
        .schema_from::<ProxyKind>()
        .schema_from::<HostSecret>()
        .schema_from::<IdentitySecret>()
        .schema_from::<SshKeySecret>()
        .schema_from::<RecordMeta>()
        .schema_from::<SyncRecord>()
        .schema_from::<SyncMode>()
        .schema_from::<EntityKind>()
        .schema_from::<ForwardKind>()
        .schema_from::<User>()
        .schema_from::<Team>()
        .schema_from::<TeamMember>()
        .schema_from::<TeamRole>()
        .schema_from::<Invite>()
        .schema_from::<TotpSetup>()
        .schema_from::<TotpCode>()
        .schema_from::<TotpDisable>()
        .schema_from::<CreateInvite>()
        .schema_from::<CreatedInvite>()
        .schema_from::<ResetPassword>()
        .schema_from::<CreateTeam>()
        .schema_from::<AddMember>()
        .schema_from::<SetRole>()
        .schema_from::<TeamInviteRequest>()
        .schema_from::<SetPlan>()
        .schema_from::<crate::account::DeleteAccount>()
        .schema_from::<crate::account::ChangeEmail>()
        .schema_from::<crate::account::TokenRequest>()
        .schema_from::<crate::account::VerifyCode>()
        .schema_from::<crate::account::ResendCode>()
        .schema_from::<crate::account::ForgotPassword>()
        .schema_from::<crate::account::ResetWithToken>()
        .schema_from::<crate::config::Plan>()
        .schema_from::<crate::config::PlanLimits>()
        .schema_from::<crate::push::RegisterPush>()
        .schema_from::<crate::push::WebPushKeys>()
        .schema_from::<Device>()
        .schema_from::<SignOutAll>()
        .schema_from::<TokenPair>()
        .schema_from::<SessionInfo>()
        .schema_from::<SessionStatus>()
        .schema_from::<SharePermission>()
        .schema_from::<SessionShare>()
        .schema_from::<AuditEntry>()
        .schema_from::<RegisterRequest>()
        .schema_from::<LoginRequest>()
        .schema_from::<AuthResponse>()
        .schema_from::<RefreshRequest>()
        .schema_from::<ChangePassword>()
        .schema_from::<UpdateMe>()
        .schema_from::<CreateUser>()
        .schema_from::<UpdateUser>()
        .schema_from::<GenerateKey>()
        .schema_from::<ImportKey>()
        .schema_from::<HostTest>()
        .schema_from::<SyncRequest>()
        .schema_from::<SyncResponse>()
        .schema_from::<ExecRequest>()
        .schema_from::<ExecResult>()
        .schema_from::<OpenSession>()
        .schema_from::<RenameSession>()
        .schema_from::<CreateShare>()
        .schema_from::<UpdateShare>()
        .schema_from::<RecordingAuthors>()
        .schema_from::<RecordingAuthor>()
        .schema_from::<OpenRelay>()
        .schema_from::<SessionList>()
        .schema_from::<MkdirReq>()
        .schema_from::<RenameReq>()
        .schema_from::<DeleteReq>()
        .schema_from::<ChmodReq>()
        .schema_from::<TaskMessage>()
        .schema_from::<SetMode>()
        .schema_from::<Decision>()
        .schema_from::<NewTask>()
        .schema_from::<TaskViewDoc>()
        .schema_from::<PendingApproval>()
        .schema_from::<ApprovalPreview>()
        .schema_from::<RiskReasonDoc>()
        .schema_from::<HostRun>()
        .schema_from::<TaskPlan>()
        .schema_from::<ExecutedStep>()
        .schema_from::<RunbookView>()
        .schema_from::<SaveRunbook>()
        .schema_from::<SuggestReq>()
        .schema_from::<ExplainReq>()
        .schema_from::<SetAiKey>()
        .schema_from::<TestAiKey>()
        .schema_from::<AiKeyView>()
        .schema_from::<AiKeyTestResult>()
        .schema_from::<AiKeyProvider>()
        .schema_from::<AiAccess>()
        .schema_from::<Vault>()
        .schema_from::<VaultKind>()
        .schema_from::<VaultRole>()
        .schema_from::<VaultCrypto>()
        .schema_from::<VaultSettings>()
        .schema_from::<VaultMember>()
        .schema_from::<VaultPrincipal>()
        .schema_from::<SealedSecret>()
        .schema_from::<CreateVault>()
        .schema_from::<UpdateVault>()
        .schema_from::<AddVaultMember>()
        .schema_from::<SetVaultMemberRole>()
        .schema_from::<VaultCursor>()
        .schema_from::<SyncV2Request>()
        .schema_from::<SyncV2Response>()
        .schema_from::<RemovedRecord>()
        .schema_from::<termoak_core::store::SyncRejection>()
        .schema_from::<termoak_core::store::SyncWarning>()
        .schema_from::<termoak_core::transfer::TransferRequest>()
        .schema_from::<termoak_core::transfer::TransferResult>()
        .schema_from::<termoak_core::transfer::TransferMode>()
        .schema_from::<termoak_core::transfer::Dependencies>()
        .schema_from::<termoak_core::transfer::ItemRef>()
        .schema_from::<termoak_core::transfer::CopiedItem>()
        .schema_from::<termoak_core::transfer::DetachedRef>()
        .schema_from::<termoak_core::transfer::TransferWarning>()
        .schema_from::<CredentialsRequest>()
        .schema_from::<Credentials>()
        .schema_from::<CredentialHop>()
        .schema_from::<CredentialKey>()
        .schema_from::<termoak_core::access::VaultPolicy>()
        .schema_from::<termoak_core::access::AiApproval>()
        .schema_from::<termoak_core::access::AiPolicy>()
        .schema_from::<termoak_core::access::CaPolicy>()
        .schema_from::<termoak_core::access::TeamPolicy>()
        .schema_from::<termoak_core::access::AccessMode>()
        .schema_from::<termoak_core::access::AccessTargetKind>()
        .schema_from::<termoak_core::access::AccessPolicy>()
        .schema_from::<termoak_core::access::AccessPolicyRecord>()
        .schema_from::<termoak_core::access::AccessRequestStatus>()
        .schema_from::<termoak_core::access::AccessApproval>()
        .schema_from::<termoak_core::access::AccessRequest>()
        .schema_from::<termoak_core::access::HostCaTrust>()
        .schema_from::<termoak_core::access::HostAccess>()
        .schema_from::<termoak_core::access::Team2fa>()
        .schema_from::<termoak_core::access::CaStatus>()
        .schema_from::<termoak_core::access::CaInfo>()
        .schema_from::<termoak_core::access::IssuedCertificate>()
        .schema_from::<crate::security::IssuedCert>()
        .schema_from::<crate::routes::security::CreateCa>()
        .schema_from::<crate::routes::security::RotateCa>()
        .schema_from::<crate::routes::security::RevokeCerts>()
        .schema_from::<crate::routes::host_ca::RevokeHostCert>()
        .schema_from::<crate::routes::host_ca::HostCertificateInfo>()
        .schema_from::<crate::routes::host_ca::SignHost>()
        .schema_from::<crate::routes::host_ca::SignedHost>()
        .schema_from::<crate::routes::security::SetAccessPolicy>()
        .schema_from::<crate::routes::security::CreateAccessRequest>()
        .schema_from::<crate::routes::security::DecideRequest>()
        .schema_from::<crate::routes::security::CertificateRequest>()
        // 0.7 phase 5a: E2EE, SSO, extended audit.
        .schema_from::<termoak_core::resolve::E2eeUnlock>()
        .schema_from::<termoak_core::resolve::UnlockHop>()
        .schema_from::<termoak_core::resolve::UnlockKey>()
        .schema_from::<crate::routes::entities::TestHostBody>()
        .schema_from::<SealedSecret>()
        .schema_from::<VaultE2ee>()
        .schema_from::<E2eeRecipient>()
        .schema_from::<UserKeyInfo>()
        .schema_from::<E2eePairing>()
        .schema_from::<E2eeVaultState>()
        .schema_from::<E2eeMember>()
        .schema_from::<E2eeItem>()
        .schema_from::<E2eeWrap>()
        .schema_from::<E2eeSealedItem>()
        .schema_from::<E2eePlainItem>()
        .schema_from::<VaultCrypto>()
        .schema_from::<termoak_core::e2ee::KeySeal>()
        .schema_from::<termoak_core::e2ee::SealKind>()
        .schema_from::<termoak_core::e2ee::KdfParams>()
        .schema_from::<crate::e2ee::E2eeStatus>()
        .schema_from::<crate::e2ee::SetupE2ee>()
        .schema_from::<crate::e2ee::SetSeal>()
        .schema_from::<crate::e2ee::RotateUserKey>()
        .schema_from::<crate::e2ee::VaultWrapIn>()
        .schema_from::<crate::e2ee::CreatePairing>()
        .schema_from::<crate::e2ee::DecidePairing>()
        .schema_from::<crate::e2ee::EnableE2ee>()
        .schema_from::<crate::e2ee::RotateE2ee>()
        .schema_from::<crate::e2ee::DisableE2ee>()
        .schema_from::<crate::e2ee::AddWraps>()
        .schema_from::<termoak_core::sso::SsoConfig>()
        .schema_from::<termoak_core::sso::SsoPreset>()
        .schema_from::<termoak_core::sso::TeamDomain>()
        .schema_from::<crate::sso::SsoDiscovery>()
        .schema_from::<crate::sso::SsoStart>()
        .schema_from::<crate::sso::SsoStarted>()
        .schema_from::<crate::sso::SsoExchange>()
        .schema_from::<crate::sso::TeamSso>()
        .schema_from::<crate::sso::SetTeamSso>()
        .schema_from::<crate::sso::AddDomain>()
        .schema_from::<termoak_core::store::audit::AuditSettings>()
        .schema_from::<termoak_core::store::audit::AuditSink>()
        .schema_from::<termoak_core::store::audit::AuditSinkKind>()
        .schema_from::<termoak_core::store::audit::AuditSinkConfig>()
        .schema_from::<crate::audit::AuditSettingsView>()
        .schema_from::<crate::audit::CreateSink>()
        .schema_from::<crate::audit::CreatedSink>()
        .schema_from::<crate::audit::UpdateSink>()
        // 0.8: cloud integrations and AI.
        .schema_from::<termoak_core::store::CloudIntegration>()
        .schema_from::<crate::routes::cloud::CreateIntegration>()
        .schema_from::<crate::routes::cloud::UpdateIntegration>()
        .schema_from::<crate::routes::cloud::CloudServer>()
        .schema_from::<crate::cloud::SyncReport>()
        .schema_from::<crate::cloud::DiscoveredHost>()
        .schema_from::<crate::cloud::SkippedServer>()
        .schema_from::<crate::cloud::MissingServer>()
        .schema_from::<crate::routes::ai::RetryTask>()
        .build();

    let tags = [
        ("system", "Server status"),
        ("auth", "Accounts, sign-in and devices"),
        ("hosts", "SSH servers"),
        ("groups", "Host groups with inheritable settings"),
        ("identities", "Reusable user + password/key"),
        ("keychain", "SSH keys"),
        ("snippets", "Reusable scripts with variables"),
        ("tunnels", "Port forwarding rules"),
        ("known hosts", "Known host keys"),
        (
            "memories",
            "What the AI remembers about your infrastructure",
        ),
        (
            "networks",
            "Private networks (WireGuard, Tailscale/Headscale, ZeroTier) the server joins \
             through termoak-netd, and the relay the apps reach their hosts with",
        ),
        ("sync", "Sync between devices"),
        ("sessions", "Persistent and shared terminals"),
        ("sftp", "Files over SFTP through the server"),
        (
            "operations",
            "Monitoring, containers, services, ports, firewall, jobs and logs of a host",
        ),
        (
            "cloud",
            "Servers of Hetzner Cloud, DigitalOcean, Vultr and Proxmox VE synced into a vault",
        ),
        ("ai", "AI engine: tasks, approvals, assistant, MCP"),
        ("events", "Real-time events"),
        (
            "audit",
            "Action log: filters, exports, retention and SIEM sinks",
        ),
        (
            "e2ee",
            "End-to-end encrypted vaults: user keys, pairing of devices, vault keys",
        ),
        (
            "sso",
            "Single sign-on for teams (OpenID Connect) and verified domains",
        ),
        ("admin", "User administration"),
        (
            "teams",
            "Teams, sessions shared with teams, team SSH CA and security policies",
        ),
        (
            "vaults",
            "Vaults: ownership, sharing (connect only / use / edit / admin), sync of items, \
             access policies and temporary access requests",
        ),
        (
            "account",
            "Platform: plans, email, password recovery and downloads",
        ),
    ];

    OpenApiBuilder::new()
        .info(
            InfoBuilder::new()
                .title("Termoak API")
                .version(env!("CARGO_PKG_VERSION"))
                .description(Some(
                    "Termoak API for native clients (desktop, iOS, Android). \
                     Authenticate with `Authorization: Bearer <access_token>`. \
                     WebSockets also accept `?access_token=`.",
                ))
                .build(),
        )
        .paths(paths.build())
        .components(Some(components))
        .tags(Some(tags.map(|(n, d)| {
            TagBuilder::new().name(n).description(Some(d)).build()
        })))
        .build()
}

#[cfg(test)]
mod tests {
    #[test]
    fn document_builds_and_references_exist() {
        let doc = super::document();
        let json = serde_json::to_value(&doc).unwrap();
        let schemas = json["components"]["schemas"].as_object().unwrap();
        // Every reference points to a declared schema.
        let text = json.to_string();
        for part in text.split("\"$ref\":\"#/components/schemas/").skip(1) {
            let name = &part[..part.find('"').unwrap()];
            assert!(schemas.contains_key(name), "missing schema {name}");
        }
        assert!(json["paths"]["/api/v1/hosts"]["get"].is_object());
        assert!(json["paths"]["/api/v1/hosts"]["post"].is_object());
        assert!(json["paths"]["/api/v1/me/ai/keys/{provider}"]["put"].is_object());
        assert!(json["paths"]["/api/v1/me/ai/access"]["get"].is_object());
        assert!(json["paths"]["/api/v1/vaults/sync"]["post"].is_object());
        assert!(json["paths"]["/api/v1/vaults/{id}/members/{member_id}"]["patch"].is_object());
        assert!(json["paths"]["/api/v1/hosts/{id}/credentials"]["post"].is_object());
        assert!(schemas["VaultRole"].is_object());
        // Hosts carry their protocol and logo.
        let host = &schemas["Host"]["properties"];
        assert!(host["protocol"].is_object());
        assert!(host["icon"].is_object());
        // AI: approvals with a preview, edited / denied with a reason,
        // multi-host tasks and runbooks.
        let decision = &schemas["Decision"]["properties"];
        assert!(decision["edited"].is_object() && decision["reason"].is_object());
        assert!(schemas["PendingApproval"]["properties"]["preview"].is_object());
        assert!(schemas["ApprovalPreview"]["properties"]["reasons"].is_object());
        assert!(schemas["RiskReason"].is_object());
        let task = &schemas["NewTask"]["properties"];
        for f in ["group_id", "tag", "fan_out", "plan_first"] {
            assert!(task[f].is_object(), "NewTask.{f}");
        }
        let view = &schemas["TaskView"]["properties"];
        for f in ["parent_id", "hosts", "plan", "steps", "pending_approvals"] {
            assert!(view[f].is_object(), "TaskView.{f}");
        }
        let runbook = &json["paths"]["/api/v1/ai/tasks/{id}/runbook"];
        assert!(runbook["get"].is_object() && runbook["post"].is_object());
        assert_eq!(
            json["paths"]["/api/v1/ai/approvals"]["get"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["items"]["$ref"],
            "#/components/schemas/PendingApproval"
        );
        let register = &schemas["RegisterRequest"]["properties"];
        assert!(register["accept_terms"].is_object());
        assert_eq!(register["terms_version"]["maxLength"], 16);
        // Private networks (0.7).
        assert!(json["paths"]["/api/v1/networks"]["post"].is_object());
        assert!(json["paths"]["/api/v1/networks/{id}/secret"]["get"].is_object());
        assert!(json["paths"]["/api/v1/hosts/{id}/relay"]["get"].is_object());
        assert!(json["paths"]["/api/v1/networks/{id}/status"]["get"].is_object());
        assert!(schemas["HostSettings"]["properties"]["network_id"].is_object());
        assert!(schemas["Network"]["properties"]["wireguard"].is_object());
        assert!(schemas["PlanLimits"]["properties"]["max_networks"].is_object());
        assert!(schemas["SyncV2Request"]["properties"]["kinds"].is_object());
        // Security keys and snippets with variables (0.7 phase 3a).
        assert!(schemas["SshKey"]["properties"]["security_key"].is_object());
        assert!(schemas["SecurityKeyInfo"]["properties"]["application"].is_object());
        // E2EE, SSO, audit (0.7 phase 5a).
        assert!(json["paths"]["/api/v1/vaults/{id}/e2ee/enable"]["post"].is_object());
        assert!(json["paths"]["/api/v1/auth/sso/exchange"]["post"].is_object());
        assert!(json["paths"]["/api/v1/teams/{id}/audit/sinks/{sink}/test"]["post"].is_object());
        assert!(schemas["SyncRecord"]["properties"]["sealed"].is_object());
        assert!(schemas["Vault"]["properties"]["e2ee"].is_object());
        assert!(schemas["OpenSession"]["properties"]["unlock"].is_object());
        // Operations, cloud integrations and AI (0.8).
        assert!(json["paths"]["/api/v1/hosts/{id}/ops"]["get"].is_object());
        assert!(json["paths"]["/api/v1/hosts/{id}/logs/tail"]["get"].is_object());
        assert!(json["paths"]["/api/v1/cloud/integrations/{id}"]["patch"].is_object());
        assert!(json["paths"]["/api/v1/ai/tasks/{id}/retry"]["post"].is_object());
        assert!(schemas["SyncReport"]["properties"]["missing"].is_object());
        let cloud = &schemas["CloudIntegration"]["properties"];
        assert!(cloud["network_id"].is_object() && cloud["token"].is_null());
    }
}
