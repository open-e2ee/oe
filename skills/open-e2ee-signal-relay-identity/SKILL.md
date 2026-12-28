---
name: open-e2ee-signal-relay-identity
description: Use this skill to manage OpenE2EE Signal Protocol Relay identity profiles, ES256 key rotation, open member lookup, member lifecycle, and SDK member identity integration with the oe CLI and @open-e2ee/signal-protocol-sdk. Use it when a person asks to configure custom tokens, Clerk, or Firebase identity, enable or disable open member lookup, rotate signing keys, suspend or activate a member, or resolve application users to Relay account addresses.
---

# OpenE2EE Signal Protocol Relay identity

Each Relay environment runs one identity mode: `device-owned` (default),
native `clerk` or `firebase`, or backend `custom-token` (ES256).

## Rules

- Switch on `code`. Do not parse the text of `error`.
- For commands that support `--dry-run` (`select`, `keys rotate`, `lookup enable|disable`,
  `lifecycle suspend|activate`), run `--dry-run` before any Production write and
  show the exact changes to the person. `operation resume` and `operation cancel`
  do not accept `--dry-run`.
- Pass `--yes` only after the person approves the exact Production change.
- Never pass an external assertion or lifecycle target as a CLI flag. Pass
  transient private input only on stdin (`--assertion-stdin` or
  `--target-stdin`).
- Do not put private signing keys in `open-e2ee.config.ts`. Keep private keys
  strictly server-side.
- Exit 6 means a temporary failure. Recover according to the command kind:
  - `select` and `keys rotate`: read status with `oe identity operation status`
    or replay the same command with `OPEN_E2EE_OPERATION_ID=<operationId>`.
  - `lookup enable` / `lookup disable`: read state with `oe identity lookup show`
    or replay with `OPEN_E2EE_OPERATION_ID=<operationId>` and `--expected-version <N>`.
  - `lifecycle suspend` / `lifecycle activate`: read status with
    `oe identity operation status --kind lifecycle --operation-id <ID>` and
    continue with `oe identity operation resume --kind lifecycle --operation-id <ID>`.

## Inspect and configure identity

1. Read installed identity configuration:
   ```bash
   oe identity current --env sandbox
   ```
2. Pull identity settings into `open-e2ee.config.ts`:
   ```bash
   oe config pull --identity --dry-run
   oe config pull --identity
   ```
3. Validate a draft public ES256 profile before applying (ES256 profiles require
   a fresh registration assertion on stdin; `device-owned` uses no assertion;
   native `clerk` and `firebase` profiles return `IDENTITY_PROFILE_UNSUPPORTED`):
   ```bash
   oe identity check --profile ./identity-profile.json --assertion-stdin --env sandbox < ./assertion.jwt
   ```
4. Apply an identity selection from `open-e2ee.config.ts`:
   ```bash
   oe identity select --dry-run --env sandbox
   oe identity select --env sandbox
   ```
5. Rotate ES256 public signing keys without changing the rest of the profile
   (add the new key while keeping the old key until old assertions expire, then
   remove the old key):
   ```bash
   oe identity keys rotate --keys ./replacement-keys.json --dry-run --env sandbox
   oe identity keys rotate --keys ./replacement-keys.json --env sandbox
   ```

## Manage open member lookup

Open member lookup is off by default per environment and is refused on
`device-owned` environments. When enabled, any authenticated device in that
environment can query up to 25 subjects per request and 200 subjects per
rolling hour. Avoid guessable subjects (such as sequential integers or email
addresses) when open lookup is enabled.

```bash
oe identity lookup show --env sandbox
oe identity lookup enable --dry-run --env sandbox
oe identity lookup enable --env sandbox
oe identity lookup disable --env sandbox
```

If a lookup write returns an uncertain outcome, inspect current state with
`oe identity lookup show --env sandbox` or replay the exact write with
`OPEN_E2EE_OPERATION_ID=<operationId>` and `--expected-version <N>`.

## Suspend, activate, and track operations

```bash
oe identity lifecycle target --target-stdin --env sandbox < ./target.json
oe identity lifecycle suspend --target-stdin --dry-run --env sandbox < ./target.json
oe identity lifecycle suspend --target-stdin --env sandbox < ./target.json
oe identity lifecycle activate --target-stdin --env sandbox < ./target.json
```

Inspect, resume, or cancel server-held operations (`--kind` accepts `selection`,
`keys-only`, or `lifecycle`):

```bash
oe identity operation status --kind selection --operation-id ID --env sandbox
oe identity operation resume --kind lifecycle --operation-id ID --env sandbox
oe identity operation cancel --kind selection --operation-id ID --env sandbox
```

## SDK member identity (`@open-e2ee/signal-protocol-sdk` 15.2.0+)

- **Server-side helpers (`@open-e2ee/signal-protocol-sdk/identity/server`):**
  - `issueIdentityAssertion()` signs ES256 registration/recovery assertions.
  - `resolveMembers()` resolves up to 100 application subjects to bound Relay
    account addresses directly from a custom-token backend (`POST /signal/v1/backend/members/resolve`).
  - `verifyMemberStatement()` and `verifyAndBind()` verify short-lived
    Ed25519 signed member statements offline against the environment's Relay
    scope ID (`signalRelayScopeId`).
- **Device-side helpers (`@open-e2ee/signal-protocol-sdk/relay`):**
  - `client.members` on a client created with `createRelayClient()` exposes `currentMember()`,
    `findMember(subject)`, `findMembers(subjects)` (requires open member lookup),
    and `memberStatement({ getIdentityAssertion })` (requires an assertion or
    callback).
