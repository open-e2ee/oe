# Upgrading `oe`

This guide covers breaking or renamed contracts across `oe` major releases.

## Bind an existing checkout to a project

These steps apply when `oe link --help` lists `--confirm-target` and the
Console supplies a project handle. If your config still uses `relay`, first
[upgrade to 6.0](#upgrade-to-60).

1. Upgrade your local CLI. Check `oe org show` before selecting a project.
2. Run `oe link PROJECT --dry-run`. Replace `PROJECT` with the project slug.
   Check the Organization, project and environment versions. If you use a
   custom variable, include `--env-var NAME`.
3. Follow the confirmation command in `next`. Review the changes. Commit
   `open-e2ee.config.ts` and the CLI update for CI together. Keep local env
   files out of version control.

Have teammates upgrade before they pull the new config. Older CLIs reject
the `target` section. A new CLI can preview an unbound
config, but `--yes` cannot bind it. After a Sandbox reset, recovery or first
Production activation, repeat the preview and commit the updated config.
If the server cannot verify the target, wait for service recovery and leave
the binding in place.

`oe project reset-sandbox` now runs only in a bound checkout, also with a
`PROJECT` argument or `--yes`. Update a script that resets a Sandbox from
another directory. A script that sets `OPEN_E2EE_OPERATION_ID` for a new reset
must unset it. To repeat a reset, run the command in `data.retry`. A retry
command from an earlier CLI has no target, so the new CLI refuses it: run
`oe link PROJECT --dry-run` and check if the Sandbox version changed.

## Deployment protection and redirects

These changes apply when `oe help` lists `OPEN_E2EE_ACCESS_SERVICE_TOKEN`.

- The production control URL, `https://console.open-e2ee.dev/api/cli`, no longer
  uses a Vercel bypass. `oe` ignores `OPEN_E2EE_PROTECTION_BYPASS` there and drops
  the stored bypass when it next saves the session. Remove the variable from
  scripts that use only production.
- `oe` no longer follows redirects from control URLs or WorkOS authentication
  form requests. A control URL redirect fails with `CONTROL_REDIRECT_REFUSED`
  and exit code 1. If a script sets `--control-url` to an address that
  redirects, set the final address.
- Set `OPEN_E2EE_ACCESS_SERVICE_TOKEN` to a Cloudflare Access service token, as
  `ID:SECRET`, for `https://stage.console.open-e2ee.dev/api/cli` or
  `https://console-stage-workers.open-e2ee.dev/api/cli`. `oe` never stores it, so set
  it for each command.
- `https://stage.console.open-e2ee.dev/api/cli` now uses Cloudflare Access
  exclusively (Vercel deployment protection is retired). Unset both
  `OPEN_E2EE_PROTECTION_BYPASS` and `OE_PROTECTION_BYPASS` in your shell and CI
  scripts, and set `OPEN_E2EE_ACCESS_SERVICE_TOKEN=ID:SECRET`. `oe` refuses a
  command that sets both a bypass variable and `OPEN_E2EE_ACCESS_SERVICE_TOKEN`.
  You do not need to run `oe auth logout` or clear an existing stored keychain
  bypass — upgraded `oe` (`v6.6.0` or later) authenticates cleanly with
  `OPEN_E2EE_ACCESS_SERVICE_TOKEN` while leaving the stored profile intact.
- If `oe` reports that the stored bypass holds an Access service token, run
  `oe auth logout`, then `oe auth login`.

## Upgrade to 6.0

Version 6.0 renames each OpenE2EE Signal Protocol Relay name that `oe` keeps in
a file or prints in JSON output. Version 6.0 reads the old names and the new
names. Version 7.0 stops reading the old names.

| Place                            | Old name                                             | New name                                                           |
| -------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------ |
| `open-e2ee.config.ts` key        | `relay`                                              | `signalRelay`                                                      |
| `open-e2ee.config.ts` key        | `relayReceipts`                                      | `signalRelayReceipts`                                              |
| Config schema                    | `schema/config-v2.json`                              | `schema/config-v3.json`                                            |
| Skill directory                  | `open-e2ee-relay-config`                             | `open-e2ee-signal-relay-config`                                    |
| Skill directory                  | `open-e2ee-relay-notifications`                      | `open-e2ee-signal-relay-notifications`                             |
| Skill directory                  | `open-e2ee-relay-production`                         | `open-e2ee-signal-relay-production`                                |
| Skill directory                  | `open-e2ee-relay-setup`                              | `open-e2ee-signal-relay-setup`                                     |
| `oe doctor` error code           | `RELAY_CONNECTION_STALE`, `RELAY_CONNECTION_MISSING` | `SIGNAL_RELAY_CONNECTION_STALE`, `SIGNAL_RELAY_CONNECTION_MISSING` |
| `oe doctor` JSON key             | `relay`, `relayOrigin`                               | `signalRelay`, `signalRelayOrigin`                                 |
| `oe project connection` JSON key | `relayUrl`                                           | `signalRelayUrl`                                                   |
| `oe project show` JSON key       | `relayReceipts`                                      | `signalRelayReceipts`                                              |
| `oe project usage` JSON key      | `relayMau`                                           | `signalRelayMau`                                                   |

Until version 7.0, `oe` does these things:

- It reads a config file that uses the old keys or the new keys. A file that
  sets `relay` and `signalRelay` fails with `CONFIG_INVALID`.
- `oe new` writes the new keys. `oe config pull` writes the keys that the file
  already uses, and names each change with those keys.
- `oe doctor` prints one warning on stderr for a file that uses the old keys.
- The `defineConfig` types of `@open-e2ee/oe/config` accept both forms. The
  types of the old form are deprecated.
- The JSON output gives each old key and its new key, with the same value.
- `oe agent setup` installs each skill under its new name. It removes an old
  skill directory that holds only an unchanged copy that `oe` wrote. It keeps
  an old directory that you changed, and names it in the result.
- It accepts the old names and the new names in OpenE2EE Console responses.
- `oe doctor` returns each new error code in `code` and the old code in
  `data.legacyCode`.
- It reads the old environment variable names of
  [Upgrade to 5.0](#upgrade-to-50).

The old `oe doctor` error codes are deprecated. Version 7.0 removes
`data.legacyCode`.

Do these steps in each project.

1. In `open-e2ee.config.ts`, rename `relay` to `signalRelay` in the shared
   section and in each environment section.
2. Rename each `relayReceipts` key to `signalRelayReceipts`.
3. Run `oe doctor`. Make sure that it prints no warning about the config keys.
4. Run `oe agent setup`. If you installed the skills in the home directory,
   also run `oe agent setup --scope user`.
5. Move your changes from each old skill directory that `oe agent setup` keeps
   to the new skill. Then delete the old directory.
6. Change scripts that switch on `RELAY_CONNECTION_STALE` or
   `RELAY_CONNECTION_MISSING` to read `code` and use the new codes.
7. Change scripts that read an old JSON key to the new key.
8. Complete the steps of [Upgrade to 5.0](#upgrade-to-50) before version 7.0.

## Upgrade to 5.0

Version 5.0 renames each environment variable that you set for `oe`, and each
variable that `oe` writes for the application. Each new name starts with
`OPEN_E2EE_`, after any framework prefix.

| Old name                          | New name                                 |
| --------------------------------- | ---------------------------------------- |
| `OE_ACCESS_TOKEN`                 | `OPEN_E2EE_ACCESS_TOKEN`                 |
| `OE_ACCESS_TOKEN_SCOPES`          | `OPEN_E2EE_ACCESS_TOKEN_SCOPES`          |
| `OE_PROTECTION_BYPASS`            | `OPEN_E2EE_PROTECTION_BYPASS`            |
| `OE_ENV`                          | `OPEN_E2EE_ENV`                          |
| `OE_OPERATION_ID`                 | `OPEN_E2EE_OPERATION_ID`                 |
| `OPEN_E2EE_RELAY_URL`             | `OPEN_E2EE_SIGNAL_RELAY_URL`             |
| `NEXT_PUBLIC_OPEN_E2EE_RELAY_URL` | `NEXT_PUBLIC_OPEN_E2EE_SIGNAL_RELAY_URL` |
| `EXPO_PUBLIC_OPEN_E2EE_RELAY_URL` | `EXPO_PUBLIC_OPEN_E2EE_SIGNAL_RELAY_URL` |
| `VITE_OPEN_E2EE_RELAY_URL`        | `VITE_OPEN_E2EE_SIGNAL_RELAY_URL`        |

Versions 5.0 and 6.0 accept both names. Version 7.0 stops reading and writing
the old names. Until then, `oe` does these things:

- It reads the new name first. When the new name is empty, it reads the old
  name. It then prints one warning on stderr for that name. When you set both
  names, it uses the new name.
- It writes the new name to `.env.local` and `.env.production.local`. When the
  file already assigns the old name, it sets that line to the same value. It
  then prints a warning. It never adds an old name to a file.
- `oe doctor` reads the old name when the env file does not assign the new
  name. It then prints a warning.

The JSON output reports the new name in `data.variable` and
`data.connection.variable`. `oe auth status` reports the source
`OPEN_E2EE_ACCESS_TOKEN`. Help, errors, and messages use the new names.
`--env-var NAME` still selects a custom name. `oe` reads no old name for it.

Do these steps in each project.

1. In CI and scripts, rename each variable that you set for `oe`.
2. Run `oe link`. It writes the new name to `.env.local` and
   `.env.production.local`.
3. Change the application to read the new name.
4. Set the new name in the production build environment of the hosting
   provider, if it holds the Relay URL. Use the same value. Remove the old name after the
   deployed application reads the new name.
5. Change scripts that parse the JSON `variable` field or the `oe auth status`
   source.
6. Remove the old name from each env file. `oe` stops updating it in version
   7.0.

## Upgrade to 4.0

Version 4.0 removes the local identity operation store and the
`oe identity operation retry` command. It also removes the
`--confirm-state-never-used` and `--confirm-slot-never-used` flags. The server
holds each identity operation. Do these steps to continue a pending operation.

1. Before you upgrade, read each pending operation with the old version. The old
   status command takes a store lease and can write lock files. Run it in each
   project directory, for each kind and environment that you used:

   ```bash
   oe identity operation status --kind K --env E
   ```

   Record each pending operation ID. With `--json`, the ID is in
   `data.operation.operationId`.

2. After you upgrade, continue each pending operation by its ID.
   - For selection or keys-only, run the original command again with
     `OPEN_E2EE_OPERATION_ID=ID`. You can also use `oe identity operation status` or
     `oe identity operation cancel` with `--operation-id ID`. `oe config push`
     takes no `OPEN_E2EE_OPERATION_ID`. For a selection from a config push, use status
     or cancel.
   - For lifecycle, run
     `oe identity operation resume --kind lifecycle --operation-id ID`. A
     lifecycle ID starts with `lc1_`. Lifecycle commands refuse `OPEN_E2EE_OPERATION_ID`.

3. Remove `--confirm-state-never-used` and `--confirm-slot-never-used` from
   scripts. Version 4.0 refuses each flag with `IDENTITY_INPUT_INVALID` and exit 2.

4. Replace `oe identity operation retry` with the original command and
   `OPEN_E2EE_OPERATION_ID=ID`. Version 4.0 refuses `retry` with `IDENTITY_INPUT_INVALID`
   and exit 2.

5. Version 4.0 does not read the old store directory. The directory is `CONFIG/open-e2ee/oe/identity-attempts` on macOS and Linux, and `%LOCALAPPDATA%\OpenE2EE\oe\identity-attempts` on Windows.
   `CONFIG` is `~/Library/Application Support` on macOS, and `$XDG_CONFIG_HOME`
   or `~/.config` on Linux. You can delete the directory after step 1. `oe` does
   not delete it.
