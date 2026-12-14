# OP Cache

OP Cache is a macOS menu bar app and a drop-in launcher for the 1Password CLI. The menu sets one cache duration for all eligible secrets, with a one-week default and a Never cache option. The access history lists recently used items by time, grouping keys resolved by the same command. Lifetime rings show the time left and turn red in the final quarter. A group expires when its earliest member expires. Open a group to see its expiration and clear all of its cached values, or open an individual item to inspect or clear its own cache. You can also forget individual items and their history.

## Compatibility

| Command | Behavior |
| --- | --- |
| `op read op://…` | Caches ordinary field references written to standard output. Supports `-n` and account selection. |
| `op run [--env-file …] -- command` | Caches whole-value references in the environment and simple dotenv assignments. The last dotenv file wins, then the inherited environment. The child runs with the resolved values. |
| Other invocations | Forwarded to the installed CLI, including `op inject`, 1Password Environments, alternate auth/config, file output, OTPs, query parameters, and complex dotenv syntax. |

By default, OP Cache masks exact secret values in stdout and stderr, including values split across writes to either stream. The child receives the original values. Use `--no-masking` to disable masking. Transformed values or values split across the two streams can still appear in output.

Cache keys include the 1Password account and user IDs. Caching requires either one configured account or an explicit, identifiable account selector. The original CLI fetches cache misses under its regular authentication. Use `OP_CACHE=false` or the original CLI's absolute path for a fresh request. The original CLI also handles requests if the menu app is unavailable.

Cache values are stored in the macOS Keychain. Preferences store references, the global duration, and timestamps. An unexpired value is available to processes running as the same macOS user that can access the app's local socket. It can be returned while 1Password is locked or signed out, and it can outlive a rotation or change in vault access. Clear the cached value when you need to revoke local reuse immediately. The app tries to delete expired Keychain entries while it is running and when it next starts.

## Native CLI diagnostics

OP Cache records failed account discovery, secret reads, and secret prefetches in `~/Library/Application Support/opcache/native-errors.jsonl`. The private log contains timestamps, native process IDs, exit status, duration, and recognized error indicators. It stores no command arguments, secret references, secret values, or raw output. It resets at 64 KiB.

## Try it with synthetic values

```sh
./build --demo
open '.build/OP Cache Demo.app'
.build/demo/op read op://Demo/Example/test
OPCACHE_DEMO_VERSION=v2 .build/demo/op read op://Demo/Example/test
```

With the default policy, the second read should still print the `v1` value. Use **Clear cached value** in the key menu, then repeat the second read to see `v2`. The demo uses a separate Keychain namespace and fake upstream CLI. It never opens a 1Password account.

Run `python3 Tests/integration.py` after building the demo to check Keychain persistence, expiry, clearing, policy changes, and the startup-command pattern.

## Build and install

Requires macOS 13 or later, Apple Command Line Tools with Swift 5.9 or later, and the original 1Password CLI at `/opt/homebrew/bin/op` or `/usr/local/bin/op`.

Run `./build` to produce `.build/OP Cache.app`. Run `./install` in a logged-in macOS session to build the app, copy it to `~/Applications`, start it from a per-user LaunchAgent, and add `~/bin/op`.

Keep `~/bin` ahead of the original 1Password install in `PATH` for any shell or tool that should use the cache. `type -a op` shows the lookup order.

To remove it, use the menu to clear cached values you want deleted, then run the following:

```sh
launchctl bootout "gui/$(id -u)/local.opcache"
rm ~/bin/op ~/Library/LaunchAgents/local.opcache.plist
```

Move **OP Cache.app** from `~/Applications` to the Trash if you no longer need it. Clear values before replacing an ad-hoc signed app build, or set `OPCACHE_SIGN_IDENTITY` to a stable signing identity in your macOS Keychain when building.
