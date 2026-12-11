# OP Cache

OP Cache is a macOS menu bar app and a drop-in launcher for the 1Password CLI. On the first successful fetch of an eligible reference, pick how long its value can be cached. One week is preselected. You can also choose Never cache or skip the decision this time. The menu lists saved policies in order of most recent access and shows the last access time at the top and for each secret. **Clear cached value** keeps the policy, while **Forget Policy** removes the policy, cached value, and access history for that secret. The next successful fetch asks you to choose a policy again.

## Compatibility

| Command | Behavior |
| --- | --- |
| `op read op://…` | Caches ordinary field references written to standard output. Supports `-n` and account selection. |
| `op run [--env-file …] -- command` | Caches whole-value references in the environment and simple dotenv assignments. The last dotenv file wins, then the inherited environment. The child runs with the resolved values. |
| Other invocations | Forwarded to the installed CLI, including `op inject`, 1Password Environments, alternate auth/config, file output, OTPs, query parameters, and complex dotenv syntax. |

By default, OP Cache masks exact secret values in stdout and stderr, including values split across writes to either stream. The child receives the original values. Use `--no-masking` to disable masking. Transformed values or values split across the two streams can still appear in output.

Cache keys include the 1Password account and user IDs. Caching requires either one configured account or an explicit, identifiable account selector. The original CLI fetches cache misses under its regular authentication. Use `OP_CACHE=false` or the original CLI's absolute path for a fresh request. The original CLI also handles requests if the menu app is unavailable.

Cache values are stored in the macOS Keychain. Preferences store references, durations, and timestamps. An unexpired value is available to processes running as the same macOS user that can access the app's local socket. It can be returned while 1Password is locked or signed out, and it can outlive a rotation or change in vault access. Clear the cached value when you need to revoke local reuse immediately. The app tries to delete expired Keychain entries while it is running and when it next starts.

## Try it with synthetic values

```sh
./build --demo
open '.build/OP Cache Demo.app'
.build/demo/op read op://Demo/Example/test
OPCACHE_DEMO_VERSION=v2 .build/demo/op read op://Demo/Example/test
```

After choosing a duration, the second read should still print the `v1` value. Use **Clear cached value** in the key menu, then repeat the second read to see `v2`. The demo uses a separate Keychain namespace and fake upstream CLI. It never opens a 1Password account.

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
