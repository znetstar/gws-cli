---
"@googleworkspace/cli": minor
---

Support 1Password Connect servers in the 1Password auth backend. When `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` are set, `gws` reads credentials, lists vaults and saves logins over the Connect REST API, without needing the `op` CLI. If the Connect server accepts no writes (HTTP 405), `gws auth login --1password` saves through `op` instead. `gws auth status` now reports which 1Password backend is in use.
