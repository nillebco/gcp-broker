# Using gcp-broker with varda

A varda infra sandbox that receives Google credentials (a user access token minted at prepare,
or an `authorized_user` application-default credentials file with a refresh token) can do
anything that identity can. With the broker the box gets **an endpoint and a session token**;
the broker on the host holds the Google identity.

```
host                                            msb microVM (gcp-infra)
────                                            ───────────────────────
vgcp ──starts──▶ gcp-broker serve               claude / codex
                 tenant acme                    │  MCP over HTTP
                 CLOUDSDK_CONFIG=~/.config/     │  Authorization: Bearer <session token>
                   gcloud-acme           ◀──────┘  host.microsandbox.internal:<port>/mcp
                 approved policy
                 ~/.config/gcp-broker/approved/<repo>.yaml
     ──then──▶ varda task add … --sandbox gcp-infra
     ◀─exit── broker stopped, token file deleted
```

## 1. One-time host setup

```sh
uv tool install git+https://github.com/nillebco/gcp-broker
mkdir -p ~/.config/gcp-broker/tenants
cp examples/tenants/{acme,globex}.yaml ~/.config/gcp-broker/tenants/
gcp-broker login --tenant acme
gcp-broker login --tenant globex       # both stay signed in, in separate config dirs
```

In each repo that deploys, commit a `broker.yaml` (see `examples/broker.yaml`), then
`gcp-broker policy approve --repo .`.

## 2. The launcher

[`examples/varda/vgcp`](../examples/varda/vgcp), per session:

1. checks the tenant can mint a token on the host (`gcp-broker status`);
2. picks a free port, mints a bearer token into a 0600 file, starts `gcp-broker serve` with the
   token in its **environment** (never argv);
3. exports `GCP_BROKER_PORT` and `GCP_BROKER_TOKEN_FILE` and runs `varda task add` (not `exec`:
   the trap has to stop the broker and delete the token file when the task ends).

`VGCP_TENANT=globex vgcp "…"` starts a broker for the other tenant; sessions for both can run
side by side.

## 3. The sandbox and the agent

[`examples/varda/varda-gcp.toml`](../examples/varda/varda-gcp.toml):

- **Egress:** `"host"` (msb's group for the host, which `host.microsandbox.internal` needs) plus
  the agents' own endpoints. No `*.googleapis.com`, terraform registry or package index: the box
  does not talk to Google Cloud.
- **Credentials:** two `optional` credentials turn what `vgcp` exported into `GCP_BROKER_URL` and
  `GCP_BROKER_TOKEN` in the box (varda runs credential commands on the host with the launcher's
  environment). No `gcloud auth print-access-token`, no credentials file.
- **Prelude:** registers the broker with Claude (`claude mcp add --transport http gcp … --header`)
  and Codex (`[mcp_servers.gcp] url = … bearer_token_env_var = "GCP_BROKER_TOKEN"`), both in
  unmounted, throwaway homes, so the token is not persisted.

## Caveats

- **msb's `host` rule has no port.** With `"host"` in the egress, the box can reach every
  service listening on the host's loopback, not only the broker. The broker's bearer token protects
  the broker only. Check what else listens (`lsof -iTCP -sTCP:LISTEN -n -P | grep 127.0.0.1`).
  A port-scoped rule needs a varda change: an external broker declared in the sandbox config,
  wired like varda's own MCP broker.
- **Approvals pop up on the host.** Writes block until you click (3 minutes, then refused).
  With the dialog approver the box cannot approve on its own.
- **Commit before `tf_plan`.** The broker plans `HEAD` (or the `ref` given), never the working
  tree.
