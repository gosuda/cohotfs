# cohotfs

`cohotfs` runs isolated Linux workspaces locally or on a remote Linux host over SSH. Sandboxes run through [rungvx](https://github.com/gfire-sigs/gvx), an unprivileged single binary built on gVisor, without Docker, Lima, WSL2, or host root.

In `broker` mode, real GitHub tokens and API keys stay on your laptop. The container only sees placeholder strings, and authenticated requests route back to a local broker that checks policy before swapping in real credentials.

## Quickstart

Download a release archive from [GitHub Releases](https://github.com/gosuda/cohotfs/releases), verify its SLSA provenance and SHA-256 digest, and extract it:

```sh
gh release download v2.0.0 -R gosuda/cohotfs \
  -p "cohotfs-v2.0.0-linux-amd64.tar.gz" \
  -p SHA256SUMS \
  -p cohotfs-v2.0.0.sigstore.json
gh attestation verify cohotfs-v2.0.0-linux-amd64.tar.gz \
  --bundle cohotfs-v2.0.0.sigstore.json \
  --repo gosuda/cohotfs \
  --signer-workflow gosuda/cohotfs/.github/workflows/release.yml
grep -F "  cohotfs-v2.0.0-linux-amd64.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf cohotfs-v2.0.0-linux-amd64.tar.gz
```

Or build from source:

```sh
make build
```

Then install `rungvx` once:

```sh
cohotfs runtime install
```

You can start a standalone workspace without writing any config files:

```sh
cohotfs create scratch --auth=self
cohotfs shell scratch
```

Once `~/.config/cohotfs/profiles.yaml` is set up, bind workspaces to a profile instead:

```sh
cohotfs create api --profile work
cohotfs shell api
```

Workspace names and target hosts are stored in a local index, so `shell`, `exec`, `port-forward`, `status`, `stop`, and `rm` only need the name.

## Port forwarding

```sh
cohotfs port-forward api 0:3000 127.0.0.1:0:8080 --json
```

Use local port `0` to let the OS choose an available port. The default bind
address is `127.0.0.1`. Guest ports must be 1–65535. After all listeners
bind, `--json` writes one line per mapping in argument order, for example:

```json
{"host":"127.0.0.1","port":49152,"guest_port":3000}
{"host":"127.0.0.1","port":49153,"guest_port":8080}
```

These are caller-side endpoints, not application health checks. Keep the
command running; Ctrl+C releases the forwards without stopping the workspace.
Remote targets need an updated cohotfs on both ends and SSH TCP forwarding
permission. Dynamic or JSON forwards use `ssh -W` per incoming connection.

## Auth modes

| Mode | Flag | Local broker | Network |
| --- | --- | --- | --- |
| `broker` | `--profile <name>` | Connected | Host L3 netstack, split egress, profile CA |
| `self` | `--auth=self` | None | Isolated NAT blocking LAN, IMDS, and `100.64.0.0/10` |
| `none` | `--auth=none` | None | Disabled (`--allow-net` enables isolated NAT) |

`--profile` selects `broker` mode and can't be combined with `--auth=self` or `--auth=none`. In `none` mode, `suid` is disabled too, so `sudo` won't work inside the guest.

In `broker` mode, each workspace runs beside a `cohotfs worker` process on the execution host over a raw L3 packet socket. Public traffic such as `apt` or Go module proxies exits directly from the execution host after SSRF checks. Profile domains resolve to `198.18.0.0/15` addresses in worker DNS and tunnel over an Ed25519-authenticated yamux uplink to your local broker, which enforces repo, push-ref, and route policies before injecting credentials from `credential_cmd` and scrubbing reflected secrets from responses. When `sign_commits: true` is set, `git commit -S` uses the same uplink to sign through your local SSH agent.

Because interception happens at L3 on the host worker instead of `HTTP_PROXY`, tools that ignore proxy env vars still hit the broker and guest root can't route around it. Brief laptop sleeps wait in a short hold queue on the worker until the broker reconnects. Longer disconnects fail closed, because real tokens aren't cached on remote hosts. For unattended runs after your laptop goes offline, use `--auth=self`.

## Configuration

Config files go under `~/.config/cohotfs/`. The directory must be `0700` and files `0600`, or `cohotfs` refuses to load them.

`~/.config/cohotfs/profiles.yaml`:

```yaml
default_profile: work

profiles:
  work:
    git:
      name: "dev"
      email: "dev@work.local"
      sign_commits: true
    policy:
      allowed_repos: ["myorg/api", "myorg/web"]
      allow_push_refs: ["refs/heads/work/**"]
      deny_push_refs: ["refs/heads/main", "refs/tags/**"]
      deny_delete_refs: true
    hosts:
      github.com:
        slot: gh_git
        auth_type: basic
        basic_username: "x-access-token"
        credential_cmd: ["pass", "show", "work/gh-token"]
        allow_lfs: true
        inject:
          git_credential: true
      api.github.com:
        slot: gh_api
        auth_type: bearer
        accept_schemes: ["Bearer", "token"]
        credential_cmd: ["pass", "show", "work/gh-token"]
        inject:
          env: "GH_TOKEN"
          gh_host: "github.com"
          gh_user: "myuser"
        api_policy:
          mode: allowlist
          allow:
            - "GET /user"
            - "GET /repos/{allowed_repo}"
            - "GET /repos/{allowed_repo}/**"
            - "POST /repos/{allowed_repo}/pulls"
          graphql: deny
      api.anthropic.com:
        slot: anthropic
        auth_type: header
        header_name: "x-api-key"
        credential_cmd: ["pass", "show", "work/anthropic"]
        inject:
          env: "ANTHROPIC_API_KEY"
        api_policy:
          mode: allowlist
          allow:
            - "POST /v1/messages"
            - "GET /v1/models"
        limits:
          rpm: 60
          daily_requests: 2000
```

`credential_cmd` runs directly via `exec` without a shell. For GitHub, prefer fine-grained PATs or GitHub App installation tokens. Before caching a GitHub token, the broker probes `api.github.com` and rejects classic OAuth tokens carrying `workflow`, `admin:public_key`, or `delete_repo` scopes unless `allow_broad_oauth: true` is enabled.

GraphQL is denied by default. `gh api` REST calls work without extra config, while GraphQL commands like `gh pr list` return 403 until you switch to `graphql: readonly`. Per-workspace flags like `--allow-repo` and `--allow-push` only narrow access within the profile.

`~/.config/cohotfs/targets.yaml`:

```yaml
default_target: local

targets:
  buildbox:
    ssh_host: "buildbox"
    cohotfs_bin: "~/.local/bin/cohotfs"
    rungvx_bin: "~/.local/bin/rungvx"
    dns_servers: ["1.1.1.1", "8.8.8.8"]
    defaults:
      cpus: 4
      memory: "8g"
      pids_limit: 4096
      home_size: "8g"
      work_size: "32g"
      root_max_blocks: "8g"
      tmp_size: "1g"
```

## Remote targets

Copy `cohotfs` to `cohotfs_bin` on the remote Linux host, register it with `cohotfs target init`, and check the node:

```sh
cohotfs target doctor buildbox
```

`target doctor` verifies the remote `rungvx` version, Landlock LSM support, `kernel.yama.ptrace_scope <= 1`, and `systemd --user` linger status. Remote workers run under `systemd-run --user` so they survive SSH disconnects. Without `loginctl enable-linger <user>`, systemd stops user services when your last SSH session closes, and `cohotfs create` refuses unless you pass `--allow-ephemeral-session`.

```sh
cohotfs create api --profile work --target buildbox
cohotfs shell api
```

On remote nodes in `broker` mode, authenticated Git clones travel through your local broker. For large repos, pass `--filter=blob:none` so full blob history isn't pulled over your laptop's connection twice:

```sh
git clone --filter=blob:none https://github.com/myorg/api.git /workspace/api
```

## Detaching a workspace

```sh
cohotfs auth detach api
cohotfs auth detach api --cut-network
```

`auth detach` can't be undone. The broker drops the workspace's placeholders, closes live MITM streams, and stops the SSH bridge. New connections to profile domains or the commit-signing endpoint get TCP RST. Public HTTPS keeps working, and restarts fall back to the container's system CA bundle instead of injecting the broker CA.

Adding `--cut-network` also aborts active passthrough streams and closes the L3 socket, cutting off `eth0` permanently while keeping the container alive for `cohotfs shell` inspection.

## Storage and base images

Workspaces mount three `ext4lite` volumes: a disposable root overlay, `/home/dev` for dotfiles and caches, and `/workspace` for repositories. `cohotfs upgrade api --recreate-root` swaps the base image by recreating only the root overlay.

Default images come from [gosuda/cohotfs-baseimages](https://github.com/gosuda/cohotfs-baseimages) on GHCR (`ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable`).

## Platforms

- Linux (`amd64`, `arm64`): kernel 5.13+ with Landlock enabled and `kernel.yama.ptrace_scope <= 1`
- macOS (`arm64`): `darwin/amd64` isn't supported
- Windows (`amd64`, `arm64`): Windows Hypervisor Platform enabled

## Dev builds

`make build` cross-compiles static Linux `amd64` and `arm64` copies of `cohotfs-shim` and embeds them into `cohotfs`. To iterate on Go code without rebuilding the embedded shims each time, run `make build-dev` and set `COHOTFS_SHIM_BIN` to a Linux shim binary.
