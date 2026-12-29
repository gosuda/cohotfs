# cohotfs

`cohotfs` runs isolated Linux dev workspaces locally or on a remote Linux host over SSH. Containers execute through [rungvx](https://github.com/gfire-sigs/gvx), an unprivileged single binary built on gVisor, so you don't need Docker, Lima, WSL2, or host root.

This exists to solve two annoyances at once: offloading build caches, language servers, and agent processes off a laptop onto a remote Linux box, while keeping real GitHub tokens and API keys out of the container. In `broker` mode, the guest only sees placeholder strings. Authenticated traffic routes back to a local broker on your machine, where policy checks run before real credentials are swapped in.

## Quickstart

```sh
make build
./cohotfs runtime install
```

Try a standalone workspace without writing a profile first:

```sh
./cohotfs create scratch --auth=self
./cohotfs shell scratch
```

With a profile in `~/.config/cohotfs/profiles.yaml`:

```sh
./cohotfs create api --profile work
./cohotfs shell api
```

Workspace names are saved in a local index along with their target host, so `shell`, `exec`, `port-forward`, `status`, `stop`, and `rm` only need the name.

## Auth modes

Each workspace runs in one of three auth modes depending on where credentials sit: brokered from your local machine, logged in directly inside the container, or unauthenticated.

| Mode | Flag | Local broker | Network | Typical use |
| --- | --- | --- | --- | --- |
| `broker` | `--profile <name>` | Connected | Host L3 netstack, split egress, profile CA | Daily development with real tokens kept off the guest |
| `self` | `--auth=self` | None | Isolated NAT blocking LAN, IMDS, and `100.64.0.0/10` | Direct OAuth logins, unattended remote jobs |
| `none` | `--auth=none` | None | Disabled (`--allow-net` enables isolated NAT) | Auditing untrusted code, offline builds |

Passing `--profile <name>` selects `broker` mode and can't be combined with `--auth=self` or `--auth=none`. In `none` mode, `suid` is disabled too, meaning `sudo` won't work inside the guest.

In `broker` mode, each workspace runs beside its own `cohotfs worker` process on the execution host, wired to the guest over a raw L3 packet socket. Public downloads (apt, Go module proxies, public registries) exit directly from the execution host after SSRF checks without crossing your laptop. Configured profile domains resolve to synthetic `198.18.0.0/15` VIPs in the worker DNS. Traffic to those VIPs tunnels over an Ed25519-authenticated yamux uplink to your local `cohotfs broker`, which enforces repo, push-ref, and HTTP route allowlists before injecting tokens from `credential_cmd` and scrubbing reflected secrets out of responses. With `sign_commits: true`, `git commit -S` uses the same uplink to sign through your local SSH agent.

Because interception happens at L3 on the host worker rather than via `HTTP_PROXY`, tools that ignore proxy env vars still hit the broker, and guest root can't route around it. MITM connections opened during a brief laptop sleep wait in a short hold queue on the worker until the broker reconnects. Longer disconnects fail closed (real tokens are never cached on remote nodes). For unattended runs after your laptop goes offline, use `--auth=self`.

## Configuration

Config files go under `~/.config/cohotfs/` (`0700` directory, `0600` files). `cohotfs` refuses to load them if permissions are looser.

`~/.config/cohotfs/profiles.yaml`:

```yaml
default_profile: work

profiles:
  work:
    git:
      name: "dev"
      email: "dev@work.local"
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

`credential_cmd` runs directly via `exec` without a shell, so any secret manager CLI works. For GitHub, use fine-grained PATs or GitHub App installation tokens. Before caching a GitHub token, the broker probes `api.github.com` and rejects classic OAuth tokens carrying `workflow`, `admin:public_key`, or `delete_repo` scopes unless `allow_broad_oauth: true` is set. GraphQL is denied by default: `gh api` REST calls work out of the box, and GraphQL-backed commands like `gh pr list` return 403 unless you switch to `graphql: readonly`.

Per-workspace flags like `--allow-repo` and `--allow-push` only narrow access inside the profile's bounds.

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

Copy `cohotfs` onto the remote Linux host at `cohotfs_bin`, register it with `cohotfs target init` (or edit `targets.yaml` directly), then check the host:

```sh
cohotfs target doctor buildbox
```

`target doctor` checks four things on the remote host:

- `rungvx` binary version
- Landlock LSM support
- `kernel.yama.ptrace_scope` (must be `<= 1`)
- `systemd --user` linger status

Remote workers run under `systemd-run --user` to stay alive after SSH disconnects. Without `loginctl enable-linger <user>`, systemd kills user services when your last SSH session closes, and `cohotfs create` refuses to start unless you pass `--allow-ephemeral-session`.

Launch a workspace on that target:

```sh
cohotfs create api --profile work --target buildbox
cohotfs shell api
```

On remote nodes in `broker` mode, authenticated Git clones hairpin through your local broker before reaching the upstream server. For large repos, use a partial clone inside the workspace to avoid pulling full blob history over your laptop's connection twice:

```sh
git clone --filter=blob:none https://github.com/myorg/api.git /workspace/api
```

## Detaching a workspace

```sh
cohotfs auth detach api
cohotfs auth detach api --cut-network
```

`auth detach` is one-way. The broker drops the workspace's placeholders, closes live MITM streams, and kills the SSH bridge. On the host worker, future connections to profile domains or the commit-signing endpoint get TCP RST immediately. Ordinary public HTTPS keeps working, including after restarts (which skip injecting the broker CA and fall back to the container's system CA bundle).

With `--cut-network`, the worker also aborts in-flight passthrough streams and closes the L3 socket. That severs `eth0` inside the guest permanently while leaving the container running so you can still inspect it with `cohotfs shell`.

## Storage and base images

Each workspace gets three `ext4lite` volumes:

- a disposable root overlay for `apt` installs and `/etc` edits
- `/home/dev` for dotfiles and language caches
- `/workspace` for repositories

`cohotfs upgrade api --recreate-root` replaces the base image by dropping only the root overlay. Prebuilt images live in [gosuda/cohotfs-baseimages](https://github.com/gosuda/cohotfs-baseimages) on GHCR (default: `ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable`).

## Platforms

- Linux (`amd64`, `arm64`): kernel 5.13+ with Landlock enabled and `kernel.yama.ptrace_scope <= 1`
- macOS (`arm64`): `darwin/amd64` isn't supported
- Windows (`amd64`, `arm64`): Windows Hypervisor Platform enabled

## Dev builds

`make build` cross-compiles static `linux/amd64` and `linux/arm64` copies of `cohotfs-shim` (the guest PID 1 helper) for embedding into `cohotfs`. For quick Go iteration without rebuilding the embedded shims, run `make build-dev` and point `COHOTFS_SHIM_BIN` at a Linux shim binary (or place one next to `cohotfs`).

## v1

The earlier Docker-based implementation is archived on the `v1` branch.
