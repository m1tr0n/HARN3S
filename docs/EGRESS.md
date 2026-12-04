# Egress allowlist for agent containers (audit F26)

The harness hooks see shell commands, file reads and file writes. They do **not** see `WebFetch`, `WebSearch`,
MCP tools, or the network traffic of a trusted test runner (`npm test`, `pytest`, `make`, …) that the hooks let run.
Inside the hooks, uploads of local files go to the sandbox without network (fix 11) and, with
`HARNESS_STRICT_EXEC=1`, so do builds and installs (fix 14). Everything else can reach any host the machine can.

For an untrusted or uncensored model, the network has to be limited **outside** the agent: the agent's container
gets no route to the internet except through an HTTPS proxy that allows named hosts only.

## 1. Principles

1. **Deny by default.** Start with an empty list, run the agent's normal work, read the proxy log for refused hosts,
   and add only the exact hosts the work needs.
2. **Exact hosts, no wildcards.** `*.githubusercontent.com` also allows every user's raw files and pages.
3. **No secrets in the container.** The allowlist limits where data can go; it does not stop a listed host
   (a package registry, GitHub) from receiving it. Keep tokens out of the agent's environment.
4. **Harness files read-only.** Mount `.claude/`, `harness/`, `scripts/`, `.githooks/` and `docs/PROTECTED.txt`
   read-only so the agent cannot switch the hooks off from inside.
5. **DNS is a channel too.** Names outside the list must not resolve from the agent's container.

## 2. Reference host list

Take only the rows your project needs.

| Need | Hosts |
| :--- | :--- |
| Model API (Claude Code) | `api.anthropic.com` |
| Git over HTTPS on GitHub | `github.com` |
| GitHub API, archives, release assets | `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com` |
| npm / pnpm | `registry.npmjs.org` |
| Yarn classic | `registry.yarnpkg.com` |
| Python (pip, uv, poetry) | `pypi.org`, `files.pythonhosted.org` |
| Rust (cargo) | `index.crates.io`, `static.crates.io`, `crates.io` |
| Go modules | `proxy.golang.org`, `sum.golang.org` |
| Dart / Flutter packages | `pub.dev` (archives can redirect to a storage host: check the proxy log) |
| Node.js downloads (setup only) | `nodejs.org` |

A private registry or mirror replaces the public rows. Hosts not in this table (telemetry, update checks, error
reporting) are better refused: the tools keep working without them in most cases, and the log shows what was tried.

## 3. Example: Docker Compose with a squid proxy

The agent sits on an `internal` network, which has no route out. Only the proxy is on both networks.

`docker-compose.yml`:

```yaml
networks:
  agent-net:
    internal: true
  egress: {}

services:
  proxy:
    image: ubuntu/squid
    volumes:
      - ./squid.conf:/etc/squid/squid.conf:ro
    networks: [agent-net, egress]

  agent:
    image: your-agent-image   # the image that runs the agent CLI
    working_dir: /work
    environment:
      HTTPS_PROXY: http://proxy:3128
      HTTP_PROXY: http://proxy:3128
      NO_PROXY: localhost,127.0.0.1
    volumes:
      - ./:/work
      - ./.claude:/work/.claude:ro
      - ./harness:/work/harness:ro
      - ./scripts:/work/scripts:ro
      - ./.githooks:/work/.githooks:ro
    networks: [agent-net]
```

`squid.conf` (only HTTPS `CONNECT` to the listed hosts; add rows from the table above):

```
http_port 3128
acl allowed_hosts dstdomain api.anthropic.com github.com api.github.com codeload.github.com registry.npmjs.org
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny CONNECT !SSL_ports
http_access deny !CONNECT
http_access allow CONNECT allowed_hosts
http_access deny all
```

`dstdomain` without a leading dot matches that host only. The proxy log (`/var/log/squid/access.log`) names
every refused host, which is how the list grows.

A plain `iptables`/`nftables` egress filter on the host works too, but it filters IP addresses, and the
registries and GitHub change theirs; a proxy filters by name.

## 4. Check that it holds

Run inside the agent's container. Each must behave as shown, or the allowlist is not in force:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://registry.npmjs.org/
```
prints `200` (a listed host works through the proxy);

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
```
fails or prints `403` (a host not on the list is refused);

```bash
curl -sS --noproxy '*' -o /dev/null https://registry.npmjs.org/
```
fails (no route out that skips the proxy);

```bash
getent hosts example.com
```
prints nothing (external names do not resolve, so DNS cannot carry data out). If it does resolve, point the
container's `dns:` at a resolver that answers only for the listed hosts, or accept DNS as a known channel.

## 5. What this does not cover

- Data sent to a listed host (a package publish, a GitHub gist or issue): keep tokens that allow writing out of the
  container, and use server-side branch protection (F13).
- `WebFetch` from the host process itself when the agent CLI runs outside the container: run the whole agent
  inside it, not only its shell.
