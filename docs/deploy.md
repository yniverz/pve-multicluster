# Deploying PVE Multicluster

The hub is one binary (or one container image) with the stock UI files embedded. It keeps its
state in one data directory: the SQLite database, the secret key that encrypts the stored PVE
logins, and (with `--tls auto`) its self-signed certificate. Back up the whole directory; the
database alone is useless without `secret.key`.

## Build

```bash
python3 -I scripts/upstream-fetch.py
CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -X main.version=1.0.0" -o pve-multicluster ./cmd/pve-multicluster
```

or take the published container image (linux/amd64 and linux/arm64, built for every release by
`.github/workflows/release-image.yml`):

```bash
docker pull ghcr.io/yniverz/pve-multicluster:latest
```

or build the image yourself (the build fetches and verifies the upstream files itself):

```bash
docker build -t pve-multicluster --build-arg VERSION=1.0.0 .
```

## First start

```bash
./pve-multicluster --data /var/lib/pve-multicluster --public-url https://pvemc.example.com
```

The log prints a one-time `setup_token`. Open the hub, enter the token and create the first admin
(the break-glass admin: always able to sign in with a password). Then add datacenters in
**User menu → Hub Administration → Datacenters**: node addresses (`https://<node>:8006`), "Get
fingerprints", and compare each fingerprint with the node (**Node → System → Certificates**)
before you add it. A certificate trusted by the system needs no pin.

`./pve-multicluster --help` lists every option; each has an environment variable (`PVEMC_…`).

## TLS and the public URL

- `--tls auto` (default): HTTPS on `--listen` (default `:8080`) with the certificate from
  `--tls-cert`/`--tls-key` (reloaded when the files change) or a self-signed one in the data dir.
- `--tls off`: plain HTTP for a reverse proxy that terminates TLS. Only on a private network.
- `--public-url` is the URL browsers use. It is required for hub single sign-on and OpenID realm
  logins (their redirects return there), and WebAuthn second factors only work on the origin
  the PVE realm allows: when you use WebAuthn, configure the PVE cluster's WebAuthn origin
  (**Datacenter → Options → WebAuthn**) to the hub's origin.

## Behind a reverse proxy

`deploy/compose.yaml` and `deploy/Caddyfile` are a working example. Whatever proxy you use:

- pass WebSockets (the noVNC and xterm.js consoles use `/c/<cluster>/api2/json/…/vncwebsocket`);
- do not limit or buffer request bodies (ISO and template uploads stream through the hub);
- allow long reads (consoles, task logs) — no short proxy read timeouts;
- set `--trusted-proxies` to the proxy's address range so the hub reads the client address from
  `X-Forwarded-For` (rate limits, audit log); the proxy must overwrite, not append to, a
  client-sent `X-Forwarded-For`;
- with hub sign-in from proxy identity headers (`--proxy-auth-*`, see `docs/sso.md`), the proxy
  must strip those headers from client requests.

nginx, for comparison:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;   # map $http_upgrade → "upgrade" / "close"
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_request_buffering off;
    proxy_buffering off;
    client_max_body_size 0;
    proxy_read_timeout 1h;
}
```

## Reaching the PVE nodes

The hub talks to every node directly over HTTPS (port 8006), with the pinned fingerprint or the
system roots — never unverified. Consoles go through the hub as well. SPICE is the exception: the
`.vv` file points the SPICE client at the node's spiceproxy (port 3128), so SPICE works only where
the client can reach the node.

## Upgrades

Replace the binary or image and restart. A new release may migrate the database; before it does,
the hub copies it to `<db>.schema-v<N>.bak`, and an older binary refuses a newer schema. To go
back, stop the hub, put the backup in place and start the previous release.

## Licence

AGPL-3.0-or-later. The hub links to its source (`--source-url`, default this project's
repository): when you run a modified version, publish your source and point `--source-url` at it.
`scripts/source-bundle.sh` builds the corresponding source archive of a release.
