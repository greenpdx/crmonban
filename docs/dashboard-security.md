# Dashboard security (HTTPS + token auth)

The `crmonban-display` dashboard ships as **plain HTTP with no authentication,
bound to loopback**. That is fine for local development, but anyone who can
reach its port gets full read access *and* the `POST /api/action` ban/unban
API. Two optional, independent protections are built in and **off by default**.

Turning neither on changes nothing: the dashboard behaves exactly as before.

## What's available

| Protection | Config (`[display]`) | Env var passed to the display binary |
|---|---|---|
| Bind address | `bind` (default `127.0.0.1`) | `CRMONBAN_BIND` |
| HTTPS | `https_enabled` + `https_cert` + `https_key` | `CRMONBAN_TLS_CERT`, `CRMONBAN_TLS_KEY` |
| Token auth | `auth_enabled` + `auth_token` | `CRMONBAN_AUTH_TOKEN` |

The daemon reads `[display]` and sets the env vars when it spawns the display
subprocess. The display binary can also be run by hand with the env vars set.

Both protections **fail closed**: if only one of the TLS cert/key pair is
present the binary refuses to start, and a wrong/absent token yields `401`
rather than a downgrade.

## HTTPS

Server-side TLS only (no client certificates — browser users authenticate with
the token). Reuses the rustls stack the MITM proxy already links, so enabling it
adds no dependency.

```toml
[display]
https_enabled = true
https_cert = "/etc/crmonban/dashboard.crt"   # PEM cert (chain)
https_key  = "/etc/crmonban/dashboard.key"   # PEM private key
```

A self-signed cert is fine on a private management network; browsers will warn
once. For a lab cert:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout /etc/crmonban/dashboard.key -out /etc/crmonban/dashboard.crt \
  -days 825 -nodes -subj "/CN=crmonban"
```

## Token auth

A single shared secret, checked in constant time on **every** request
(including the HTML page, so an unauthenticated browser is challenged up front).

```toml
[display]
auth_enabled = true
auth_token = "a-long-random-secret"
```

Two ways to present it, both supported with no frontend changes:

- **Browser** — HTTP Basic. The browser prompts; enter any username and the
  token as the password. Cached credentials ride along on the dashboard's own
  `fetch`/`EventSource` calls automatically.
- **API client** — `Authorization: Bearer <token>`:

  ```sh
  curl -H "Authorization: Bearer a-long-random-secret" https://host:3001/api/bans
  ```

## Recommended posture

- **Local dev:** leave everything off (loopback plain HTTP).
- **Reachable from a management host:** keep `bind = "127.0.0.1"` and tunnel over
  SSH — simplest and encrypted.
- **Bound to a LAN/WAN address:** turn on **both** `https_enabled` and
  `auth_enabled`, and still restrict the port with the firewall.
