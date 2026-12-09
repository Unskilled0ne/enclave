> **Moved.** This guard is now `enclave` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# enclave

**Session cookies scoped to one host, not a whole domain tree — cross-subdomain cookie leakage proven blocked both ways in CI.**

Setting `Domain=example.com` on a session cookie makes the browser send it to
**every** subdomain: `app.example.com`, `static.example.com`, and any
attacker-controlled or taken-over host under the domain (a user blog on a shared
platform, a stale CNAME pointing at someone else's service). A **host-only**
cookie — no `Domain` attribute — is sent only to the exact host that set it.
`enclave` models the RFC 6265 send decision and proves both directions on every
push.

```
wide = Domain=example.com cookie
would_send(wide, "app.example.com")        ─► True
would_send(wide, "uploads.example.com")      ─► True   ← attacker sibling subdomain  → LEAK (the risk)

host_only = cookie set on app.example.com (no Domain)
would_send(host_only, "app.example.com")     ─► True
would_send(host_only, "uploads.example.com") ─► False  ← confined                     → SAFE
would_send(host_only, "example.com")          ─► False
```

## How it works

[`enclave.py`](enclave.py):

- **`make_cookie_safe(host)`** — a cookie with no `Domain`, so `would_send`
  requires an **exact host match**.
- **`would_send(cookie, request_host)`** — the RFC 6265 rule: a `Domain` cookie
  matches the domain and all subdomains (`host == domain` or endswith `.domain`);
  a host-only cookie matches only the exact host. A look-alike suffix like
  `notexample.com` correctly does *not* match `example.com`.
- **`make_cookie_unsafe`** — the Domain-scoped cookie, included only to
  demonstrate the over-sharing.

## Run it

Requires Docker.

```bash
bash tests/run_scope.sh
```

Expected tail:

```
 enclave cookie scope: 10 passed, 0 failed
```

## Layout

```
enclave.py            make_cookie_safe (host-only) + would_send (RFC 6265) + make_cookie_unsafe (the demo)
tests/test_enclave.py the two-way proof (Domain cookie leaks to a sibling subdomain, host-only is confined)
tests/run_scope.sh    runs it in a pinned Python image
.github/workflows/    CI: the cookie-scope proof + shellcheck
```

## Limits (what this does and does not prove)

- **Omit `Domain` unless you need cross-subdomain sharing.** The browser default
  for a cookie with no `Domain` is host-only — the safe choice. Only set `Domain`
  when a sibling host legitimately needs the cookie, and then trust every host
  under it.
- **Scope is not the only cookie defense.** Also set `Secure`, `HttpOnly` and
  `SameSite`, and consider the `__Host-` prefix (which *requires* host-only, no
  `Domain`, path `/`, and `Secure`) — see the companion `wafer` cookie-flags
  repo.
- **Subdomain trust is transitive.** Even legitimate `Domain` sharing means a
  single vulnerable subdomain (XSS, takeover) exposes the cookie everywhere;
  isolate sensitive apps on their own host.
- **`make_cookie_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
