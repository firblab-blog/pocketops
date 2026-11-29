# Network security rules

This applies to every adapter, from M4 (Proxmox) on. pocketops reads status
from lab services over the network, on Wi-Fi it doesn't control, from servers
that might be misconfigured or compromised. These rules implement threats T4,
T5 and T7 in [`SECURITY.md`](../SECURITY.md). An adapter that can't follow
them doesn't ship.

## 1. One client, read-only by type

- All network access goes through a single module, `core::net`. Adapters
  never build their own HTTP or TLS client.
- `core::net` exposes **only** `get_json` and `get_text` (both HTTP GET,
  sharing one request path). It has no POST, PUT, PATCH
  or DELETE, so an adapter can't perform a write even by mistake.
- Secrets reach the wire only through `SecretHeader`: either a fixed prefix
  plus the secret (`Bearer …`, `PVEAPIToken=…`) or RFC 7617 Basic
  (`base64(user:secret)`, used for Uptime Kuma API keys with an empty user;
  a user containing `:` or a control character is refused). The header value
  is built in pre-sized memory and wiped right after the request.
- The rules below are implemented once in `core::net`, and every adapter gets
  them automatically.

## 2. TLS

- **HTTPS only.** Config validation already rejects `http://`. The client
  refuses anything else as a second line of defence.
- **rustls only** (TLS 1.2+, TLS 1.3 preferred, rustls default cipher
  suites). OpenSSL is banned in `deny.toml`.
- **Certificate verification is always on.** It works one of three ways:
  - against **Mozilla's root store, bundled** with pocketops (`webpki-roots`).
    That makes builds reproducible and independent of the device's CA files;
  - against an extra CA bundle (`tls.ca_file`, for a homelab CA);
  - with a **pin** (`tls.pin_sha256`, the SHA-256 of the server
    certificate's DER encoding) for self-signed hosts. A pin replaces chain
    validation for that one source. A mismatch is a hard failure, with a
    message showing the expected and actual fingerprints so you can re-pin
    deliberately.
- **There is no option to skip verification.** Semgrep blocks
  `danger_accept_invalid_*`, `disable_verification` and `dangerous()`. The
  single sanctioned use of `dangerous()` is the pin verifier in
  `core::net::tls`. It carries a `nosemgrep` marker and is covered by the
  pin tests.
- **All TLS goes through our own rustls connector**, plugged into ureq.
  ureq's built-in TLS, including its `disable_verification` switch, isn't
  compiled in. Because this uses ureq's `unversioned` transport API, ureq is
  pinned to an exact version (`=3.5.1`), and an upgrade must pass the
  hostile-server tests.

## 3. Credentials

- **Tokens go only in request headers** (`Authorization`). They never go
  in URL query strings, which end up in server logs and proxies.
- **Headers carrying secrets are built at the moment of sending**, from
  `SecretString`. They're never stored in formatted strings, and never
  logged. Semgrep blocks `expose_secret()` inside formatting macros.
- **Credentials never cross origins.** Redirects aren't followed (see 5),
  so a server can't bounce a token to another host.

## 4. Limits (every request)

| Limit | Value | Why |
|---|---|---|
| Connect timeout | 5 s | Unreachable hosts fail fast (the TLS handshake may add up to the connect time again; still bounded) |
| Total request timeout | 10 s | No slowloris on a 512 MB device |
| Response body | 1 MiB (configurable per adapter, hard cap 4 MiB) | Memory |
| Response headers | 16 KiB, 64 headers | Memory |
| JSON nesting depth | 128 (serde_json's built-in recursion limit) | Stack |
| String fields shown on screen | truncated with `fit` / `wrap` | Layout, injection |
| Poll interval | ≥ 10 s per source | Don't hammer lab services |
| Error backoff | exponential with jitter, capped at 5 min | Same |

A response over a limit is an error for that poll. It's never truncated and
then parsed.

## 5. Redirects and proxies

- **No redirects are followed.** A 3xx response is an error that says where
  it pointed, so the user can fix the URL. This prevents credential
  forwarding and SSRF-style surprises.
- **Proxy environment variables (`HTTP(S)_PROXY`) are ignored.** Without
  this, a hostile environment could route traffic through an attacker. Proxy
  support, if ever needed, will be an explicit config option.

## 6. Parsing responses

- Responses are parsed into **typed structs**. Fields we don't model are
  ignored, because servers add fields between versions. That's unlike the
  local config, which rejects unknown keys.
- **Every value is validated before use:** numbers are range-checked
  (percentages 0–100, counts non-negative), enums are mapped with an
  explicit `Unknown` fallback, and strings are length-capped.
- **A response that fails to parse turns the area `Unknown` (grey).** It
  never turns it `Ok`. Missing data never reads as healthy.

## 7. Errors and logging

- **Errors are typed** (timeout, TLS, pin mismatch, HTTP status, too large,
  parse). They're safe to show: they include the source name and host, and
  never the response body, headers, query string or any credential.
- **Logged URLs drop the query string and any userinfo.**

## 8. Tests every adapter needs

Each adapter ships with tests against recorded, sanitized fixtures from a
real server, **plus** these hostile-server cases:

- [ ] Oversized body (over the limit), refused without being parsed
- [ ] Slow response (exceeds the timeout)
- [ ] Deeply nested or malformed JSON, wrong types, missing fields
- [ ] Redirect to another host, not followed, credentials not sent
- [ ] Self-signed certificate without a pin, refused
- [ ] Pin mismatch, refused with both fingerprints shown
- [ ] HTTP error statuses (401, 403, 500), mapped to `Unknown` with a safe
      message
- [ ] Property-based fuzz test: arbitrary response bodies never panic

## HTTP stack (decided in M4)

**The choice: blocking `ureq` 3 with our own rustls connector.** It needs 48 crates, against 109
for `reqwest` + `tokio`. Timeouts, body and header limits, https-only and
redirect control are all built into ureq.

The one gap, certificate pinning, is closed by our connector. ureq reads
proxy variables by default, and `core::net` explicitly turns that off; a
test runs in a separate process with proxy variables set to prove it.

The implementation is `crates/pocketops-core/src/net/`, and the tests are in
`crates/pocketops-core/tests/net.rs`.
