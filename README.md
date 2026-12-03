# p256.we-have-a-problem.com

A landing page and checker for post-quantum TLS key exchange.

- `index.html`, `checker.js`, `CNAME`: the static site, served by GitHub Pages from the
  repository root at https://p256.we-have-a-problem.com/.
- `checker/`: `pqcheck`, the Rust API the page calls. It runs on a VPS at
  `https://p256-api.we-have-a-problem.com` (set in `checker.js` and
  `checker/deploy/pqcheck.service`).

## Scoring

The checker sends one TLS ClientHello with key shares for `X25519MLKEM768`, `secp384r1` and
`x25519`, and reads the group the server picks. It retries once if the attempt fails.

| Result   | The server picked |
|----------|-------------------|
| Pass     | `X25519MLKEM768` |
| Moderate | `secp384r1` (TLS 1.3 or TLS 1.2) |
| Fail     | anything else |

A warning is added when the server negotiates TLS 1.2 or older, whatever the score. A site that gives no TLS answer
(DNS failure, refused connection, TLS alert) gets no score.

`secp256r1` is also listed in `supported_groups`, without a key share, as browsers do. A server
that wants it answers with a HelloRetryRequest and scores Fail. To remove it, empty
`LISTED_ONLY_GROUPS` in `checker/src/probe.rs`.

Browsers are scored the same way on their connection to the API. The server uses the hybrid if
the browser lists it, otherwise P-384 if it lists that (asking with a HelloRetryRequest if
needed), otherwise X25519 or P-256.

A browser on TLS 1.3 also gets one warning if its first ClientHello has no key share for the
hybrid, and another if it has none for P-384: many servers only use a group the client sent a
share for. The P-384 warning is dropped when the hybrid was negotiated.

## API

- `GET /api/check?host=example.com`: probe a site. Results are cached for 5 minutes.
- `GET /api/me`: the key exchange of the connection the request arrived on.
- `GET /api/top`: how the top 100 and top 1000 [Tranco](https://tranco-list.eu/) sites score,
  and the ten highest-ranked sites that did not negotiate the hybrid. Rescanned daily and saved
  in `top.json` in the state directory.

The checker only connects to port 443 on public addresses, limits each client to 20 checks a
minute, and does not log the hosts checked or client addresses.

## Statistics

The API host serves a page of usage counts at `/statistics`, and the same data at
`/statistics.json`. Nothing links to it. It is unlisted, not protected: anyone who knows the
address can read it.

Only totals are kept, in `stats.json` in the state directory: browser checks by result, key
exchange, TLS version and browser family; site checks by outcome and result; and requests per
day for the last 90 days. No hostnames, client addresses or User-Agent strings are stored.

## Running locally

```
cd checker
cargo test
cargo run -- probe example.com
cargo run -- serve --allow-origin '*'        # plain HTTP on 127.0.0.1:8256
python3 -m http.server -d .. 8000            # then open http://localhost:8000/
```

Over plain HTTP the browser check has nothing to report. To try it, pass `--tls-cert` and
`--tls-key` and query `/api/me` with `curl -k`.

## Deploying the checker

The server terminates TLS itself, because it has to see the browser's handshake. It needs port
443 on an address that nothing else uses, and a certificate for the API hostname.

```
# DNS: point p256-api.we-have-a-problem.com at the VPS, then
sudo certbot certonly --standalone -d p256-api.we-have-a-problem.com \
    --deploy-hook 'systemctl try-restart pqcheck'
cd checker && cargo build --release
sudo install -m 0755 target/release/pqcheck /usr/local/bin/pqcheck
sudo install -m 0644 deploy/pqcheck.service /etc/systemd/system/pqcheck.service
sudo systemctl daemon-reload && sudo systemctl enable --now pqcheck
curl https://p256-api.we-have-a-problem.com/api/me
```

The first `/api/top` scan starts at launch and takes several minutes; until it finishes the
page shows that the scan is still running.

## Deploying the site

Push this directory to a GitHub repository, enable Pages for the root of the default branch, and
point a `CNAME` record for `p256.we-have-a-problem.com` at `<user>.github.io`.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
