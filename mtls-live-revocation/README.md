# Revoking access on a live mTLS connection

A client opens a TLS 1.3 connection, reads a sample, then loses its grant. Does it still receive data when it reuses that connection?

This small Node.js lab separates the identity established during a mutual TLS handshake from the access decision made on each HTTP request. A single process runs both endpoints over loopback. All data is synthetic.

## Run locally

Use Linux with Node.js 24 and the OpenSSL 3 command-line program on PATH. No npm installation is required.

~~~sh
node demo.mjs
node --test --test-reporter=spec test.mjs
~~~

| Event | Server connection ID | HTTP | Protected reads so far |
|---|---|---|---|
| Member has a grant | 1 | 200 with a sample | 1 |
| Operator removes grant, member retries | 1 | 403 with an empty body | 1 |

The demo checks connection reuse from two perspectives. The client reports reusedSocket and the server gives each socket object a stable number in a diagnostic header. The test asserts both, checks that the protected read counter stays at one and opens a fresh connection to confirm the same denial.

## Optional hybrid run

Use compatible OpenSSL 3.5+ builds for **both** the CLI and Node. Tested on Linux with Node 24.24.0 and OpenSSL 3.5.10. The optional profile requires X25519MLKEM768 and ML-DSA-65 support. It fails if unavailable. The default profile uses P-256 and ECDSA. Both select TLS 1.3 with TLS_AES_256_GCM_SHA384.

~~~sh
node -p "process.versions.openssl"
openssl version
node demo.mjs --hybrid
TEST_HYBRID=1 node --test --test-reporter=spec test.mjs
~~~

The workflow runs the default profile. The optional command runs the same behavioral tests in both configurations. No custom cryptography is involved.

## Decision rule

1. Generate a temporary CA, service certificate and two client certificates in fixtures.mjs. Remove the temporary directory after loading the fixtures.
2. Use normal TLS certificate validation and the expected service DNS name. A missing client certificate prevents application access. A valid certificate alone confers no grant.
3. At each GET, lab.mjs checks the peer certificate expiry and looks up its SHA-256 fingerprint in the in-memory policy. Require the policy to be available and the grant expiry to be strictly later than the current time.
4. Only an authorized GET /sample advances the protected read counter. A denied request returns 403 and closes the connection after the response.

The operator removes an **application grant**. The issuing CA still considers the certificate valid. The experiment has no CRL or OCSP service. It does not recall data, cancel an in-flight read, push a disconnect to idle clients, or coordinate policy changes across servers. The fixture clock models grant expiry independently from the TLS implementation's clock. Client TLS session caching is disabled to keep the test about HTTP keep-alive.

## Peer review

- Can you reproduce the same connection ID and a single protected read across revocation?
- Which decision would need to move if reading the protected data became asynchronous?
- How would you specify a maximum revocation delay across a cluster with stale policy caches?

Please include your Node and OpenSSL versions when reporting behavioral differences. See [SECURITY.md](SECURITY.md) for private reporting guidance.

[Node TLS](https://nodejs.org/api/tls.html) · [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) · [HTTP connection reuse](https://nodejs.org/api/http.html#requestreusedsocket)
