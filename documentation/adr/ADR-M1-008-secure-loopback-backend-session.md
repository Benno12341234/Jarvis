# ADR-M1-008: Secure Loopback Backend Session

- Status: Accepted
- Date: 2026-07-20
- Scope: Milestone 1 private single-user alpha
- Supersedes: none

## Context

The WinUI desktop application starts and supervises the modular FastAPI backend.
Both processes run as the signed-in Windows user and without elevation. The backend
must not expose an externally reachable listener, trust an orphaned process, or
accept a request merely because it originated from the local machine.

Milestone 1 already requires all local traffic to use HTTPS, a random port,
certificate or public-key pinning, and a cryptographically random per-launch
session token. The bootstrap exchange must not place secrets in command-line
arguments, environment variables, configuration files, SQLite, logs, backups, or
the repository.

## Decision

### Process ownership

The WinUI application is the sole parent and supervisor of the backend process.
It launches a known backend artifact, redirects standard input, standard output,
and standard error, and retains the concrete process handle. A readiness message
is accepted only from that child process and only if its reported process ID
matches the launched process.

An existing or orphaned backend process is never adopted as trusted. Closing
JARVIS requests graceful shutdown and then terminates only the child process it
created if the bounded shutdown period expires.

### Bootstrap channel

The desktop creates a strict, one-use bootstrap document and writes it to the
child's redirected standard input. Redirected process pipes are the only bootstrap
transport. The document is length-bounded and contains:

- a 256-bit random session token encoded with Base64URL;
- the requested loopback host `127.0.0.1`;
- port `0`, requiring the operating system to choose an available port;
- paths to the ephemeral certificate and encrypted private-key files;
- a random private-key password;
- the expected parent process ID and protocol version.

The backend reads exactly one bootstrap document, validates it, and closes its
standard input. Bootstrap secrets never appear on the command line or in the
environment. Standard output is reserved for one bounded, schema-validated
readiness document. Operational logs use standard error and the managed Logging
Architecture.

### Ephemeral TLS identity

The desktop creates a new ECDSA P-256 self-signed server certificate for every
backend launch by using the .NET cryptography APIs. The certificate:

- is valid only for a short launch-bounded period;
- contains an IP subject-alternative name for `127.0.0.1`;
- is restricted to TLS server authentication;
- uses an encrypted PKCS#8 private key with a random per-launch password.

Certificate and encrypted-key files live only in a uniquely named per-launch
temporary directory. The backend loads them into its TLS context before reporting
readiness. The desktop deletes the files immediately after readiness where
possible and always removes the directory during shutdown recovery. No certificate
is installed in a Windows trust store.

The desktop computes the SHA-256 hash of the certificate's Subject Public Key
Info before launch. Its HTTP handler rejects every certificate except the exact
per-launch SPKI pin. Normal platform trust alone is insufficient. TLS 1.2 is the
minimum permitted protocol; newer protocols are preferred by the platform.

### Listener and request authentication

The backend binds exactly one socket to `127.0.0.1` with operating-system selected
port `0`. It never binds `0.0.0.0`, `::`, a LAN address, or a stable port. Readiness
is emitted only after the HTTPS listener is active.

Every request, including health checks, must contain the per-launch token in the
`X-JARVIS-Session` header. The backend compares the value in constant time. Missing,
malformed, or incorrect tokens are rejected before business logic or policy
evaluation. The token expires when either process exits, Lockdown is entered, or
the desktop explicitly revokes the session.

TLS pinning authenticates the child endpoint to the desktop. The session token
authenticates the desktop session to the backend. Both checks are mandatory.

### Failure and Lockdown behavior

JARVIS fails closed when any bootstrap field, process identity, certificate pin,
readiness deadline, health check, or session check fails. It does not fall back to
plain HTTP, a fixed port, an unpinned certificate, or a reused token.

Entering Lockdown cancels active requests, revokes the in-memory client session,
stops microphone and cloud activity, and terminates the supervised backend if a
bounded graceful shutdown cannot be confirmed.

## Consequences

- No Windows service, administrator privilege, persistent local certificate, or
  inbound firewall rule is required.
- Backend startup has a small cryptographic and process-launch cost.
- The desktop and backend require versioned bootstrap and readiness contracts.
- TLS material briefly exists as an encrypted local file because Python's standard
  TLS loader requires file paths; the decryption password exists only in the
  inherited bootstrap pipe and process memory.
- A malicious Windows administrator or compromised kernel remains outside the
  approved threat model. Ordinary unrelated processes receive neither a trusted
  endpoint nor a reusable credential.

## Verification

Automated tests must prove:

- loopback-only random-port binding;
- rejection without or with an incorrect session token;
- rejection of a certificate with a different SPKI pin;
- bootstrap schema and size limits;
- readiness PID and protocol validation;
- no bootstrap secrets in arguments, environment, logs, configuration, or files;
- cleanup after normal exit, crash, startup timeout, and Lockdown;
- refusal to adopt an orphaned backend process.

Manual alpha validation must additionally inspect the listening socket and perform
at least one forced backend-crash recovery test on the approved Windows 11 PC.
