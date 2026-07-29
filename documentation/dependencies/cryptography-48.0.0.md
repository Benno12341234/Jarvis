# Dependency Record: cryptography 48.0.0

- **Status:** Approved for the local encrypted-persistence boundary
- **Pinned version:** `48.0.0`
- **Purpose:** Standards-based AES-256-GCM authenticated field encryption
- **License:** Dual Apache-2.0 / BSD-3-Clause
- **Runtime scope:** Python backend only
- **Network behavior:** None

## Why it is needed

Python's standard library does not expose AES-GCM. Reimplementing authenticated
encryption would create unacceptable cryptographic risk. JARVIS uses only the
library's `AESGCM` primitive; Windows DPAPI wrapping remains a small
JARVIS-owned operating-system adapter.

## Security and maintenance review

The project is actively maintained by the Python Cryptographic Authority. The
release is pinned; CI and release dependency scanning must evaluate the resolved
wheel and transitive native artifacts before packaging. No provider credentials,
keys, or encrypted application data are supplied to the dependency build.

## Removal and rollback

Disable encrypted local writes, preserve the key version and ciphertext
read-only, export through a reviewed migration while version 48.0.0 remains
available, then remove the dependency. Never replace it with a home-grown
cipher or decrypt data into a plaintext database during rollback.

