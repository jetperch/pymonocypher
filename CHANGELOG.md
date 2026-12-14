
# CHANGELOG

This file contains the list of changes made to pymonocypher.


# 4.0.3.7

2026 Dec 14

* Fixed security issue in `argon2i_32()`: missing salt length check.
  Salts shorter than 8 bytes, including empty salts, were accepted and
  produced non-conforming Argon2i hashes.  They now raise `ValueError`,
  as required by Monocypher and RFC 9106.  Hashes stored with short salts
  can no longer be computed and must be regenerated with a longer salt.
  Thank you to @rix4uni who reported this issue.
* Updated pypa/gh-action-pypi-publish to v1.14.3 (GHSA-5xjx-3w67-w9x9)
  and cibuildwheel to 4.4.0.
* Fixed unit tests to expect the `compute_signing_public_key()` 32-byte
  key `DeprecationWarning` instead of emitting it.


# 4.0.3.6

2026 Nov 30

* Added build-backend to pyproject.toml.
* Fixed security vulnerability in `argon2i_32()`: work area size overflow
  on platforms with a 32-bit `size_t`.  `nb_blocks >= 2**22` wrapped the
  allocation size and caused a heap buffer overflow.  It now raises
  `MemoryError`.  64-bit builds were not affected.
  Thank you to @gistrec who reported this issue.


# 4.0.3.5

2026 Oct 16

* Added Python 3.15 build.
* Fixed setup.py to indicate Python 3.11 was dropped.
* Replaced the deprecated license classifiers with an SPDX license expression.


# 4.0.3.4

2026 Oct 8

* Fixed security vulnerability: unchecked buffer sizes passed from Python to C.
    * Monocypher reads and writes fixed-size buffers through bare pointers
      and relies on the caller to provide correctly sized arguments.
      Several bindings did not validate argument lengths, so incorrectly
      sized arguments caused out-of-bounds memory access.
    * `blake2b()` and `Blake2b()` keys longer than 128 bytes overflowed a
      stack buffer and crashed the interpreter.  Keys are now limited to
      64 bytes, the BLAKE2b maximum.
    * `signature_check()`, `lock()`, `unlock()`, `chacha20()`,
      `crypto_verify16()`, `crypto_verify32()`, `crypto_verify64()`,
      `key_exchange()` and `compute_key_exchange_public_key()` read past
      the end of undersized key, nonce, mac, signature and public key
      arguments.  These functions now raise ValueError for invalid lengths.
    * Thank you to @manus-pi who reported these issues.
* Fixed security vulnerability: `argon2i_32()` wiped immutable bytes passwords.
    * The default `_wipe=True` zeroed the caller's bytes object, including
      interpreter-wide single-byte singletons and code constants.
    * `argon2i_32()` now only wipes bytearray passwords.
    * `wipe()` now rejects single-byte bytes objects.
* Fixed `argon2i_32()` to require nb_iterations >= 1.  Zero iterations
  produced a hash independent of the password and salt.
* Fixed `Blake2b()` to require hash_size from 1 to 64.
* Fixed `Blake2b` to raise RuntimeError on `update()` or `finalize()`
  after `finalize()`, which previously returned an all-zero hash.
* Fixed IncrementalAuthenticatedEncryption invalid nonce length message.


# 4.0.3.3

2026 Aug 5

* Added windows-11-arm build support
* Dropped Python 3.11 support


# 4.0.3.2

2026 Aug 4

* Fixed security vulnerability in argon2i_32: potential NULL pointer dereferencing.
  * Only occurs for nb_blocks intentionally too big to create out of memory malloc.
  * Thank you to @arpitjain099 who reported this issue.


# 4.0.3.1

2026 Aug 3

* Fixed security vulnerability: seed buffer aliasing with caller-owned bytes objects.
    * `compute_signing_public_key()` and `signature_sign()` (32-byte
      compatibility paths) and `elligator_key_pair()` passed the caller's
      immutable Python bytes object as Monocypher's mutable seed buffer.
      Monocypher deliberately wipes that seed, so a successful call zeroed
      the caller's object and all of its aliases.  Reusing the same object
      then silently derived keys or signed under the publicly reproducible
      all-zero seed.
    * These functions now pass a private seed copy, which Monocypher wipes.
      The caller's object is never modified.  Callers who also want their
      own seed object destroyed can explicitly call `wipe()`.
    * Thank you to @geostergiop who reported this issue.
* Fixed setup.py to indicate Python 3.10 was dropped.


# 4.0.3.0

2026 Jun 21

* Upgraded Monocypher from 4.0.2 to 4.0.3.


# 4.0.2.8

2026 Jun 1

* Addressed [Issue #18](https://github.com/jetperch/pymonocypher/issues/18)
    * Added `x25519()` function exposing the raw X25519 shared secret primitive.
    * Added `x25519_public_key()` function to compute X25519 public keys.
    * Added `chacha20_h()` function exposing HChacha20 for key derivation.
    * Deprecated `key_exchange()` — use `x25519()` with a KDF instead.
    * Deprecated `compute_key_exchange_public_key()` — use `x25519_public_key()` instead.
    * Deprecated `generate_key_exchange_key_pair()` — use `generate_key()` and `x25519_public_key()` instead.
* Added parameter validation to prevent possible heap buffer overflow in argon2i_32.
  * Thank you Haris (hextheshadow) for the vulnerability report & fix.
* Added Python 3.14 to setup.py
* Bumped GitHub actions versions.
* Fixed debian package build to run after python release.


# 4.0.2.6

2025 Dec 2

* Rebuild for Python 3.14, drop 3.10 support.
* Added linux arm64 wheel.


# 4.0.2.5

2024 Nov 11

* Rebuild for Python 3.13


## 3.1.3.4

2024 Nov 11

* Rebuild for Python 3.13


## 4.0.2.4

2024 Aug 17

* Patched GitHub action based upon 3.1.3.3 release.
* Removed unnecessary numpy dependency.
* Fixed argon2i_32
  * Changed incorrect nb_block to nb_blocks
  * Added "_wipe" argument to optionally skip wipe operation.
  * Added unit test


## 3.1.3.3

2024 June 5

* Rebuild for Python 3.12


## 4.0.2.3

2024 May 29

* Restore compute_signing_public_key 32-byte variant with a deprecation warning.
* Modified signature_sign to still accept 32-byte private key.


## 4.0.2.2

2024 May 10

* Added compute_signing_public_key parameter check.
* Added argon2i_32 parameter checks.
* Added typing hints.


## 4.0.2.1

2024 May 8

* Upgraded Monocypher from 3.1.3 to 4.0.2.
* Removed incremental SignatureVerify, which was removed from Monocypher.


## 3.1.3.2

2023 Jun 7

* Migrated to GitHub Actions build & release process.
* Bumped minimum python version from 3.6 to 3.9.
* Added Elligator bindings using monocypher 4.x naming.


## 3.1.3.1

2022 Nov 30

* Fixed build dependencies.


## 3.1.3.0

2022 Oct 22

* Upgraded to Monocypher 3.1.3.
* Removed print generated keys to stdout.


## 3.1.0.0

2020 May 10

*   Upgraded to Monocypher 3.1.0.
*   Removed deprecated incremental encryption interface.
*   Changed versioning to match monocypher.
*   Added package metadata.


## 0.1.4

2019 Oct 22

*   Upgraded to Monocypher 2.0.6.


## 0.1.3

2019 Sep 28

*   Distinguished between public keys for signing and key exchange.
    Use new functions generate_signing_key_pair and compute_signing_public_key
    for signing.  Use new functions compute_key_exchange_public_key and
    generate_key_exchange_key_pair for key exchange.
*   Deprecated generate_key_pair and public_key_compute which
    call generate_signing_key_pair and compute_signing_public_key,
    respectively.

Thank you to wamserma and yota-code!


## 0.1.2

2018 Oct 10

*   Fixed setup.py typo that prevented installation.


## 0.1.1

2018 Oct 9

*   Initial public release based upon Monocypher 2.0.5.
