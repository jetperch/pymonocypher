"""
Test the monocypher python binding.
"""

import unittest
import monocypher
import hashlib
import numpy as np
import binascii
import os
import json
import warnings
import secrets
import sys


MYPATH = os.path.abspath(os.path.dirname(__file__))
BLAKE2_TEST_VECTOR_FILENAME = os.path.join(MYPATH, 'blake2-kat.json')

# Blake2 test vectors in blake2-kat.json from https://github.com/BLAKE2/BLAKE2
# https://blake2.net/

# for in
# https://pynacl.readthedocs.io/en/stable/signing/   see bottom


class TestMonocypher(unittest.TestCase):

    def test_blake2b_against_hashlib(self):
        msg = bytes(range(256))
        self.assertEqual(hashlib.blake2b(msg).digest(), monocypher.blake2b(msg))

    def test_blake2b_against_test_vectors(self):
        with open(BLAKE2_TEST_VECTOR_FILENAME, 'rt') as f:
            test_vectors = json.load(f)
        for test_vector in test_vectors:
            if test_vector['hash'] != 'blake2b':
                continue
            if test_vector['key'] != '':  # todo remove
                continue
            v_in = binascii.unhexlify(test_vector['in'])
            v_key = binascii.unhexlify(test_vector['key'])
            v_out = binascii.unhexlify(test_vector['out'])
            result = monocypher.blake2b(v_in, v_key)
            self.assertEqual(v_out, result)

            b = monocypher.Blake2b(key=v_key)
            b.update(v_in)
            self.assertEqual(v_out, b.finalize())

            result = hashlib.blake2b(v_in).digest()
            self.assertEqual(v_out, result)

    def test_symmetric(self):
        random = np.random.RandomState(seed=1)
        for i in range(10):
            length = random.randint(1, 4096)
            key = bytes(random.randint(0, 256, 32, dtype=np.uint8))
            nonce = bytes(random.randint(0, 256, 24, dtype=np.uint8))
            msg = bytes(random.randint(0, 256, length, dtype=np.uint8))
            mac, c = monocypher.lock(key, nonce, msg)
            msg2 = monocypher.unlock(key, nonce, mac, c)
            self.assertNotEqual(msg, c)
            self.assertEqual(msg, msg2)

    def test_symmetric_aead(self):
        random = np.random.RandomState(seed=1)
        for i in range(10):
            message_length = random.randint(1, 4096)
            aead_length = random.randint(1, 128)
            key = bytes(random.randint(0, 256, 32, dtype=np.uint8))
            nonce = bytes(random.randint(0, 256, 24, dtype=np.uint8))
            aead = bytes(random.randint(0, 256, aead_length, dtype=np.uint8))
            msg = bytes(random.randint(0, 256, message_length, dtype=np.uint8))
            mac, c = monocypher.lock(key, nonce, msg, associated_data=aead)
            msg2 = monocypher.unlock(key, nonce, mac, c, associated_data=aead)
            self.assertEqual(msg, msg2)

    def test_IncrementalAuthenticatedEncryption(self):
        random = np.random.RandomState(seed=1)
        for i in range(10):
            message_length = random.randint(1, 4096)
            aead_length = random.randint(1, 128)
            key = bytes(random.randint(0, 256, 32, dtype=np.uint8))
            nonce = bytes(random.randint(0, 256, 24, dtype=np.uint8))
            aead = bytes(random.randint(0, 256, aead_length, dtype=np.uint8))
            msg = bytes(random.randint(0, 256, message_length, dtype=np.uint8))

            sender = monocypher.IncrementalAuthenticatedEncryption(key, nonce)
            receiver = monocypher.IncrementalAuthenticatedEncryption(key, nonce)

            mac, c = sender.lock(msg, associated_data=aead)
            msg2 = receiver.unlock(mac, c, associated_data=aead)
            self.assertEqual(msg, msg2)

            # A second encryption works, but creates a different cipher text
            mac2, c2 = sender.lock(msg, associated_data=aead)
            self.assertNotEqual(c, c2)
            self.assertNotEqual(mac, mac2)

            msg2 = receiver.unlock(mac2, c2, associated_data=aead)
            self.assertEqual(msg, msg2)

    def test_sign(self):
        random = np.random.RandomState(seed=1)
        for i in range(100):
            length = random.randint(1, 4096)
            secret_key, expected_public_key = monocypher.generate_signing_key_pair()
            msg = bytes(random.randint(0, 256, length, dtype=np.uint8))
            public_key = monocypher.compute_signing_public_key(secret_key)
            self.assertEqual(expected_public_key, public_key)
            with self.assertWarns(DeprecationWarning):
                public_key = monocypher.compute_signing_public_key(secret_key[:32])
            self.assertEqual(expected_public_key, public_key)
            sig = monocypher.signature_sign(secret_key, msg)
            self.assertTrue(monocypher.signature_check(sig, public_key, msg))
            self.assertFalse(monocypher.signature_check(sig, public_key, msg + b'0'))
            sig2 = sig[:10] + bytes([(sig[10] + 1) & 0xff]) + sig[11:]
            self.assertFalse(monocypher.signature_check(sig2, public_key, msg))

    def test_sign_secret32_deprecated(self):
        random = np.random.RandomState(seed=1)
        for i in range(100):
            length = random.randint(1, 4096)
            secret_key, public_key = monocypher.generate_signing_key_pair()
            msg = bytes(random.randint(0, 256, length, dtype=np.uint8))
            sig = monocypher.signature_sign(secret_key[:32], msg)
            self.assertTrue(monocypher.signature_check(sig, public_key, msg))
            self.assertFalse(monocypher.signature_check(sig, public_key, msg + b'0'))
            sig2 = sig[:10] + bytes([(sig[10] + 1) & 0xff]) + sig[11:]
            self.assertFalse(monocypher.signature_check(sig2, public_key, msg))

    def test_key_exchange_static(self):
        expect = b'l#\x84\xf2\xc0\xf1:\x8f\xf3\xce\xeeU\x07U@w\x8c\xd9\xf9C\x83\x17\x887\xae$\xf9\xf4\x19\xc1-{'
        your_secret_key = bytes(range(32))
        their_public_key = bytes(range(32, 64))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            shared_key = monocypher.key_exchange(your_secret_key, their_public_key)
        self.assertEqual(expect, shared_key)

    def test_key_exchange_random(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            a_private_secret, a_public_secret = monocypher.generate_key_exchange_key_pair()
            b_private_secret, b_public_secret = monocypher.generate_key_exchange_key_pair()
            b_shared_secret = monocypher.key_exchange(b_private_secret, a_public_secret)
            a_shared_secret = monocypher.key_exchange(a_private_secret, b_public_secret)
        self.assertEqual(a_shared_secret, b_shared_secret)

    def test_generate_key(self):
        self.assertEqual(32, len(monocypher.generate_key()))

    def test_compute_signing_public_key(self):
        secret, public = monocypher.generate_signing_key_pair()
        p1 = monocypher.compute_signing_public_key(bytes(secret))
        self.assertEqual(public, p1)
        with self.assertWarns(DeprecationWarning):
            p2 = monocypher.compute_signing_public_key(bytes(secret[:32]))
        self.assertEqual(public, p2)

    def test_compute_signing_public_key_secret32_input_not_mutated(self):
        # Regression: the 32-byte compatibility path passed the caller's
        # immutable bytes object as Monocypher's seed buffer, which the
        # backend wipes, zeroing the caller's object and all aliases.
        secret, public = monocypher.generate_signing_key_pair()
        seed = secret[:32]
        original = bytes(bytearray(seed))
        alias = memoryview(seed)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            p1 = monocypher.compute_signing_public_key(seed)
            self.assertEqual(original, seed)
            self.assertEqual(original, alias.tobytes())
            p2 = monocypher.compute_signing_public_key(seed)
        self.assertEqual(public, p1)
        self.assertEqual(p1, p2)

    def test_signature_sign_secret32_input_not_mutated(self):
        secret, public = monocypher.generate_signing_key_pair()
        seed = secret[:32]
        original = bytes(bytearray(seed))
        msg = b'immutable seed regression'
        sig1 = monocypher.signature_sign(seed, msg)
        self.assertEqual(original, seed)
        sig2 = monocypher.signature_sign(seed, msg)
        self.assertEqual(sig1, sig2)
        self.assertTrue(monocypher.signature_check(sig1, public, msg))

    def test_signing_seed_usable_as_dict_key(self):
        # Mutation after the hash is cached breaks the equality/hash
        # invariant: an equal fresh copy must still find the entry.
        secret, public = monocypher.generate_signing_key_pair()
        seed = secret[:32]
        registry = {seed: public}
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            monocypher.compute_signing_public_key(seed)
        self.assertEqual(public, registry[bytes(bytearray(seed))])

    def test_elligator_key_pair_seed_not_mutated(self):
        seed = secrets.token_bytes(32)
        original = bytes(bytearray(seed))
        hidden1, secret1 = monocypher.elligator_key_pair(seed)
        self.assertEqual(original, seed)
        hidden2, secret2 = monocypher.elligator_key_pair(seed)
        self.assertEqual(hidden1, hidden2)
        self.assertEqual(secret1, secret2)

    def test_elligator(self):
        hidden1, secret = monocypher.elligator_key_pair()
        curve1 = monocypher.elligator_map(hidden1)
        while True:
            try:
                hidden2 = monocypher.elligator_rev(curve1)
                break
            except ValueError:
                pass
        curve2 = monocypher.elligator_map(hidden2)
        self.assertEqual(curve1, curve2)

    def test_elligator_explicit_rand(self):
        seed = secrets.token_bytes(32)
        hidden1, secret = monocypher.elligator_key_pair(seed)
        curve1 = monocypher.elligator_map(hidden1)
        while True:
            try:
                hidden2 = monocypher.elligator_rev(curve1, secrets.token_bytes(1)[0])
                break
            except ValueError:
                pass
        curve2 = monocypher.elligator_map(hidden2)
        self.assertEqual(curve1, curve2)

    def test_x25519_public_key(self):
        secret_key = bytes(range(32))
        public_key = monocypher.x25519_public_key(secret_key)
        self.assertEqual(32, len(public_key))
        # Same underlying call as compute_key_exchange_public_key
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            expected = monocypher.compute_key_exchange_public_key(secret_key)
        self.assertEqual(expected, public_key)

    def test_x25519_public_key_invalid_length(self):
        with self.assertRaises(ValueError):
            monocypher.x25519_public_key(b'\x00' * 16)

    def test_x25519_static(self):
        """x25519() should produce the same output as the current key_exchange()."""
        your_secret_key = bytes(range(32))
        their_public_key = bytes(range(32, 64))
        shared = monocypher.x25519(your_secret_key, their_public_key)
        self.assertEqual(32, len(shared))
        # Must match current key_exchange output (same underlying crypto_x25519 call)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            expected = monocypher.key_exchange(your_secret_key, their_public_key)
        self.assertEqual(expected, shared)

    def test_x25519_roundtrip(self):
        secret_a = monocypher.generate_key()
        secret_b = monocypher.generate_key()
        public_a = monocypher.x25519_public_key(secret_a)
        public_b = monocypher.x25519_public_key(secret_b)
        shared_ab = monocypher.x25519(secret_a, public_b)
        shared_ba = monocypher.x25519(secret_b, public_a)
        self.assertEqual(shared_ab, shared_ba)

    def test_x25519_invalid_length(self):
        with self.assertRaises(ValueError):
            monocypher.x25519(b'\x00' * 16, b'\x00' * 32)
        with self.assertRaises(ValueError):
            monocypher.x25519(b'\x00' * 32, b'\x00' * 16)

    def test_chacha20_h(self):
        key = bytes(range(32))
        input_bytes = bytes(16)
        result = monocypher.chacha20_h(key, input_bytes)
        self.assertEqual(32, len(result))
        # Deterministic: same inputs produce same output
        self.assertEqual(result, monocypher.chacha20_h(key, input_bytes))
        # Different inputs produce different output
        different_input = bytes(range(16))
        self.assertNotEqual(result, monocypher.chacha20_h(key, different_input))

    def test_chacha20_h_invalid_length(self):
        with self.assertRaises(ValueError):
            monocypher.chacha20_h(b'\x00' * 16, b'\x00' * 16)
        with self.assertRaises(ValueError):
            monocypher.chacha20_h(b'\x00' * 32, b'\x00' * 8)

    def test_chacha20_h_as_kdf(self):
        """Demonstrate using chacha20_h as a KDF after x25519, replicating v3 key_exchange behavior."""
        secret_a = monocypher.generate_key()
        secret_b = monocypher.generate_key()
        public_a = monocypher.x25519_public_key(secret_a)
        public_b = monocypher.x25519_public_key(secret_b)
        raw_ab = monocypher.x25519(secret_a, public_b)
        raw_ba = monocypher.x25519(secret_b, public_a)
        # Derive session keys using HChacha20
        derived_ab = monocypher.chacha20_h(raw_ab, bytes(16))
        derived_ba = monocypher.chacha20_h(raw_ba, bytes(16))
        self.assertEqual(derived_ab, derived_ba)
        # Derived key differs from raw shared secret
        self.assertNotEqual(raw_ab, derived_ab)

    def test_key_exchange_deprecation_warning(self):
        your_secret_key = bytes(range(32))
        their_public_key = bytes(range(32, 64))
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter('always')
            monocypher.key_exchange(your_secret_key, their_public_key)
            self.assertEqual(1, len(w))
            self.assertTrue(issubclass(w[0].category, DeprecationWarning))
            self.assertIn('x25519()', str(w[0].message))

    def test_compute_key_exchange_public_key_deprecation_warning(self):
        secret_key = bytes(range(32))
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter('always')
            monocypher.compute_key_exchange_public_key(secret_key)
            self.assertEqual(1, len(w))
            self.assertTrue(issubclass(w[0].category, DeprecationWarning))
            self.assertIn('x25519_public_key()', str(w[0].message))

    def test_generate_key_exchange_key_pair_deprecation_warning(self):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter('always')
            secret, public = monocypher.generate_key_exchange_key_pair()
            self.assertEqual(1, len(w))
            self.assertTrue(issubclass(w[0].category, DeprecationWarning))
            self.assertIn('generate_key()', str(w[0].message))
        # Still produces valid keys
        self.assertEqual(32, len(secret))
        self.assertEqual(32, len(public))
        self.assertEqual(monocypher.x25519_public_key(secret), public)

    def test_argon2i_32(self):
        # reference value from argon2-cffi (libargon2): Argon2i v0x13, t=3, m=8, p=1
        expect = b'!\x87\xd8\xe1\x07\n\xb3\xbf|\x8dd\xe0\x14\xeb\x95\xa8u\xdc\x94\x9f"\xf4i\x15YF\xb0\xb4j\xf5\xf1\x0b'
        # use fast nb_blocks and nb_passes values for unit test, do not use these in production
        hash = monocypher.argon2i_32(8, 3, b'12345', b'saltsalt')
        self.assertEqual(expect, hash)

    def test_argon2i_32_short_salt(self):
        for salt in [b'', b'salt', b'1234567']:
            with self.assertRaises(ValueError):
                monocypher.argon2i_32(8, 1, b'password', salt)

    def test_argon2i_32_zero_iterations(self):
        with self.assertRaises(ValueError):
            monocypher.argon2i_32(8, 0, b'password', b'saltsalt')

    @unittest.skipUnless(sys.maxsize < 2**32, 'requires a 32-bit size_t')
    def test_argon2i_32_work_area_size_overflow(self):
        # nb_blocks * 1024 must not wrap around a 32-bit size_t
        for nb_blocks in [2**22, 2**22 + 8, 2**32 - 1]:
            with self.assertRaises(MemoryError):
                monocypher.argon2i_32(nb_blocks, 1, b'password', b'saltsalt')

    def test_argon2i_32_bytes_password_not_wiped(self):
        password = b'hunter22'
        monocypher.argon2i_32(8, 1, password, b'saltsalt')
        self.assertEqual(b'hunter22', password)
        # single-byte bytes objects are interpreter-wide singletons
        monocypher.argon2i_32(8, 1, b'p', b'saltsalt')
        self.assertEqual(112, b'p'[0])

    def test_argon2i_32_bytearray_password_wiped(self):
        password = bytearray(b'hunter22')
        expect = monocypher.argon2i_32(8, 1, bytes(password), b'saltsalt')
        self.assertEqual(expect, monocypher.argon2i_32(8, 1, password, b'saltsalt'))
        self.assertEqual(bytearray(8), password)
        password = bytearray(b'hunter22')
        monocypher.argon2i_32(8, 1, password, b'saltsalt', _wipe=False)
        self.assertEqual(bytearray(b'hunter22'), password)

    def test_wipe(self):
        data = bytearray(b'secret')
        monocypher.wipe(data)
        self.assertEqual(bytearray(6), data)
        with self.assertRaises(ValueError):
            monocypher.wipe(b'a')
        self.assertEqual(97, b'a'[0])

    def test_lock_unlock_invalid_length(self):
        key, nonce = bytes(32), bytes(24)
        mac, ct = monocypher.lock(key, nonce, b'message')
        for k, n in [(b'', nonce), (key[:31], nonce), (key + b'\x00', nonce),
                     (key, b''), (key, nonce[:23]), (key, nonce + b'\x00')]:
            with self.assertRaises(ValueError):
                monocypher.lock(k, n, b'message')
            with self.assertRaises(ValueError):
                monocypher.unlock(k, n, mac, ct)
        for m in [b'', mac[:15], mac + b'\x00']:
            with self.assertRaises(ValueError):
                monocypher.unlock(key, nonce, m, ct)
        self.assertEqual(b'message', monocypher.unlock(key, nonce, mac, ct))

    def test_IncrementalAuthenticatedEncryption_invalid_nonce_message(self):
        with self.assertRaisesRegex(ValueError, 'nonce length 23 != 24'):
            monocypher.IncrementalAuthenticatedEncryption(bytes(32), bytes(23))

    def test_chacha20_invalid_key_length(self):
        for key in [b'', b'A', bytes(31), bytes(33)]:
            for nonce in [bytes(24), bytes(8)]:
                with self.assertRaises(ValueError):
                    monocypher.chacha20(key, nonce, b'message')

    def test_signature_check_invalid_length(self):
        secret, public = monocypher.generate_signing_key_pair()
        sig = monocypher.signature_sign(secret, b'message')
        for s, p in [(b'', public), (sig[:63], public), (sig + b'\x00', public),
                     (sig, b''), (sig, public[:31]), (sig, public + b'\x00')]:
            with self.assertRaises(ValueError):
                monocypher.signature_check(s, p, b'message')
        self.assertTrue(monocypher.signature_check(sig, public, b'message'))

    def test_blake2b_key_length(self):
        msg = b'message'
        key = bytes(range(64))
        expect = hashlib.blake2b(msg, key=key).digest()
        self.assertEqual(expect, monocypher.blake2b(msg, key))
        b = monocypher.Blake2b(key=key)
        b.update(msg)
        self.assertEqual(expect, b.finalize())
        for n in [65, 128, 129, 200, 4096]:
            with self.assertRaises(ValueError):
                monocypher.blake2b(msg, b'A' * n)
            with self.assertRaises(ValueError):
                monocypher.Blake2b(key=b'A' * n)

    def test_Blake2b_hash_size(self):
        for n in [1, 32, 64]:
            b = monocypher.Blake2b(hash_size=n)
            b.update(b'message')
            self.assertEqual(hashlib.blake2b(b'message', digest_size=n).digest(), b.finalize())
        for n in [-1, 0, 65, 100]:
            with self.assertRaises(ValueError):
                monocypher.Blake2b(hash_size=n)

    def test_Blake2b_finalize_once(self):
        b = monocypher.Blake2b()
        b.update(b'message')
        b.finalize()
        with self.assertRaises(RuntimeError):
            b.finalize()
        with self.assertRaises(RuntimeError):
            b.update(b'message')

    def test_crypto_verify(self):
        for fn, n in [(monocypher.crypto_verify16, 16),
                      (monocypher.crypto_verify32, 32),
                      (monocypher.crypto_verify64, 64)]:
            a = bytes(range(n))
            self.assertEqual(0, fn(a, bytes(a)))
            self.assertNotEqual(0, fn(a, bytes(n)))
            for bad in [b'', a[:-1], a + b'\x00']:
                with self.assertRaises(ValueError):
                    fn(bad, bad)
                with self.assertRaises(ValueError):
                    fn(a, bad)

    def test_deprecated_key_exchange_invalid_length(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            with self.assertRaises(ValueError):
                monocypher.compute_key_exchange_public_key(b'')
            with self.assertRaises(ValueError):
                monocypher.key_exchange(bytes(32), bytes(31))
            with self.assertRaises(ValueError):
                monocypher.key_exchange(bytes(31), bytes(32))
