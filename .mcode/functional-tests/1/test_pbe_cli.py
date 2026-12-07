"""JasyptPBEStringEncryptionCLI / JasyptPBEStringDecryptionCLI behaviour.

Spec (MILESTONE.md, "Runnable lifecycle / healthcheck"): the encryption CLI
prints an encrypted value for input=hello password=secret and the matching
decryption CLI round-trips it. jasypt 1.9.x defaults: PBEWithMD5AndDES,
1000 key obtention iterations, random 8-byte salt prepended to the
ciphertext, base64 output.
"""
import base64
import binascii
import re

from conftest import (BC_PROVIDER_CLASS, DECRYPT, ENCRYPT, find_bcprov,
                      run_cli)

UNICODE_TEXT = u"Señor ñandú 中文 ✓"


def _encrypt(evidence, *args, **kw):
    r = run_cli(ENCRYPT, *args, **kw)
    evidence(r)
    assert r.returncode == 0, r.stderr
    assert r.stderr == "", r.stderr
    return r


def _decrypt(evidence, *args, **kw):
    r = run_cli(DECRYPT, *args, **kw)
    evidence(r)
    assert r.returncode == 0, r.stderr
    assert r.stderr == "", r.stderr
    return r


class TestDefaultRoundTrip:
    def test_encrypt_decrypt_default_roundtrip(self, evidence):
        enc = _encrypt(evidence, "input=hello", "password=secret", "verbose=false")
        ct = enc.value
        assert "\n" not in ct and ct != "hello"
        raw = base64.b64decode(ct, validate=True)
        # 8-byte salt + DES-CBC ciphertext of 5 bytes padded to one 8-byte block.
        assert len(raw) == 16, len(raw)
        dec = _decrypt(evidence, "input=" + ct, "password=secret", "verbose=false")
        assert dec.stdout == "hello\n"

    def test_default_is_pbewithmd5anddes_1000_iterations(self, evidence):
        # Ciphertext produced with no algorithm/iteration args must decrypt
        # when the documented defaults are given explicitly.
        enc = _encrypt(evidence, "input=defaults-check", "password=secret", "verbose=false")
        dec = _decrypt(evidence, "input=" + enc.value, "password=secret",
                       "algorithm=PBEWithMD5AndDES", "keyObtentionIterations=1000",
                       "saltGeneratorClassName=org.jasypt.salt.RandomSaltGenerator",
                       "verbose=false")
        assert dec.value == "defaults-check"
        # ... and must NOT decrypt with a different iteration count.
        bad = run_cli(DECRYPT, "input=" + enc.value, "password=secret",
                      "keyObtentionIterations=999", "verbose=false")
        evidence(bad)
        assert bad.stdout == ""
        assert "Operation not possible" in bad.stderr

    def test_random_salt_gives_different_ciphertexts(self, evidence):
        a = _encrypt(evidence, "input=hello", "password=secret", "verbose=false").value
        b = _encrypt(evidence, "input=hello", "password=secret", "verbose=false").value
        assert a != b
        for ct in (a, b):
            assert _decrypt(evidence, "input=" + ct, "password=secret",
                            "verbose=false").value == "hello"

    def test_verbose_output_sections(self, evidence):
        enc = _encrypt(evidence, "input=hello", "password=secret")
        out = enc.stdout
        for section in ("----ENVIRONMENT-", "----ARGUMENTS-", "----OUTPUT-"):
            assert section in out, section
        assert "input: hello" in out
        assert "password: secret" in out
        ct = out.split("----OUTPUT----------------------")[1].strip()
        assert re.match(r"^[A-Za-z0-9+/=]+$", ct), ct
        dec = _decrypt(evidence, "input=" + ct, "password=secret")
        assert dec.stdout.split("----OUTPUT----------------------")[1].strip() == "hello"


class TestOtherAlgorithms:
    def test_aes256_with_random_iv_roundtrip(self, evidence):
        args = ["password=secret", "algorithm=PBEWITHHMACSHA512ANDAES_256",
                "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator", "verbose=false"]
        enc = _encrypt(evidence, "input=hello aes", *args)
        raw = base64.b64decode(enc.value, validate=True)
        # 16-byte salt + 16-byte IV + one 16-byte AES block.
        assert len(raw) == 48, len(raw)
        dec = _decrypt(evidence, "input=" + enc.value, *args)
        assert dec.value == "hello aes"

    def test_aes256_without_iv_generator_cannot_decrypt(self, evidence):
        # Same ciphertext decrypted without the IV generator must fail
        # (jasypt 1.9.x semantics: the IV is part of the message only when
        # an IV generator is configured).
        enc = _encrypt(evidence, "input=hello aes", "password=secret",
                       "algorithm=PBEWITHHMACSHA512ANDAES_256",
                       "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator",
                       "verbose=false")
        bad = run_cli(DECRYPT, "input=" + enc.value, "password=secret",
                      "algorithm=PBEWITHHMACSHA512ANDAES_256", "verbose=false")
        evidence(bad)
        assert bad.stdout == ""
        assert bad.stderr.startswith("ERROR:")

    def test_multiple_jce_algorithms_roundtrip(self, evidence):
        algos = [
            ("PBEWithMD5AndTripleDES", False),
            ("PBEWithSHA1AndDESede", False),
            ("PBEWithSHA1AndRC2_128", False),
            ("PBEWithSHA1AndRC4_128", False),
            ("PBEWithHMACSHA256AndAES_128", True),
            ("PBEWithHMACSHA384AndAES_256", True),
        ]
        for algo, needs_iv in algos:
            args = ["password=secret", "algorithm=" + algo, "verbose=false"]
            if needs_iv:
                args.append("ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator")
            enc = _encrypt(evidence, "input=round trip " + algo, *args)
            dec = _decrypt(evidence, "input=" + enc.value, *args)
            assert dec.value == "round trip " + algo, algo

    def test_key_obtention_iterations_roundtrip(self, evidence):
        args = ["password=secret", "keyObtentionIterations=5000", "verbose=false"]
        enc = _encrypt(evidence, "input=iter5000", *args)
        assert _decrypt(evidence, "input=" + enc.value, *args).value == "iter5000"

    def test_unicode_plaintext_roundtrip(self, evidence):
        args = ["password=secret", "verbose=false"]
        enc = _encrypt(evidence, "input=" + UNICODE_TEXT, *args)
        assert _decrypt(evidence, "input=" + enc.value, *args).value == UNICODE_TEXT

    def test_bouncycastle_provider_class_roundtrip(self, evidence):
        bc = find_bcprov()
        assert bc, "bcprov-jdk12-140.jar not found in the local Maven repository"
        args = ["password=secret", "algorithm=PBEWITHSHA256AND256BITAES-CBC-BC",
                "providerClassName=" + BC_PROVIDER_CLASS, "verbose=false"]
        enc = _encrypt(evidence, "input=bc round trip", *args, extra_classpath=bc)
        dec = _decrypt(evidence, "input=" + enc.value, *args, extra_classpath=bc)
        assert dec.value == "bc round trip"


class TestHexOutput:
    def test_hexadecimal_output_roundtrip(self, evidence):
        args = ["password=secret", "stringOutputType=hexadecimal", "verbose=false"]
        enc = _encrypt(evidence, "input=hello", *args)
        assert re.match(r"^[0-9A-F]+$", enc.value), enc.value
        assert len(binascii.unhexlify(enc.value)) == 16
        assert _decrypt(evidence, "input=" + enc.value, *args).value == "hello"

    def test_hexadecimal_aes_roundtrip(self, evidence):
        args = ["password=secret", "algorithm=PBEWITHHMACSHA512ANDAES_256",
                "ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator",
                "stringOutputType=hexadecimal", "verbose=false"]
        enc = _encrypt(evidence, "input=hex aes", *args)
        assert re.match(r"^[0-9A-F]{96}$", enc.value), enc.value
        assert _decrypt(evidence, "input=" + enc.value, *args).value == "hex aes"

    def test_hex_ciphertext_rejected_as_base64(self, evidence):
        enc = _encrypt(evidence, "input=hello", "password=secret",
                       "stringOutputType=hexadecimal", "verbose=false")
        bad = run_cli(DECRYPT, "input=" + enc.value, "password=secret", "verbose=false")
        evidence(bad)
        assert bad.stdout == ""
        assert bad.stderr.startswith("ERROR:")
