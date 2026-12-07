"""JasyptStringDigestCLI output format and verification behaviour.

jasypt 1.9.x StandardStringDigester defaults: MD5, 1000 iterations, random
8-byte salt prepended to the digest, base64 output, input NFC-normalised and
UTF-8 encoded. Digest = H^iterations(salt || message).

The CLI has no "verify" command, so verification is checked the way a
jasypt StandardStringDigester.matches() does it: the salt is taken from the
start of the CLI output and the digest is recomputed independently.
"""
import base64
import binascii
import hashlib
import re
import unicodedata

from conftest import DIGEST, run_cli

UNICODE_TEXT = u"Señor ñandú 中文 ✓"


def jasypt_digest(message, salt, algorithm="md5", iterations=1000):
    data = unicodedata.normalize("NFC", message).encode("utf-8")
    h = hashlib.new(algorithm)
    h.update(salt)
    h.update(data)
    d = h.digest()
    for _ in range(iterations - 1):
        d = hashlib.new(algorithm, d).digest()
    return d


def jasypt_matches(message, stored, algorithm="md5", iterations=1000, salt_size=8, hex_out=False):
    raw = binascii.unhexlify(stored) if hex_out else base64.b64decode(stored, validate=True)
    salt = raw[:salt_size]
    return raw[salt_size:] == jasypt_digest(message, salt, algorithm, iterations)


def _digest(evidence, *args):
    r = run_cli(DIGEST, *args)
    evidence(r)
    assert r.returncode == 0, r.stderr
    assert r.stderr == "", r.stderr
    return r


class TestDigestFormat:
    def test_default_digest_format_and_verification(self, evidence):
        r = _digest(evidence, "input=hello", "verbose=false")
        raw = base64.b64decode(r.value, validate=True)
        assert len(raw) == 8 + 16, len(raw)   # 8-byte salt + MD5
        assert jasypt_matches("hello", r.value)
        assert not jasypt_matches("hellO", r.value)

    def test_default_digest_is_salted(self, evidence):
        a = _digest(evidence, "input=hello", "verbose=false").value
        b = _digest(evidence, "input=hello", "verbose=false").value
        assert a != b
        assert jasypt_matches("hello", a) and jasypt_matches("hello", b)

    def test_sha256_hex_digest_verification(self, evidence):
        r = _digest(evidence, "input=" + UNICODE_TEXT, "algorithm=SHA-256", "iterations=5",
                    "saltSizeBytes=16", "stringOutputType=hexadecimal", "verbose=false")
        assert re.match(r"^[0-9A-F]{96}$", r.value), r.value
        assert jasypt_matches(UNICODE_TEXT, r.value, "sha256", 5, 16, hex_out=True)

    def test_unsalted_digest_is_deterministic(self, evidence):
        args = ["input=Spain", "algorithm=SHA-1", "iterations=1", "saltSizeBytes=0", "verbose=false"]
        a = _digest(evidence, *args).value
        b = _digest(evidence, *args).value
        assert a == b
        assert a == base64.b64encode(hashlib.sha1(b"Spain").digest()).decode()

    def test_prefix_suffix(self, evidence):
        r = _digest(evidence, "input=Spain", "algorithm=MD5", "iterations=1", "saltSizeBytes=0",
                    "prefix={MD5}", "suffix=!", "verbose=false")
        assert r.value == "{MD5}" + base64.b64encode(hashlib.md5(b"Spain").digest()).decode() + "!"

    def test_unicode_normalization(self, evidence):
        nfd = unicodedata.normalize("NFD", u"Señor")
        nfc = unicodedata.normalize("NFC", u"Señor")
        assert nfd != nfc
        common = ["algorithm=SHA-256", "iterations=1", "saltSizeBytes=0", "verbose=false"]
        a = _digest(evidence, "input=" + nfd, *common).value
        b = _digest(evidence, "input=" + nfc, *common).value
        assert a == b

    def test_verbose_digest_output(self, evidence):
        r = _digest(evidence, "input=hello")
        out = r.stdout
        for section in ("----ENVIRONMENT-", "----ARGUMENTS-", "----OUTPUT-"):
            assert section in out
        value = out.split("----OUTPUT----------------------")[1].strip()
        assert jasypt_matches("hello", value)

    def test_invert_salt_position_in_result(self, evidence):
        r = _digest(evidence, "input=hello", "invertPositionOfPlainSaltInEncryptionResults=true",
                    "verbose=false")
        raw = base64.b64decode(r.value, validate=True)
        salt, digest = raw[-8:], raw[:-8]
        assert digest == jasypt_digest("hello", salt)
