"""Committed golden compatibility vectors replayed through the CLIs.

The golden files (jasypt/src/test/resources/golden/*.properties) were
generated from the unrefactored jasypt 1.9.x code. Wherever the CLI can
express the vector's configuration, the CLI must decrypt the stored
ciphertext to the stored plaintext (decryptOnly vectors, and exact vectors
whose salt/IV are embedded in the message), or reproduce the stored digest
byte for byte (unsalted digest vectors).

Configurations the CLI cannot express (fixed salt/IV generators that need
constructor arguments, non-String plaintext types, verifyOnly salted
digests) are excluded here; GoldenVectorTest covers them in-process.
"""
from conftest import (BC_PROVIDER_CLASS, DECRYPT, DIGEST, find_bcprov,
                      golden_vectors, run_cli)

INCLUDED_SALT = "org.jasypt.golden.PlainIncludedFixedSaltGenerator"
INCLUDED_IV = "org.jasypt.golden.PlainIncludedFixedIvGenerator"
RANDOM_IV = "org.jasypt.iv.RandomIvGenerator"
STRING_ENCRYPTOR = "org.jasypt.encryption.pbe.StandardPBEStringEncryptor"

UTIL_TEXT_CONFIG = {
    "org.jasypt.util.text.BasicTextEncryptor": [],
    "org.jasypt.util.text.StrongTextEncryptor": ["algorithm=PBEWithMD5AndTripleDES"],
    "org.jasypt.util.text.AES256TextEncryptor": [
        "algorithm=PBEWithHMACSHA512AndAES_256", "ivGeneratorClassName=" + RANDOM_IV],
}


def _pbe_args(v):
    args = ["password=" + v["password"], "verbose=false"]
    if v.get("algorithm"):
        args.append("algorithm=" + v["algorithm"])
    if v.get("iterations"):
        args.append("keyObtentionIterations=" + v["iterations"])
    if v.get("outputType"):
        args.append("stringOutputType=" + v["outputType"])
    iv = v.get("ivGenerator")
    if iv == INCLUDED_IV:
        args.append("ivGeneratorClassName=" + RANDOM_IV)
    elif iv:
        args.append("ivGeneratorClassName=" + iv)
    return args


def _replay_decrypt(evidence, cases, extra_classpath=None):
    failures = []
    for vid, ciphertext, args, plaintext in cases:
        r = run_cli(DECRYPT, "input=" + ciphertext, *args, extra_classpath=extra_classpath)
        ok = r.returncode == 0 and r.stderr == "" and r.value == plaintext
        evidence(r, note="%s -> %s" % (vid, "OK" if ok else "MISMATCH"))
        if not ok:
            failures.append((vid, r.returncode, r.stdout, r.stderr))
    assert cases, "no CLI-replayable vectors selected"
    assert not failures, "%d/%d vectors failed: %r" % (len(failures), len(cases), failures[:5])
    return len(cases)


def _replay_digest(evidence, cases):
    failures = []
    for vid, plaintext, args, expected in cases:
        r = run_cli(DIGEST, "input=" + plaintext, "verbose=false", *args)
        ok = r.returncode == 0 and r.stderr == "" and r.value == expected
        evidence(r, note="%s -> %s (expected %s)" % (vid, "OK" if ok else "MISMATCH", expected))
        if not ok:
            failures.append((vid, expected, r.stdout, r.stderr))
    assert cases, "no CLI-replayable vectors selected"
    assert not failures, "%d/%d vectors failed: %r" % (len(failures), len(cases), failures[:5])


class TestGoldenPbeEngine:
    def test_golden_pbe_engine_string_vectors_decrypt(self, evidence):
        cases = []
        for v in golden_vectors("pbe-engine"):
            if v["class"] != STRING_ENCRYPTOR or v.get("provider") != "none":
                continue
            salt = v.get("saltGenerator")
            if v["kind"] == "decryptOnly" and salt is None:
                pass
            elif v["kind"] == "exact" and salt == INCLUDED_SALT and v.get("saltSize") is None:
                pass
            else:
                continue
            if v.get("ivGenerator") not in (None, RANDOM_IV, INCLUDED_IV, "org.jasypt.iv.NoIvGenerator"):
                continue
            if set(v) & {"saltSize", "normalization", "passwordForm"}:
                continue
            cases.append((v["id"], v["expected"], _pbe_args(v), v["plaintext"]))
        n = _replay_decrypt(evidence, cases)
        assert n >= 50, n


class TestGoldenPbeUtil:
    def test_golden_util_text_encryptor_vectors_decrypt(self, evidence):
        cases = []
        for v in golden_vectors("pbe-util"):
            if v["kind"] == "decryptOnly" and v["class"] in UTIL_TEXT_CONFIG:
                args = ["password=" + v["password"], "verbose=false"] + UTIL_TEXT_CONFIG[v["class"]]
                cases.append((v["id"], v["expected"], args, v["plaintext"]))
        n = _replay_decrypt(evidence, cases)
        assert n == 30, n


class TestGoldenPropertiesEnc:
    def test_golden_enc_property_values_decrypt(self, evidence):
        cases, seen = [], set()
        for v in golden_vectors("properties-enc"):
            if v["kind"] != "decryptOnly" or v.get("isEncryptedValue") != "true":
                continue
            if v.get("saltGenerator"):
                continue
            enc_class = v["encryptorClass"]
            if enc_class in UTIL_TEXT_CONFIG:
                extra = UTIL_TEXT_CONFIG[enc_class]
            elif enc_class == STRING_ENCRYPTOR and v.get("algorithm") in (None, "PBEWithMD5AndDES"):
                extra = []
            else:
                continue
            value = v["expected"].strip()
            assert value.startswith("ENC(") and value.endswith(")"), value
            ct = value[4:-1]
            key = (ct, tuple(extra))
            if key in seen:
                continue
            seen.add(key)
            cases.append((v["id"], ct, ["password=" + v["password"], "verbose=false"] + extra,
                          v["plaintext"]))
        n = _replay_decrypt(evidence, cases)
        assert n >= 15, n


class TestGoldenBouncyCastle:
    def test_golden_bouncycastle_string_vectors_decrypt(self, evidence):
        bc = find_bcprov()
        assert bc, "bcprov-jdk12-140.jar not found in the local Maven repository"
        cases = []
        for v in golden_vectors("bouncycastle"):
            if v["class"] != STRING_ENCRYPTOR or v["kind"] != "decryptOnly":
                continue
            args = _pbe_args(v)
            if v["provider"] == "byProvider":
                args.append("providerClassName=" + BC_PROVIDER_CLASS)
            elif v["provider"] == "byProviderName:BC":
                # providerClassName registers BC; providerName selects it by name.
                args += ["providerClassName=" + BC_PROVIDER_CLASS, "providerName=BC"]
            else:
                continue
            cases.append((v["id"], v["expected"], args, v["plaintext"]))
        n = _replay_decrypt(evidence, cases, extra_classpath=bc)
        assert n == 28, n


class TestGoldenDigests:
    def test_golden_unsalted_digest_vectors_reproduce(self, evidence):
        cases = []
        for v in golden_vectors("digest"):
            if (v["class"] == "org.jasypt.digest.StandardStringDigester" and v["kind"] == "exact"
                    and not v.get("saltGenerator") and v.get("saltSize") == "0"):
                args = ["algorithm=" + v["algorithm"], "iterations=" + v["iterations"],
                        "saltSizeBytes=0"]
                cases.append((v["id"], v["plaintext"], args, v["expected"]))
        assert len(cases) == 6
        _replay_digest(evidence, cases)

    def test_golden_rfc2307_md5_sha_vectors_reproduce(self, evidence):
        cases = []
        for v in golden_vectors("rfc2307"):
            if (v["class"] == "org.jasypt.digest.StandardStringDigester" and v["kind"] == "exact"
                    and v.get("saltSize") == "0" and v.get("prefix")):
                if v["plaintext"] == "":
                    continue  # the CLI rejects an empty input= value
                args = ["algorithm=" + v["algorithm"], "iterations=" + v["iterations"],
                        "saltSizeBytes=0", "prefix=" + v["prefix"]]
                if v.get("outputType"):
                    args.append("stringOutputType=" + v["outputType"])
                cases.append((v["id"], v["plaintext"], args, v["expected"]))
        assert len(cases) >= 20, len(cases)
        _replay_digest(evidence, cases)

    def test_golden_configurable_password_plain_digests_reproduce(self, evidence):
        cases = []
        for v in golden_vectors("password"):
            if v["class"] != "org.jasypt.util.password.ConfigurablePasswordEncryptor" or v["kind"] != "exact":
                continue
            args = ["algorithm=" + v.get("algorithm", "MD5")]
            if v.get("plainDigest") == "true":
                args += ["iterations=1", "saltSizeBytes=0"]
            elif v.get("configSaltSize") == "0":
                args += ["iterations=" + v["configIterations"], "saltSizeBytes=0"]
            else:
                continue
            if v.get("outputType"):
                args.append("stringOutputType=" + v["outputType"])
            cases.append((v["id"], v["plaintext"], args, v["expected"]))
        assert len(cases) == 18, len(cases)
        _replay_digest(evidence, cases)
