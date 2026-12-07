"""AlgorithmRegistryCLI listing, CLI error behaviour and jasypt 1.9.x data
compatibility (props.properties ENC value), plus the milestone smoke script.

Error behaviour (jasypt 1.9.x, carried over unchanged): operational errors
are written to stderr and the JVM still exits 0; a missing required argument
prints the usage and exits 1.
"""
import os
import re
import subprocess

from conftest import (DECRYPT, DIGEST, ENCRYPT, REGISTRY, REPO_ROOT,
                      CliResult, load_properties, run_cli)


class TestAlgorithmRegistry:
    def test_registry_lists_digest_and_pbe_algorithms(self, evidence):
        r = run_cli(REGISTRY)
        evidence(r)
        assert r.returncode == 0 and r.stderr == ""
        digest_line = [l for l in r.stdout.splitlines() if l.startswith("DIGEST ALGORITHMS:")]
        pbe_line = [l for l in r.stdout.splitlines() if l.startswith("PBE ALGORITHMS:")]
        assert len(digest_line) == 1 and len(pbe_line) == 1
        digests = re.search(r"\[(.*)\]", digest_line[0]).group(1).split(", ")
        pbes = re.search(r"\[(.*)\]", pbe_line[0]).group(1).split(", ")
        for d in ("MD5", "SHA-1", "SHA-256", "SHA-512"):
            assert d in digests, d
        for p in ("PBEWITHMD5ANDDES", "PBEWITHMD5ANDTRIPLEDES", "PBEWITHHMACSHA512ANDAES_256"):
            assert p in pbes, p
        assert digests == sorted(digests) and pbes == sorted(pbes)

    def test_registry_listed_pbe_algorithms_usable(self, evidence):
        r = run_cli(REGISTRY)
        evidence(r)
        pbe_line = [l for l in r.stdout.splitlines() if l.startswith("PBE ALGORITHMS:")][0]
        pbes = re.search(r"\[(.*)\]", pbe_line).group(1).split(", ")
        failures = []
        for algo in pbes:
            args = ["password=secret", "algorithm=" + algo, "verbose=false"]
            if "AES" in algo:
                args.append("ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator")
            enc = run_cli(ENCRYPT, "input=registry", *args)
            dec = run_cli(DECRYPT, "input=" + enc.value, *args)
            evidence(dec, note=algo)
            if dec.value != "registry" or enc.stderr or dec.stderr:
                failures.append((algo, enc.stderr, dec.stderr))
        assert not failures, failures


class TestErrorBehaviour:
    def test_decrypt_wrong_password(self, evidence):
        r = run_cli(DECRYPT, "input=v0z0uGQRucwfBau0e+gB6A==", "password=wrong", "verbose=false")
        evidence(r)
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr.strip() == "ERROR: Operation not possible (Bad input or parameters)"

    def test_decrypt_wrong_password_verbose(self, evidence):
        r = run_cli(DECRYPT, "input=v0z0uGQRucwfBau0e+gB6A==", "password=wrong")
        evidence(r)
        assert r.returncode == 0
        assert "----ERROR-" in r.stderr
        assert "Operation not possible (Bad input or parameters)" in r.stderr
        assert "----OUTPUT-" not in r.stdout

    def test_decrypt_invalid_base64_input(self, evidence):
        r = run_cli(DECRYPT, "input=not*valid*base64!", "password=jasypt", "verbose=false")
        evidence(r)
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr.startswith("ERROR:")

    def test_decrypt_truncated_ciphertext(self, evidence):
        r = run_cli(DECRYPT, "input=v0z0uGQRucw=", "password=jasypt", "verbose=false")
        evidence(r)
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr.strip() == "ERROR: Operation not possible (Bad input or parameters)"

    def test_missing_required_password_prints_usage(self, evidence):
        r = run_cli(ENCRYPT, "input=hello")
        evidence(r)
        assert r.returncode == 1
        assert r.stdout == ""
        assert "USAGE: org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI [ARGUMENTS]" in r.stderr
        assert "* Required arguments:" in r.stderr
        assert "password" in r.stderr

    def test_missing_required_input_digest(self, evidence):
        r = run_cli(DIGEST, "algorithm=MD5")
        evidence(r)
        assert r.returncode == 1
        assert "USAGE: org.jasypt.intf.cli.JasyptStringDigestCLI" in r.stderr

    def test_unknown_argument_rejected(self, evidence):
        r = run_cli(ENCRYPT, "input=hello", "password=secret", "bogus=1", "verbose=false")
        evidence(r)
        assert r.stdout == ""
        assert r.stderr.strip() == "ERROR: Bad argument: bogus=1"

    def test_empty_argument_value_rejected(self, evidence):
        r = run_cli(ENCRYPT, "input=", "password=secret", "verbose=false")
        evidence(r)
        assert r.stdout == ""
        assert r.stderr.strip() == "ERROR: Bad argument: input="

    def test_unknown_pbe_algorithm(self, evidence):
        r = run_cli(ENCRYPT, "input=hello", "password=secret", "algorithm=NOPE", "verbose=false")
        evidence(r)
        assert r.returncode == 0
        assert r.stdout == ""
        assert "NoSuchAlgorithmException" in r.stderr and "NOPE" in r.stderr

    def test_unknown_digest_algorithm(self, evidence):
        r = run_cli(DIGEST, "input=hello", "algorithm=NOPE-1", "verbose=false")
        evidence(r)
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr.startswith("ERROR:") and "NOPE-1" in r.stderr

    def test_invalid_iterations_value(self, evidence):
        r = run_cli(ENCRYPT, "input=hello", "password=secret", "keyObtentionIterations=abc",
                    "verbose=false")
        evidence(r)
        assert r.stdout == ""
        assert r.stderr.startswith("ERROR:")

    def test_unknown_output_type_falls_back_to_base64(self, evidence):
        # jasypt 1.9.x CommonUtils.getStandardStringOutputType(): any value
        # other than hexadecimal/HEXADECIMAL selects base64.
        args = ["password=secret", "stringOutputType=base32", "verbose=false"]
        enc = run_cli(ENCRYPT, "input=hello", *args)
        evidence(enc)
        assert enc.returncode == 0 and enc.stderr == ""
        assert re.match(r"^[A-Za-z0-9+/]+=*$", enc.value), enc.value
        dec = run_cli(DECRYPT, "input=" + enc.value, "password=secret", "verbose=false")
        evidence(dec)
        assert dec.value == "hello"


class TestJasypt19Compatibility:
    def test_props_properties_enc_value_decrypts(self, evidence):
        props = load_properties(os.path.join(REPO_ROOT, "jasypt", "src", "test", "resources",
                                             "props.properties"))
        value = props["location.enc"].strip()
        assert value == "ENC(v0z0uGQRucwfBau0e+gB6A==)"
        r = run_cli(DECRYPT, "input=" + value[4:-1], "password=jasypt", "verbose=false")
        evidence(r)
        assert r.returncode == 0 and r.stderr == ""
        assert r.value == "Spain"

    def test_cli_ciphertext_decrypts_with_explicit_19x_defaults(self, evidence):
        # A value written by this CLI must be readable by any 1.9.x
        # BasicTextEncryptor-equivalent configuration (PBEWithMD5AndDES, 1000).
        enc = run_cli(ENCRYPT, "input=Spain", "password=jasypt", "verbose=false")
        evidence(enc)
        dec = run_cli(DECRYPT, "input=" + enc.value, "password=jasypt",
                      "algorithm=PBEWithMD5AndDES", "keyObtentionIterations=1000",
                      "ivGeneratorClassName=org.jasypt.iv.NoIvGenerator", "verbose=false")
        evidence(dec)
        assert dec.returncode == 0 and dec.stderr == ""
        assert dec.value == "Spain"


class TestSmokeScript:
    def test_smoke_cli_script(self, evidence):
        proc = subprocess.run(["bash", os.path.join(REPO_ROOT, "scripts", "smoke-cli.sh")],
                              capture_output=True, timeout=300)
        r = CliResult("scripts/smoke-cli.sh", [], proc.returncode,
                      proc.stdout.decode("utf-8"), proc.stderr.decode("utf-8"), 0)
        evidence(r)
        assert proc.returncode == 0, r.stderr
        assert "SMOKE OK" in r.stdout
        assert "[ok] decrypt" in r.stdout
