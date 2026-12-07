"""Shared helpers for the Milestone 1 (foundation) functional tests.

The jasypt core is a library; its runnable surface is the set of CLI entry
points shipped in the built jar (org.jasypt.intf.cli.*). Every test here
invokes those CLIs as real processes (java -cp <jar> <MainClass> args...).

Prerequisite: the lifecycle `build` script has produced
jasypt/target/jasypt-1.9.4-SNAPSHOT.jar.
"""
import glob
import json
import os
import re
import subprocess
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
JAR = os.environ.get(
    "JASYPT_JAR",
    os.path.join(REPO_ROOT, "jasypt", "target", "jasypt-1.9.4-SNAPSHOT.jar"),
)
GOLDEN_DIR = os.path.join(REPO_ROOT, "jasypt", "src", "test", "resources", "golden")
CLI_PKG = "org.jasypt.intf.cli."
EVIDENCE_FILE = os.environ.get("FT_EVIDENCE_FILE", "/tmp/ft_m1_evidence.jsonl")

ENCRYPT = "JasyptPBEStringEncryptionCLI"
DECRYPT = "JasyptPBEStringDecryptionCLI"
DIGEST = "JasyptStringDigestCLI"
REGISTRY = "AlgorithmRegistryCLI"

BC_PROVIDER_CLASS = "org.bouncycastle.jce.provider.BouncyCastleProvider"


def _java():
    java_home = os.environ.get("JAVA_HOME") or "/opt/java/temurin-11"
    return os.path.join(java_home, "bin", "java")


def _cli_env():
    env = dict(os.environ)
    # UTF-8 argv and stdout so non-ASCII plaintexts/passwords round-trip.
    env["LC_ALL"] = "C.UTF-8"
    env["LANG"] = "C.UTF-8"
    return env


def find_bcprov():
    """Locate bcprov-jdk12-140.jar (the core module's BC test dependency)."""
    homes = {os.path.expanduser("~")} | set(glob.glob("/home/*"))
    for home in homes:
        cand = os.path.join(home, ".m2", "repository", "bouncycastle",
                            "bcprov-jdk12", "140", "bcprov-jdk12-140.jar")
        if os.path.isfile(cand):
            return cand
    return None


class CliResult(object):
    def __init__(self, main_class, args, returncode, stdout, stderr, duration_ms):
        self.main_class = main_class
        self.args = list(args)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.duration_ms = duration_ms

    @property
    def value(self):
        """stdout minus the single trailing line separator added by println."""
        out = self.stdout
        if out.endswith("\n"):
            out = out[:-1]
        return out


def run_cli(main_class, *args, extra_classpath=None, timeout=120):
    cp = JAR
    if extra_classpath:
        cp = cp + os.pathsep + extra_classpath
    cmd = [_java(), "-Dfile.encoding=UTF-8", "-cp", cp, CLI_PKG + main_class] + list(args)
    start = time.time()
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=_cli_env())
    dur = (time.time() - start) * 1000.0
    return CliResult(main_class, args, proc.returncode,
                     proc.stdout.decode("utf-8"), proc.stderr.decode("utf-8"), dur)


UNICODE_TEXT = u"Señor ñandú 中文 ✓"


def run_cli_ok(evidence, main_class, *args, **kw):
    """Run a CLI, record evidence, assert exit code 0 and empty stderr."""
    r = run_cli(main_class, *args, **kw)
    evidence(r)
    assert r.returncode == 0, r.stderr
    assert r.stderr == "", r.stderr
    return r


def list_algorithms(stdout, header):
    """Parse the '<header> [A, B, ...]' line printed by AlgorithmRegistryCLI."""
    lines = [l for l in stdout.splitlines() if l.startswith(header)]
    assert len(lines) == 1, lines
    return re.search(r"\[(.*)\]", lines[0]).group(1).split(", ")


# ---------------------------------------------------------------------------
# java.util.Properties reader for the committed golden vector files
# ---------------------------------------------------------------------------

_ESC = re.compile(r"\\u([0-9a-fA-F]{4})|\\(.)", re.S)
_SIMPLE = {"t": "\t", "n": "\n", "r": "\r", "f": "\f"}


def _unescape(s):
    out = _ESC.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1)
                   else _SIMPLE.get(m.group(2), m.group(2)), s)
    # Java properties encode supplementary characters as UTF-16 surrogate
    # pairs (\uD83D\uDE00); join them into real code points.
    return out.encode("utf-16", "surrogatepass").decode("utf-16")


def load_properties(path):
    props = {}
    with open(path, encoding="latin-1") as fh:
        for raw in fh:
            line = raw.rstrip("\n").rstrip("\r")
            stripped = line.lstrip()
            if not stripped or stripped[0] in "#!":
                continue
            line = stripped
            i, key = 0, ""
            while i < len(line):
                c = line[i]
                if c == "\\":
                    key += line[i:i + 2]
                    i += 2
                    continue
                if c in "=:":
                    break
                key += c
                i += 1
            props[_unescape(key.strip())] = _unescape(line[i + 1:].lstrip())
    return props


def golden_vectors(family):
    props = load_properties(os.path.join(GOLDEN_DIR, family + ".properties"))
    count = int(props["vector.count"])
    out = []
    for i in range(1, count + 1):
        prefix = "vector.%d." % i
        out.append({k[len(prefix):]: v for k, v in props.items() if k.startswith(prefix)})
    return out


# ---------------------------------------------------------------------------
# evidence capture (used to record results with write_test_results.py)
# ---------------------------------------------------------------------------

@pytest.fixture
def evidence(request):
    records = []

    def add(result, note=None):
        records.append({
            "main_class": result.main_class,
            "args": result.args,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "duration_ms": round(result.duration_ms, 1),
            "note": note,
        })

    yield add
    rep = getattr(request.node, "rep_call", None)
    with open(EVIDENCE_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "test": request.node.name,
            "outcome": rep.outcome if rep else "unknown",
            "longrepr": str(rep.longrepr)[-1500:] if rep and rep.failed else None,
            "records": records,
        }, ensure_ascii=False) + "\n")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call":
        item.rep_call = rep


@pytest.fixture(scope="session", autouse=True)
def built_jar():
    assert os.path.isfile(JAR), (
        "jar not found: %s - run the lifecycle `build` script first" % JAR)
    assert os.path.isfile(_java()), "java not found: %s" % _java()
    return JAR
