#!/usr/bin/env bash
#
# CLI smoke test for the jasypt core jar (runnable lifecycle / healthcheck).
#
# Runs the command-line entry points shipped in the core jar and checks that:
#   1. JasyptPBEStringEncryptionCLI encrypts "hello" with password "secret",
#   2. JasyptPBEStringDecryptionCLI decrypts that value back to "hello",
#   3. JasyptStringDigestCLI produces a non-empty digest of "hello",
#   4. AlgorithmRegistryCLI lists digest and PBE algorithms.
#
# Usage:   scripts/smoke-cli.sh            (from any working directory)
# Prereq:  mvn -B -Dgpg.skip verify        (builds jasypt/target/jasypt-1.9.4-SNAPSHOT.jar)
# Env:     JASYPT_JAR  path to the jar to test (default: the built core jar)
#          JAVA_HOME   if set, $JAVA_HOME/bin/java is used; otherwise `java` from PATH
#
# Note: the jasypt CLIs report errors on stderr but still exit with status 0,
# so every step below validates the produced output, not only the exit code.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

JAR="${JASYPT_JAR:-${REPO_ROOT}/jasypt/target/jasypt-1.9.4-SNAPSHOT.jar}"

if [[ -n "${JAVA_HOME:-}" ]]; then
  JAVA="${JAVA_HOME}/bin/java"
else
  JAVA="java"
fi

fail() {
  echo "SMOKE FAILED: $*" >&2
  exit 1
}

if [[ ! -f "${JAR}" ]]; then
  fail "jar not found: ${JAR}
Build it first from the repository root with:  mvn -B -Dgpg.skip verify
(or point JASYPT_JAR at an existing jasypt jar)."
fi

if ! command -v "${JAVA}" >/dev/null 2>&1; then
  fail "java executable not found: ${JAVA} (set JAVA_HOME or put java on the PATH)"
fi

CLI_PKG="org.jasypt.intf.cli"
STDERR_FILE="$(mktemp)"
trap 'rm -f "${STDERR_FILE}"' EXIT

# run_cli <MainClass> [args...]
# Prints the CLI stdout (trailing whitespace/blank lines trimmed) and fails if
# the JVM exits non-zero or the CLI wrote anything to stderr.
run_cli() {
  local main_class="$1"
  shift
  local out rc=0
  out="$("${JAVA}" -cp "${JAR}" "${CLI_PKG}.${main_class}" "$@" 2>"${STDERR_FILE}")" || rc=$?
  if [[ ${rc} -ne 0 ]]; then
    cat "${STDERR_FILE}" >&2
    fail "${main_class} exited with status ${rc}"
  fi
  if [[ -s "${STDERR_FILE}" ]]; then
    cat "${STDERR_FILE}" >&2
    fail "${main_class} reported an error on stderr"
  fi
  # Strip carriage returns and surrounding blank lines/whitespace.
  printf '%s' "${out}" | tr -d '\r' | sed -e 's/[[:space:]]*$//' | sed -e '/./,$!d'
}

echo "Using java: ${JAVA}"
"${JAVA}" -version 2>&1 | sed 's/^/  /'
echo "Using jar:  ${JAR}"
echo

# --- a. encrypt --------------------------------------------------------------
# verbose=false makes the CLI print only the result (see CLIUtils.showOutput).
ENCRYPTED="$(run_cli JasyptPBEStringEncryptionCLI input=hello password=secret verbose=false)"
[[ -n "${ENCRYPTED}" ]] || fail "JasyptPBEStringEncryptionCLI produced no output"
[[ "${ENCRYPTED}" != *$'\n'* ]] || fail "JasyptPBEStringEncryptionCLI produced unexpected multi-line output: ${ENCRYPTED}"
[[ "${ENCRYPTED}" != "hello" ]] || fail "JasyptPBEStringEncryptionCLI returned the plaintext unchanged"
echo "[ok] encrypt  hello -> ${ENCRYPTED}"

# Also exercise the default (verbose) output format and check its sections.
VERBOSE_OUT="$(run_cli JasyptPBEStringEncryptionCLI input=hello password=secret)"
for section in '----ENVIRONMENT-' '----ARGUMENTS-' '----OUTPUT-'; do
  grep -q -- "${section}" <<<"${VERBOSE_OUT}" \
    || fail "verbose JasyptPBEStringEncryptionCLI output lacks section ${section}"
done
echo "[ok] encrypt  (verbose output has ENVIRONMENT/ARGUMENTS/OUTPUT sections)"

# --- b. decrypt (round trip) -------------------------------------------------
DECRYPTED="$(run_cli JasyptPBEStringDecryptionCLI "input=${ENCRYPTED}" password=secret verbose=false)"
[[ "${DECRYPTED}" == "hello" ]] \
  || fail "round trip mismatch: decrypt(${ENCRYPTED}) = '${DECRYPTED}', expected 'hello'"
echo "[ok] decrypt  ${ENCRYPTED} -> ${DECRYPTED}"

# --- c. digest ---------------------------------------------------------------
DIGEST="$(run_cli JasyptStringDigestCLI input=hello verbose=false)"
[[ -n "${DIGEST}" ]] || fail "JasyptStringDigestCLI produced an empty digest"
[[ "${DIGEST}" != *$'\n'* ]] || fail "JasyptStringDigestCLI produced unexpected multi-line output: ${DIGEST}"
[[ "${DIGEST}" != "hello" ]] || fail "JasyptStringDigestCLI returned the input unchanged"
echo "[ok] digest   hello -> ${DIGEST}"

# --- d. algorithm registry ---------------------------------------------------
# Names come from java.security.Security.getAlgorithms(), which upper-cases them.
ALGOS="$(run_cli AlgorithmRegistryCLI)"
grep -q '^DIGEST ALGORITHMS:' <<<"${ALGOS}" || fail "AlgorithmRegistryCLI output lacks 'DIGEST ALGORITHMS:'"
grep -q '^PBE ALGORITHMS:' <<<"${ALGOS}" || fail "AlgorithmRegistryCLI output lacks 'PBE ALGORITHMS:'"
grep -q '^DIGEST ALGORITHMS:.*[[ ]MD5[],]' <<<"${ALGOS}" || fail "AlgorithmRegistryCLI does not list digest algorithm MD5"
grep -q '^PBE ALGORITHMS:.*[[ ]PBEWITHMD5ANDDES[],]' <<<"${ALGOS}" || fail "AlgorithmRegistryCLI does not list PBE algorithm PBEWITHMD5ANDDES"
echo "[ok] registry lists MD5 and PBEWITHMD5ANDDES"

echo
echo "SMOKE OK"
