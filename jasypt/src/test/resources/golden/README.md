# Golden compatibility vectors

These files prove that jasypt-crypto-agile stays byte-for-byte compatible with
jasypt 1.9.x. They were generated **once**, from the unrefactored code, and must
**never be regenerated or edited**. If a later change makes `GoldenVectorTest`
fail, the change is wrong, not the vectors.

## Provenance

| Item | Value |
|---|---|
| Upstream source | `jasypt` commit `3e36dab9dee8f84d0c8974ac27dc6b9d7acb42a1` |
| Verbatim carry-over commit | `9a84c8a` (`jasypt/src/main` identical to upstream) |
| Generated at commit | `67437dead0494d11519d105102ce7c5dfc595362` (still only the verbatim carry-over in `jasypt/src/main`; recorded as `generated.sourceCommit` in `metadata.properties`) |
| Existing tests on that commit | all 54 pass, including every `*BackwardsCompatibilityTest` (see `docs/baseline/test-baseline.md`) |
| JDK | Eclipse Temurin 11.0.33.1 (OpenJDK 64-Bit Server VM), Linux amd64 |
| Normalizer | `com.ibm.icu.text.Normalizer` (icu4j 67.1 on the test classpath) |
| Bouncy Castle | `bcprov-jdk12:140` (BC provider v1.40) |
| Date | 2026-12-07 (`generated.date` in `metadata.properties`) |

## How they were made

1. `org.jasypt.golden.GoldenVectorGenerator` (test scope, `jasypt/src/test/java`)
   was run through the `golden-generate` Maven profile:

       mvn -B -Dgpg.skip -pl jasypt -Pgolden-generate process-test-classes

   It uses only the public jasypt API. It writes to the scratch directory
   `jasypt/target/golden-generated/` and refuses to write under `src/`.
   Every vector is replayed (decrypted / verified / re-encrypted) at
   generation time and the files are re-read and replayed again after
   writing.
2. The output was copied into this directory by hand. The only edit was filling
   in `generated.sourceCommit` in `metadata.properties`.

The `golden_generate` lifecycle script still runs the generator into the scratch
directory as a self-check, but its output is never copied here again.

## Files

One `java.util.Properties` file per family (no new dependency; readable from
JUnit 3 on Java 6). The key format and the generic replay rules are documented
in `org.jasypt.golden.GoldenVectors`; `GoldenVectorReplayer` rebuilds each
engine from the recorded fields alone.

| File | Vectors | Covers |
|---|---|---|
| `pbe-util.properties` | 270 | Basic / Strong / AES256 x Text / Binary / IntegerNumber / DecimalNumber |
| `pbe-engine.properties` | 286 (+4 unavailable) | `StandardPBE*Encryptor` defaults, each JCE PBE algorithm, iterations, salt sizes, fixed IV, base64 / hexadecimal |
| `digest.properties` | 209 | `StandardByteDigester` / `StandardStringDigester` defaults, algorithms, iterations, salt sizes, inverted salt positions, lenient salt size, normalization, `util.digest.Digester` |
| `password.properties` | 61 | Basic / Strong / Configurable password encryptors |
| `rfc2307.properties` | 107 | `{MD5}`, `{SMD5}`, `{SHA}`, `{SSHA}` |
| `properties-enc.properties` | 75 | `ENC(...)` via `EncryptableProperties` and `PropertyValueEncryptionUtils`, including `props.properties` |
| `bouncycastle.properties` | 340 | Bouncy Castle by provider and by provider name, PBE and digests |
| `metadata.properties` | - | generation JDK, date, commit, counts |

Vector kinds:

- `exact`: fixed salt (and fixed IV where used). Re-encrypting or re-digesting
  the plaintext must reproduce `expected` byte for byte, and `expected` must
  decrypt or verify.
- `decryptOnly` / `verifyOnly`: random-salt output captured at generation time.
  It must still decrypt or verify.
- `unavailable.<n>`: a case that could not be generated on the JDK, with the
  error. The four entries are non-ASCII passwords with the JDK's PBE key
  factories ("Password is not ASCII"); the same cases are covered through
  Bouncy Castle.

The checks are made by `org.jasypt.golden.GoldenVectorTest`, which runs with
the normal test suite.
