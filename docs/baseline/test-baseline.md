# Core module test baseline

This is the reference record for "all existing tests pass unchanged". Every later
milestone runs the same suite and compares it with this file: the same test
classes and test methods must run, with no failures, errors or skips. Tests that
later milestones add (golden vectors, routing, configuration, policy) are
tracked separately and are not part of this baseline.

## How it was produced

| Item | Value |
|---|---|
| Upstream source | `jasypt` repo, commit `3e36dab9dee8f84d0c8974ac27dc6b9d7acb42a1` (module `jasypt/`) |
| Carry-over commit | `9a84c8a` in `jasypt-crypto-agile` (verbatim copy; `jasypt/src/main` and the pre-existing `jasypt/src/test` are byte-identical to upstream, checked with `diff -r`) |
| Build JDK / test JVM | Eclipse Temurin 11.0.33.1 (OpenJDK 64-Bit Server VM) |
| Maven / Surefire | Apache Maven 3.9.16 / maven-surefire-plugin 3.5.4 (Maven default binding) |
| Command | `mvn -B -Dgpg.skip test` from the repository root (lifecycle script `test`) |
| Date | 2026-12-07 |

The run was made on the foundation milestone branch after the build scaffolding
was added (aggregator POM, forbiddenapis binding, golden-vector generator in
`org.jasypt.golden`). None of these touch the production sources or the
pre-existing tests, and the generator classes are not picked up by Surefire
(no `*Test` / `Test*` / `*TestCase` names), so the suite is exactly the upstream
suite.

Notes:

- Surefire runs only concrete classes. The `Abstract*Test` base classes
  (`AbstractPBEByteEncryptorTest`, `AbstractPBEStringEncryptorTest`,
  `AbstractPBEBigIntegerEncryptorTest`, `AbstractPBEBigDecimalEncryptorTest`,
  `AbstractPBEStringEncryptorThreadedTest`) contribute their test methods
  through their subclasses and are not listed separately.
- The Bouncy Castle tests (`bcprov-jdk12:140`) all pass on JDK 11; no Bouncy
  Castle algorithm is missing.
- No test is skipped or excluded.

## Totals

| Test classes | Tests run | Failures | Errors | Skipped |
|---|---|---|---|---|
| 53 | 54 | 0 | 0 | 0 |

## Per class

| Test class | Tests run | Failures | Errors | Skipped | Test methods |
|---|---|---|---|---|---|
| `org.jasypt.digest.PooledStandardStringDigesterThreadedTest` | 1 | 0 | 0 | 0 | `testThreadedDigest` |
| `org.jasypt.digest.StandardByteDigesterTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.digest.StandardHexadecimalStringDigesterTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.digest.StandardStringDigesterBackwardsCompatibilityTest` | 1 | 0 | 0 | 0 | `testCompatibility` |
| `org.jasypt.digest.StandardStringDigesterInvertedSaltTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.digest.StandardStringDigesterTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.digest.StandardStringDigesterThreadedTest` | 1 | 0 | 0 | 0 | `testThreadedDigest` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderBigDecimalEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderBigIntegerEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderByteEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameBigDecimalEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameBigIntegerEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameByteEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderNameStringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.BouncyCastleByProviderStringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.HexadecimalPBEWithMD5AndDESStringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESBigDecimalEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESBigIntegerEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESByteEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESStringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndDESStringEncryptorThreadedTest` | 1 | 0 | 0 | 0 | `testThreadedDigest` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESBigDecimalEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESBigIntegerEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESByteEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithMD5AndTripleDESStringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeBigDecimalEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeBigIntegerEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeByteEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndDESedeStringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40BigDecimalEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40BigIntegerEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40ByteEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PBEWithSHA1AndRC2_40StringEncryptorTest` | 1 | 0 | 0 | 0 | `testEncryptAndDecrypt` |
| `org.jasypt.encryption.pbe.PooledPBEWithMD5AndDESStringEncryptorThreadedTest` | 1 | 0 | 0 | 0 | `testThreadedDigest` |
| `org.jasypt.encryption.pbe.SecondEncryptionAfterFailBehaviourTest` | 1 | 0 | 0 | 0 | `testSecondEncryptionAfterFailBehaviour` |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorBackwardsCompatibilityTest` | 1 | 0 | 0 | 0 | `testCompatibility` |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorFixedSalt2BackwardsCompatibilityTest` | 1 | 0 | 0 | 0 | `testCompatibility` |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorFixedSalt3BackwardsCompatibilityTest` | 1 | 0 | 0 | 0 | `testCompatibility` |
| `org.jasypt.encryption.pbe.StandardPBEStringEncryptorFixedSaltBackwardsCompatibilityTest` | 1 | 0 | 0 | 0 | `testCompatibility` |
| `org.jasypt.normalization.NormalizationTest` | 1 | 0 | 0 | 0 | `testNormalizationEquivalence` |
| `org.jasypt.properties.EncryptablePropertiesTest` | 2 | 0 | 0 | 0 | `testEncryptableProperties`, `testEncryptablePropertiesSerialization` |
| `org.jasypt.util.binary.BasicBinaryEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.binary.StrongBinaryEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.digest.MessageDigesterTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.util.numeric.BasicDecimalNumberEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.numeric.BasicIntegerNumberEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.numeric.StrongDecimalNumberEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.numeric.StrongIntegerNumberEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.password.BasicPasswordEncryptorTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.util.password.ConfigurablePasswordEncryptorTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.util.password.StrongPasswordEncryptorTest` | 1 | 0 | 0 | 0 | `testDigest` |
| `org.jasypt.util.text.BasicTextEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |
| `org.jasypt.util.text.StrongTextEncryptorTest` | 1 | 0 | 0 | 0 | `testEncrypt` |

## How to compare a later run

    mvn -B -Dgpg.skip test
    # then, for every class above, check jasypt/target/surefire-reports/TEST-<class>.xml:
    # same tests count and test method names, failures = errors = skipped = 0
