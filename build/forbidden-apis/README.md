# forbiddenapis: single crypto entry point enforcement

## Purpose

`jasypt-crypto.txt` is the shared [forbiddenapis](https://github.com/policeman-tools/forbidden-apis)
signatures file for every module of jasypt-crypto-agile. It bans direct use of
the JCA factory methods and of non-cryptographic randomness, so that every
cipher, secret-key-factory, message-digest and random-number request goes
through the central `org.jasypt.crypto` provider. Once Milestone 2 lands,
`org.jasypt.crypto.jca` is the only package allowed to call JCA directly.

Banned signatures:

| Signature | What it catches |
|-----------|-----------------|
| `javax.crypto.Cipher#getInstance(**)` | all `Cipher.getInstance` overloads |
| `javax.crypto.SecretKeyFactory#getInstance(**)` | all `SecretKeyFactory.getInstance` overloads |
| `java.security.MessageDigest#getInstance(**)` | all `MessageDigest.getInstance` overloads |
| `java.security.SecureRandom#getInstance(**)` | all `SecureRandom.getInstance` overloads |
| `java.security.SecureRandom#<init>(**)` | every `new SecureRandom(...)` |
| `java.security.Security#getAlgorithms(**)` | algorithm discovery |
| `java.util.Random` | any use of the class |

The build fails (`failOnViolation` = `true`) on any violation outside the
exclusions listed below.

## How a module inherits the signatures (Design Decision 2, option 1)

Module POMs stay standalone: they are NOT children of the root aggregator and
keep their own coordinates and parents. Each module therefore copies the
plugin block below into its own POM and points at this shared file through a
relative-path property. The core module (`jasypt/pom.xml`) is the reference
implementation; copy from there.

```xml
<properties>
  <!-- Shared forbiddenapis signatures (see ../build/forbidden-apis/README.md) -->
  <jasypt.forbiddenapis.signatures>${project.basedir}/../build/forbidden-apis/jasypt-crypto.txt</jasypt.forbiddenapis.signatures>
</properties>

<plugin>
  <groupId>de.thetaphi</groupId>
  <artifactId>forbiddenapis</artifactId>
  <version>3.11</version>
  <configuration>
    <failOnViolation>true</failOnViolation>
    <signaturesFiles>
      <signaturesFile>${jasypt.forbiddenapis.signatures}</signaturesFile>
    </signaturesFiles>
  </configuration>
  <executions>
    <execution>
      <id>forbiddenapis-check</id>
      <goals>
        <goal>check</goal>
      </goals>
    </execution>
    <execution>
      <id>forbiddenapis-test-check</id>
      <goals>
        <goal>testCheck</goal>
      </goals>
    </execution>
  </executions>
</plugin>
```

Rules for later modules (Milestones 2, 5, 6, 7, 8):

- Every module sits one directory below the repository root, so the relative
  path `${project.basedir}/../build/forbidden-apis/jasypt-crypto.txt` is the
  same everywhere. A module nested deeper must adjust the number of `../`.
- Use the same plugin version in every module.
- Do not add per-module main-code exclusions. Fix the call site instead (route
  it through `org.jasypt.crypto`).
- Test exemptions are allowed only for test classes that genuinely need to call
  JCA directly, each documented in a table like the one below.
- Extend `jasypt-crypto.txt` when a new crypto entry point must be banned; never
  create a module-local copy.

## TEMPORARY main-code exclusions (Design Decision 3, option 1)

Until Milestone 2 moves the legacy call sites behind the central provider, the
`check` execution in `jasypt/pom.xml` excludes exactly these five classes
(marked `TODO(Milestone 2): remove — temporary exclusion` in the POM):

| Excluded class | Banned calls it still makes |
|----------------|-----------------------------|
| `org/jasypt/encryption/pbe/StandardPBEByteEncryptor.class` | `SecretKeyFactory.getInstance`, `Cipher.getInstance` |
| `org/jasypt/digest/StandardByteDigester.class` | `MessageDigest.getInstance` |
| `org/jasypt/salt/RandomSaltGenerator.class` | `SecureRandom.getInstance` |
| `org/jasypt/iv/RandomIvGenerator.class` | `SecureRandom.getInstance` |
| `org/jasypt/registry/AlgorithmRegistry.class` | `Security.getAlgorithms` |

None of these classes has nested or anonymous inner classes, so no `$*.class`
patterns are needed. No other main class in the core module calls a banned API.

**Milestone 2 must delete this whole `<excludes>` block from the `check`
execution (and this section of the README) as part of its definition of done.**
After that, no main class outside `org.jasypt.crypto.jca` may be excluded.

## Test exemptions (`testCheck`)

| Exempted test class | Reason |
|---------------------|--------|
| `org/jasypt/util/digest/MessageDigesterTest.class` | Computes reference digests with `MessageDigest.getInstance("MD5")`, `("SHA-1")` and `("WHIRLPOOL", new BouncyCastleProvider())` to compare against jasypt's output; it needs direct JCA (including the Bouncy Castle provider) as an independent oracle. |

The other Bouncy Castle tests (`BouncyCastleByProvider*Test`,
`BouncyCastleByProviderName*Test`) only register the provider and configure it
through the jasypt API, so they are NOT exempted.

The golden-vector generator and `GoldenVectorTest` (`org.jasypt.golden`) use
only the public jasypt API and must NOT be exempted.
