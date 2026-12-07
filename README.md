JASYPT: Java Simplified Encryption
----------------------------------

> [!NOTE]
> This library is no longer maintained, but it is kept here for historical reference. A lot of effort went into it back in the day, and I wouldn't want to just delete it.

Jasypt (Java Simplified Encryption) is a java library which allows the developer to add basic encryption capabilities to his/her projects with minimum effort and without the need of having deep knowledge on how cryptography works.

- Learn more: [http://www.jasypt.org](http://www.jasypt.org)
- Download distributable: [jasypt 1.9.3 (binaries and javadocs)](https://github.com/jasypt/jasypt/releases/download/jasypt-1.9.3/jasypt-1.9.3-dist.zip)

Jasypt Crypto-Agile fork
------------------------

This repository (`jasypt-crypto-agile`) is a 1:1 carry-over of the jasypt
multi-module library (upstream commit `3e36dab9dee8f84d0c8974ac27dc6b9d7acb42a1`).
Its goal is **crypto-agility**: every encryption, decryption, hashing, key
derivation and random-number call is routed through one central,
configuration-driven `CryptoProvider` SPI (`org.jasypt.crypto`), so that the
library can later move to stronger (for example post-quantum) algorithms by
changing configuration instead of code.

What stays the same:

- Maven coordinates (`org.jasypt:*:1.9.4-SNAPSHOT`), package names and public
  class/method signatures. New APIs are additive.
- Default algorithms, iteration counts, salt/IV handling and output formats,
  byte for byte. Anything encrypted or hashed by jasypt 1.9.x still decrypts or
  verifies. This is proven by the golden compatibility vectors under
  `jasypt/src/test/resources/golden/`, which were generated from the
  unrefactored code and are never regenerated.
- Bytecode targets: Java 1.6 for all modules (1.8 for `jasypt-hibernate5`).

Supporting material:

- `docs/crypto-inventory.md` / `docs/crypto-inventory.json`: inventory of every
  cryptographic call site, algorithm, size, iteration count and hard-coded
  secret, with weak-algorithm flags.
- `docs/baseline/test-baseline.md`: test results of the unmodified core module,
  the reference for "all existing tests pass unchanged".
- `build/forbidden-apis/`: forbiddenapis signatures that ban direct JCA factory
  calls and `java.util.Random` outside the central provider.

### Building

Requires Eclipse Temurin JDK 11 and Maven 3.9.x (javac 12+ no longer accepts
`-source 1.6`). From the repository root:

    mvn -B -Dgpg.skip verify

The root `pom.xml` is a non-deployed aggregator. Module POMs stay standalone
(they are not children of the aggregator), so their published coordinates do not
change. Modules are added to the aggregator as they are carried over.
