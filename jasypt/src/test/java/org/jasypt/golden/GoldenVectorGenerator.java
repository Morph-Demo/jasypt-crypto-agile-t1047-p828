/*
 * =============================================================================
 *
 *   Copyright (c) 2007-2010, The JASYPT team (http://www.jasypt.org)
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *
 * =============================================================================
 */
package org.jasypt.golden;

import java.io.File;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TimeZone;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.digest.config.SimpleDigesterConfig;
import org.jasypt.encryption.pbe.StandardPBEBigDecimalEncryptor;
import org.jasypt.encryption.pbe.StandardPBEBigIntegerEncryptor;
import org.jasypt.encryption.pbe.StandardPBEByteEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.exceptions.EncryptionInitializationException;
import org.jasypt.iv.ByteArrayFixedIvGenerator;
import org.jasypt.iv.IvGenerator;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.iv.StringFixedIvGenerator;
import org.jasypt.properties.EncryptableProperties;
import org.jasypt.properties.PropertyValueEncryptionUtils;
import org.jasypt.salt.ByteArrayFixedSaltGenerator;
import org.jasypt.salt.SaltGenerator;
import org.jasypt.salt.StringFixedSaltGenerator;
import org.jasypt.util.binary.AES256BinaryEncryptor;
import org.jasypt.util.binary.BasicBinaryEncryptor;
import org.jasypt.util.binary.StrongBinaryEncryptor;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.numeric.AES256DecimalNumberEncryptor;
import org.jasypt.util.numeric.AES256IntegerNumberEncryptor;
import org.jasypt.util.numeric.BasicDecimalNumberEncryptor;
import org.jasypt.util.numeric.BasicIntegerNumberEncryptor;
import org.jasypt.util.numeric.StrongDecimalNumberEncryptor;
import org.jasypt.util.numeric.StrongIntegerNumberEncryptor;
import org.jasypt.util.password.BasicPasswordEncryptor;
import org.jasypt.util.password.ConfigurablePasswordEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.password.StrongPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307MD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SHAPasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SMD5PasswordEncryptor;
import org.jasypt.util.password.rfc2307.RFC2307SSHAPasswordEncryptor;
import org.jasypt.util.text.AES256TextEncryptor;
import org.jasypt.util.text.BasicTextEncryptor;
import org.jasypt.util.text.StrongTextEncryptor;
import org.jasypt.util.text.TextEncryptor;


/**
 * <p>
 * Generates the jasypt golden vector files (format: see
 * {@link GoldenVectors}) using only the public API of the (unrefactored)
 * jasypt code.
 * </p>
 * <p>
 * Usage: <tt>GoldenVectorGenerator [outputDir]</tt> (default
 * <tt>target/golden-generated</tt>). Through Maven:
 * <tt>mvn -B -Dgpg.skip -f jasypt/pom.xml -Pgolden-generate process-test-classes</tt>.
 * The generator refuses to write into <tt>src/test/resources</tt>: copying
 * curated output to <tt>src/test/resources/golden</tt> is a separate,
 * one-time manual step. The optional system property
 * <tt>golden.sourceCommit</tt> is recorded in <tt>metadata.properties</tt>.
 * </p>
 * <p>
 * Every vector is self-checked twice: once when it is created (generic replay
 * through {@link GoldenVectorReplayer}, which rebuilds the configuration only
 * from the recorded fields) and once more after the files are written and
 * reloaded with <tt>java.util.Properties</tt>. Any failure aborts the
 * generation with a non-zero exit code.
 * </p>
 *
 * @author The JASYPT team
 */
public final class GoldenVectorGenerator {

    public static final String DEFAULT_OUTPUT_DIR = "target/golden-generated";
    public static final String SOURCE_COMMIT_PROPERTY = "golden.sourceCommit";

    // ---------------------------------------------------------------------
    // Inputs
    // ---------------------------------------------------------------------

    static final String PASSWORD = "jasypt";
    static final String PASSWORD_2 = "g0lden-V3ctor-P@ssw0rd!";
    /** "Contrase&ntilde;a-&#20013;&#25991;-&#10003;" */
    static final String PASSWORD_UNICODE = "Contrase\u00F1a-\u4E2D\u6587-\u2713";
    /** NFC (precomposed) "Se&ntilde;or &ntilde;and&uacute;" */
    static final String NFC_TEXT = "Se\u00F1or \u00F1and\u00FA";
    /** NFD (combining) form of {@link #NFC_TEXT} */
    static final String NFD_TEXT = "Sen\u0303or n\u0303andu\u0301";

    static final String UNICODE_TEXT = "Se\u00F1or \u00F1and\u00FA \u4E2D\u6587 \u2713";
    static final String SUPPLEMENTARY_TEXT = "emoji \uD83D\uDE00 / clef \uD834\uDD1E";
    static final String SPECIAL_TEXT = "a=b:c#d!e\\f\ttab\nnew line\r\f  ";
    static final String LONG_TEXT = buildLongText();

    static final String[] TEXTS = new String[] {
            "", "Spain", "Hello, World!", UNICODE_TEXT, SUPPLEMENTARY_TEXT,
            SPECIAL_TEXT, LONG_TEXT };

    static final byte[][] BINARIES = new byte[][] {
            new byte[0], new byte[] { 0 }, bytesOf("jasypt"), sequence(256, 1, 0),
            sequence(1000, 31, 7) };

    static final BigInteger[] INTEGERS = new BigInteger[] {
            BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE.negate(),
            new BigInteger("123456789"), new BigInteger("-987654321987654321"),
            BigInteger.ONE.shiftLeft(521).subtract(BigInteger.ONE),
            BigInteger.ONE.shiftLeft(256).negate() };

    static final BigDecimal[] DECIMALS = new BigDecimal[] {
            new BigDecimal("0"), new BigDecimal("0.000"), new BigDecimal("-12345.6789"),
            new BigDecimal("3.14159265358979323846"), new BigDecimal("1E+10"),
            new BigDecimal("-0.0000001"),
            new BigDecimal("123456789012345678901234567890.123456789") };

    /** 32 bytes as UTF-8, long enough for every block size. */
    static final String FIXED_SALT_STRING = "golden-salt-0123456789abcdefghij";
    /** 32 bytes as UTF-8. */
    static final String FIXED_IV_STRING = "golden-iv-0123456789abcdefghijkl";
    static final byte[] FIXED_SALT_BYTES = sequence(32, 7, 3);
    static final byte[] FIXED_IV_BYTES = sequence(32, 13, 5);
    /** Exactly 8 bytes (DES/3DES/RC2 block size). */
    static final String SALT_8 = "8bytes!!";
    /** Exactly 16 bytes (AES block size). */
    static final String SALT_16 = "sixteen-bytes-ok";
    /** Contains non-ASCII characters (UTF-8 encoded by StringFixedSaltGenerator). */
    static final String SALT_UNICODE = "s\u00E4lt-\u4E2D\u6587-\u00F1-0123456789";

    // Algorithms
    static final String MD5_DES = "PBEWithMD5AndDES";
    static final String MD5_3DES = "PBEWithMD5AndTripleDES";
    static final String SHA1_DESEDE = "PBEWithSHA1AndDESede";
    static final String SHA1_RC2_40 = "PBEWithSHA1AndRC2_40";
    static final String AES_256 = "PBEWithHMACSHA512AndAES_256";
    static final String AES_128 = "PBEWithHMACSHA256AndAES_128";
    static final String BC_AES_128 = "PBEWITHSHA256AND128BITAES-CBC-BC";

    // ---------------------------------------------------------------------
    // State
    // ---------------------------------------------------------------------

    private final File outputDir;
    private final List<GoldenVectorFamily> families = new ArrayList<GoldenVectorFamily>();
    private boolean replaying = false;


    public GoldenVectorGenerator(final File outputDir) {
        super();
        this.outputDir = outputDir;
    }


    /**
     * Entry point. Any failure (including a vector that does not round-trip)
     * propagates as an exception: non-zero exit code when run standalone,
     * build failure when run through <tt>exec:java</tt> (no
     * <tt>System.exit</tt>, which would kill the Maven JVM).
     */
    public static void main(final String[] args) throws Exception {
        final String dir = (args != null && args.length > 0 ? args[0] : DEFAULT_OUTPUT_DIR);
        try {
            final GoldenVectorGenerator generator = new GoldenVectorGenerator(new File(dir));
            generator.generate();
        } catch (final Exception e) {
            System.err.println("GOLDEN VECTOR GENERATION FAILED: " + e);
            throw e;
        }
    }


    /**
     * Generates, self-checks and writes all the families.
     */
    public void generate() throws IOException {
        checkOutputDir();

        generatePbeUtil(family(GoldenVectors.FAMILY_PBE_UTIL, new String[] {
                "Util encryptors: Basic/Strong/AES256 x Text/Binary/IntegerNumber/DecimalNumber.",
                "decryptOnly vectors are random-salt outputs of the util classes themselves.",
                "exact vectors use the Standard PBE engine configured exactly like the util",
                "class (mirrorOf) with fixed salt (and fixed IV for AES-256); those using",
                "PlainIncludedFixedSaltGenerator/IvGenerator have the util output format and",
                "are also decrypted by the util class (alsoCheckWith)." }));
        generatePbeEngine(family(GoldenVectors.FAMILY_PBE_ENGINE, new String[] {
                "Standard PBE engines (String, byte[], BigInteger, BigDecimal): defaults,",
                "JCE PBE algorithms, key obtention iterations, fixed salts of several sizes",
                "and kinds, fixed IVs, base64/hexadecimal output, random-salt decryptOnly",
                "vectors and NFC password normalisation (NFC/NFD passwords, same output)." }));
        generateDigest(family(GoldenVectors.FAMILY_DIGEST, new String[] {
                "StandardByteDigester / StandardStringDigester and util.digest.Digester:",
                "defaults, algorithms, iterations, salt sizes, inverted salt positions,",
                "lenient salt size check, unicode normalisation, base64/hexadecimal output,",
                "prefix/suffix, and random-salt verifyOnly vectors." }));
        generatePassword(family(GoldenVectors.FAMILY_PASSWORD, new String[] {
                "Basic/Strong/Configurable password encryptors: random-salt verifyOnly",
                "vectors, deterministic exact vectors (plain digest / zero salt) and exact",
                "mirrors of their digester configuration (alsoCheckWith)." }));
        generateRfc2307(family(GoldenVectors.FAMILY_RFC2307, new String[] {
                "RFC2307 password encryptors: {MD5} and {SHA} exact, {SMD5} and {SSHA}",
                "verifyOnly, plus exact StandardStringDigester mirrors of the salted ones." }));
        generatePropertiesEnc(family(GoldenVectors.FAMILY_PROPERTIES_ENC, new String[] {
                "ENC(...) property values: PropertyValueEncryptionUtils and",
                "EncryptableProperties with StringEncryptor and TextEncryptor, including",
                "the pre-existing values of props.properties and EncryptablePropertiesTest." }));
        generateBouncyCastle(family(GoldenVectors.FAMILY_BOUNCYCASTLE, new String[] {
                "Bouncy Castle (bcprov-jdk12 140) by provider instance (byProvider) and by",
                "registered provider name (byProviderName:BC): PBE algorithms and digests.",
                "Algorithms not available on the generating JDK are listed as unavailable." }));

        if (!this.outputDir.isDirectory() && !this.outputDir.mkdirs()) {
            throw new IOException("Cannot create output directory " + this.outputDir);
        }

        final List<File> written = new ArrayList<File>();
        for (int i = 0; i < this.families.size(); i++) {
            written.add(this.families.get(i).write(this.outputDir));
        }

        // Second self-check: replay everything from the files as written
        int total = 0;
        for (int i = 0; i < this.families.size(); i++) {
            final GoldenVectorFamily fam = this.families.get(i);
            final Properties loaded = GoldenVectors.load(written.get(i));
            if (!fam.getName().equals(loaded.getProperty(GoldenVectors.KEY_FAMILY))) {
                throw new IllegalStateException("Family name mismatch in " + written.get(i));
            }
            final List<GoldenVector> vectors = GoldenVectors.readVectors(loaded);
            if (vectors.size() != fam.getVectors().size()) {
                throw new IllegalStateException("Vector count mismatch in " + written.get(i));
            }
            for (int j = 0; j < vectors.size(); j++) {
                final GoldenVector reloaded = vectors.get(j);
                if (!reloaded.getFields().equals(fam.getVectors().get(j).getFields())) {
                    throw new IllegalStateException("Vector " + reloaded.getId()
                            + " does not reload identically from " + written.get(i));
                }
                GoldenVectorReplayer.replay(reloaded);
            }
            total += vectors.size();
        }

        writeMetadata();

        System.out.println("Golden vectors written to " + this.outputDir.getAbsolutePath());
        for (int i = 0; i < this.families.size(); i++) {
            final GoldenVectorFamily fam = this.families.get(i);
            System.out.println("  " + GoldenVectors.fileName(fam.getName()) + ": "
                    + fam.getVectors().size() + " vectors, "
                    + fam.getUnavailableCount() + " unavailable");
            for (int j = 0; j < fam.getUnavailable().size(); j++) {
                final Map<String, String> entry = fam.getUnavailable().get(j);
                System.out.println("      unavailable: " + entry.get(GoldenVectors.ID)
                        + " -> " + entry.get(GoldenVectors.ERROR));
            }
        }
        System.out.println("  total: " + total + " vectors, all self-checked.");
    }


    private void checkOutputDir() throws IOException {
        final String path = this.outputDir.getCanonicalPath().replace(File.separatorChar, '/');
        if (path.indexOf("/src/test/resources") >= 0 || path.indexOf("/src/main/") >= 0) {
            throw new IllegalArgumentException("Refusing to write golden vectors into source "
                    + "folder " + path + ": generate into target/ and copy curated files "
                    + "manually.");
        }
    }


    private GoldenVectorFamily family(final String name, final String[] description) {
        final GoldenVectorFamily fam = new GoldenVectorFamily(name, description);
        this.families.add(fam);
        return fam;
    }


    private void writeMetadata() throws IOException {
        final Map<String, String> meta = new LinkedHashMap<String, String>();
        final SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        meta.put("generated.date", format.format(new Date()));
        meta.put("generated.jdk", System.getProperty("java.version"));
        meta.put("generated.javaVendor", System.getProperty("java.vendor"));
        meta.put("generated.javaVmName", System.getProperty("java.vm.name"));
        meta.put("generated.javaVmVersion", System.getProperty("java.vm.version"));
        meta.put("generated.os", System.getProperty("os.name") + " "
                + System.getProperty("os.version") + " " + System.getProperty("os.arch"));
        meta.put("generated.sourceCommit", System.getProperty(SOURCE_COMMIT_PROPERTY, "unknown"));
        meta.put("generated.generator", GoldenVectorGenerator.class.getName());
        meta.put("generated.normalizer", isClassPresent("com.ibm.icu.text.Normalizer") ?
                "com.ibm.icu.text.Normalizer (icu4j on classpath)" : "java.text.Normalizer");
        final BouncyCastleProvider bc = new BouncyCastleProvider();
        meta.put("generated.bouncyCastle", bc.getName() + " " + bc.getVersion() + " - " + bc.getInfo());
        final StringBuffer names = new StringBuffer();
        for (int i = 0; i < this.families.size(); i++) {
            if (i > 0) {
                names.append(',');
            }
            names.append(this.families.get(i).getName());
        }
        meta.put("families", names.toString());
        for (int i = 0; i < this.families.size(); i++) {
            final GoldenVectorFamily fam = this.families.get(i);
            meta.put("family." + fam.getName() + ".vectorCount", String.valueOf(fam.getVectors().size()));
            meta.put("family." + fam.getName() + ".unavailableCount",
                    String.valueOf(fam.getUnavailableCount()));
        }
        final List<String> header = new ArrayList<String>();
        header.add("jasypt golden vectors - generation metadata");
        header.add("The only run-dependent values of the golden vector set are here and in the");
        header.add("random-salt (decryptOnly/verifyOnly) vectors.");
        GoldenVectorFamily.writeProperties(
                new File(this.outputDir, GoldenVectors.METADATA_FILE), header, meta);
    }


    private static boolean isClassPresent(final String className) {
        try {
            Class.forName(className);
            return true;
        } catch (final ClassNotFoundException e) {
            return false;
        }
    }


    /*
     * =====================================================================
     * Family: pbe-util
     * =====================================================================
     */

    private void generatePbeUtil(final GoldenVectorFamily fam) {
        final Class<?>[] textClasses = new Class<?>[] {
                BasicTextEncryptor.class, StrongTextEncryptor.class, AES256TextEncryptor.class };
        final Class<?>[] binaryClasses = new Class<?>[] {
                BasicBinaryEncryptor.class, StrongBinaryEncryptor.class, AES256BinaryEncryptor.class };
        final Class<?>[] integerClasses = new Class<?>[] {
                BasicIntegerNumberEncryptor.class, StrongIntegerNumberEncryptor.class,
                AES256IntegerNumberEncryptor.class };
        final Class<?>[] decimalClasses = new Class<?>[] {
                BasicDecimalNumberEncryptor.class, StrongDecimalNumberEncryptor.class,
                AES256DecimalNumberEncryptor.class };
        final String[] algorithms = new String[] { MD5_DES, MD5_3DES, AES_256 };

        for (int c = 0; c < 3; c++) {
            utilFamily(fam, textClasses[c], algorithms[c], TEXTS);
            utilFamily(fam, binaryClasses[c], algorithms[c], BINARIES);
            utilFamily(fam, integerClasses[c], algorithms[c], INTEGERS);
            utilFamily(fam, decimalClasses[c], algorithms[c], DECIMALS);
        }
    }


    private void utilFamily(final GoldenVectorFamily fam, final Class<?> utilClass,
            final String algorithm, final Object[] plaintexts) {
        final String name = utilClass.getSimpleName();
        final boolean aes = AES_256.equals(algorithm);
        for (int i = 0; i < plaintexts.length; i++) {
            // (a) random-salt outputs of the util class itself
            addUtil(fam, name + ".random." + (i + 1), utilClass, PASSWORD, plaintexts[i]);
            // (b) exact: mirror engine + plain-included fixed salt (util output format)
            Pbe spec = new Pbe().algorithm(algorithm).password(PASSWORD)
                    .salt(Salt.included(FIXED_SALT_BYTES));
            if (aes) {
                spec = spec.iv(Iv.included(FIXED_IV_BYTES));
            }
            addPbe(fam, name + ".mirror.includedSalt." + (i + 1), spec, plaintexts[i],
                    utilClass.getName(), utilClass.getName());
            // (c) exact: mirror engine + jasypt fixed salt (and fixed IV)
            Pbe fixed = new Pbe().algorithm(algorithm).password(PASSWORD)
                    .salt(Salt.string(FIXED_SALT_STRING));
            if (aes) {
                fixed = fixed.iv(Iv.string(FIXED_IV_STRING));
            }
            addPbe(fam, name + ".mirror.fixedSalt." + (i + 1), fixed, plaintexts[i],
                    utilClass.getName(), null);
        }
        // a few more random-salt outputs with other passwords
        addUtil(fam, name + ".random.password2", utilClass, PASSWORD_2, plaintexts[1]);
        addUtil(fam, name + ".random.passwordShort", utilClass, "x", plaintexts[1]);
        addUtil(fam, name + ".random.repeat", utilClass, PASSWORD, plaintexts[1]);
    }


    /*
     * =====================================================================
     * Family: pbe-engine
     * =====================================================================
     */

    private void generatePbeEngine(final GoldenVectorFamily fam) {

        // --- Engine defaults (no algorithm, no iterations set) ---
        final Object[] defaultPlaintexts = new Object[] {
                "Spain", UNICODE_TEXT, BINARIES[2], INTEGERS[4], DECIMALS[2] };
        for (int i = 0; i < defaultPlaintexts.length; i++) {
            final String type = typeOf(defaultPlaintexts[i]) + "." + (i + 1);
            addPbe(fam, "defaults." + type + ".stringFixedSalt",
                    new Pbe().password(PASSWORD).salt(Salt.string(FIXED_SALT_STRING)),
                    defaultPlaintexts[i], null, null);
            addPbe(fam, "defaults." + type + ".byteArrayFixedSalt",
                    new Pbe().password(PASSWORD).salt(Salt.bytes(FIXED_SALT_BYTES)),
                    defaultPlaintexts[i], null, null);
            addPbe(fam, "defaults." + type + ".includedSalt",
                    new Pbe().password(PASSWORD).salt(Salt.included(FIXED_SALT_BYTES)),
                    defaultPlaintexts[i], null, null);
            addPbe(fam, "defaults." + type + ".random",
                    new Pbe().password(PASSWORD), defaultPlaintexts[i], null, null);
        }
        addPbe(fam, "defaults.String.hexadecimal.stringFixedSalt",
                new Pbe().password(PASSWORD).salt(Salt.string(FIXED_SALT_STRING))
                .outputType(GoldenVectors.OUTPUT_HEXADECIMAL), "Spain", null, null);
        addPbe(fam, "defaults.String.base64Explicit.stringFixedSalt",
                new Pbe().password(PASSWORD).salt(Salt.string(FIXED_SALT_STRING))
                .outputType(GoldenVectors.OUTPUT_BASE64), "Spain", null, null);
        addPbe(fam, "defaults.String.hexadecimal.random",
                new Pbe().password(PASSWORD).outputType(GoldenVectors.OUTPUT_HEXADECIMAL),
                "Spain", null, null);
        for (int i = 0; i < TEXTS.length; i++) {
            addPbe(fam, "defaults.String.text" + (i + 1) + ".stringFixedSalt",
                    new Pbe().password(PASSWORD).salt(Salt.string(FIXED_SALT_STRING)),
                    TEXTS[i], null, null);
        }

        // --- Algorithms ---
        final String[] required = new String[] { MD5_DES, MD5_3DES, SHA1_DESEDE, SHA1_RC2_40, AES_256 };
        for (int i = 0; i < required.length; i++) {
            pbeAlgorithmMatrix(fam, required[i], GoldenVectors.PROVIDER_NONE);
        }
        final String[] optional = new String[] {
                AES_128, "PBEWithHMACSHA1AndAES_128", "PBEWithHMACSHA384AndAES_256",
                "PBEWithSHA1AndRC2_128", "PBEWithSHA1AndRC4_128", "PBEWithSHA1AndRC4_40" };
        for (int i = 0; i < optional.length; i++) {
            final String algorithm = optional[i];
            optional(fam, "algorithm." + algorithm, StandardPBEStringEncryptor.class.getName(),
                    algorithm, GoldenVectors.PROVIDER_NONE, new Runnable() {
                        public void run() {
                            pbeAlgorithmMatrix(fam, algorithm, GoldenVectors.PROVIDER_NONE);
                        }
                    });
        }

        // --- Iterations ---
        final int[] iterations = new int[] { 1, 1000, 5000 };
        final String[] iterAlgorithms = new String[] { null, MD5_3DES, AES_256 };
        for (int a = 0; a < iterAlgorithms.length; a++) {
            for (int i = 0; i < iterations.length; i++) {
                final String alg = iterAlgorithms[a];
                final String label = (alg == null ? "default" : alg);
                Pbe spec = new Pbe().algorithm(alg).password(PASSWORD)
                        .salt(Salt.string(FIXED_SALT_STRING)).iterations(iterations[i]);
                Pbe random = new Pbe().algorithm(alg).password(PASSWORD).iterations(iterations[i]);
                if (AES_256.equals(alg)) {
                    spec = spec.iv(Iv.string(FIXED_IV_STRING));
                    random = random.iv(Iv.random());
                }
                addPbe(fam, "iterations." + label + "." + iterations[i] + ".String", spec,
                        UNICODE_TEXT, null, null);
                addPbe(fam, "iterations." + label + "." + iterations[i] + ".bytes", spec,
                        BINARIES[3], null, null);
                addPbe(fam, "iterations." + label + "." + iterations[i] + ".random", random,
                        UNICODE_TEXT, null, null);
            }
        }

        // --- Salt sizes and kinds (PBE salt size == cipher block size) ---
        addPbe(fam, "salt.des.exact8", new Pbe().algorithm(MD5_DES).password(PASSWORD)
                .salt(Salt.string(SALT_8)), "Spain", null, null);
        addPbe(fam, "salt.des.longer16.truncated", new Pbe().algorithm(MD5_DES).password(PASSWORD)
                .salt(Salt.string(SALT_16)), "Spain", null, null);
        addPbe(fam, "salt.des.unicode.truncated", new Pbe().algorithm(MD5_DES).password(PASSWORD)
                .salt(Salt.string(SALT_UNICODE)), "Spain", null, null);
        addPbe(fam, "salt.des.bytes8", new Pbe().algorithm(MD5_DES).password(PASSWORD)
                .salt(Salt.bytes(sequence(8, 3, 1))), "Spain", null, null);
        addPbe(fam, "salt.aes.exact16", new Pbe().algorithm(AES_256).password(PASSWORD)
                .salt(Salt.string(SALT_16)).iv(Iv.string(SALT_16)), "Spain", null, null);
        addPbe(fam, "salt.aes.unicode", new Pbe().algorithm(AES_256).password(PASSWORD)
                .salt(Salt.string(SALT_UNICODE)).iv(Iv.string(FIXED_IV_STRING)), "Spain", null, null);
        addPbe(fam, "salt.aes.bytes32.ivBytes32", new Pbe().algorithm(AES_256).password(PASSWORD)
                .salt(Salt.bytes(FIXED_SALT_BYTES)).iv(Iv.bytes(FIXED_IV_BYTES)), "Spain", null, null);
        addPbe(fam, "salt.aes.bytes16.ivBytes16", new Pbe().algorithm(AES_256).password(PASSWORD)
                .salt(Salt.bytes(sequence(16, 5, 9))).iv(Iv.bytes(sequence(16, 11, 2))),
                BINARIES[4], null, null);
        addPbe(fam, "salt.aes.fixedSalt.randomIv", new Pbe().algorithm(AES_256).password(PASSWORD)
                .salt(Salt.string(FIXED_SALT_STRING)).iv(Iv.random()), "Spain", null, null);
        addPbe(fam, "salt.aes.includedSalt.includedIv.hex", new Pbe().algorithm(AES_256)
                .password(PASSWORD).salt(Salt.included(FIXED_SALT_BYTES))
                .iv(Iv.included(FIXED_IV_BYTES)).outputType(GoldenVectors.OUTPUT_HEXADECIMAL),
                UNICODE_TEXT, null, null);
        addPbe(fam, "salt.des.random.explicitIvGeneratorNone", new Pbe().algorithm(MD5_DES)
                .password(PASSWORD).iv(Iv.none()), "Spain", null, null);

        // --- Passwords (the JDK PBE key factories only accept ASCII passwords) ---
        final String[] passwords = new String[] { PASSWORD_2, "x", "a b c=d:e#f!g\\h~" };
        for (int i = 0; i < passwords.length; i++) {
            addPbe(fam, "password." + (i + 1) + ".des", new Pbe().algorithm(MD5_DES)
                    .password(passwords[i]).salt(Salt.string(FIXED_SALT_STRING)), "Spain", null, null);
            addPbe(fam, "password." + (i + 1) + ".aes", new Pbe().algorithm(AES_256)
                    .password(passwords[i]).salt(Salt.string(FIXED_SALT_STRING))
                    .iv(Iv.string(FIXED_IV_STRING)), "Spain", null, null);
            addPbe(fam, "password." + (i + 1) + ".random", new Pbe().algorithm(MD5_DES)
                    .password(passwords[i]), "Spain", null, null);
        }
        // Non-ASCII passwords: expected to be rejected by the JDK provider (recorded as
        // unavailable); covered through Bouncy Castle in the bouncycastle family.
        final String[] jdkAlgorithms = new String[] { MD5_DES, AES_256 };
        for (int a = 0; a < jdkAlgorithms.length; a++) {
            final String alg = jdkAlgorithms[a];
            optional(fam, "password.unicode." + alg, StandardPBEStringEncryptor.class.getName(), alg,
                    GoldenVectors.PROVIDER_NONE, new Runnable() {
                        public void run() {
                            Pbe spec = new Pbe().algorithm(alg).password(PASSWORD_UNICODE)
                                    .salt(Salt.string(FIXED_SALT_STRING));
                            if (isJdkAes(alg)) {
                                spec = spec.iv(Iv.string(FIXED_IV_STRING));
                            }
                            addPbe(fam, "password.unicode." + alg, spec, "Spain", null, null);
                        }
                    });
            // --- NFC normalisation of passwords ---
            optional(fam, "nfc." + alg, StandardPBEStringEncryptor.class.getName(), alg,
                    GoldenVectors.PROVIDER_NONE, new Runnable() {
                        public void run() {
                            pbeNfc(fam, alg, GoldenVectors.PROVIDER_NONE);
                        }
                    });
        }
    }


    /**
     * NFC normalisation of PBE passwords: the precomposed and the combining forms
     * of the same password must produce identical results.
     */
    private void pbeNfc(final GoldenVectorFamily fam, final String algorithm, final String provider) {
        final String prefix = "nfc." + algorithm + "." + providerLabel(provider);
        Pbe nfc = new Pbe().algorithm(algorithm).provider(provider).password(NFC_TEXT)
                .salt(Salt.string(FIXED_SALT_STRING));
        Pbe nfd = new Pbe().algorithm(algorithm).provider(provider).password(NFD_TEXT)
                .salt(Salt.string(FIXED_SALT_STRING));
        if (isJdkAes(algorithm)) {
            nfc = nfc.iv(Iv.string(FIXED_IV_STRING));
            nfd = nfd.iv(Iv.string(FIXED_IV_STRING));
        }
        final GoldenVector vNfc = addPbe(fam, prefix + ".precomposedPassword", nfc,
                "normalized", null, null);
        final GoldenVector vNfd = addPbe(fam, prefix + ".combiningPassword", nfd,
                "normalized", null, null);
        if (!vNfc.get(GoldenVectors.EXPECTED).equals(vNfd.get(GoldenVectors.EXPECTED))) {
            throw new IllegalStateException("NFC normalisation: NFC and NFD passwords produce "
                    + "different outputs for " + algorithm + " (" + provider + ")");
        }
        // random salt: encrypted with the NFC password, recorded with the NFD one
        final Pbe randomNfc = new Pbe().algorithm(algorithm).provider(provider).password(NFC_TEXT);
        if (isJdkAes(algorithm)) {
            randomNfc.iv(Iv.random());
        }
        final GoldenVector cross = vector(prefix + ".random.encryptedWithPrecomposed",
                GoldenVectors.KIND_DECRYPT_ONLY, StandardPBEStringEncryptor.class.getName());
        randomNfc.record(cross);
        cross.set(GoldenVectors.PASSWORD, NFD_TEXT);
        cross.set(GoldenVectors.NOTE, "Encrypted with the precomposed (NFC) form of the password; "
                + "must decrypt with the combining (NFD) form.");
        setPlaintext(cross, "normalized");
        cross.set(GoldenVectors.EXPECTED, stringEncryptor(randomNfc).encrypt("normalized"));
        add(fam, cross);
    }


    /**
     * Full matrix for one PBE algorithm (fixed salt/IV exact + random-salt).
     */
    private void pbeAlgorithmMatrix(final GoldenVectorFamily fam, final String algorithm,
            final String provider) {
        final boolean aes = isJdkAes(algorithm);
        final String prefix = "algorithm." + algorithm + "." + providerLabel(provider);
        Pbe fixed = new Pbe().algorithm(algorithm).provider(provider).password(PASSWORD)
                .salt(Salt.string(FIXED_SALT_STRING));
        Pbe fixedBytes = new Pbe().algorithm(algorithm).provider(provider).password(PASSWORD)
                .salt(Salt.bytes(FIXED_SALT_BYTES));
        Pbe included = new Pbe().algorithm(algorithm).provider(provider).password(PASSWORD)
                .salt(Salt.included(FIXED_SALT_BYTES));
        Pbe random = new Pbe().algorithm(algorithm).provider(provider).password(PASSWORD);
        if (aes) {
            fixed = fixed.iv(Iv.string(FIXED_IV_STRING));
            fixedBytes = fixedBytes.iv(Iv.bytes(FIXED_IV_BYTES));
            included = included.iv(Iv.included(FIXED_IV_BYTES));
            random = random.iv(Iv.random());
        }
        final String[] outputs = new String[] { GoldenVectors.OUTPUT_BASE64, GoldenVectors.OUTPUT_HEXADECIMAL };
        for (int o = 0; o < outputs.length; o++) {
            addPbe(fam, prefix + ".String." + outputs[o] + ".fixedSalt",
                    fixed.copy().outputType(outputs[o]), UNICODE_TEXT, null, null);
            addPbe(fam, prefix + ".String." + outputs[o] + ".fixedSalt.empty",
                    fixed.copy().outputType(outputs[o]), "", null, null);
            addPbe(fam, prefix + ".String." + outputs[o] + ".includedSalt",
                    included.copy().outputType(outputs[o]), "Spain", null, null);
            addPbe(fam, prefix + ".String." + outputs[o] + ".random",
                    random.copy().outputType(outputs[o]), UNICODE_TEXT, null, null);
        }
        addPbe(fam, prefix + ".String.long.fixedSalt", fixed, LONG_TEXT, null, null);
        addPbe(fam, prefix + ".bytes.fixedSalt", fixedBytes, BINARIES[3], null, null);
        addPbe(fam, prefix + ".bytes.fixedSalt.empty", fixedBytes, BINARIES[0], null, null);
        addPbe(fam, prefix + ".bytes.includedSalt", included, BINARIES[4], null, null);
        addPbe(fam, prefix + ".bytes.random", random, BINARIES[4], null, null);
        addPbe(fam, prefix + ".BigInteger.fixedSalt", fixed, INTEGERS[5], null, null);
        addPbe(fam, prefix + ".BigInteger.fixedSalt.negative", fixed, INTEGERS[4], null, null);
        addPbe(fam, prefix + ".BigInteger.random", random, INTEGERS[6], null, null);
        addPbe(fam, prefix + ".BigDecimal.fixedSalt", fixed, DECIMALS[2], null, null);
        addPbe(fam, prefix + ".BigDecimal.fixedSalt.scale", fixed, DECIMALS[6], null, null);
        addPbe(fam, prefix + ".BigDecimal.random", random, DECIMALS[3], null, null);
    }


    /*
     * =====================================================================
     * Family: digest
     * =====================================================================
     */

    private void generateDigest(final GoldenVectorFamily fam) {

        // --- Defaults (MD5, 8 byte salt, 1000 iterations) ---
        for (int i = 0; i < TEXTS.length; i++) {
            addDigest(fam, "defaults.String.fixedSalt.text" + (i + 1),
                    new Dig().salt(Salt.string(FIXED_SALT_STRING)), TEXTS[i], null, null);
        }
        for (int i = 0; i < BINARIES.length; i++) {
            addDigest(fam, "defaults.bytes.fixedSalt.binary" + (i + 1),
                    new Dig().salt(Salt.bytes(FIXED_SALT_BYTES)), BINARIES[i], null, null);
        }
        addDigest(fam, "defaults.String.includedSalt", new Dig().salt(Salt.included(FIXED_SALT_BYTES)),
                UNICODE_TEXT, null, null);
        addDigest(fam, "defaults.bytes.includedSalt", new Dig().salt(Salt.included(FIXED_SALT_BYTES)),
                BINARIES[2], null, null);
        addDigest(fam, "defaults.String.hexadecimal.fixedSalt", new Dig().salt(Salt.string(FIXED_SALT_STRING))
                .outputType(GoldenVectors.OUTPUT_HEXADECIMAL), UNICODE_TEXT, null, null);
        addDigest(fam, "defaults.String.base64Explicit.fixedSalt", new Dig().salt(Salt.string(FIXED_SALT_STRING))
                .outputType(GoldenVectors.OUTPUT_BASE64), UNICODE_TEXT, null, null);
        addDigest(fam, "defaults.String.random", new Dig(), UNICODE_TEXT, null, null);
        addDigest(fam, "defaults.String.hexadecimal.random",
                new Dig().outputType(GoldenVectors.OUTPUT_HEXADECIMAL), UNICODE_TEXT, null, null);
        addDigest(fam, "defaults.bytes.random", new Dig(), BINARIES[3], null, null);

        // --- Algorithms ---
        final String[] algorithms = new String[] { "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512" };
        for (int a = 0; a < algorithms.length; a++) {
            digestAlgorithmMatrix(fam, algorithms[a], GoldenVectors.PROVIDER_NONE);
        }
        final String[] optionalAlgorithms = new String[] { "MD2", "SHA-224", "SHA" };
        for (int a = 0; a < optionalAlgorithms.length; a++) {
            final String algorithm = optionalAlgorithms[a];
            optional(fam, "algorithm." + algorithm, StandardStringDigester.class.getName(),
                    algorithm, GoldenVectors.PROVIDER_NONE, new Runnable() {
                        public void run() {
                            digestAlgorithmMatrix(fam, algorithm, GoldenVectors.PROVIDER_NONE);
                        }
                    });
        }

        // --- Iterations x salt sizes ---
        final int[] iterations = new int[] { 1, 1000, 5000 };
        final int[] saltSizes = new int[] { 0, 8, 16 };
        final String[] matrixAlgorithms = new String[] { "SHA-256", "MD5" };
        for (int a = 0; a < matrixAlgorithms.length; a++) {
            for (int i = 0; i < iterations.length; i++) {
                for (int s = 0; s < saltSizes.length; s++) {
                    final String label = "matrix." + matrixAlgorithms[a] + ".iter" + iterations[i]
                            + ".salt" + saltSizes[s];
                    final Dig base = new Dig().algorithm(matrixAlgorithms[a])
                            .iterations(iterations[i]).saltSize(saltSizes[s]);
                    addDigest(fam, label + ".String.fixedSalt",
                            base.copy().salt(Salt.string(FIXED_SALT_STRING)), "Spain", null, null);
                    addDigest(fam, label + ".bytes.fixedSalt",
                            base.copy().salt(Salt.bytes(FIXED_SALT_BYTES)), BINARIES[2], null, null);
                    addDigest(fam, label + ".String.random", base.copy(), "Spain", null, null);
                }
            }
        }

        // --- Inverted salt positions ---
        final boolean[][] inversions = new boolean[][] {
                { true, false }, { false, true }, { true, true }, { false, false } };
        for (int i = 0; i < inversions.length; i++) {
            final boolean msg = inversions[i][0];
            final boolean res = inversions[i][1];
            final String label = "invert.message" + msg + ".result" + res;
            final Dig base = new Dig().invertSaltInMessage(msg).invertSaltInResult(res);
            addDigest(fam, label + ".String.fixedSalt",
                    base.copy().salt(Salt.string(FIXED_SALT_STRING)), UNICODE_TEXT, null, null);
            addDigest(fam, label + ".String.includedSalt",
                    base.copy().salt(Salt.included(FIXED_SALT_BYTES)), UNICODE_TEXT, null, null);
            addDigest(fam, label + ".bytes.includedSalt",
                    base.copy().salt(Salt.included(FIXED_SALT_BYTES)), BINARIES[3], null, null);
            addDigest(fam, label + ".SHA-256.salt16.String.includedSalt",
                    base.copy().algorithm("SHA-256").saltSize(16).salt(Salt.included(FIXED_SALT_BYTES)),
                    "Spain", null, null);
            addDigest(fam, label + ".String.random", base.copy(), UNICODE_TEXT, null, null);
            addDigest(fam, label + ".bytes.random", base.copy(), BINARIES[3], null, null);
        }

        // --- Lenient salt size check (requires a salt generator that includes the salt) ---
        addDigest(fam, "lenient.true.String.includedSalt",
                new Dig().lenient(true).salt(Salt.included(FIXED_SALT_BYTES)), "Spain", null, null);
        addDigest(fam, "lenient.true.bytes.includedSalt",
                new Dig().lenient(true).salt(Salt.included(FIXED_SALT_BYTES)), BINARIES[2], null, null);
        addDigest(fam, "lenient.false.String.includedSalt",
                new Dig().lenient(false).salt(Salt.included(FIXED_SALT_BYTES)), "Spain", null, null);
        addDigest(fam, "lenient.true.inverted.SHA-1.String.includedSalt",
                new Dig().algorithm("SHA-1").iterations(1).lenient(true).invertSaltInMessage(true)
                .invertSaltInResult(true).salt(Salt.included(FIXED_SALT_BYTES)), "Spain", null, null);
        addDigest(fam, "lenient.true.String.random", new Dig().lenient(true), "Spain", null, null);
        // Digest made with a 16-byte salt, verified by a lenient digester configured with 8
        final StandardStringDigester salt16 = new StandardStringDigester();
        salt16.setSaltSizeBytes(16);
        final String salt16Digest = salt16.digest("Spain");
        final GoldenVector lenientCross = vector("lenient.true.saltSizeMismatch.verify",
                GoldenVectors.KIND_VERIFY_ONLY, StandardStringDigester.class.getName());
        lenientCross.set(GoldenVectors.SALT_SIZE, 8);
        lenientCross.set(GoldenVectors.LENIENT_SALT_SIZE_CHECK, true);
        lenientCross.set(GoldenVectors.NOTE, "Digest produced with a 16-byte random salt; a lenient "
                + "digester configured with 8 bytes must still verify it.");
        setPlaintext(lenientCross, "Spain");
        lenientCross.set(GoldenVectors.EXPECTED, salt16Digest);
        add(fam, lenientCross);

        // --- Unicode normalisation ---
        final GoldenVector nfc = addDigest(fam, "unicode.normalized.precomposed",
                new Dig().salt(Salt.string(FIXED_SALT_STRING)), NFC_TEXT, null, null);
        final GoldenVector nfd = addDigest(fam, "unicode.normalized.combining",
                new Dig().salt(Salt.string(FIXED_SALT_STRING)), NFD_TEXT, null, null);
        final GoldenVector nfcIgnored = addDigest(fam, "unicode.ignored.precomposed",
                new Dig().unicodeIgnored(true).salt(Salt.string(FIXED_SALT_STRING)), NFC_TEXT, null, null);
        final GoldenVector nfdIgnored = addDigest(fam, "unicode.ignored.combining",
                new Dig().unicodeIgnored(true).salt(Salt.string(FIXED_SALT_STRING)), NFD_TEXT, null, null);
        addDigest(fam, "unicode.ignored.false.explicit",
                new Dig().unicodeIgnored(false).salt(Salt.string(FIXED_SALT_STRING)), NFD_TEXT, null, null);
        addDigest(fam, "unicode.ignored.combining.random",
                new Dig().unicodeIgnored(true), NFD_TEXT, null, null);
        if (!nfc.get(GoldenVectors.EXPECTED).equals(nfd.get(GoldenVectors.EXPECTED))) {
            throw new IllegalStateException("NFC normalisation: NFC and NFD messages digest differently");
        }
        if (nfcIgnored.get(GoldenVectors.EXPECTED).equals(nfdIgnored.get(GoldenVectors.EXPECTED))) {
            throw new IllegalStateException("unicodeNormalizationIgnored had no effect");
        }
        if (!nfc.get(GoldenVectors.EXPECTED).equals(nfcIgnored.get(GoldenVectors.EXPECTED))) {
            throw new IllegalStateException("NFC message must digest identically with or without normalisation");
        }

        // --- Prefix / suffix ---
        addDigest(fam, "prefixSuffix.fixedSalt", new Dig().prefix("{PRE}").suffix("{SUF}")
                .salt(Salt.string(FIXED_SALT_STRING)), "Spain", null, null);
        addDigest(fam, "prefix.hexadecimal.fixedSalt", new Dig().prefix("$md5$")
                .outputType(GoldenVectors.OUTPUT_HEXADECIMAL).salt(Salt.string(FIXED_SALT_STRING)),
                "Spain", null, null);
        addDigest(fam, "prefixSuffix.random", new Dig().prefix("[").suffix("]"), "Spain", null, null);

        // --- util.digest.Digester ---
        final String[] digesterAlgorithms = new String[] { null, "MD5", "SHA-1", "SHA-256", "SHA-512" };
        for (int a = 0; a < digesterAlgorithms.length; a++) {
            for (int i = 0; i < BINARIES.length; i++) {
                addUtilDigester(fam, "utilDigester." + (digesterAlgorithms[a] == null ? "default"
                        : digesterAlgorithms[a]) + ".binary" + (i + 1), digesterAlgorithms[a],
                        GoldenVectors.PROVIDER_NONE, BINARIES[i]);
            }
        }
    }


    private void digestAlgorithmMatrix(final GoldenVectorFamily fam, final String algorithm,
            final String provider) {
        final String prefix = "algorithm." + algorithm + "." + providerLabel(provider);
        final Dig base = new Dig().algorithm(algorithm).provider(provider);
        addDigest(fam, prefix + ".String.base64.fixedSalt",
                base.copy().salt(Salt.string(FIXED_SALT_STRING)), UNICODE_TEXT, null, null);
        addDigest(fam, prefix + ".String.hexadecimal.fixedSalt",
                base.copy().salt(Salt.string(FIXED_SALT_STRING))
                .outputType(GoldenVectors.OUTPUT_HEXADECIMAL), UNICODE_TEXT, null, null);
        addDigest(fam, prefix + ".String.empty.fixedSalt",
                base.copy().salt(Salt.string(FIXED_SALT_STRING)), "", null, null);
        addDigest(fam, prefix + ".String.includedSalt",
                base.copy().salt(Salt.included(FIXED_SALT_BYTES)), "Spain", null, null);
        addDigest(fam, prefix + ".bytes.fixedSalt",
                base.copy().salt(Salt.bytes(FIXED_SALT_BYTES)), BINARIES[3], null, null);
        addDigest(fam, prefix + ".bytes.noSalt.iter1",
                base.copy().saltSize(0).iterations(1), BINARIES[2], null, null);
        addDigest(fam, prefix + ".String.random", base.copy(), UNICODE_TEXT, null, null);
        addDigest(fam, prefix + ".String.hexadecimal.random",
                base.copy().outputType(GoldenVectors.OUTPUT_HEXADECIMAL), UNICODE_TEXT, null, null);
        addDigest(fam, prefix + ".bytes.random", base.copy(), BINARIES[3], null, null);
    }


    /*
     * =====================================================================
     * Family: password
     * =====================================================================
     */

    private void generatePassword(final GoldenVectorFamily fam) {
        final String[] passwords = new String[] { "Spain", "", UNICODE_TEXT, NFD_TEXT, LONG_TEXT };

        for (int i = 0; i < passwords.length; i++) {
            final int n = i + 1;
            addPasswordEncryptor(fam, "Basic.random." + n, new BasicPasswordEncryptor(),
                    vector("Basic.random." + n, GoldenVectors.KIND_VERIFY_ONLY,
                            BasicPasswordEncryptor.class.getName()), passwords[i], false);
            addPasswordEncryptor(fam, "Strong.random." + n, new StrongPasswordEncryptor(),
                    vector("Strong.random." + n, GoldenVectors.KIND_VERIFY_ONLY,
                            StrongPasswordEncryptor.class.getName()), passwords[i], false);
            // exact mirrors (same digester configuration, plain-included fixed salt)
            addDigest(fam, "Basic.mirror.includedSalt." + n,
                    new Dig().salt(Salt.included(FIXED_SALT_BYTES)), passwords[i],
                    BasicPasswordEncryptor.class.getName(), BasicPasswordEncryptor.class.getName());
            addDigest(fam, "Strong.mirror.includedSalt." + n,
                    new Dig().algorithm("SHA-256").iterations(100000).saltSize(16)
                    .salt(Salt.included(FIXED_SALT_BYTES)), passwords[i],
                    StrongPasswordEncryptor.class.getName(), StrongPasswordEncryptor.class.getName());
        }
        addDigest(fam, "Basic.mirror.fixedSalt", new Dig().salt(Salt.string(FIXED_SALT_STRING)),
                "Spain", BasicPasswordEncryptor.class.getName(), null);
        addDigest(fam, "Strong.mirror.fixedSalt", new Dig().algorithm("SHA-256").iterations(100000)
                .saltSize(16).salt(Salt.string(FIXED_SALT_STRING)), "Spain",
                StrongPasswordEncryptor.class.getName(), null);

        // --- ConfigurablePasswordEncryptor ---
        final String[] algorithms = new String[] { null, "MD5", "SHA-1", "SHA-256", "SHA-512" };
        final String[] outputs = new String[] { null, GoldenVectors.OUTPUT_BASE64, GoldenVectors.OUTPUT_HEXADECIMAL };
        final boolean[] plainDigests = new boolean[] { true, false };
        for (int a = 0; a < algorithms.length; a++) {
            for (int o = 0; o < outputs.length; o++) {
                for (int p = 0; p < plainDigests.length; p++) {
                    final String algorithm = algorithms[a];
                    final String output = outputs[o];
                    final boolean plain = plainDigests[p];
                    final String id = "Configurable." + (algorithm == null ? "default" : algorithm)
                            + "." + (output == null ? "defaultOutput" : output)
                            + ".plainDigest" + plain;
                    final ConfigurablePasswordEncryptor pe = new ConfigurablePasswordEncryptor();
                    final GoldenVector v = vector(id, plain ? GoldenVectors.KIND_EXACT
                            : GoldenVectors.KIND_VERIFY_ONLY, ConfigurablePasswordEncryptor.class.getName());
                    if (algorithm != null) {
                        pe.setAlgorithm(algorithm);
                        v.set(GoldenVectors.ALGORITHM, algorithm);
                    }
                    pe.setPlainDigest(plain);
                    v.set(GoldenVectors.PLAIN_DIGEST, plain);
                    if (output != null) {
                        pe.setStringOutputType(output);
                        v.set(GoldenVectors.OUTPUT_TYPE, output);
                    }
                    addPasswordEncryptor(fam, id, pe, v, UNICODE_TEXT, plain);
                }
            }
        }
        // no setter at all (defaults: MD5, 8-byte random salt, 1000 iterations)
        addPasswordEncryptor(fam, "Configurable.noSetters.random", new ConfigurablePasswordEncryptor(),
                vector("Configurable.noSetters.random", GoldenVectors.KIND_VERIFY_ONLY,
                        ConfigurablePasswordEncryptor.class.getName()), "Spain", false);
        // iterations through a DigesterConfig (Configurable has no iterations setter)
        final int[] configIterations = new int[] { 1, 1000, 5000 };
        for (int i = 0; i < configIterations.length; i++) {
            for (int s = 0; s < 2; s++) {
                final int saltSize = (s == 0 ? 0 : 8);
                final String id = "Configurable.config.iter" + configIterations[i] + ".salt" + saltSize
                        + ".SHA-256";
                final ConfigurablePasswordEncryptor pe = new ConfigurablePasswordEncryptor();
                final SimpleDigesterConfig config = new SimpleDigesterConfig();
                config.setIterations(Integer.valueOf(configIterations[i]));
                config.setSaltSizeBytes(Integer.valueOf(saltSize));
                pe.setConfig(config);
                pe.setAlgorithm("SHA-256");
                final GoldenVector v = vector(id, saltSize == 0 ? GoldenVectors.KIND_EXACT
                        : GoldenVectors.KIND_VERIFY_ONLY, ConfigurablePasswordEncryptor.class.getName());
                v.set(GoldenVectors.CONFIG_ITERATIONS, configIterations[i]);
                v.set(GoldenVectors.CONFIG_SALT_SIZE, saltSize);
                v.set(GoldenVectors.ALGORITHM, "SHA-256");
                addPasswordEncryptor(fam, id, pe, v, "Spain", saltSize == 0);
            }
        }
        // exact mirrors of Configurable's default configuration, checked by Configurable itself
        addDigest(fam, "Configurable.mirror.includedSalt.base64",
                new Dig().salt(Salt.included(FIXED_SALT_BYTES)), "Spain",
                ConfigurablePasswordEncryptor.class.getName(), ConfigurablePasswordEncryptor.class.getName());
        addDigest(fam, "Configurable.mirror.includedSalt.hexadecimal",
                new Dig().outputType(GoldenVectors.OUTPUT_HEXADECIMAL).salt(Salt.included(FIXED_SALT_BYTES)),
                "Spain", ConfigurablePasswordEncryptor.class.getName(),
                ConfigurablePasswordEncryptor.class.getName());
    }


    /*
     * =====================================================================
     * Family: rfc2307
     * =====================================================================
     */

    private void generateRfc2307(final GoldenVectorFamily fam) {
        final String[] passwords = new String[] { "Spain", "secret", "", UNICODE_TEXT, NFD_TEXT, LONG_TEXT };
        final String[] outputs = new String[] { null, GoldenVectors.OUTPUT_HEXADECIMAL };

        for (int i = 0; i < passwords.length; i++) {
            for (int o = 0; o < outputs.length; o++) {
                final String output = outputs[o];
                final String suffix = (output == null ? "default" : output) + "." + (i + 1);

                // {MD5} / {SHA}: deterministic
                final RFC2307MD5PasswordEncryptor md5 = new RFC2307MD5PasswordEncryptor();
                final RFC2307SHAPasswordEncryptor sha = new RFC2307SHAPasswordEncryptor();
                // {SMD5} / {SSHA}: random salt
                final RFC2307SMD5PasswordEncryptor smd5 = new RFC2307SMD5PasswordEncryptor();
                final RFC2307SSHAPasswordEncryptor ssha = new RFC2307SSHAPasswordEncryptor();
                final GoldenVector vMd5 = vector("MD5." + suffix, GoldenVectors.KIND_EXACT,
                        RFC2307MD5PasswordEncryptor.class.getName());
                final GoldenVector vSha = vector("SHA." + suffix, GoldenVectors.KIND_EXACT,
                        RFC2307SHAPasswordEncryptor.class.getName());
                final GoldenVector vSmd5 = vector("SMD5." + suffix, GoldenVectors.KIND_VERIFY_ONLY,
                        RFC2307SMD5PasswordEncryptor.class.getName());
                final GoldenVector vSsha = vector("SSHA." + suffix, GoldenVectors.KIND_VERIFY_ONLY,
                        RFC2307SSHAPasswordEncryptor.class.getName());
                if (output != null) {
                    md5.setStringOutputType(output);
                    sha.setStringOutputType(output);
                    smd5.setStringOutputType(output);
                    ssha.setStringOutputType(output);
                    vMd5.set(GoldenVectors.OUTPUT_TYPE, output);
                    vSha.set(GoldenVectors.OUTPUT_TYPE, output);
                    vSmd5.set(GoldenVectors.OUTPUT_TYPE, output);
                    vSsha.set(GoldenVectors.OUTPUT_TYPE, output);
                }
                addPasswordEncryptor(fam, "MD5." + suffix, md5, vMd5, passwords[i], true);
                addPasswordEncryptor(fam, "SHA." + suffix, sha, vSha, passwords[i], true);
                addPasswordEncryptor(fam, "SMD5." + suffix, smd5, vSmd5, passwords[i], false);
                addPasswordEncryptor(fam, "SSHA." + suffix, ssha, vSsha, passwords[i], false);

                // exact mirrors
                addDigest(fam, "MD5.mirror." + suffix, rfcDig("MD5", "{MD5}", 0, false, output),
                        passwords[i], RFC2307MD5PasswordEncryptor.class.getName(),
                        RFC2307MD5PasswordEncryptor.class.getName());
                addDigest(fam, "SHA.mirror." + suffix, rfcDig("SHA-1", "{SHA}", 0, false, output),
                        passwords[i], RFC2307SHAPasswordEncryptor.class.getName(),
                        RFC2307SHAPasswordEncryptor.class.getName());
                addDigest(fam, "SMD5.mirror.includedSalt." + suffix,
                        rfcDig("MD5", "{SMD5}", 8, true, output).salt(Salt.included(FIXED_SALT_BYTES)),
                        passwords[i], RFC2307SMD5PasswordEncryptor.class.getName(),
                        RFC2307SMD5PasswordEncryptor.class.getName());
                addDigest(fam, "SSHA.mirror.includedSalt." + suffix,
                        rfcDig("SHA-1", "{SSHA}", 8, true, output).salt(Salt.included(FIXED_SALT_BYTES)),
                        passwords[i], RFC2307SSHAPasswordEncryptor.class.getName(),
                        RFC2307SSHAPasswordEncryptor.class.getName());
            }
        }

        // other salt sizes (lenient check: the class accepts any salt size)
        final int[] saltSizes = new int[] { 4, 16 };
        for (int s = 0; s < saltSizes.length; s++) {
            final int size = saltSizes[s];
            final RFC2307SMD5PasswordEncryptor smd5 = new RFC2307SMD5PasswordEncryptor();
            smd5.setSaltSizeBytes(size);
            final GoldenVector vSmd5 = vector("SMD5.saltSize" + size, GoldenVectors.KIND_VERIFY_ONLY,
                    RFC2307SMD5PasswordEncryptor.class.getName()).set(GoldenVectors.SALT_SIZE, size);
            addPasswordEncryptor(fam, "SMD5.saltSize" + size, smd5, vSmd5, "Spain", false);
            final RFC2307SSHAPasswordEncryptor ssha = new RFC2307SSHAPasswordEncryptor();
            ssha.setSaltSizeBytes(size);
            final GoldenVector vSsha = vector("SSHA.saltSize" + size, GoldenVectors.KIND_VERIFY_ONLY,
                    RFC2307SSHAPasswordEncryptor.class.getName()).set(GoldenVectors.SALT_SIZE, size);
            addPasswordEncryptor(fam, "SSHA.saltSize" + size, ssha, vSsha, "Spain", false);
            addDigest(fam, "SMD5.mirror.includedSalt.saltSize" + size,
                    rfcDig("MD5", "{SMD5}", size, true, null).salt(Salt.included(FIXED_SALT_BYTES)),
                    "Spain", RFC2307SMD5PasswordEncryptor.class.getName(),
                    RFC2307SMD5PasswordEncryptor.class.getName());
            addDigest(fam, "SSHA.mirror.includedSalt.saltSize" + size,
                    rfcDig("SHA-1", "{SSHA}", size, true, null).salt(Salt.included(FIXED_SALT_BYTES)),
                    "Spain", RFC2307SSHAPasswordEncryptor.class.getName(),
                    RFC2307SSHAPasswordEncryptor.class.getName());
        }
        // A 4-byte-salt SSHA (as produced by e.g. OpenLDAP) verified by the default (8 byte) class
        final RFC2307SSHAPasswordEncryptor ssha4 = new RFC2307SSHAPasswordEncryptor();
        ssha4.setSaltSizeBytes(4);
        final GoldenVector crossSsha = vector("SSHA.salt4.verifiedByDefault", GoldenVectors.KIND_VERIFY_ONLY,
                RFC2307SSHAPasswordEncryptor.class.getName());
        crossSsha.set(GoldenVectors.NOTE, "Produced with a 4-byte salt, verified with the default "
                + "configuration (lenient salt size check).");
        setPlaintext(crossSsha, "Spain");
        crossSsha.set(GoldenVectors.EXPECTED, ssha4.encryptPassword("Spain"));
        add(fam, crossSsha);

        // mirrors with jasypt fixed salt generators (salt NOT included in the output, so
        // lenient check cannot be enabled: these only pin the digest bytes)
        addDigest(fam, "SMD5.mirror.fixedSalt", rfcDig("MD5", "{SMD5}", 8, false, null)
                .salt(Salt.string(FIXED_SALT_STRING)), "Spain",
                RFC2307SMD5PasswordEncryptor.class.getName(), null);
        addDigest(fam, "SSHA.mirror.fixedSalt", rfcDig("SHA-1", "{SSHA}", 8, false, null)
                .salt(Salt.string(FIXED_SALT_STRING)), "Spain",
                RFC2307SSHAPasswordEncryptor.class.getName(), null);
    }


    /**
     * StandardStringDigester configuration mirroring the RFC2307 classes.
     */
    private static Dig rfcDig(final String algorithm, final String prefix, final int saltSize,
            final boolean lenient, final String output) {
        final Dig dig = new Dig().algorithm(algorithm).iterations(1).saltSize(saltSize).prefix(prefix)
                .outputType(output);
        if (saltSize > 0) {
            dig.invertSaltInMessage(true).invertSaltInResult(true);
            if (lenient) {
                dig.lenient(true);
            }
        }
        return dig;
    }


    /*
     * =====================================================================
     * Family: properties-enc
     * =====================================================================
     */

    private void generatePropertiesEnc(final GoldenVectorFamily fam) {
        final String utils = PropertyValueEncryptionUtils.class.getName();
        final String props = EncryptableProperties.class.getName();
        final String basicText = BasicTextEncryptor.class.getName();
        final String standardString = StandardPBEStringEncryptor.class.getName();

        // --- Pre-existing values (props.properties and EncryptablePropertiesTest) ---
        final String[][] existing = new String[][] {
                { "location.enc", "ENC(v0z0uGQRucwfBau0e+gB6A==)", "Spain", "props.properties" },
                { "p1", "ENC(eZpONwIfFb5muu5Dc8ABsTPu/0OP95p4)", "Message one",
                        "EncryptablePropertiesTest.testEncryptablePropertiesSerialization" },
                { "p2", "ENC(LKyQ65EYz3+ekDPpnLjLGyPK07Gt+UZH)", "Message two",
                        "EncryptablePropertiesTest.testEncryptablePropertiesSerialization" } };
        for (int i = 0; i < existing.length; i++) {
            final String key = existing[i][0];
            final String value = existing[i][1];
            final String plain = existing[i][2];
            final String note = "Pre-existing value from " + existing[i][3] + " (password 'jasypt').";
            add(fam, propertyVector("existing." + key + ".utils.BasicTextEncryptor",
                    GoldenVectors.KIND_DECRYPT_ONLY, utils, basicText, null, PASSWORD, null, value, plain)
                    .set(GoldenVectors.NOTE, note));
            add(fam, propertyVector("existing." + key + ".utils.StandardPBEStringEncryptor",
                    GoldenVectors.KIND_DECRYPT_ONLY, utils, standardString, MD5_DES, PASSWORD, null,
                    value, plain).set(GoldenVectors.NOTE, note));
            add(fam, propertyVector("existing." + key + ".props.BasicTextEncryptor",
                    GoldenVectors.KIND_DECRYPT_ONLY, props, basicText, null, PASSWORD, key, value, plain)
                    .set(GoldenVectors.NOTE, note));
            add(fam, propertyVector("existing." + key + ".props.StandardPBEStringEncryptor",
                    GoldenVectors.KIND_DECRYPT_ONLY, props, standardString, null, PASSWORD, key,
                    value, plain).set(GoldenVectors.NOTE, note));
            add(fam, propertyVector("existing." + key + ".utils.whitespace",
                    GoldenVectors.KIND_DECRYPT_ONLY, utils, basicText, null, PASSWORD, null,
                    "  " + value + "\t ", plain).set(GoldenVectors.NOTE, note + " Surrounded by whitespace."));
        }

        // --- Exact ENC(...) values with fixed salts (StringEncryptor overloads) ---
        final String[] texts = new String[] { "Spain", "", UNICODE_TEXT, SPECIAL_TEXT, LONG_TEXT };
        for (int i = 0; i < texts.length; i++) {
            final int n = i + 1;
            final Pbe des = new Pbe().password(PASSWORD).salt(Salt.string(FIXED_SALT_STRING));
            final Pbe desHex = new Pbe().password(PASSWORD).salt(Salt.string(FIXED_SALT_STRING))
                    .outputType(GoldenVectors.OUTPUT_HEXADECIMAL);
            final Pbe aes = new Pbe().algorithm(AES_256).password(PASSWORD)
                    .salt(Salt.string(FIXED_SALT_STRING)).iv(Iv.string(FIXED_IV_STRING));
            final Pbe included = new Pbe().algorithm(MD5_DES).password(PASSWORD)
                    .salt(Salt.included(FIXED_SALT_BYTES));
            final Pbe random = new Pbe().password(PASSWORD);
            addPropertyValue(fam, "utils.StandardPBEStringEncryptor.fixedSalt." + n, des, texts[i]);
            addPropertyValue(fam, "utils.StandardPBEStringEncryptor.hexadecimal.fixedSalt." + n, desHex, texts[i]);
            addPropertyValue(fam, "utils.StandardPBEStringEncryptor.AES256.fixedSalt." + n, aes, texts[i]);
            addPropertyValue(fam, "utils.StandardPBEStringEncryptor.includedSalt." + n, included, texts[i]);
            addPropertyValue(fam, "utils.StandardPBEStringEncryptor.random." + n, random, texts[i]);
        }

        // --- TextEncryptor overloads (util classes, random salt) ---
        final Class<?>[] textClasses = new Class<?>[] {
                BasicTextEncryptor.class, StrongTextEncryptor.class, AES256TextEncryptor.class };
        for (int c = 0; c < textClasses.length; c++) {
            for (int i = 0; i < texts.length; i++) {
                final TextEncryptor te = (TextEncryptor) newUtil(textClasses[c], PASSWORD);
                final String enc = PropertyValueEncryptionUtils.encrypt(texts[i], te);
                checkTrue(PropertyValueEncryptionUtils.isEncryptedValue(enc), "isEncryptedValue " + enc);
                checkEquals(texts[i], PropertyValueEncryptionUtils.decrypt(enc, te), "TextEncryptor ENC round trip");
                final String name = textClasses[c].getSimpleName();
                add(fam, propertyVector("utils." + name + ".random." + (i + 1),
                        GoldenVectors.KIND_DECRYPT_ONLY, utils, textClasses[c].getName(), null, PASSWORD,
                        null, enc, texts[i]));
                add(fam, propertyVector("props." + name + ".random." + (i + 1),
                        GoldenVectors.KIND_DECRYPT_ONLY, props, textClasses[c].getName(), null,
                        PASSWORD, "key." + (i + 1), enc, texts[i]));
            }
        }

        // --- EncryptableProperties with StringEncryptor (fixed-salt value) ---
        final StandardPBEStringEncryptor se = new StandardPBEStringEncryptor();
        se.setPassword(PASSWORD);
        se.setSaltGenerator(new StringFixedSaltGenerator(FIXED_SALT_STRING));
        final String fixedEnc = PropertyValueEncryptionUtils.encrypt("Spain", se);
        add(fam, propertyVector("props.StandardPBEStringEncryptor.fixedSalt", GoldenVectors.KIND_DECRYPT_ONLY,
                props, standardString, null, PASSWORD, "location.enc", fixedEnc, "Spain")
                .set(GoldenVectors.SALT_GENERATOR, StringFixedSaltGenerator.class.getName())
                .set(GoldenVectors.SALT, FIXED_SALT_STRING));

        // --- Plain (non-encrypted) values ---
        final String[] plains = new String[] { "Spain", "ENC(unterminated", "enc(lowercase)", "ENC" };
        for (int i = 0; i < plains.length; i++) {
            add(fam, propertyVector("props.plainValue." + (i + 1), GoldenVectors.KIND_DECRYPT_ONLY, props,
                    basicText, null, PASSWORD, "plain." + (i + 1), plains[i], plains[i])
                    .set(GoldenVectors.NOTE, "Not an ENC(...) value: returned as is."));
        }
    }


    private GoldenVector propertyVector(final String id, final String kind, final String className,
            final String encryptorClass, final String algorithm, final String password,
            final String propertyKey, final String expected, final String plaintext) {
        final GoldenVector v = vector(id, kind, className);
        v.set(GoldenVectors.ENCRYPTOR_CLASS, encryptorClass);
        v.set(GoldenVectors.ALGORITHM, algorithm);
        v.set(GoldenVectors.PASSWORD, password);
        v.set(GoldenVectors.PROPERTY_KEY, propertyKey);
        v.set(GoldenVectors.IS_ENCRYPTED_VALUE, PropertyValueEncryptionUtils.isEncryptedValue(expected));
        setPlaintext(v, plaintext);
        v.set(GoldenVectors.EXPECTED, expected);
        return v;
    }


    private void addPropertyValue(final GoldenVectorFamily fam, final String id, final Pbe spec,
            final String plaintext) {
        final StandardPBEStringEncryptor encryptor = stringEncryptor(spec);
        final String enc = PropertyValueEncryptionUtils.encrypt(plaintext, encryptor);
        checkTrue(PropertyValueEncryptionUtils.isEncryptedValue(enc), "isEncryptedValue " + enc);
        checkEquals(plaintext, PropertyValueEncryptionUtils.decrypt(enc, encryptor), "ENC round trip");
        final GoldenVector v = vector(id, spec.isDeterministic() ? GoldenVectors.KIND_EXACT
                : GoldenVectors.KIND_DECRYPT_ONLY, PropertyValueEncryptionUtils.class.getName());
        v.set(GoldenVectors.ENCRYPTOR_CLASS, StandardPBEStringEncryptor.class.getName());
        spec.record(v);
        v.set(GoldenVectors.IS_ENCRYPTED_VALUE, true);
        setPlaintext(v, plaintext);
        v.set(GoldenVectors.EXPECTED, enc);
        add(fam, v);
    }


    /*
     * =====================================================================
     * Family: bouncycastle
     * =====================================================================
     */

    private void generateBouncyCastle(final GoldenVectorFamily fam) {
        GoldenVectorReplayer.ensureProviderRegistered(GoldenVectors.BC_PROVIDER_NAME);
        final String[] providers = new String[] {
                GoldenVectors.PROVIDER_BY_PROVIDER, GoldenVectors.PROVIDER_BY_NAME_BC };

        final String[] pbeAlgorithms = new String[] {
                BC_AES_128, "PBEWITHSHA256AND192BITAES-CBC-BC", "PBEWITHSHA256AND256BITAES-CBC-BC",
                "PBEWITHSHAAND128BITAES-CBC-BC", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC",
                "PBEWITHSHAAND2-KEYTRIPLEDES-CBC", "PBEWITHSHAAND40BITRC2-CBC",
                "PBEWITHSHAANDTWOFISH-CBC", "PBEWITHMD5AND128BITAES-CBC-OPENSSL",
                "PBEWITHMD5ANDDES", "PBEWITHSHA1ANDDES" };
        for (int p = 0; p < providers.length; p++) {
            final String provider = providers[p];
            // the algorithm used by the existing BouncyCastle*Test classes is mandatory
            pbeAlgorithmMatrix(fam, BC_AES_128, provider);
            // non-ASCII passwords and NFC normalisation (rejected by the JDK provider)
            pbeNfc(fam, BC_AES_128, provider);
            addPbe(fam, "password.unicode." + BC_AES_128 + "." + providerLabel(provider),
                    new Pbe().algorithm(BC_AES_128).provider(provider).password(PASSWORD_UNICODE)
                    .salt(Salt.string(FIXED_SALT_STRING)), UNICODE_TEXT, null, null);
            addPbe(fam, "password.unicode." + BC_AES_128 + "." + providerLabel(provider) + ".random",
                    new Pbe().algorithm(BC_AES_128).provider(provider).password(PASSWORD_UNICODE),
                    UNICODE_TEXT, null, null);
            for (int a = 1; a < pbeAlgorithms.length; a++) {
                final String algorithm = pbeAlgorithms[a];
                optional(fam, "algorithm." + algorithm + "." + providerLabel(provider),
                        StandardPBEStringEncryptor.class.getName(), algorithm, provider, new Runnable() {
                            public void run() {
                                bcPbeSmall(fam, algorithm, provider);
                            }
                        });
            }
        }

        final String[] digests = new String[] {
                "WHIRLPOOL", "SHA-256", "SHA-512", "RIPEMD160", "TIGER", "MD5", "SHA-1", "SHA-224" };
        for (int p = 0; p < providers.length; p++) {
            final String provider = providers[p];
            for (int a = 0; a < digests.length; a++) {
                final String algorithm = digests[a];
                optional(fam, "digest." + algorithm + "." + providerLabel(provider),
                        StandardStringDigester.class.getName(), algorithm, provider, new Runnable() {
                            public void run() {
                                digestAlgorithmMatrix(fam, algorithm, provider);
                                for (int i = 2; i < BINARIES.length; i++) {
                                    addUtilDigester(fam, "utilDigester." + algorithm + "."
                                            + providerLabel(provider) + ".binary" + (i + 1),
                                            algorithm, provider, BINARIES[i]);
                                }
                            }
                        });
            }
        }
    }


    private void bcPbeSmall(final GoldenVectorFamily fam, final String algorithm, final String provider) {
        final String prefix = "algorithm." + algorithm + "." + providerLabel(provider);
        final Pbe fixed = new Pbe().algorithm(algorithm).provider(provider).password(PASSWORD)
                .salt(Salt.string(FIXED_SALT_STRING));
        final Pbe random = new Pbe().algorithm(algorithm).provider(provider).password(PASSWORD);
        addPbe(fam, prefix + ".String.base64.fixedSalt", fixed, UNICODE_TEXT, null, null);
        addPbe(fam, prefix + ".String.hexadecimal.fixedSalt",
                fixed.copy().outputType(GoldenVectors.OUTPUT_HEXADECIMAL), "Spain", null, null);
        addPbe(fam, prefix + ".bytes.fixedSalt", fixed, BINARIES[3], null, null);
        addPbe(fam, prefix + ".String.random", random, UNICODE_TEXT, null, null);
        addPbe(fam, prefix + ".BigInteger.random", random, INTEGERS[5], null, null);
    }


    /*
     * =====================================================================
     * Vector builders
     * =====================================================================
     */

    private static GoldenVector vector(final String id, final String kind, final String className) {
        final GoldenVector v = new GoldenVector();
        v.set(GoldenVectors.ID, id);
        v.set(GoldenVectors.KIND, kind);
        v.set(GoldenVectors.CLASS, className);
        v.set(GoldenVectors.PROVIDER, GoldenVectors.PROVIDER_NONE);
        return v;
    }


    /**
     * Self-checks (generic replay from the recorded fields) and adds a vector.
     */
    private void add(final GoldenVectorFamily fam, final GoldenVector vector) {
        this.replaying = true;
        try {
            GoldenVectorReplayer.replay(vector);
        } catch (final RuntimeException e) {
            throw new IllegalStateException("Self-check failed for vector "
                    + fam.getName() + "/" + vector.getId() + ": " + e, e);
        } finally {
            this.replaying = false;
        }
        fam.add(vector);
    }


    /**
     * Runs a generation step whose algorithm may be unavailable on this JDK
     * or provider; records it as unavailable instead of failing in that case.
     * Self-check failures are never swallowed.
     */
    private void optional(final GoldenVectorFamily fam, final String id, final String className,
            final String algorithm, final String provider, final Runnable step) {
        final int before = fam.getVectors().size();
        try {
            step.run();
        } catch (final EncryptionInitializationException e) {
            if (this.replaying) {
                throw e;
            }
            if (fam.getVectors().size() != before) {
                // partially available algorithm: keep consistent output by failing loudly
                throw new IllegalStateException("Algorithm " + algorithm + " (" + provider
                        + ") failed after " + (fam.getVectors().size() - before)
                        + " vectors were generated: " + e, e);
            }
            fam.addUnavailable(id, className, algorithm, provider, e);
        }
    }


    private GoldenVector addPbe(final GoldenVectorFamily fam, final String id, final Pbe spec,
            final Object plaintext, final String mirrorOf, final String alsoCheckWith) {
        final String className;
        final Object encrypted;
        final Object decrypted;
        if (plaintext instanceof String) {
            final StandardPBEStringEncryptor e = stringEncryptor(spec);
            className = StandardPBEStringEncryptor.class.getName();
            encrypted = e.encrypt((String) plaintext);
            decrypted = stringEncryptor(spec).decrypt((String) encrypted);
        } else if (plaintext instanceof byte[]) {
            final StandardPBEByteEncryptor e = byteEncryptor(spec);
            className = StandardPBEByteEncryptor.class.getName();
            encrypted = e.encrypt((byte[]) plaintext);
            decrypted = byteEncryptor(spec).decrypt((byte[]) encrypted);
        } else if (plaintext instanceof BigInteger) {
            final StandardPBEBigIntegerEncryptor e = bigIntegerEncryptor(spec);
            className = StandardPBEBigIntegerEncryptor.class.getName();
            encrypted = e.encrypt((BigInteger) plaintext);
            decrypted = bigIntegerEncryptor(spec).decrypt((BigInteger) encrypted);
        } else if (plaintext instanceof BigDecimal) {
            final StandardPBEBigDecimalEncryptor e = bigDecimalEncryptor(spec);
            className = StandardPBEBigDecimalEncryptor.class.getName();
            encrypted = e.encrypt((BigDecimal) plaintext);
            decrypted = bigDecimalEncryptor(spec).decrypt((BigDecimal) encrypted);
        } else {
            throw new IllegalArgumentException("Unsupported plaintext " + plaintext);
        }
        checkEquals(plaintext, decrypted, "PBE round trip of " + id);
        final GoldenVector v = vector(id, spec.isDeterministic() ? GoldenVectors.KIND_EXACT
                : GoldenVectors.KIND_DECRYPT_ONLY, className);
        v.set(GoldenVectors.MIRROR_OF, mirrorOf);
        v.set(GoldenVectors.ALSO_CHECK_WITH, alsoCheckWith);
        spec.record(v);
        setPlaintext(v, plaintext);
        setExpected(v, encrypted);
        add(fam, v);
        return v;
    }


    private void addUtil(final GoldenVectorFamily fam, final String id, final Class<?> utilClass,
            final String password, final Object plaintext) {
        final Object util = newUtil(utilClass, password);
        final Object encrypted = GoldenVectorReplayer.encrypt(util, plaintext);
        checkEquals(plaintext, GoldenVectorReplayer.decrypt(newUtil(utilClass, password), encrypted),
                "util round trip of " + id);
        final GoldenVector v = vector(id, GoldenVectors.KIND_DECRYPT_ONLY, utilClass.getName());
        v.set(GoldenVectors.PASSWORD, password);
        setPlaintext(v, plaintext);
        setExpected(v, encrypted);
        add(fam, v);
    }


    private GoldenVector addDigest(final GoldenVectorFamily fam, final String id, final Dig spec,
            final Object plaintext, final String mirrorOf, final String alsoCheckWith) {
        final String className;
        final Object digest;
        if (plaintext instanceof String) {
            final StandardStringDigester d = stringDigester(spec);
            className = StandardStringDigester.class.getName();
            digest = d.digest((String) plaintext);
            checkTrue(stringDigester(spec).matches((String) plaintext, (String) digest),
                    "digest round trip of " + id);
        } else if (plaintext instanceof byte[]) {
            final StandardByteDigester d = byteDigester(spec);
            className = StandardByteDigester.class.getName();
            digest = d.digest((byte[]) plaintext);
            checkTrue(byteDigester(spec).matches((byte[]) plaintext, (byte[]) digest),
                    "digest round trip of " + id);
        } else {
            throw new IllegalArgumentException("Unsupported plaintext " + plaintext);
        }
        final GoldenVector v = vector(id, spec.isDeterministic() ? GoldenVectors.KIND_EXACT
                : GoldenVectors.KIND_VERIFY_ONLY, className);
        v.set(GoldenVectors.MIRROR_OF, mirrorOf);
        v.set(GoldenVectors.ALSO_CHECK_WITH, alsoCheckWith);
        spec.record(v);
        setPlaintext(v, plaintext);
        setExpected(v, digest);
        add(fam, v);
        return v;
    }


    private void addUtilDigester(final GoldenVectorFamily fam, final String id, final String algorithm,
            final String provider, final byte[] plaintext) {
        final Digester digester = newUtilDigester(algorithm, provider);
        final byte[] digest = digester.digest(plaintext);
        checkEquals(digest, newUtilDigester(algorithm, provider).digest(plaintext),
                "util Digester determinism of " + id);
        final GoldenVector v = vector(id, GoldenVectors.KIND_EXACT, Digester.class.getName());
        v.set(GoldenVectors.ALGORITHM, algorithm);
        v.set(GoldenVectors.PROVIDER, provider);
        setPlaintext(v, plaintext);
        setExpected(v, digest);
        add(fam, v);
    }


    private static Digester newUtilDigester(final String algorithm, final String provider) {
        final Digester digester = new Digester();
        if (algorithm != null) {
            digester.setAlgorithm(algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(provider)) {
            digester.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(provider)) {
            digester.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        return digester;
    }


    private void addPasswordEncryptor(final GoldenVectorFamily fam, final String id,
            final PasswordEncryptor encryptor, final GoldenVector v, final String plaintext,
            final boolean deterministic) {
        final String encrypted = encryptor.encryptPassword(plaintext);
        checkTrue(encryptor.checkPassword(plaintext, encrypted), "checkPassword round trip of " + id);
        if (deterministic) {
            checkEquals(encrypted, encryptor.encryptPassword(plaintext), "determinism of " + id);
        } else if (encrypted.equals(encryptor.encryptPassword(plaintext))) {
            throw new IllegalStateException("Expected random output for " + id);
        }
        if (!id.equals(v.getId())) {
            throw new IllegalStateException("id mismatch " + id + " / " + v.getId());
        }
        setPlaintext(v, plaintext);
        v.set(GoldenVectors.EXPECTED, encrypted);
        add(fam, v);
    }


    /*
     * =====================================================================
     * Engine construction (direct API calls, independent from the replayer)
     * =====================================================================
     */

    private static Object newUtil(final Class<?> utilClass, final String password) {
        try {
            final Object util = utilClass.newInstance();
            utilClass.getMethod("setPassword", new Class[] { String.class })
                    .invoke(util, new Object[] { password });
            return util;
        } catch (final Exception e) {
            throw new IllegalStateException("Cannot build " + utilClass.getName() + ": " + e, e);
        }
    }


    private static StandardPBEStringEncryptor stringEncryptor(final Pbe s) {
        final StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
        if (s.algorithm != null) {
            e.setAlgorithm(s.algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(s.provider)) {
            e.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(s.provider)) {
            e.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        e.setPassword(s.password);
        if (s.salt != null) {
            e.setSaltGenerator(s.salt.create());
        }
        if (s.iv != null) {
            e.setIvGenerator(s.iv.create());
        }
        if (s.iterations != null) {
            e.setKeyObtentionIterations(s.iterations.intValue());
        }
        if (s.outputType != null) {
            e.setStringOutputType(s.outputType);
        }
        return e;
    }


    private static StandardPBEByteEncryptor byteEncryptor(final Pbe s) {
        final StandardPBEByteEncryptor e = new StandardPBEByteEncryptor();
        if (s.algorithm != null) {
            e.setAlgorithm(s.algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(s.provider)) {
            e.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(s.provider)) {
            e.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        e.setPassword(s.password);
        if (s.salt != null) {
            e.setSaltGenerator(s.salt.create());
        }
        if (s.iv != null) {
            e.setIvGenerator(s.iv.create());
        }
        if (s.iterations != null) {
            e.setKeyObtentionIterations(s.iterations.intValue());
        }
        return e;
    }


    private static StandardPBEBigIntegerEncryptor bigIntegerEncryptor(final Pbe s) {
        final StandardPBEBigIntegerEncryptor e = new StandardPBEBigIntegerEncryptor();
        if (s.algorithm != null) {
            e.setAlgorithm(s.algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(s.provider)) {
            e.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(s.provider)) {
            e.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        e.setPassword(s.password);
        if (s.salt != null) {
            e.setSaltGenerator(s.salt.create());
        }
        if (s.iv != null) {
            e.setIvGenerator(s.iv.create());
        }
        if (s.iterations != null) {
            e.setKeyObtentionIterations(s.iterations.intValue());
        }
        return e;
    }


    private static StandardPBEBigDecimalEncryptor bigDecimalEncryptor(final Pbe s) {
        final StandardPBEBigDecimalEncryptor e = new StandardPBEBigDecimalEncryptor();
        if (s.algorithm != null) {
            e.setAlgorithm(s.algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(s.provider)) {
            e.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(s.provider)) {
            e.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        e.setPassword(s.password);
        if (s.salt != null) {
            e.setSaltGenerator(s.salt.create());
        }
        if (s.iv != null) {
            e.setIvGenerator(s.iv.create());
        }
        if (s.iterations != null) {
            e.setKeyObtentionIterations(s.iterations.intValue());
        }
        return e;
    }


    private static StandardStringDigester stringDigester(final Dig s) {
        final StandardStringDigester d = new StandardStringDigester();
        if (s.algorithm != null) {
            d.setAlgorithm(s.algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(s.provider)) {
            d.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(s.provider)) {
            d.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        if (s.salt != null) {
            d.setSaltGenerator(s.salt.create());
        }
        if (s.iterations != null) {
            d.setIterations(s.iterations.intValue());
        }
        if (s.saltSize != null) {
            d.setSaltSizeBytes(s.saltSize.intValue());
        }
        if (s.outputType != null) {
            d.setStringOutputType(s.outputType);
        }
        if (s.invertSaltInMessage != null) {
            d.setInvertPositionOfSaltInMessageBeforeDigesting(s.invertSaltInMessage.booleanValue());
        }
        if (s.invertSaltInResult != null) {
            d.setInvertPositionOfPlainSaltInEncryptionResults(s.invertSaltInResult.booleanValue());
        }
        if (s.lenient != null) {
            d.setUseLenientSaltSizeCheck(s.lenient.booleanValue());
        }
        if (s.unicodeIgnored != null) {
            d.setUnicodeNormalizationIgnored(s.unicodeIgnored.booleanValue());
        }
        if (s.prefix != null) {
            d.setPrefix(s.prefix);
        }
        if (s.suffix != null) {
            d.setSuffix(s.suffix);
        }
        return d;
    }


    private static StandardByteDigester byteDigester(final Dig s) {
        if (s.outputType != null || s.unicodeIgnored != null || s.prefix != null || s.suffix != null) {
            throw new IllegalArgumentException("String-only option used with a byte digester");
        }
        final StandardByteDigester d = new StandardByteDigester();
        if (s.algorithm != null) {
            d.setAlgorithm(s.algorithm);
        }
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(s.provider)) {
            d.setProvider(new BouncyCastleProvider());
        } else if (GoldenVectors.PROVIDER_BY_NAME_BC.equals(s.provider)) {
            d.setProviderName(GoldenVectors.BC_PROVIDER_NAME);
        }
        if (s.salt != null) {
            d.setSaltGenerator(s.salt.create());
        }
        if (s.iterations != null) {
            d.setIterations(s.iterations.intValue());
        }
        if (s.saltSize != null) {
            d.setSaltSizeBytes(s.saltSize.intValue());
        }
        if (s.invertSaltInMessage != null) {
            d.setInvertPositionOfSaltInMessageBeforeDigesting(s.invertSaltInMessage.booleanValue());
        }
        if (s.invertSaltInResult != null) {
            d.setInvertPositionOfPlainSaltInEncryptionResults(s.invertSaltInResult.booleanValue());
        }
        if (s.lenient != null) {
            d.setUseLenientSaltSizeCheck(s.lenient.booleanValue());
        }
        return d;
    }


    /*
     * =====================================================================
     * Value helpers
     * =====================================================================
     */

    private static String typeOf(final Object value) {
        if (value instanceof String) {
            return GoldenVectors.TYPE_STRING;
        } else if (value instanceof byte[]) {
            return GoldenVectors.TYPE_BYTES;
        } else if (value instanceof BigInteger) {
            return GoldenVectors.TYPE_BIG_INTEGER;
        } else if (value instanceof BigDecimal) {
            return GoldenVectors.TYPE_BIG_DECIMAL;
        }
        throw new IllegalArgumentException("Unsupported value " + value);
    }


    private static void setPlaintext(final GoldenVector v, final Object plaintext) {
        final String type = typeOf(plaintext);
        v.set(GoldenVectors.PLAINTEXT_TYPE, type);
        if (plaintext instanceof byte[]) {
            v.set(GoldenVectors.PLAINTEXT_HEX, GoldenVectors.toHex((byte[]) plaintext));
        } else {
            v.set(GoldenVectors.PLAINTEXT, plaintext.toString());
        }
    }


    private static void setExpected(final GoldenVector v, final Object expected) {
        if (expected instanceof byte[]) {
            v.set(GoldenVectors.EXPECTED_HEX, GoldenVectors.toHex((byte[]) expected));
        } else {
            v.set(GoldenVectors.EXPECTED, expected.toString());
        }
    }


    private static void checkTrue(final boolean condition, final String what) {
        if (!condition) {
            throw new IllegalStateException("Generation self-check failed: " + what);
        }
    }


    private static void checkEquals(final Object expected, final Object actual, final String what) {
        final boolean same;
        if (expected instanceof byte[] && actual instanceof byte[]) {
            same = Arrays.equals((byte[]) expected, (byte[]) actual);
        } else {
            same = (expected == null ? actual == null : expected.equals(actual));
        }
        if (!same) {
            throw new IllegalStateException("Generation self-check failed: " + what
                    + ": expected <" + expected + "> but was <" + actual + ">");
        }
    }


    private static boolean isJdkAes(final String algorithm) {
        return algorithm.toUpperCase().startsWith("PBEWITHHMAC");
    }


    private static String providerLabel(final String provider) {
        if (GoldenVectors.PROVIDER_NONE.equals(provider)) {
            return "jdk";
        }
        return provider.replace(':', '-');
    }


    static byte[] bytesOf(final String text) {
        try {
            return text.getBytes("UTF-8");
        } catch (final UnsupportedEncodingException e) {
            throw new IllegalStateException(e.toString());
        }
    }


    /**
     * Deterministic byte pattern: b[i] = (i * multiplier + offset) mod 256.
     */
    static byte[] sequence(final int length, final int multiplier, final int offset) {
        final byte[] result = new byte[length];
        for (int i = 0; i < length; i++) {
            result[i] = (byte) ((i * multiplier + offset) & 0xff);
        }
        return result;
    }


    private static String buildLongText() {
        final StringBuffer sb = new StringBuffer();
        for (int i = 0; i < 40; i++) {
            sb.append("The quick brown fox jumps over the lazy dog ").append(i).append(". ");
        }
        sb.append("\u00C0\u00E9\u00EE\u00F5\u00FC \u4E2D\u6587");
        return sb.toString();
    }


    /*
     * =====================================================================
     * Configuration specs
     * =====================================================================
     */

    /**
     * Salt generator spec (null spec = default random salt, setter not called).
     */
    static final class Salt {

        private final String className;
        private final String text;
        private final byte[] bytes;

        private Salt(final String className, final String text, final byte[] bytes) {
            this.className = className;
            this.text = text;
            this.bytes = bytes;
        }

        static Salt string(final String text) {
            return new Salt(StringFixedSaltGenerator.class.getName(), text, null);
        }

        static Salt bytes(final byte[] bytes) {
            return new Salt(ByteArrayFixedSaltGenerator.class.getName(), null, bytes);
        }

        static Salt included(final byte[] bytes) {
            return new Salt(PlainIncludedFixedSaltGenerator.class.getName(), null, bytes);
        }

        SaltGenerator create() {
            if (StringFixedSaltGenerator.class.getName().equals(this.className)) {
                return new StringFixedSaltGenerator(this.text);
            } else if (ByteArrayFixedSaltGenerator.class.getName().equals(this.className)) {
                return new ByteArrayFixedSaltGenerator(this.bytes);
            }
            return new PlainIncludedFixedSaltGenerator(this.bytes);
        }

        void record(final GoldenVector v) {
            v.set(GoldenVectors.SALT_GENERATOR, this.className);
            if (this.text != null) {
                v.set(GoldenVectors.SALT, this.text);
                v.set(GoldenVectors.SALT_HEX, GoldenVectors.toHex(bytesOf(this.text)));
            } else {
                v.set(GoldenVectors.SALT_HEX, GoldenVectors.toHex(this.bytes));
            }
        }

    }


    /**
     * IV generator spec (null spec = engine default, setter not called).
     */
    static final class Iv {

        private final String className;
        private final String text;
        private final byte[] bytes;

        private Iv(final String className, final String text, final byte[] bytes) {
            this.className = className;
            this.text = text;
            this.bytes = bytes;
        }

        static Iv string(final String text) {
            return new Iv(StringFixedIvGenerator.class.getName(), text, null);
        }

        static Iv bytes(final byte[] bytes) {
            return new Iv(ByteArrayFixedIvGenerator.class.getName(), null, bytes);
        }

        static Iv included(final byte[] bytes) {
            return new Iv(PlainIncludedFixedIvGenerator.class.getName(), null, bytes);
        }

        static Iv random() {
            return new Iv(RandomIvGenerator.class.getName(), null, null);
        }

        static Iv none() {
            return new Iv(org.jasypt.iv.NoIvGenerator.class.getName(), null, null);
        }

        boolean isDeterministic() {
            return !RandomIvGenerator.class.getName().equals(this.className);
        }

        IvGenerator create() {
            if (StringFixedIvGenerator.class.getName().equals(this.className)) {
                return new StringFixedIvGenerator(this.text);
            } else if (ByteArrayFixedIvGenerator.class.getName().equals(this.className)) {
                return new ByteArrayFixedIvGenerator(this.bytes);
            } else if (PlainIncludedFixedIvGenerator.class.getName().equals(this.className)) {
                return new PlainIncludedFixedIvGenerator(this.bytes);
            } else if (RandomIvGenerator.class.getName().equals(this.className)) {
                return new RandomIvGenerator();
            }
            return new org.jasypt.iv.NoIvGenerator();
        }

        void record(final GoldenVector v) {
            v.set(GoldenVectors.IV_GENERATOR, this.className);
            if (this.text != null) {
                v.set(GoldenVectors.IV, this.text);
                v.set(GoldenVectors.IV_HEX, GoldenVectors.toHex(bytesOf(this.text)));
            } else if (this.bytes != null) {
                v.set(GoldenVectors.IV_HEX, GoldenVectors.toHex(this.bytes));
            }
        }

    }


    /**
     * PBE engine configuration spec.
     */
    static final class Pbe {

        String algorithm;
        String provider = GoldenVectors.PROVIDER_NONE;
        String password;
        Salt salt;
        Iv iv;
        Integer iterations;
        String outputType;

        Pbe algorithm(final String value) {
            this.algorithm = value;
            return this;
        }

        Pbe provider(final String value) {
            this.provider = value;
            return this;
        }

        Pbe password(final String value) {
            this.password = value;
            return this;
        }

        Pbe salt(final Salt value) {
            this.salt = value;
            return this;
        }

        Pbe iv(final Iv value) {
            this.iv = value;
            return this;
        }

        Pbe iterations(final int value) {
            this.iterations = Integer.valueOf(value);
            return this;
        }

        Pbe outputType(final String value) {
            this.outputType = value;
            return this;
        }

        Pbe copy() {
            final Pbe copy = new Pbe();
            copy.algorithm = this.algorithm;
            copy.provider = this.provider;
            copy.password = this.password;
            copy.salt = this.salt;
            copy.iv = this.iv;
            copy.iterations = this.iterations;
            copy.outputType = this.outputType;
            return copy;
        }

        /**
         * Deterministic iff the salt is fixed and the IV (if set) is too.
         */
        boolean isDeterministic() {
            return this.salt != null && (this.iv == null || this.iv.isDeterministic());
        }

        void record(final GoldenVector v) {
            v.set(GoldenVectors.ALGORITHM, this.algorithm);
            v.set(GoldenVectors.PROVIDER, this.provider);
            v.set(GoldenVectors.PASSWORD, this.password);
            if (this.salt != null) {
                this.salt.record(v);
            }
            if (this.iv != null) {
                this.iv.record(v);
            }
            if (this.iterations != null) {
                v.set(GoldenVectors.ITERATIONS, this.iterations.intValue());
            }
            v.set(GoldenVectors.OUTPUT_TYPE, this.outputType);
        }

    }


    /**
     * Digester configuration spec.
     */
    static final class Dig {

        String algorithm;
        String provider = GoldenVectors.PROVIDER_NONE;
        Salt salt;
        Integer saltSize;
        Integer iterations;
        String outputType;
        Boolean invertSaltInMessage;
        Boolean invertSaltInResult;
        Boolean lenient;
        Boolean unicodeIgnored;
        String prefix;
        String suffix;

        Dig algorithm(final String value) {
            this.algorithm = value;
            return this;
        }

        Dig provider(final String value) {
            this.provider = value;
            return this;
        }

        Dig salt(final Salt value) {
            this.salt = value;
            return this;
        }

        Dig saltSize(final int value) {
            this.saltSize = Integer.valueOf(value);
            return this;
        }

        Dig iterations(final int value) {
            this.iterations = Integer.valueOf(value);
            return this;
        }

        Dig outputType(final String value) {
            this.outputType = value;
            return this;
        }

        Dig invertSaltInMessage(final boolean value) {
            this.invertSaltInMessage = Boolean.valueOf(value);
            return this;
        }

        Dig invertSaltInResult(final boolean value) {
            this.invertSaltInResult = Boolean.valueOf(value);
            return this;
        }

        Dig lenient(final boolean value) {
            this.lenient = Boolean.valueOf(value);
            return this;
        }

        Dig unicodeIgnored(final boolean value) {
            this.unicodeIgnored = Boolean.valueOf(value);
            return this;
        }

        Dig prefix(final String value) {
            this.prefix = value;
            return this;
        }

        Dig suffix(final String value) {
            this.suffix = value;
            return this;
        }

        Dig copy() {
            final Dig copy = new Dig();
            copy.algorithm = this.algorithm;
            copy.provider = this.provider;
            copy.salt = this.salt;
            copy.saltSize = this.saltSize;
            copy.iterations = this.iterations;
            copy.outputType = this.outputType;
            copy.invertSaltInMessage = this.invertSaltInMessage;
            copy.invertSaltInResult = this.invertSaltInResult;
            copy.lenient = this.lenient;
            copy.unicodeIgnored = this.unicodeIgnored;
            copy.prefix = this.prefix;
            copy.suffix = this.suffix;
            return copy;
        }

        /**
         * Deterministic iff the salt is fixed or explicitly zero-sized.
         */
        boolean isDeterministic() {
            return this.salt != null || (this.saltSize != null && this.saltSize.intValue() == 0);
        }

        void record(final GoldenVector v) {
            v.set(GoldenVectors.ALGORITHM, this.algorithm);
            v.set(GoldenVectors.PROVIDER, this.provider);
            if (this.salt != null) {
                this.salt.record(v);
            }
            if (this.iterations != null) {
                v.set(GoldenVectors.ITERATIONS, this.iterations.intValue());
            }
            if (this.saltSize != null) {
                v.set(GoldenVectors.SALT_SIZE, this.saltSize.intValue());
            }
            v.set(GoldenVectors.OUTPUT_TYPE, this.outputType);
            if (this.invertSaltInMessage != null) {
                v.set(GoldenVectors.INVERT_SALT_IN_MESSAGE, this.invertSaltInMessage.booleanValue());
            }
            if (this.invertSaltInResult != null) {
                v.set(GoldenVectors.INVERT_SALT_IN_RESULT, this.invertSaltInResult.booleanValue());
            }
            if (this.lenient != null) {
                v.set(GoldenVectors.LENIENT_SALT_SIZE_CHECK, this.lenient.booleanValue());
            }
            if (this.unicodeIgnored != null) {
                v.set(GoldenVectors.UNICODE_NORMALIZATION_IGNORED, this.unicodeIgnored.booleanValue());
            }
            v.set(GoldenVectors.PREFIX, this.prefix);
            v.set(GoldenVectors.SUFFIX, this.suffix);
        }

    }

}
