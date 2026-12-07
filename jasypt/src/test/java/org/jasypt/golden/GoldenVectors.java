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
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;


/**
 * <p>
 * Format definition (constants, documentation and small parsing helpers) of
 * the jasypt <b>golden vector</b> files. These files are produced once, from
 * the unrefactored code, by {@link GoldenVectorGenerator} and are replayed
 * by <tt>GoldenVectorTest</tt> (see {@link GoldenVectorReplayer}, which
 * implements the generic replay rules described here).
 * </p>
 *
 * <h3>Files</h3>
 * <p>
 * One <tt>java.util.Properties</tt> file per family (see {@link #FAMILIES}):
 * <tt>pbe-util.properties</tt>, <tt>pbe-engine.properties</tt>,
 * <tt>digest.properties</tt>, <tt>password.properties</tt>,
 * <tt>rfc2307.properties</tt>, <tt>properties-enc.properties</tt> and
 * <tt>bouncycastle.properties</tt>, plus a <tt>metadata.properties</tt> file
 * (JDK, vendor, date, normalizer in use, vector counts). Files are pure ASCII:
 * every non-ASCII character is written as a <tt>&#92;uXXXX</tt> escape, which
 * <tt>Properties.load(InputStream)</tt> decodes. Keys are written in a fixed,
 * deterministic order (vector by vector, fields in the order of the constants
 * below). Family files carry no timestamp.
 * </p>
 *
 * <h3>File-level keys</h3>
 * <ul>
 *   <li><tt>family</tt>: family name (file name without extension).</li>
 *   <li><tt>vector.count</tt>: number of vectors, indexed <tt>1..count</tt>.</li>
 *   <li><tt>unavailable.count</tt>: number of configurations that could not
 *       be generated on the generating JDK (indexed <tt>1..count</tt>), each
 *       with <tt>unavailable.&lt;n&gt;.id</tt>, <tt>.class</tt>,
 *       <tt>.algorithm</tt>, <tt>.provider</tt> and <tt>.error</tt>.
 *       These are informational only and are never replayed. Note that the
 *       JDK (SunJCE) PBE key factories reject passwords that are not
 *       printable ASCII, so non-ASCII passwords and NFC password
 *       normalisation are covered through Bouncy Castle and recorded as
 *       unavailable for the JDK algorithms.</li>
 * </ul>
 *
 * <h3>Vector keys (<tt>vector.&lt;n&gt;.&lt;field&gt;</tt>)</h3>
 * <p>
 * An <b>absent</b> optional field always means "the corresponding setter is
 * NOT called" (so the engine default applies). Replayers must not set
 * anything that is not recorded.
 * </p>
 * <ul>
 *   <li><tt>id</tt> (always): unique, human readable identifier.</li>
 *   <li><tt>kind</tt> (always): <tt>exact</tt>, <tt>decryptOnly</tt> or
 *       <tt>verifyOnly</tt> (see "Replay rules").</li>
 *   <li><tt>class</tt> (always): fully qualified name of the class whose
 *       public API is exercised (engine, util class, password encryptor,
 *       <tt>PropertyValueEncryptionUtils</tt> or
 *       <tt>EncryptableProperties</tt>).</li>
 *   <li><tt>encryptorClass</tt>: only for the properties classes: the
 *       encryptor wrapped by them. All configuration fields below then apply
 *       to that encryptor.</li>
 *   <li><tt>mirrorOf</tt>: informational. The util class whose internal
 *       configuration the engine configuration of this vector mirrors.</li>
 *   <li><tt>alsoCheckWith</tt>: fully qualified util/password class that
 *       must ALSO be able to decrypt (<tt>decrypt(expected)</tt>, configured
 *       only with <tt>password</tt>) or verify
 *       (<tt>checkPassword(plaintext, expected)</tt>) the expected value.
 *       The class is built with its no-arg constructor; then
 *       <tt>setPassword</tt>, <tt>setStringOutputType</tt> and
 *       <tt>setSaltSizeBytes</tt> are called with <tt>password</tt>,
 *       <tt>outputType</tt> and <tt>saltSize</tt> if those fields are recorded
 *       AND the class has the setter (no other field is applied).</li>
 *   <li><tt>algorithm</tt>: <tt>setAlgorithm(String)</tt>.</li>
 *   <li><tt>provider</tt> (always): <tt>none</tt> (no provider setter),
 *       <tt>byProvider</tt> (<tt>setProvider(new
 *       org.bouncycastle.jce.provider.BouncyCastleProvider())</tt>) or
 *       <tt>byProviderName:&lt;name&gt;</tt> (the provider is registered with
 *       <tt>Security.addProvider(new BouncyCastleProvider())</tt> if absent,
 *       then <tt>setProviderName(&lt;name&gt;)</tt>; only <tt>BC</tt> is
 *       used).</li>
 *   <li><tt>password</tt>: <tt>setPassword(String)</tt> (PBE engines, util
 *       encryptors, encryptors wrapped by the properties classes).</li>
 *   <li><tt>saltGenerator</tt>: fully qualified class of the salt generator
 *       passed to <tt>setSaltGenerator</tt>. Absent = default
 *       (<tt>RandomSaltGenerator</tt>). Values:
 *       <ul>
 *         <li><tt>org.jasypt.salt.StringFixedSaltGenerator</tt>: built with
 *             <tt>new StringFixedSaltGenerator(salt)</tt> (default charset
 *             UTF-8); <tt>saltHex</tt> is then informational.</li>
 *         <li><tt>org.jasypt.salt.ByteArrayFixedSaltGenerator</tt>: built
 *             with <tt>new ByteArrayFixedSaltGenerator(fromHex(saltHex))</tt>.</li>
 *         <li><tt>org.jasypt.golden.PlainIncludedFixedSaltGenerator</tt>:
 *             test-only generator returning <tt>fromHex(saltHex)</tt> but
 *             (unlike the jasypt fixed generators) asking for the plain salt
 *             to be included in the results, exactly like
 *             <tt>RandomSaltGenerator</tt>. This yields deterministic output
 *             in the exact format the util classes produce.</li>
 *       </ul>
 *       Fixed generators truncate the salt to the requested size. For PBE
 *       engines the salt size is NOT configurable: it is the cipher block
 *       size (8 for DES/3DES/RC2, 16 for AES).</li>
 *   <li><tt>salt</tt> / <tt>saltHex</tt>: see above. Hex is lowercase.</li>
 *   <li><tt>ivGenerator</tt>: fully qualified class passed to
 *       <tt>setIvGenerator</tt>. Absent = engine default
 *       (<tt>NoIvGenerator</tt>). Values:
 *       <tt>org.jasypt.iv.RandomIvGenerator</tt> (no-arg constructor),
 *       <tt>org.jasypt.iv.NoIvGenerator</tt>,
 *       <tt>org.jasypt.iv.StringFixedIvGenerator</tt> (<tt>iv</tt>),
 *       <tt>org.jasypt.iv.ByteArrayFixedIvGenerator</tt> (<tt>ivHex</tt>),
 *       <tt>org.jasypt.golden.PlainIncludedFixedIvGenerator</tt>
 *       (<tt>ivHex</tt>, plain IV included in results like
 *       <tt>RandomIvGenerator</tt>).</li>
 *   <li><tt>iv</tt> / <tt>ivHex</tt>: see above.</li>
 *   <li><tt>iterations</tt>: PBE engines:
 *       <tt>setKeyObtentionIterations(int)</tt>; digesters:
 *       <tt>setIterations(int)</tt>.</li>
 *   <li><tt>saltSize</tt>: digesters and RFC2307 salted classes:
 *       <tt>setSaltSizeBytes(int)</tt>.</li>
 *   <li><tt>outputType</tt>: <tt>setStringOutputType(String)</tt>
 *       (<tt>base64</tt> or <tt>hexadecimal</tt>).</li>
 *   <li><tt>invertSaltInMessage</tt>:
 *       <tt>setInvertPositionOfSaltInMessageBeforeDigesting(boolean)</tt>.</li>
 *   <li><tt>invertSaltInResult</tt>:
 *       <tt>setInvertPositionOfPlainSaltInEncryptionResults(boolean)</tt>.</li>
 *   <li><tt>lenientSaltSizeCheck</tt>:
 *       <tt>setUseLenientSaltSizeCheck(boolean)</tt>.</li>
 *   <li><tt>unicodeNormalizationIgnored</tt>:
 *       <tt>setUnicodeNormalizationIgnored(boolean)</tt>.</li>
 *   <li><tt>prefix</tt> / <tt>suffix</tt>: <tt>setPrefix</tt> /
 *       <tt>setSuffix</tt>.</li>
 *   <li><tt>plainDigest</tt>: <tt>ConfigurablePasswordEncryptor.setPlainDigest(boolean)</tt>.</li>
 *   <li><tt>configIterations</tt> / <tt>configSaltSize</tt>: a
 *       <tt>SimpleDigesterConfig</tt> with <tt>setIterations(Integer)</tt> /
 *       <tt>setSaltSizeBytes(Integer)</tt> is passed to
 *       <tt>setConfig</tt> (before any other setter).</li>
 *   <li><tt>propertyKey</tt>: <tt>EncryptableProperties</tt> only: the key
 *       under which <tt>expected</tt> is stored.</li>
 *   <li><tt>isEncryptedValue</tt>: properties classes only: expected result
 *       of <tt>PropertyValueEncryptionUtils.isEncryptedValue(expected)</tt>.</li>
 *   <li><tt>plaintextType</tt> (always): <tt>String</tt>, <tt>bytes</tt>,
 *       <tt>BigInteger</tt> or <tt>BigDecimal</tt>.</li>
 *   <li><tt>plaintext</tt>: the plaintext for <tt>String</tt> (may be
 *       empty), or <tt>toString()</tt> of the number (rebuild with
 *       <tt>new BigInteger(s)</tt> / <tt>new BigDecimal(s)</tt>, which keeps
 *       the scale).</li>
 *   <li><tt>plaintextHex</tt>: the plaintext for <tt>bytes</tt> (empty =
 *       zero-length array).</li>
 *   <li><tt>expected</tt>: String/number output (encrypted text, digest
 *       string, <tt>ENC(...)</tt> value, number <tt>toString()</tt>).</li>
 *   <li><tt>expectedHex</tt>: byte[] output (byte encryptors and byte
 *       digesters), lowercase hex.</li>
 *   <li><tt>note</tt>: free-text comment, never replayed.</li>
 * </ul>
 *
 * <h3>Replay rules</h3>
 * <p>
 * Build <tt>class</tt> (or <tt>encryptorClass</tt>) with its no-arg
 * constructor, apply <tt>configIterations</tt>/<tt>configSaltSize</tt>, then
 * every recorded setter field above, then:
 * </p>
 * <ul>
 *   <li><b>exact</b>: encryptors: <tt>encrypt(plaintext)</tt> must equal
 *       <tt>expected</tt> byte for byte AND <tt>decrypt(expected)</tt> must
 *       equal <tt>plaintext</tt>. Digesters/password encryptors:
 *       <tt>digest(plaintext)</tt> / <tt>encryptPassword(plaintext)</tt> must
 *       equal <tt>expected</tt> AND <tt>matches</tt>/<tt>checkPassword</tt>
 *       must be true. <tt>org.jasypt.util.digest.Digester</tt> has no
 *       <tt>matches</tt>: only <tt>digest</tt> is compared.
 *       <tt>PropertyValueEncryptionUtils</tt>:
 *       <tt>encrypt(plaintext, encryptor)</tt> must equal <tt>expected</tt>
 *       and <tt>decrypt(expected, encryptor)</tt> must equal
 *       <tt>plaintext</tt>.</li>
 *   <li><b>decryptOnly</b>: <tt>decrypt(expected)</tt> must equal
 *       <tt>plaintext</tt> (output was produced with a random salt/IV).
 *       <tt>EncryptableProperties</tt>: after
 *       <tt>setProperty(propertyKey, expected)</tt>,
 *       <tt>getProperty(propertyKey)</tt>,
 *       <tt>getProperty(propertyKey, default)</tt> and
 *       <tt>get(propertyKey)</tt> must all return <tt>plaintext</tt>.</li>
 *   <li><b>verifyOnly</b>: <tt>matches(plaintext, expected)</tt> /
 *       <tt>checkPassword(plaintext, expected)</tt> must be true.</li>
 *   <li>In every case, if <tt>alsoCheckWith</tt> is recorded, that class must
 *       also decrypt/verify <tt>expected</tt> (see above), and if
 *       <tt>isEncryptedValue</tt> is recorded it must match.</li>
 * </ul>
 *
 * @author The JASYPT team
 */
public final class GoldenVectors {

    /** Directory (classpath-relative) where the curated files are committed. */
    public static final String RESOURCE_DIR = "golden";

    public static final String FAMILY_PBE_UTIL = "pbe-util";
    public static final String FAMILY_PBE_ENGINE = "pbe-engine";
    public static final String FAMILY_DIGEST = "digest";
    public static final String FAMILY_PASSWORD = "password";
    public static final String FAMILY_RFC2307 = "rfc2307";
    public static final String FAMILY_PROPERTIES_ENC = "properties-enc";
    public static final String FAMILY_BOUNCYCASTLE = "bouncycastle";

    /** All families, in generation order. File name is family + ".properties". */
    public static final String[] FAMILIES = new String[] {
            FAMILY_PBE_UTIL, FAMILY_PBE_ENGINE, FAMILY_DIGEST, FAMILY_PASSWORD,
            FAMILY_RFC2307, FAMILY_PROPERTIES_ENC, FAMILY_BOUNCYCASTLE };

    public static final String FILE_EXTENSION = ".properties";
    public static final String METADATA_FILE = "metadata.properties";

    // File-level keys
    public static final String KEY_FAMILY = "family";
    public static final String KEY_VECTOR_COUNT = "vector.count";
    public static final String KEY_UNAVAILABLE_COUNT = "unavailable.count";
    public static final String VECTOR_PREFIX = "vector.";
    public static final String UNAVAILABLE_PREFIX = "unavailable.";

    // Vector fields (also the order in which they are written)
    public static final String ID = "id";
    public static final String KIND = "kind";
    public static final String CLASS = "class";
    public static final String ENCRYPTOR_CLASS = "encryptorClass";
    public static final String MIRROR_OF = "mirrorOf";
    public static final String ALSO_CHECK_WITH = "alsoCheckWith";
    public static final String ALGORITHM = "algorithm";
    public static final String PROVIDER = "provider";
    public static final String PASSWORD = "password";
    public static final String SALT_GENERATOR = "saltGenerator";
    public static final String SALT = "salt";
    public static final String SALT_HEX = "saltHex";
    public static final String IV_GENERATOR = "ivGenerator";
    public static final String IV = "iv";
    public static final String IV_HEX = "ivHex";
    public static final String ITERATIONS = "iterations";
    public static final String SALT_SIZE = "saltSize";
    public static final String OUTPUT_TYPE = "outputType";
    public static final String INVERT_SALT_IN_MESSAGE = "invertSaltInMessage";
    public static final String INVERT_SALT_IN_RESULT = "invertSaltInResult";
    public static final String LENIENT_SALT_SIZE_CHECK = "lenientSaltSizeCheck";
    public static final String UNICODE_NORMALIZATION_IGNORED = "unicodeNormalizationIgnored";
    public static final String PREFIX = "prefix";
    public static final String SUFFIX = "suffix";
    public static final String PLAIN_DIGEST = "plainDigest";
    public static final String CONFIG_ITERATIONS = "configIterations";
    public static final String CONFIG_SALT_SIZE = "configSaltSize";
    public static final String PROPERTY_KEY = "propertyKey";
    public static final String IS_ENCRYPTED_VALUE = "isEncryptedValue";
    public static final String PLAINTEXT_TYPE = "plaintextType";
    public static final String PLAINTEXT = "plaintext";
    public static final String PLAINTEXT_HEX = "plaintextHex";
    public static final String EXPECTED = "expected";
    public static final String EXPECTED_HEX = "expectedHex";
    public static final String NOTE = "note";

    /** Canonical field order. */
    public static final String[] FIELDS = new String[] {
            ID, KIND, CLASS, ENCRYPTOR_CLASS, MIRROR_OF, ALSO_CHECK_WITH,
            ALGORITHM, PROVIDER, PASSWORD, SALT_GENERATOR, SALT, SALT_HEX,
            IV_GENERATOR, IV, IV_HEX, ITERATIONS, SALT_SIZE, OUTPUT_TYPE,
            INVERT_SALT_IN_MESSAGE, INVERT_SALT_IN_RESULT,
            LENIENT_SALT_SIZE_CHECK, UNICODE_NORMALIZATION_IGNORED,
            PREFIX, SUFFIX, PLAIN_DIGEST, CONFIG_ITERATIONS, CONFIG_SALT_SIZE,
            PROPERTY_KEY, IS_ENCRYPTED_VALUE, PLAINTEXT_TYPE, PLAINTEXT,
            PLAINTEXT_HEX, EXPECTED, EXPECTED_HEX, NOTE };

    // Unavailable fields
    public static final String ERROR = "error";
    public static final String[] UNAVAILABLE_FIELDS = new String[] {
            ID, CLASS, ALGORITHM, PROVIDER, ERROR };

    // kind values
    public static final String KIND_EXACT = "exact";
    public static final String KIND_DECRYPT_ONLY = "decryptOnly";
    public static final String KIND_VERIFY_ONLY = "verifyOnly";

    // provider values
    public static final String PROVIDER_NONE = "none";
    public static final String PROVIDER_BY_PROVIDER = "byProvider";
    public static final String PROVIDER_BY_NAME_PREFIX = "byProviderName:";
    public static final String BC_PROVIDER_NAME = "BC";
    public static final String PROVIDER_BY_NAME_BC = PROVIDER_BY_NAME_PREFIX + BC_PROVIDER_NAME;

    // plaintextType values
    public static final String TYPE_STRING = "String";
    public static final String TYPE_BYTES = "bytes";
    public static final String TYPE_BIG_INTEGER = "BigInteger";
    public static final String TYPE_BIG_DECIMAL = "BigDecimal";

    // String output types
    public static final String OUTPUT_BASE64 = "base64";
    public static final String OUTPUT_HEXADECIMAL = "hexadecimal";

    private static final char[] HEX = "0123456789abcdef".toCharArray();


    /**
     * Lowercase hexadecimal encoding (independent from jasypt's own helpers
     * on purpose, so that refactoring jasypt cannot change the file format).
     */
    public static String toHex(final byte[] bytes) {
        final StringBuffer sb = new StringBuffer(bytes.length * 2);
        for (int i = 0; i < bytes.length; i++) {
            sb.append(HEX[(bytes[i] >> 4) & 0x0f]);
            sb.append(HEX[bytes[i] & 0x0f]);
        }
        return sb.toString();
    }


    /**
     * Decodes (upper or lower case) hexadecimal.
     */
    public static byte[] fromHex(final String hex) {
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Odd hex length: " + hex);
        }
        final byte[] result = new byte[hex.length() / 2];
        for (int i = 0; i < result.length; i++) {
            final int hi = Character.digit(hex.charAt(2 * i), 16);
            final int lo = Character.digit(hex.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex: " + hex);
            }
            result[i] = (byte) ((hi << 4) | lo);
        }
        return result;
    }


    /**
     * Returns the file name of a family.
     */
    public static String fileName(final String family) {
        return family + FILE_EXTENSION;
    }


    /**
     * Loads a golden file (ISO-8859-1 with unicode escapes, as written).
     */
    public static Properties load(final InputStream in) throws IOException {
        final Properties props = new Properties();
        try {
            props.load(in);
        } finally {
            in.close();
        }
        return props;
    }


    public static Properties load(final File file) throws IOException {
        return load(new FileInputStream(file));
    }


    /**
     * Loads a family file from the classpath
     * (<tt>golden/&lt;family&gt;.properties</tt>).
     */
    public static Properties loadFromClasspath(final String family) throws IOException {
        final String resource = RESOURCE_DIR + "/" + fileName(family);
        final InputStream in =
            GoldenVectors.class.getClassLoader().getResourceAsStream(resource);
        if (in == null) {
            throw new IOException("Golden vector resource not found: " + resource);
        }
        return load(in);
    }


    /**
     * Reads all vectors of a loaded family file.
     */
    public static List<GoldenVector> readVectors(final Properties props) {
        final String countStr = props.getProperty(KEY_VECTOR_COUNT);
        if (countStr == null) {
            throw new IllegalArgumentException("Missing " + KEY_VECTOR_COUNT);
        }
        final int count = Integer.parseInt(countStr);
        final List<GoldenVector> vectors = new ArrayList<GoldenVector>();
        for (int i = 1; i <= count; i++) {
            vectors.add(GoldenVector.read(props, i));
        }
        return vectors;
    }


    private GoldenVectors() {
        super();
    }

}
