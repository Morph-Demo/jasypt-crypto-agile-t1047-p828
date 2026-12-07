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

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jasypt.digest.ByteDigester;
import org.jasypt.digest.StringDigester;
import org.jasypt.digest.config.DigesterConfig;
import org.jasypt.digest.config.SimpleDigesterConfig;
import org.jasypt.encryption.BigDecimalEncryptor;
import org.jasypt.encryption.BigIntegerEncryptor;
import org.jasypt.encryption.ByteEncryptor;
import org.jasypt.encryption.StringEncryptor;
import org.jasypt.iv.ByteArrayFixedIvGenerator;
import org.jasypt.iv.IvGenerator;
import org.jasypt.iv.NoIvGenerator;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.iv.StringFixedIvGenerator;
import org.jasypt.properties.EncryptableProperties;
import org.jasypt.properties.PropertyValueEncryptionUtils;
import org.jasypt.salt.ByteArrayFixedSaltGenerator;
import org.jasypt.salt.RandomSaltGenerator;
import org.jasypt.salt.SaltGenerator;
import org.jasypt.salt.StringFixedSaltGenerator;
import org.jasypt.util.binary.BinaryEncryptor;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.numeric.DecimalNumberEncryptor;
import org.jasypt.util.numeric.IntegerNumberEncryptor;
import org.jasypt.util.password.PasswordEncryptor;
import org.jasypt.util.text.TextEncryptor;


/**
 * <p>
 * Generic replayer of golden vectors: rebuilds the exact configuration of a
 * vector from its recorded fields only (no family-specific knowledge) and
 * applies the replay rules documented in {@link GoldenVectors}. Used by
 * {@link GoldenVectorGenerator} to self-check every vector at generation time
 * and intended to be reused by <tt>GoldenVectorTest</tt>.
 * </p>
 * <p>
 * {@link #replay(GoldenVector)} throws {@link GoldenVectorMismatchException}
 * when a vector does not decrypt/verify or does not reproduce the expected
 * bytes; any other exception (e.g. EncryptionOperationNotPossibleException)
 * propagates as is.
 * </p>
 *
 * @author The JASYPT team
 */
public final class GoldenVectorReplayer {

    /**
     * Thrown when a vector does not replay.
     */
    public static final class GoldenVectorMismatchException extends RuntimeException {

        private static final long serialVersionUID = -2618932714385541215L;

        public GoldenVectorMismatchException(final String message) {
            super(message);
        }

    }


    /**
     * Replays one vector, throwing if it does not match.
     */
    public static void replay(final GoldenVector vector) {
        final String className = vector.require(GoldenVectors.CLASS);
        final String kind = vector.require(GoldenVectors.KIND);
        if (!GoldenVectors.KIND_EXACT.equals(kind)
                && !GoldenVectors.KIND_DECRYPT_ONLY.equals(kind)
                && !GoldenVectors.KIND_VERIFY_ONLY.equals(kind)) {
            throw new IllegalArgumentException("Unknown kind '" + kind + "' in " + vector);
        }

        if (PropertyValueEncryptionUtils.class.getName().equals(className)) {
            replayPropertyValueEncryptionUtils(vector, kind);
        } else if (EncryptableProperties.class.getName().equals(className)) {
            replayEncryptableProperties(vector);
        } else {
            final Object target = newConfiguredInstance(className, vector);
            if (target instanceof StringDigester || target instanceof ByteDigester
                    || target instanceof PasswordEncryptor || target instanceof Digester) {
                replayDigest(vector, kind, target);
            } else {
                replayEncryption(vector, kind, target);
            }
        }

        if (vector.has(GoldenVectors.ALSO_CHECK_WITH)) {
            replayAlsoCheckWith(vector);
        }
    }


    /*
     * ---------------------------------------------------------------------
     * Encryption (PBE engines and util encryptors)
     * ---------------------------------------------------------------------
     */

    private static void replayEncryption(final GoldenVector vector, final String kind,
            final Object target) {
        if (GoldenVectors.KIND_VERIFY_ONLY.equals(kind)) {
            throw new IllegalArgumentException("verifyOnly is not valid for encryptors: " + vector);
        }
        final Object plaintext = plaintextOf(vector);
        final Object expected = expectedOf(vector);
        final Object decrypted = decrypt(target, expected);
        assertSame(vector, "decrypt(expected)", plaintext, decrypted);
        if (GoldenVectors.KIND_EXACT.equals(kind)) {
            final Object encrypted = encrypt(target, plaintext);
            assertSame(vector, "encrypt(plaintext)", expected, encrypted);
        }
    }


    static Object encrypt(final Object target, final Object plaintext) {
        if (target instanceof StringEncryptor) {
            return ((StringEncryptor) target).encrypt((String) plaintext);
        } else if (target instanceof ByteEncryptor) {
            return ((ByteEncryptor) target).encrypt((byte[]) plaintext);
        } else if (target instanceof BigIntegerEncryptor) {
            return ((BigIntegerEncryptor) target).encrypt((BigInteger) plaintext);
        } else if (target instanceof BigDecimalEncryptor) {
            return ((BigDecimalEncryptor) target).encrypt((BigDecimal) plaintext);
        } else if (target instanceof TextEncryptor) {
            return ((TextEncryptor) target).encrypt((String) plaintext);
        } else if (target instanceof BinaryEncryptor) {
            return ((BinaryEncryptor) target).encrypt((byte[]) plaintext);
        } else if (target instanceof IntegerNumberEncryptor) {
            return ((IntegerNumberEncryptor) target).encrypt((BigInteger) plaintext);
        } else if (target instanceof DecimalNumberEncryptor) {
            return ((DecimalNumberEncryptor) target).encrypt((BigDecimal) plaintext);
        }
        throw new IllegalArgumentException("Not an encryptor: " + target.getClass().getName());
    }


    static Object decrypt(final Object target, final Object encrypted) {
        if (target instanceof StringEncryptor) {
            return ((StringEncryptor) target).decrypt((String) encrypted);
        } else if (target instanceof ByteEncryptor) {
            return ((ByteEncryptor) target).decrypt((byte[]) encrypted);
        } else if (target instanceof BigIntegerEncryptor) {
            return ((BigIntegerEncryptor) target).decrypt((BigInteger) encrypted);
        } else if (target instanceof BigDecimalEncryptor) {
            return ((BigDecimalEncryptor) target).decrypt((BigDecimal) encrypted);
        } else if (target instanceof TextEncryptor) {
            return ((TextEncryptor) target).decrypt((String) encrypted);
        } else if (target instanceof BinaryEncryptor) {
            return ((BinaryEncryptor) target).decrypt((byte[]) encrypted);
        } else if (target instanceof IntegerNumberEncryptor) {
            return ((IntegerNumberEncryptor) target).decrypt((BigInteger) encrypted);
        } else if (target instanceof DecimalNumberEncryptor) {
            return ((DecimalNumberEncryptor) target).decrypt((BigDecimal) encrypted);
        }
        throw new IllegalArgumentException("Not an encryptor: " + target.getClass().getName());
    }


    /*
     * ---------------------------------------------------------------------
     * Digests (digesters, util Digester, password encryptors)
     * ---------------------------------------------------------------------
     */

    private static void replayDigest(final GoldenVector vector, final String kind,
            final Object target) {
        if (GoldenVectors.KIND_DECRYPT_ONLY.equals(kind)) {
            throw new IllegalArgumentException("decryptOnly is not valid for digesters: " + vector);
        }
        final Object plaintext = plaintextOf(vector);
        final Object expected = expectedOf(vector);
        if (target instanceof Digester) {
            if (!GoldenVectors.KIND_EXACT.equals(kind)) {
                throw new IllegalArgumentException(
                        "util Digester has no matches(): only exact vectors are valid: " + vector);
            }
        } else {
            if (!matches(target, plaintext, expected)) {
                throw new GoldenVectorMismatchException(
                        "Vector " + vector.getId() + ": matches/checkPassword(plaintext, expected) "
                        + "returned false. " + vector);
            }
        }
        if (GoldenVectors.KIND_EXACT.equals(kind)) {
            final Object digest = digest(target, plaintext);
            assertSame(vector, "digest(plaintext)", expected, digest);
        }
    }


    private static Object digest(final Object target, final Object plaintext) {
        if (target instanceof StringDigester) {
            return ((StringDigester) target).digest((String) plaintext);
        } else if (target instanceof ByteDigester) {
            return ((ByteDigester) target).digest((byte[]) plaintext);
        } else if (target instanceof PasswordEncryptor) {
            return ((PasswordEncryptor) target).encryptPassword((String) plaintext);
        } else if (target instanceof Digester) {
            return ((Digester) target).digest((byte[]) plaintext);
        }
        throw new IllegalArgumentException("Not a digester: " + target.getClass().getName());
    }


    private static boolean matches(final Object target, final Object plaintext,
            final Object expected) {
        if (target instanceof StringDigester) {
            return ((StringDigester) target).matches((String) plaintext, (String) expected);
        } else if (target instanceof ByteDigester) {
            return ((ByteDigester) target).matches((byte[]) plaintext, (byte[]) expected);
        } else if (target instanceof PasswordEncryptor) {
            return ((PasswordEncryptor) target).checkPassword((String) plaintext, (String) expected);
        }
        throw new IllegalArgumentException("No matches() in " + target.getClass().getName());
    }


    /*
     * ---------------------------------------------------------------------
     * Properties
     * ---------------------------------------------------------------------
     */

    private static Object newPropertiesEncryptor(final GoldenVector vector) {
        final Object encryptor =
            newConfiguredInstance(vector.require(GoldenVectors.ENCRYPTOR_CLASS), vector);
        if (!(encryptor instanceof StringEncryptor) && !(encryptor instanceof TextEncryptor)) {
            throw new IllegalArgumentException(
                    "encryptorClass must be a StringEncryptor or TextEncryptor: " + vector);
        }
        return encryptor;
    }


    private static void checkIsEncryptedValue(final GoldenVector vector, final String expected) {
        if (vector.has(GoldenVectors.IS_ENCRYPTED_VALUE)) {
            final boolean expectedFlag =
                Boolean.valueOf(vector.get(GoldenVectors.IS_ENCRYPTED_VALUE)).booleanValue();
            final boolean actual = PropertyValueEncryptionUtils.isEncryptedValue(expected);
            if (expectedFlag != actual) {
                throw new GoldenVectorMismatchException("Vector " + vector.getId()
                        + ": isEncryptedValue(expected) returned " + actual + ". " + vector);
            }
        }
    }


    private static void replayPropertyValueEncryptionUtils(final GoldenVector vector,
            final String kind) {
        if (GoldenVectors.KIND_VERIFY_ONLY.equals(kind)) {
            throw new IllegalArgumentException("verifyOnly is not valid here: " + vector);
        }
        final Object encryptor = newPropertiesEncryptor(vector);
        final String plaintext = vector.require(GoldenVectors.PLAINTEXT);
        final String expected = vector.require(GoldenVectors.EXPECTED);
        checkIsEncryptedValue(vector, expected);
        final String decrypted = (encryptor instanceof StringEncryptor ?
                PropertyValueEncryptionUtils.decrypt(expected, (StringEncryptor) encryptor) :
                PropertyValueEncryptionUtils.decrypt(expected, (TextEncryptor) encryptor));
        assertSame(vector, "PropertyValueEncryptionUtils.decrypt(expected)", plaintext, decrypted);
        if (GoldenVectors.KIND_EXACT.equals(kind)) {
            final String encrypted = (encryptor instanceof StringEncryptor ?
                    PropertyValueEncryptionUtils.encrypt(plaintext, (StringEncryptor) encryptor) :
                    PropertyValueEncryptionUtils.encrypt(plaintext, (TextEncryptor) encryptor));
            assertSame(vector, "PropertyValueEncryptionUtils.encrypt(plaintext)", expected, encrypted);
        }
    }


    private static void replayEncryptableProperties(final GoldenVector vector) {
        if (!GoldenVectors.KIND_DECRYPT_ONLY.equals(vector.get(GoldenVectors.KIND))) {
            throw new IllegalArgumentException(
                    "EncryptableProperties vectors must be decryptOnly: " + vector);
        }
        final Object encryptor = newPropertiesEncryptor(vector);
        final String plaintext = vector.require(GoldenVectors.PLAINTEXT);
        final String expected = vector.require(GoldenVectors.EXPECTED);
        final String key = vector.require(GoldenVectors.PROPERTY_KEY);
        checkIsEncryptedValue(vector, expected);
        final EncryptableProperties props = (encryptor instanceof StringEncryptor ?
                new EncryptableProperties((StringEncryptor) encryptor) :
                new EncryptableProperties((TextEncryptor) encryptor));
        props.setProperty(key, expected);
        assertSame(vector, "getProperty(key)", plaintext, props.getProperty(key));
        assertSame(vector, "getProperty(key, default)", plaintext,
                props.getProperty(key, "golden-default-value"));
        assertSame(vector, "get(key)", plaintext, props.get(key));
    }


    /*
     * ---------------------------------------------------------------------
     * alsoCheckWith
     * ---------------------------------------------------------------------
     */

    private static void replayAlsoCheckWith(final GoldenVector vector) {
        final String className = vector.get(GoldenVectors.ALSO_CHECK_WITH);
        final Object checker = newInstance(className);
        if (vector.has(GoldenVectors.PASSWORD) && hasMethod(checker, "setPassword", String.class)) {
            invoke(checker, "setPassword", String.class, vector.get(GoldenVectors.PASSWORD));
        }
        if (vector.has(GoldenVectors.OUTPUT_TYPE) && hasMethod(checker, "setStringOutputType", String.class)) {
            invoke(checker, "setStringOutputType", String.class, vector.get(GoldenVectors.OUTPUT_TYPE));
        }
        if (vector.has(GoldenVectors.SALT_SIZE) && hasMethod(checker, "setSaltSizeBytes", Integer.TYPE)) {
            invoke(checker, "setSaltSizeBytes", Integer.TYPE,
                    Integer.valueOf(vector.get(GoldenVectors.SALT_SIZE)));
        }
        final Object plaintext = plaintextOf(vector);
        final Object expected = expectedOf(vector);
        if (checker instanceof PasswordEncryptor) {
            if (!((PasswordEncryptor) checker).checkPassword((String) plaintext, (String) expected)) {
                throw new GoldenVectorMismatchException("Vector " + vector.getId()
                        + ": " + className + ".checkPassword(plaintext, expected) returned false. "
                        + vector);
            }
        } else {
            assertSame(vector, className + ".decrypt(expected)", plaintext,
                    decrypt(checker, expected));
        }
    }


    /*
     * ---------------------------------------------------------------------
     * Configuration
     * ---------------------------------------------------------------------
     */

    /**
     * Instantiates <tt>className</tt> and applies every recorded setter field.
     */
    public static Object newConfiguredInstance(final String className, final GoldenVector vector) {
        final Object target = newInstance(className);

        if (vector.has(GoldenVectors.CONFIG_ITERATIONS) || vector.has(GoldenVectors.CONFIG_SALT_SIZE)) {
            final SimpleDigesterConfig config = new SimpleDigesterConfig();
            if (vector.has(GoldenVectors.CONFIG_ITERATIONS)) {
                config.setIterations(Integer.valueOf(vector.get(GoldenVectors.CONFIG_ITERATIONS)));
            }
            if (vector.has(GoldenVectors.CONFIG_SALT_SIZE)) {
                config.setSaltSizeBytes(Integer.valueOf(vector.get(GoldenVectors.CONFIG_SALT_SIZE)));
            }
            invoke(target, "setConfig", DigesterConfig.class, config);
        }
        if (vector.has(GoldenVectors.ALGORITHM)) {
            invoke(target, "setAlgorithm", String.class, vector.get(GoldenVectors.ALGORITHM));
        }
        final String provider = vector.require(GoldenVectors.PROVIDER);
        if (GoldenVectors.PROVIDER_BY_PROVIDER.equals(provider)) {
            invoke(target, "setProvider", Provider.class, new BouncyCastleProvider());
        } else if (provider.startsWith(GoldenVectors.PROVIDER_BY_NAME_PREFIX)) {
            final String providerName = provider.substring(GoldenVectors.PROVIDER_BY_NAME_PREFIX.length());
            ensureProviderRegistered(providerName);
            invoke(target, "setProviderName", String.class, providerName);
        } else if (!GoldenVectors.PROVIDER_NONE.equals(provider)) {
            throw new IllegalArgumentException("Unknown provider value '" + provider + "'");
        }
        if (vector.has(GoldenVectors.PASSWORD)) {
            invoke(target, "setPassword", String.class, vector.get(GoldenVectors.PASSWORD));
        }
        if (vector.has(GoldenVectors.SALT_GENERATOR)) {
            invoke(target, "setSaltGenerator", SaltGenerator.class, newSaltGenerator(vector));
        }
        if (vector.has(GoldenVectors.IV_GENERATOR)) {
            invoke(target, "setIvGenerator", IvGenerator.class, newIvGenerator(vector));
        }
        if (vector.has(GoldenVectors.PLAIN_DIGEST)) {
            invoke(target, "setPlainDigest", Boolean.TYPE, booleanOf(vector, GoldenVectors.PLAIN_DIGEST));
        }
        if (vector.has(GoldenVectors.ITERATIONS)) {
            final Integer iterations = Integer.valueOf(vector.get(GoldenVectors.ITERATIONS));
            if (hasMethod(target, "setKeyObtentionIterations", Integer.TYPE)) {
                invoke(target, "setKeyObtentionIterations", Integer.TYPE, iterations);
            } else {
                invoke(target, "setIterations", Integer.TYPE, iterations);
            }
        }
        if (vector.has(GoldenVectors.SALT_SIZE)) {
            invoke(target, "setSaltSizeBytes", Integer.TYPE,
                    Integer.valueOf(vector.get(GoldenVectors.SALT_SIZE)));
        }
        if (vector.has(GoldenVectors.OUTPUT_TYPE)) {
            invoke(target, "setStringOutputType", String.class, vector.get(GoldenVectors.OUTPUT_TYPE));
        }
        if (vector.has(GoldenVectors.INVERT_SALT_IN_MESSAGE)) {
            invoke(target, "setInvertPositionOfSaltInMessageBeforeDigesting", Boolean.TYPE,
                    booleanOf(vector, GoldenVectors.INVERT_SALT_IN_MESSAGE));
        }
        if (vector.has(GoldenVectors.INVERT_SALT_IN_RESULT)) {
            invoke(target, "setInvertPositionOfPlainSaltInEncryptionResults", Boolean.TYPE,
                    booleanOf(vector, GoldenVectors.INVERT_SALT_IN_RESULT));
        }
        if (vector.has(GoldenVectors.LENIENT_SALT_SIZE_CHECK)) {
            invoke(target, "setUseLenientSaltSizeCheck", Boolean.TYPE,
                    booleanOf(vector, GoldenVectors.LENIENT_SALT_SIZE_CHECK));
        }
        if (vector.has(GoldenVectors.UNICODE_NORMALIZATION_IGNORED)) {
            invoke(target, "setUnicodeNormalizationIgnored", Boolean.TYPE,
                    booleanOf(vector, GoldenVectors.UNICODE_NORMALIZATION_IGNORED));
        }
        if (vector.has(GoldenVectors.PREFIX)) {
            invoke(target, "setPrefix", String.class, vector.get(GoldenVectors.PREFIX));
        }
        if (vector.has(GoldenVectors.SUFFIX)) {
            invoke(target, "setSuffix", String.class, vector.get(GoldenVectors.SUFFIX));
        }
        return target;
    }


    /**
     * Registers the Bouncy Castle provider under its name if it is not
     * registered yet.
     */
    public static void ensureProviderRegistered(final String providerName) {
        if (Security.getProvider(providerName) == null) {
            if (!GoldenVectors.BC_PROVIDER_NAME.equals(providerName)) {
                throw new IllegalArgumentException("Unsupported provider name '" + providerName + "'");
            }
            Security.addProvider(new BouncyCastleProvider());
        }
    }


    private static SaltGenerator newSaltGenerator(final GoldenVector vector) {
        final String className = vector.get(GoldenVectors.SALT_GENERATOR);
        if (StringFixedSaltGenerator.class.getName().equals(className)) {
            return new StringFixedSaltGenerator(vector.require(GoldenVectors.SALT));
        } else if (ByteArrayFixedSaltGenerator.class.getName().equals(className)) {
            return new ByteArrayFixedSaltGenerator(
                    GoldenVectors.fromHex(vector.require(GoldenVectors.SALT_HEX)));
        } else if (PlainIncludedFixedSaltGenerator.class.getName().equals(className)) {
            return new PlainIncludedFixedSaltGenerator(
                    GoldenVectors.fromHex(vector.require(GoldenVectors.SALT_HEX)));
        } else if (RandomSaltGenerator.class.getName().equals(className)) {
            return new RandomSaltGenerator();
        }
        throw new IllegalArgumentException("Unknown salt generator '" + className + "'");
    }


    private static IvGenerator newIvGenerator(final GoldenVector vector) {
        final String className = vector.get(GoldenVectors.IV_GENERATOR);
        if (StringFixedIvGenerator.class.getName().equals(className)) {
            return new StringFixedIvGenerator(vector.require(GoldenVectors.IV));
        } else if (ByteArrayFixedIvGenerator.class.getName().equals(className)) {
            return new ByteArrayFixedIvGenerator(
                    GoldenVectors.fromHex(vector.require(GoldenVectors.IV_HEX)));
        } else if (PlainIncludedFixedIvGenerator.class.getName().equals(className)) {
            return new PlainIncludedFixedIvGenerator(
                    GoldenVectors.fromHex(vector.require(GoldenVectors.IV_HEX)));
        } else if (RandomIvGenerator.class.getName().equals(className)) {
            return new RandomIvGenerator();
        } else if (NoIvGenerator.class.getName().equals(className)) {
            return new NoIvGenerator();
        }
        throw new IllegalArgumentException("Unknown IV generator '" + className + "'");
    }


    /*
     * ---------------------------------------------------------------------
     * Values
     * ---------------------------------------------------------------------
     */

    /**
     * Returns the plaintext as String, byte[], BigInteger or BigDecimal.
     */
    public static Object plaintextOf(final GoldenVector vector) {
        final String type = vector.require(GoldenVectors.PLAINTEXT_TYPE);
        if (GoldenVectors.TYPE_BYTES.equals(type)) {
            return GoldenVectors.fromHex(vector.require(GoldenVectors.PLAINTEXT_HEX));
        }
        return parseTyped(type, vector.require(GoldenVectors.PLAINTEXT));
    }


    /**
     * Returns the expected value as String, byte[], BigInteger or BigDecimal.
     */
    public static Object expectedOf(final GoldenVector vector) {
        if (vector.has(GoldenVectors.EXPECTED_HEX)) {
            return GoldenVectors.fromHex(vector.get(GoldenVectors.EXPECTED_HEX));
        }
        final String type = vector.require(GoldenVectors.PLAINTEXT_TYPE);
        final String expected = vector.require(GoldenVectors.EXPECTED);
        if (GoldenVectors.TYPE_BYTES.equals(type)) {
            // byte plaintext whose output is a String (e.g. none today)
            return expected;
        }
        return parseTyped(type, expected);
    }


    private static Object parseTyped(final String type, final String value) {
        if (GoldenVectors.TYPE_STRING.equals(type)) {
            return value;
        } else if (GoldenVectors.TYPE_BIG_INTEGER.equals(type)) {
            return new BigInteger(value);
        } else if (GoldenVectors.TYPE_BIG_DECIMAL.equals(type)) {
            return new BigDecimal(value);
        }
        throw new IllegalArgumentException("Unknown plaintextType '" + type + "'");
    }


    private static void assertSame(final GoldenVector vector, final String what,
            final Object expected, final Object actual) {
        final boolean same;
        if (expected instanceof byte[] && actual instanceof byte[]) {
            same = Arrays.equals((byte[]) expected, (byte[]) actual);
        } else {
            same = (expected == null ? actual == null : expected.equals(actual));
        }
        if (!same) {
            throw new GoldenVectorMismatchException("Vector " + vector.getId() + ": " + what
                    + " expected <" + render(expected) + "> but was <" + render(actual) + ">. "
                    + vector);
        }
    }


    private static String render(final Object value) {
        if (value instanceof byte[]) {
            return "hex:" + GoldenVectors.toHex((byte[]) value);
        }
        return String.valueOf(value);
    }


    private static Boolean booleanOf(final GoldenVector vector, final String field) {
        final String value = vector.get(field);
        if (!"true".equals(value) && !"false".equals(value)) {
            throw new IllegalArgumentException("Field " + field + " must be true/false: " + vector);
        }
        return Boolean.valueOf(value);
    }


    /*
     * ---------------------------------------------------------------------
     * Reflection helpers
     * ---------------------------------------------------------------------
     */

    private static Object newInstance(final String className) {
        try {
            return Class.forName(className).newInstance();
        } catch (final Exception e) {
            throw new IllegalArgumentException("Cannot instantiate " + className + ": " + e, e);
        }
    }


    private static boolean hasMethod(final Object target, final String name, final Class<?> paramType) {
        try {
            target.getClass().getMethod(name, new Class[] { paramType });
            return true;
        } catch (final NoSuchMethodException e) {
            return false;
        }
    }


    private static void invoke(final Object target, final String name, final Class<?> paramType,
            final Object arg) {
        final Method method;
        try {
            method = target.getClass().getMethod(name, new Class[] { paramType });
        } catch (final NoSuchMethodException e) {
            throw new IllegalArgumentException(target.getClass().getName()
                    + " has no " + name + "(" + paramType.getName() + ") but the vector requires it");
        }
        try {
            method.invoke(target, new Object[] { arg });
        } catch (final IllegalAccessException e) {
            throw new IllegalStateException(e.toString(), e);
        } catch (final InvocationTargetException e) {
            final Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new IllegalStateException(String.valueOf(cause), cause);
        }
    }


    private GoldenVectorReplayer() {
        super();
    }

}
