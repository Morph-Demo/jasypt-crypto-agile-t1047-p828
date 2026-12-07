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

import org.jasypt.salt.SaltGenerator;


/**
 * <p>
 * Test-only {@link SaltGenerator} that always returns the same salt (truncated
 * to the requested length) but, unlike jasypt's fixed salt generators,
 * <b>includes</b> the plain salt in the encryption/digest results, exactly
 * like <tt>RandomSaltGenerator</tt> does. Using it makes the engines follow
 * the same code path and output format as the util classes (salt prepended
 * or appended to the result), while staying deterministic.
 * </p>
 * <p>
 * It deliberately does NOT implement <tt>FixedSaltGenerator</tt>, so that
 * the PBE engines do not take their fixed-salt shortcut.
 * </p>
 *
 * @author The JASYPT team
 */
public final class PlainIncludedFixedSaltGenerator implements SaltGenerator {

    private final byte[] salt;


    public PlainIncludedFixedSaltGenerator(final byte[] salt) {
        super();
        if (salt == null) {
            throw new IllegalArgumentException("Salt cannot be null");
        }
        this.salt = (byte[]) salt.clone();
    }


    public byte[] generateSalt(final int lengthBytes) {
        if (this.salt.length < lengthBytes) {
            throw new IllegalStateException(
                    "Requested salt (" + lengthBytes + " bytes) larger than set ("
                    + this.salt.length + " bytes)");
        }
        final byte[] generatedSalt = new byte[lengthBytes];
        System.arraycopy(this.salt, 0, generatedSalt, 0, lengthBytes);
        return generatedSalt;
    }


    public boolean includePlainSaltInEncryptionResults() {
        return true;
    }

}
