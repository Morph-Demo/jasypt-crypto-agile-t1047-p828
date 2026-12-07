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

import org.jasypt.iv.IvGenerator;


/**
 * <p>
 * Test-only {@link IvGenerator} that always returns the same IV (truncated to
 * the requested length) but, unlike jasypt's fixed IV generators,
 * <b>includes</b> the plain IV in the encryption results, exactly like
 * <tt>RandomIvGenerator</tt> does. Together with
 * {@link PlainIncludedFixedSaltGenerator} it produces deterministic output in
 * the exact format of the AES256 util classes (salt + IV + ciphertext).
 * </p>
 *
 * @author The JASYPT team
 */
public final class PlainIncludedFixedIvGenerator implements IvGenerator {

    private final byte[] iv;


    public PlainIncludedFixedIvGenerator(final byte[] iv) {
        super();
        if (iv == null) {
            throw new IllegalArgumentException("IV cannot be null");
        }
        this.iv = (byte[]) iv.clone();
    }


    public byte[] generateIv(final int lengthBytes) {
        if (this.iv.length < lengthBytes) {
            throw new IllegalStateException(
                    "Requested IV (" + lengthBytes + " bytes) larger than set ("
                    + this.iv.length + " bytes)");
        }
        final byte[] generatedIv = new byte[lengthBytes];
        System.arraycopy(this.iv, 0, generatedIv, 0, lengthBytes);
        return generatedIv;
    }


    public boolean includePlainIvInEncryptionResults() {
        return true;
    }

}
