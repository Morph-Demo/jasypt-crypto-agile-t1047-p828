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

import java.util.HashMap;
import java.util.Map;
import java.util.Properties;


/**
 * <p>
 * One golden vector: a map of the fields documented in {@link GoldenVectors}.
 * </p>
 *
 * @author The JASYPT team
 */
public final class GoldenVector {

    private final Map<String, String> fields = new HashMap<String, String>();


    public GoldenVector() {
        super();
    }


    /**
     * Reads vector number <tt>index</tt> (1-based) from a loaded family file.
     */
    public static GoldenVector read(final Properties props, final int index) {
        final GoldenVector vector = new GoldenVector();
        final String prefix = GoldenVectors.VECTOR_PREFIX + index + ".";
        for (int i = 0; i < GoldenVectors.FIELDS.length; i++) {
            final String value = props.getProperty(prefix + GoldenVectors.FIELDS[i]);
            if (value != null) {
                vector.set(GoldenVectors.FIELDS[i], value);
            }
        }
        if (vector.get(GoldenVectors.ID) == null) {
            throw new IllegalArgumentException("Vector " + index + " has no id");
        }
        return vector;
    }


    /**
     * Sets a field. A <tt>null</tt> value removes it.
     */
    public GoldenVector set(final String field, final String value) {
        if (!isKnownField(field)) {
            throw new IllegalArgumentException("Unknown golden vector field: " + field);
        }
        if (value == null) {
            this.fields.remove(field);
        } else {
            this.fields.put(field, value);
        }
        return this;
    }


    public GoldenVector set(final String field, final int value) {
        return set(field, String.valueOf(value));
    }


    public GoldenVector set(final String field, final boolean value) {
        return set(field, String.valueOf(value));
    }


    public String get(final String field) {
        return this.fields.get(field);
    }


    public boolean has(final String field) {
        return this.fields.containsKey(field);
    }


    /**
     * Returns a mandatory field, failing if absent.
     */
    public String require(final String field) {
        final String value = this.fields.get(field);
        if (value == null) {
            throw new IllegalStateException(
                    "Vector " + getId() + " lacks mandatory field '" + field + "'");
        }
        return value;
    }


    public String getId() {
        return this.fields.get(GoldenVectors.ID);
    }


    public Map<String, String> getFields() {
        return new HashMap<String, String>(this.fields);
    }


    private static boolean isKnownField(final String field) {
        for (int i = 0; i < GoldenVectors.FIELDS.length; i++) {
            if (GoldenVectors.FIELDS[i].equals(field)) {
                return true;
            }
        }
        return false;
    }


    public String toString() {
        final StringBuffer sb = new StringBuffer();
        sb.append("GoldenVector[");
        boolean first = true;
        for (int i = 0; i < GoldenVectors.FIELDS.length; i++) {
            final String value = this.fields.get(GoldenVectors.FIELDS[i]);
            if (value != null) {
                if (!first) {
                    sb.append(", ");
                }
                sb.append(GoldenVectors.FIELDS[i]).append('=').append(value);
                first = false;
            }
        }
        sb.append(']');
        return sb.toString();
    }

}
