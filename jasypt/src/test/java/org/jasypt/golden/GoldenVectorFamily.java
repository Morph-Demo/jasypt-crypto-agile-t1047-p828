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
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;


/**
 * <p>
 * Accumulates the vectors of one family and writes them as a deterministic,
 * pure-ASCII <tt>.properties</tt> file (format: see {@link GoldenVectors}).
 * Used by {@link GoldenVectorGenerator} only.
 * </p>
 *
 * @author The JASYPT team
 */
public final class GoldenVectorFamily {

    private final String name;
    private final String[] description;
    private final List<GoldenVector> vectors = new ArrayList<GoldenVector>();
    private final List<Map<String, String>> unavailable = new ArrayList<Map<String, String>>();
    private final Set<String> ids = new HashSet<String>();


    public GoldenVectorFamily(final String name, final String[] description) {
        super();
        this.name = name;
        this.description = description;
    }


    public String getName() {
        return this.name;
    }


    public List<GoldenVector> getVectors() {
        return this.vectors;
    }


    public int getUnavailableCount() {
        return this.unavailable.size();
    }


    public List<Map<String, String>> getUnavailable() {
        return this.unavailable;
    }


    public void add(final GoldenVector vector) {
        final String id = vector.require(GoldenVectors.ID);
        if (!this.ids.add(id)) {
            throw new IllegalStateException("Duplicate golden vector id: " + id);
        }
        vector.require(GoldenVectors.KIND);
        vector.require(GoldenVectors.CLASS);
        vector.require(GoldenVectors.PROVIDER);
        vector.require(GoldenVectors.PLAINTEXT_TYPE);
        if (!vector.has(GoldenVectors.EXPECTED) && !vector.has(GoldenVectors.EXPECTED_HEX)) {
            throw new IllegalStateException("Vector " + id + " has no expected value");
        }
        this.vectors.add(vector);
    }


    public void addUnavailable(final String id, final String className,
            final String algorithm, final String provider, final Throwable error) {
        final Map<String, String> entry = new LinkedHashMap<String, String>();
        entry.put(GoldenVectors.ID, id);
        entry.put(GoldenVectors.CLASS, className);
        entry.put(GoldenVectors.ALGORITHM, algorithm);
        entry.put(GoldenVectors.PROVIDER, provider);
        entry.put(GoldenVectors.ERROR, describe(error));
        this.unavailable.add(entry);
    }


    static String describe(final Throwable error) {
        final StringBuffer sb = new StringBuffer();
        Throwable t = error;
        while (t != null) {
            if (sb.length() > 0) {
                sb.append(" / caused by: ");
            }
            sb.append(t.getClass().getName());
            if (t.getMessage() != null) {
                sb.append(": ").append(t.getMessage());
            }
            t = (t.getCause() == t ? null : t.getCause());
        }
        return sb.toString();
    }


    /**
     * Returns all key/value pairs, in write order.
     */
    public Map<String, String> toOrderedMap() {
        final Map<String, String> map = new LinkedHashMap<String, String>();
        map.put(GoldenVectors.KEY_FAMILY, this.name);
        map.put(GoldenVectors.KEY_VECTOR_COUNT, String.valueOf(this.vectors.size()));
        map.put(GoldenVectors.KEY_UNAVAILABLE_COUNT, String.valueOf(this.unavailable.size()));
        for (int i = 0; i < this.unavailable.size(); i++) {
            final Map<String, String> entry = this.unavailable.get(i);
            for (int j = 0; j < GoldenVectors.UNAVAILABLE_FIELDS.length; j++) {
                final String field = GoldenVectors.UNAVAILABLE_FIELDS[j];
                final String value = entry.get(field);
                if (value != null) {
                    map.put(GoldenVectors.UNAVAILABLE_PREFIX + (i + 1) + "." + field, value);
                }
            }
        }
        for (int i = 0; i < this.vectors.size(); i++) {
            final GoldenVector vector = this.vectors.get(i);
            for (int j = 0; j < GoldenVectors.FIELDS.length; j++) {
                final String field = GoldenVectors.FIELDS[j];
                final String value = vector.get(field);
                if (value != null) {
                    map.put(GoldenVectors.VECTOR_PREFIX + (i + 1) + "." + field, value);
                }
            }
        }
        return map;
    }


    /**
     * Writes the family file into <tt>dir</tt> and returns it.
     */
    public File write(final File dir) throws IOException {
        final File file = new File(dir, GoldenVectors.fileName(this.name));
        final List<String> header = new ArrayList<String>();
        header.add("jasypt golden vectors - family '" + this.name + "'");
        header.add("");
        for (int i = 0; i < this.description.length; i++) {
            header.add(this.description[i]);
        }
        header.add("");
        header.add("Generated by " + GoldenVectorGenerator.class.getName()
                + " from the UNREFACTORED jasypt code.");
        header.add("Format and replay rules: see " + GoldenVectors.class.getName() + ".");
        header.add("Generation JDK/date: see " + GoldenVectors.METADATA_FILE + ".");
        header.add("DO NOT EDIT. DO NOT REGENERATE once committed.");
        writeProperties(file, header, toOrderedMap());
        return file;
    }


    /**
     * Writes an ordered map as a pure ASCII properties file, escaping keys and
     * values the same way <tt>Properties.store</tt> does.
     */
    static void writeProperties(final File file, final List<String> header,
            final Map<String, String> entries) throws IOException {
        final OutputStream out = new FileOutputStream(file);
        try {
            final Writer writer = new OutputStreamWriter(out, "US-ASCII");
            for (int i = 0; i < header.size(); i++) {
                final String line = header.get(i);
                writer.write(line.length() == 0 ? "#" : "# " + escapeComment(line));
                writer.write("\n");
            }
            writer.write("\n");
            String previousVector = null;
            for (final Map.Entry<String, String> entry : entries.entrySet()) {
                final String key = entry.getKey();
                final String group = groupOf(key);
                if (group != null && !group.equals(previousVector)) {
                    writer.write("\n");
                    previousVector = group;
                }
                writer.write(escape(key, true));
                writer.write("=");
                writer.write(escape(entry.getValue(), false));
                writer.write("\n");
            }
            writer.flush();
        } finally {
            out.close();
        }
        // Self-check: the file must load back to exactly the same entries
        final Properties loaded = GoldenVectors.load(file);
        if (loaded.size() != entries.size()) {
            throw new IllegalStateException("Reloaded " + file + " has " + loaded.size()
                    + " entries instead of " + entries.size());
        }
        for (final Map.Entry<String, String> entry : entries.entrySet()) {
            if (!entry.getValue().equals(loaded.getProperty(entry.getKey()))) {
                throw new IllegalStateException("Reloaded " + file + ": key '"
                        + entry.getKey() + "' does not round-trip");
            }
        }
    }


    private static String groupOf(final String key) {
        final int firstDot = key.indexOf('.');
        if (firstDot < 0) {
            return null;
        }
        final int secondDot = key.indexOf('.', firstDot + 1);
        if (secondDot < 0) {
            return null;
        }
        return key.substring(0, secondDot);
    }


    private static String escapeComment(final String text) {
        final StringBuffer sb = new StringBuffer();
        for (int i = 0; i < text.length(); i++) {
            final char c = text.charAt(i);
            if (c < 0x0020 || c > 0x007e) {
                sb.append('?');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }


    /**
     * Escapes as <tt>Properties.store</tt> (saveConvert) does, producing ASCII.
     */
    static String escape(final String text, final boolean isKey) {
        final StringBuffer sb = new StringBuffer(text.length() * 2);
        for (int i = 0; i < text.length(); i++) {
            final char c = text.charAt(i);
            switch (c) {
                case ' ':
                    if (i == 0 || isKey) {
                        sb.append('\\');
                    }
                    sb.append(' ');
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\\':
                case '=':
                case ':':
                case '#':
                case '!':
                    sb.append('\\').append(c);
                    break;
                default:
                    if (c < 0x0020 || c > 0x007e) {
                        sb.append("\\u");
                        final String hex = Integer.toHexString(c).toUpperCase();
                        for (int j = hex.length(); j < 4; j++) {
                            sb.append('0');
                        }
                        sb.append(hex);
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

}
