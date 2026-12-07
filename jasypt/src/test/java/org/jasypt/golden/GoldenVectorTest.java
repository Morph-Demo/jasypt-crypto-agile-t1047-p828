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

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import junit.framework.TestCase;


/**
 * <p>
 * Compatibility gate: replays every golden vector committed under
 * <tt>src/test/resources/golden/</tt> (generated once from the unrefactored
 * code by {@link GoldenVectorGenerator}). Every stored value must decrypt or
 * verify, and every <tt>exact</tt> vector must re-encrypt / re-digest to
 * identical bytes. Replay rules: see {@link GoldenVectors} and
 * {@link GoldenVectorReplayer}.
 * </p>
 * 
 * @author The JASYPT team
 */
public class GoldenVectorTest extends TestCase {

    private static final String RESOURCE_PREFIX = "/" + GoldenVectors.RESOURCE_DIR + "/";


    public void testPbeUtil() throws Exception {
        replayFamily(GoldenVectors.FAMILY_PBE_UTIL);
    }


    public void testPbeEngine() throws Exception {
        replayFamily(GoldenVectors.FAMILY_PBE_ENGINE);
    }


    public void testDigest() throws Exception {
        replayFamily(GoldenVectors.FAMILY_DIGEST);
    }


    public void testPassword() throws Exception {
        replayFamily(GoldenVectors.FAMILY_PASSWORD);
    }


    public void testRfc2307() throws Exception {
        replayFamily(GoldenVectors.FAMILY_RFC2307);
    }


    public void testPropertiesEnc() throws Exception {
        replayFamily(GoldenVectors.FAMILY_PROPERTIES_ENC);
    }


    public void testBouncyCastle() throws Exception {
        replayFamily(GoldenVectors.FAMILY_BOUNCYCASTLE);
    }


    /**
     * metadata.properties must list every family, and its counts must match
     * each family file's <tt>vector.count</tt> / <tt>unavailable.count</tt>,
     * the number of vectors actually present, and the number replayed.
     */
    public void testMetadataCounts() throws Exception {
        final Properties metadata = loadResource(GoldenVectors.METADATA_FILE);
        final String families = metadata.getProperty("families");
        assertNotNull("metadata.properties lacks 'families'", families);
        final StringBuffer expectedFamilies = new StringBuffer();
        for (int i = 0; i < GoldenVectors.FAMILIES.length; i++) {
            if (i > 0) {
                expectedFamilies.append(',');
            }
            expectedFamilies.append(GoldenVectors.FAMILIES[i]);
        }
        assertEquals("families listed in metadata.properties",
                expectedFamilies.toString(), families);

        int total = 0;
        for (int i = 0; i < GoldenVectors.FAMILIES.length; i++) {
            final String family = GoldenVectors.FAMILIES[i];
            final Properties props = loadFamily(family);
            final int declared = intProperty(props, GoldenVectors.KEY_VECTOR_COUNT, family);
            final String metaCount = metadata.getProperty("family." + family + ".vectorCount");
            assertNotNull("metadata.properties lacks vectorCount for " + family, metaCount);
            assertEquals("metadata vectorCount vs " + family + " vector.count",
                    Integer.parseInt(metaCount), declared);

            final int unavailable = intProperty(props, GoldenVectors.KEY_UNAVAILABLE_COUNT, family);
            final String metaUnavailable =
                metadata.getProperty("family." + family + ".unavailableCount");
            assertNotNull("metadata.properties lacks unavailableCount for " + family, metaUnavailable);
            assertEquals("metadata unavailableCount vs " + family + " unavailable.count",
                    Integer.parseInt(metaUnavailable), unavailable);
            assertEquals("unavailable entries present in " + family,
                    unavailable, countUnavailableEntries(props, family));

            // no vector beyond vector.count (it would be silently ignored)
            assertNull("Vector beyond vector.count in " + family,
                    props.getProperty(GoldenVectors.VECTOR_PREFIX + (declared + 1) + "." + GoldenVectors.ID));

            final int replayed = replayFamily(family);
            assertEquals("vectors replayed in " + family, declared, replayed);
            total += replayed;
        }
        assertTrue("No golden vectors replayed", total > 0);
    }


    /**
     * Every family must contain both exact (deterministic) vectors and
     * random-salt (decryptOnly/verifyOnly) vectors.
     */
    public void testFamiliesHaveExactAndRandomVectors() throws Exception {
        final List<String> problems = new ArrayList<String>();
        for (int i = 0; i < GoldenVectors.FAMILIES.length; i++) {
            final String family = GoldenVectors.FAMILIES[i];
            final List<GoldenVector> vectors = GoldenVectors.readVectors(loadFamily(family));
            int exact = 0;
            int random = 0;
            for (int j = 0; j < vectors.size(); j++) {
                final String kind = vectors.get(j).get(GoldenVectors.KIND);
                if (GoldenVectors.KIND_EXACT.equals(kind)) {
                    exact++;
                } else if (GoldenVectors.KIND_DECRYPT_ONLY.equals(kind)
                        || GoldenVectors.KIND_VERIFY_ONLY.equals(kind)) {
                    random++;
                } else {
                    problems.add(family + ": vector " + vectors.get(j).getId()
                            + " has unknown kind '" + kind + "'");
                }
            }
            if (exact == 0) {
                problems.add(family + ": no exact vector");
            }
            if (random == 0) {
                problems.add(family + ": no decryptOnly/verifyOnly vector");
            }
        }
        if (!problems.isEmpty()) {
            fail("Golden vector coverage problems: " + problems);
        }
    }


    /*
     * ---------------------------------------------------------------------
     * Helpers
     * ---------------------------------------------------------------------
     */

    /**
     * Replays every vector of a family, collecting all failures, and fails
     * once with the full list. Returns the number of vectors replayed.
     */
    private int replayFamily(final String family) throws IOException {
        final Properties props = loadFamily(family);
        assertEquals("family key of " + family, family, props.getProperty(GoldenVectors.KEY_FAMILY));
        final int declared = intProperty(props, GoldenVectors.KEY_VECTOR_COUNT, family);
        final List<GoldenVector> vectors = GoldenVectors.readVectors(props);
        assertEquals("vectors read from " + family, declared, vectors.size());

        final List<String> failures = new ArrayList<String>();
        int replayed = 0;
        for (int i = 0; i < vectors.size(); i++) {
            final GoldenVector vector = vectors.get(i);
            try {
                GoldenVectorReplayer.replay(vector);
            } catch (final Throwable t) {
                failures.add("[" + (i + 1) + "] " + vector.getId() + ": " + t);
            }
            replayed++;
        }
        assertEquals("vectors replayed in " + family, declared, replayed);
        if (!failures.isEmpty()) {
            final StringBuffer sb = new StringBuffer();
            sb.append(failures.size()).append(" of ").append(declared)
              .append(" golden vectors of family '").append(family).append("' failed:");
            for (int i = 0; i < failures.size(); i++) {
                sb.append("\n  ").append(failures.get(i));
            }
            fail(sb.toString());
        }
        return replayed;
    }


    private static int countUnavailableEntries(final Properties props, final String family) {
        int count = 0;
        while (props.getProperty(GoldenVectors.UNAVAILABLE_PREFIX + (count + 1) + "."
                + GoldenVectors.ID) != null) {
            final String prefix = GoldenVectors.UNAVAILABLE_PREFIX + (count + 1) + ".";
            assertNotNull("unavailable entry without error in " + family,
                    props.getProperty(prefix + GoldenVectors.ERROR));
            count++;
        }
        return count;
    }


    private static int intProperty(final Properties props, final String key, final String family) {
        final String value = props.getProperty(key);
        assertNotNull("Missing '" + key + "' in " + family, value);
        return Integer.parseInt(value);
    }


    private static Properties loadFamily(final String family) throws IOException {
        return loadResource(GoldenVectors.fileName(family));
    }


    private static Properties loadResource(final String fileName) throws IOException {
        final String resource = RESOURCE_PREFIX + fileName;
        final InputStream in = GoldenVectorTest.class.getResourceAsStream(resource);
        assertNotNull("Golden vector resource not found on the test classpath: " + resource, in);
        return GoldenVectors.load(in);
    }

}
