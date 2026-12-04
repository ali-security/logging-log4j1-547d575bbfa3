/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.util.AbstractMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * Upper bound for a single read in the exploit tests below. A rejected
     * payload fails within milliseconds; an accepted one never finishes,
     * since hashing it is O(2^N).
     */
    private static final long READ_TIMEOUT_MILLIS = 30000;

    /**
     * Reads one object with {@link HardenedObjectInputStream#readAdaptedObject()}
     * on a daemon thread, so that an unmitigated payload fails the test
     * instead of hanging the build.
     *
     * @return the Throwable the read ended with, or null if it succeeded
     */
    private Throwable readAdaptedObjectWithTimeout(final HardenedObjectInputStream hois)
            throws InterruptedException {
        final Throwable[] failure = new Throwable[1];
        Thread reader = new Thread(new Runnable() {
            public void run() {
                try {
                    hois.readAdaptedObject();
                } catch (Throwable t) {
                    failure[0] = t;
                }
            }
        }, "HardenedObjectInputStreamTest-reader");
        reader.setDaemon(true);
        reader.start();
        reader.join(READ_TIMEOUT_MILLIS);
        assertFalse("Deserialization still running after " + READ_TIMEOUT_MILLIS
                + " ms: nested payload was not rejected (CVE-2023-26464)", reader.isAlive());
        return failure[0];
    }

    private static void assertCollectionLimitExceeded(Throwable failure) {
        assertNotNull("Nested payload should be rejected", failure);
        assertTrue("Expected InvalidObjectException but got " + failure,
                failure instanceof InvalidObjectException);
        assertTrue("Should mention collection limit",
                failure.getMessage().indexOf("collection") >= 0);
    }

    /**
     * Fills root with the CVE-2023-26464 DAG: every level holds two sets
     * that both contain the two sets of the next level, so hashing root
     * costs O(2^depth). Hashing stays cheap while it is being built.
     */
    private static void addNestedHashSets(Set root, int depth) {
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < depth; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
    }

    private static LoggingEvent createEvent(String message, Map properties) {
        return new LoggingEvent(HardenedObjectInputStreamTest.class.getName(),
                Logger.getLogger(HardenedObjectInputStreamTest.class),
                System.currentTimeMillis(), Level.INFO, message,
                "main", null, null, null, properties);
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * CVE-2023-26464 through the SocketNode and Chainsaw LoggingReceiver
     * path: a remote client sends a LoggingEvent whose MDC holds a deeply
     * nested HashSet as a key. Rebuilding the MDC Hashtable on the receiving
     * side hashes that key, which never finishes unless the stream rejects
     * the payload first.
     */
    public void testNestedCollectionsInLoggingEventRejected() throws Exception {
        Set root = new HashSet();
        Map properties = new HashMap();
        properties.put(root, "value");
        // root is still empty while the event copies it into its MDC
        LoggingEvent event = createEvent("message", properties);
        addNestedHashSets(root, 100);
        byte[] serialized = serialize(event);

        HardenedLoggingEventInputStream hleis =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(serialized));
        try {
            assertCollectionLimitExceeded(readAdaptedObjectWithTimeout(hleis));
        } finally {
            hleis.close();
        }
    }

    /**
     * CVE-2023-26464 variant that nests Map.Entry objects instead of
     * collections: one HashSet holds a chain of AbstractMap.SimpleEntry
     * instances in which every level reaches the next one twice, so hashing
     * the top entry is O(2^N) although the graph holds a single collection.
     */
    public void testNestedMapEntriesRejected() throws Exception {
        Set root = new HashSet();
        Map.Entry inner = new AbstractMap.SimpleEntry("b", null);
        Map.Entry outer = new AbstractMap.SimpleEntry(inner, null);
        // the entry values are still null while outer is hashed here
        root.add(outer);
        for (int i = 0; i < 50; i++) {
            Map.Entry nextInner = new AbstractMap.SimpleEntry("b", null);
            Map.Entry nextOuter = new AbstractMap.SimpleEntry(nextInner, null);
            // hash(outer) = hash(inner) ^ hash(nextOuter)
            // hash(inner) = hash("b") ^ hash(nextOuter)
            outer.setValue(nextOuter);
            inner.setValue(nextOuter);
            outer = nextOuter;
            inner = nextInner;
        }
        byte[] serialized = serialize(root);

        HardenedObjectInputStream hois =
            new HardenedObjectInputStream(new ByteArrayInputStream(serialized), new String[0]);
        try {
            assertCollectionLimitExceeded(readAdaptedObjectWithTimeout(hois));
        } finally {
            hois.close();
        }
    }

    /**
     * SocketNode and the Chainsaw LoggingReceiver read every event from one
     * long-lived stream. readAdaptedObject() gives each event its own
     * collection budget, so a connection carrying more events than
     * MAX_COLLECTION_COUNT, each with its own MDC Hashtable, keeps working.
     */
    public void testReadAdaptedObjectResetsCollectionBudget() throws Exception {
        int eventCount = HardenedObjectInputStream.MAX_COLLECTION_COUNT * 2;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < eventCount; i++) {
            Map properties = new HashMap();
            properties.put("index", String.valueOf(i));
            oos.writeObject(createEvent("message " + i, properties));
            // SocketAppender resets its stream after every event
            oos.reset();
        }
        oos.close();

        HardenedLoggingEventInputStream hleis =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(bos.toByteArray()));
        try {
            for (int i = 0; i < eventCount; i++) {
                LoggingEvent event = (LoggingEvent) hleis.readAdaptedObject();
                assertEquals("message " + i, event.getRenderedMessage());
                assertEquals(String.valueOf(i), event.getMDC("index"));
            }
        } finally {
            hleis.close();
        }
    }
}
