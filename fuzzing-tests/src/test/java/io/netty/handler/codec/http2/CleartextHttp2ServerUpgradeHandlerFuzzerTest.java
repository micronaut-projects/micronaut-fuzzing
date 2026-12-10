/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.netty.handler.codec.http2;

import com.code_intelligence.jazzer.api.CannedFuzzedDataProvider;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CleartextHttp2ServerUpgradeHandlerFuzzerTest {
    private static final String UPGRADE_HEADERS = "Host: x\r\n"
        + "Upgrade: h2c\r\n"
        + "HTTP2-Settings: AAMAAABk\r\n"
        + "Connection: Upgrade, HTTP2-Settings\r\n";

    @Test
    void fuzzesPriorKnowledgePrefaceAcrossChunks() throws Exception {
        CleartextHttp2ServerUpgradeHandlerFuzzer.fuzzerTestOneInput(CannedFuzzedDataProvider.create(List.<Object>of(
            bytes("PRI * HTTP/2.0\r\n\r\nSSEPM\r\n\r\n")
        )));
    }

    @Test
    void fuzzesHttp1UpgradeRequestAcrossChunks() throws Exception {
        CleartextHttp2ServerUpgradeHandlerFuzzer.fuzzerTestOneInput(CannedFuzzedDataProvider.create(List.<Object>of(
            bytes("GET / HTTP/1.1\r\n"
                + "Host: localhost\r\n"
                + "Connection: Upgrade, HTTP2-Settings\r\n"
                + "Upgrade: h2c\r\n"
                + "HTTP2-Settings: AAMAAABkAAQAAP__\r\n"
                + "SEP\r\n")
        )));
    }

    @Test
    void upgradeAfterClose() throws Exception {
        // before netty/netty#17871, Http2FrameCodec threw a NullPointerException
        fuzz("POST / HTTP/1.1\r\n"
            + "Host: x\r\n"
            + "Upgrade: h2c\r\n"
            + "Connection: close\r\n"
            + "Content-Length: 2000\r\n"
            + "\r\n"
            + "x".repeat(2000)
            + "GET / HTTP/1.1\r\n"
            + UPGRADE_HEADERS
            + "\r\n");
    }

    @Test
    void invalidPathInUpgradeRequest() throws Exception {
        // before netty/netty#17869, HttpConversionUtil.toHttp2Headers threw an IllegalArgumentException
        fuzz("GET /a\u007fb HTTP/1.1\r\n" + UPGRADE_HEADERS + "\r\n");
    }

    @Test
    void invalidAuthorityInUpgradeRequest() throws Exception {
        // before netty/netty#17869, HttpConversionUtil.toHttp2Headers threw an IllegalArgumentException
        fuzz("GET Upgrade-Insecure-Request:// HTTP/1.1\r\n" + UPGRADE_HEADERS + "\r\n");
    }

    @Test
    void invalidTeHeaderInUpgradeRequest() throws Exception {
        // before netty/netty#17869, HttpConversionUtil.toHttp2Headers threw an IllegalArgumentException
        fuzz("GET / HTTP/1.1\r\nte: a,\"b\r\n" + UPGRADE_HEADERS + "\r\n");
    }

    @Test
    void invalidCookieHeaderInUpgradeRequest() throws Exception {
        // before netty/netty#18258, HttpConversionUtil.splitValidCookieHeader wrapped the IllegalArgumentException in
        // an IllegalStateException, which InboundHttpToHttp2Adapter did not turn into a stream error
        String input = "GET / HTTP/1.1\r\ncookie: a=b;  c=d\r\n" + UPGRADE_HEADERS + "\r\n";
        fuzz(input);
        assertUpgradeStreamFails(input);
    }

    @Test
    void invalidTeTrailerInUpgradeRequest() throws Exception {
        // before netty/netty#18258, InboundHttpToHttp2Adapter did not turn the IllegalArgumentException from the
        // trailer conversion into a stream error
        String input = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n" + UPGRADE_HEADERS + "\r\n"
            + "3\r\nabc\r\n0\r\nte: a,\"b\r\n\r\n";
        fuzz(input);
        assertUpgradeStreamFails(input);
    }

    @Test
    void invalidCookieTrailerInUpgradeRequest() throws Exception {
        // before netty/netty#18258, the IllegalStateException from the trailer conversion was not turned into a
        // stream error
        String input = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n" + UPGRADE_HEADERS + "\r\n"
            + "3\r\nabc\r\n0\r\ncookie: a=b;  c=d\r\n\r\n";
        fuzz(input);
        assertUpgradeStreamFails(input);
    }

    /**
     * Check that the upgrade stream fails with a stream error, and that no part of the request reaches the
     * application.
     */
    private static void assertUpgradeStreamFails(String input) {
        byte[] bytes = input.getBytes(StandardCharsets.ISO_8859_1);
        EmbeddedChannel channel = new CleartextHttp2ServerUpgradeHandlerFuzzer().setUp();
        try {
            Http2FrameStreamException e = assertThrows(Http2FrameStreamException.class,
                () -> channel.writeInbound(channel.alloc().buffer().writeBytes(bytes)));
            assertEquals(Http2Error.PROTOCOL_ERROR, e.error());
            assertEquals(1, e.stream().id());
            for (Object message; (message = channel.readInbound()) != null; ) {
                ReferenceCountUtil.release(message);
                assertFalse(message instanceof Http2HeadersFrame || message instanceof Http2DataFrame,
                    "Unexpected message: " + message);
            }
        } finally {
            closeQuietly(channel);
        }
    }

    private static void closeQuietly(EmbeddedChannel channel) {
        try {
            channel.finishAndReleaseAll();
        } catch (Exception e) {
            // keep the original failure
        }
    }

    private static void fuzz(String input) throws Exception {
        CleartextHttp2ServerUpgradeHandlerFuzzer.fuzzerTestOneInput(CannedFuzzedDataProvider.create(List.<Object>of(
            input.getBytes(StandardCharsets.ISO_8859_1)
        )));
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }
}
