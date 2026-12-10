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
package io.netty.handler.codec.http;

import com.code_intelligence.jazzer.api.CannedFuzzedDataProvider;
import io.netty.handler.codec.http2.Http2Error;
import io.netty.handler.codec.http2.Http2Exception;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpClientUpgradeHandlerFuzzerTest {
    @Test
    void successfulUpgrade() {
        run("HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: h2c\r\n"
            + "\r\n"
            + "SEP"
            // empty SETTINGS frame
            + "\0\0\0\4\0\0\0\0\0");
    }

    @Test
    void rejectedUpgrade() {
        run("HTTP/1.1 200 OK\r\n"
            + "Content-Length: 5\r\n"
            + "\r\n"
            + "hello");
    }

    @Test
    void unexpectedUpgradeProtocol() {
        run("HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: websocket\r\n"
            + "\r\n");
    }

    @Test
    void oversizedUpgradeResponse() {
        run("HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: h2c\r\n"
            + "Content-Length: 6101\r\n"
            + "\r\n"
            + "abc");
    }

    @Test
    void invalidHttp2Frame() {
        run("HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: h2c\r\n"
            + "\r\n"
            + "SEP"
            // SETTINGS frame with a length that is not a multiple of 6
            + "\0\0\1\4\0\0\0\0\0\0");
    }

    @Test
    void truncatedHeaderBlock() {
        run("HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: h2c\r\n"
            + "\r\n"
            + "SEP"
            // empty SETTINGS frame
            + "\0\0\0\4\0\0\0\0\0"
            // HEADERS frame on the upgrade stream with END_HEADERS
            + "\0\0\5\1\4\0\0\0\1"
            // literal header with name "a" and a value length of 5, but only one byte of the value
            + "\u0040\u0001a\u0005x");
    }

    @Test
    void invalidMaxFrameSize() {
        run("HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: h2c\r\n"
            + "\r\n"
            + "SEP"
            // SETTINGS frame with MAX_FRAME_SIZE = 17235974, above the maximum of 2^24-1
            + "\0\0\6\4\0\0\0\0\0"
            + "\0\5\1\7\0\6");
    }

    @Test
    void differingContentLengths() {
        run(upgradeAndHeaders(
            // HEADERS frame on the upgrade stream with END_HEADERS
            "\0\0\u0009\1\4\0\0\0\1"
            // :status: 200, then content-length: 1 and content-length: 2 as literals without indexing
            + "\u0088\u000f\r\u00011\u000f\r\u00012"));
    }

    @Test
    void nonNumericContentLength() {
        run(upgradeAndHeaders(
            // HEADERS frame on the upgrade stream with END_HEADERS
            "\0\0\7\1\4\0\0\0\1"
            // :status: 200, content-length: abc
            + "\u0088\u000f\r\u0003abc"));
    }

    @Test
    void overflowingContentLength() {
        // Long.parseLong throws a NumberFormatException, which becomes the cause of the
        // IllegalArgumentException
        run(upgradeAndHeaders(
            // HEADERS frame on the upgrade stream with END_HEADERS
            "\0\0\u0018\1\4\0\0\0\1"
            // :status: 200, content-length: 99999999999999999999
            + "\u0088\u000f\r\u001499999999999999999999"));
    }

    private static String upgradeAndHeaders(String frames) {
        return "HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: h2c\r\n"
            + "\r\n"
            + "SEP"
            // empty SETTINGS frame
            + "\0\0\0\4\0\0\0\0\0"
            + frames;
    }

    @Test
    void contentLengthErrorAccepted() {
        String httpUtil = HttpUtil.class.getName();
        assertTrue(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(), httpUtil, "normalizeAndGetContentLength"))));
        assertTrue(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(numberFormatException("parseLong", httpUtil, "normalizeAndGetContentLength")),
                    httpUtil, "normalizeAndGetContentLength"))));
    }

    @Test
    void contentLengthBugReported() {
        String httpUtil = HttpUtil.class.getName();
        // IllegalArgumentException from another method of HttpUtil
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(), httpUtil, "getContentLength"))));
        // IllegalArgumentException from a method that normalizeAndGetContentLength calls
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(), "io.netty.util.internal.ObjectUtil", "checkPositiveOrZero",
                    httpUtil, "normalizeAndGetContentLength"))));
        // IllegalArgumentException from the HTTP/2 codec, which onHeadersRead does not wrap
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(), "io.netty.handler.codec.http2.DefaultHttp2Headers"))));
        // other exception types
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new NumberFormatException(), httpUtil, "normalizeAndGetContentLength"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new NullPointerException(), httpUtil, "normalizeAndGetContentLength"))));
        // IllegalArgumentException with a cause other than the NumberFormatException of Long.parseLong
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(new NullPointerException()), httpUtil, "normalizeAndGetContentLength"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(numberFormatException("parseLong", httpUtil, "getContentLength")),
                    httpUtil, "normalizeAndGetContentLength"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(numberFormatException("parseUnsignedLong", httpUtil, "normalizeAndGetContentLength")),
                    httpUtil, "normalizeAndGetContentLength"))));
        NumberFormatException withCause = numberFormatException("parseLong", httpUtil, "normalizeAndGetContentLength");
        withCause.initCause(new NullPointerException());
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(withCause), httpUtil, "normalizeAndGetContentLength"))));
        // a stream error with another error code, or a connection error
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            contentLengthStreamError(Http2Error.INTERNAL_ERROR,
                thrownBy(new IllegalArgumentException(), httpUtil, "normalizeAndGetContentLength"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2ConnectionDecoder$FrameReadListener", "onHeadersRead",
                thrownBy(new IllegalArgumentException(), httpUtil, "normalizeAndGetContentLength"))));
        // the content-length error wrapped somewhere else
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            streamError("DefaultHttp2ConnectionDecoder$FrameReadListener", "onDataRead", Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(), httpUtil, "normalizeAndGetContentLength"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            streamError("DefaultHttp2ConnectionDecoder$FrameReadListener", "onPushPromiseRead", Http2Error.PROTOCOL_ERROR,
                thrownBy(new IllegalArgumentException(), httpUtil, "normalizeAndGetContentLength"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2HeadersDecoder", "decodeHeaders",
                thrownBy(new IllegalArgumentException(), httpUtil, "normalizeAndGetContentLength"))));
    }

    private static Http2Exception contentLengthStreamError(Http2Error error, Throwable cause) {
        return streamError("DefaultHttp2ConnectionDecoder$FrameReadListener", "onHeadersRead", error, cause);
    }

    private static Http2Exception streamError(String simpleClassName, String method, Http2Error error, Throwable cause) {
        Http2Exception e = Http2Exception.streamError(1, error, cause, "error");
        e.setStackTrace(new StackTraceElement[]{
            new StackTraceElement(Http2Exception.class.getName(), "streamError", null, -1),
            new StackTraceElement("io.netty.handler.codec.http2." + simpleClassName, method, null, -1),
        });
        return e;
    }

    private static NumberFormatException numberFormatException(String longMethod, String callerClass, String callerMethod) {
        return thrownBy(new NumberFormatException(),
            NumberFormatException.class.getName(), "forInputString",
            Long.class.getName(), longMethod,
            Long.class.getName(), longMethod,
            callerClass, callerMethod);
    }

    @Test
    void wrappedValidationErrorAccepted() {
        assertTrue(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2FrameReader", "readSettingsFrame",
                thrownBy(new IllegalArgumentException(), "io.netty.handler.codec.http2.Http2Settings"))));
        assertTrue(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2HeadersDecoder", "decodeHeaders",
                wrapped("HpackDecoder$Http2HeadersSink", "appendToHeaderList",
                    thrownBy(new IllegalArgumentException(), "io.netty.handler.codec.http2.DefaultHttp2Headers")))));
    }

    @Test
    void wrappedBugReported() {
        // other exception types
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2FrameReader", "readSettingsFrame",
                thrownBy(new NullPointerException(), "io.netty.handler.codec.http2.Http2Settings"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2HeadersDecoder", "decodeHeaders",
                thrownBy(new IndexOutOfBoundsException(), "io.netty.handler.codec.http2.HpackDecoder"))));
        // IllegalArgumentException from outside the HTTP/2 codec
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2HeadersDecoder", "decodeHeaders",
                thrownBy(new IllegalArgumentException(), "io.netty.buffer.AbstractByteBuf"))));
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2HeadersDecoder", "decodeHeaders",
                thrownBy(new IllegalArgumentException(), "io.netty.handler.codec.http2.foo.Bar"))));
        // IllegalArgumentException with a cause
        IllegalArgumentException withCause = new IllegalArgumentException(new NullPointerException());
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2FrameReader", "readSettingsFrame",
                thrownBy(withCause, "io.netty.handler.codec.http2.Http2Settings"))));
        // Http2Exception created somewhere else
        assertFalse(HttpClientUpgradeHandlerFuzzer.isExpected(
            wrapped("DefaultHttp2ConnectionDecoder$FrameReadListener", "onDataRead",
                thrownBy(new IllegalArgumentException(), "io.netty.handler.codec.http2.Http2Settings"))));
    }

    private static <T extends Throwable> T thrownBy(T t, String className) {
        return thrownBy(t, className, "check");
    }

    /**
     * @param classesAndMethods the stack trace, as pairs of class name and method name
     */
    private static <T extends Throwable> T thrownBy(T t, String... classesAndMethods) {
        StackTraceElement[] trace = new StackTraceElement[classesAndMethods.length / 2];
        for (int i = 0; i < trace.length; i++) {
            trace[i] = new StackTraceElement(classesAndMethods[2 * i], classesAndMethods[2 * i + 1], null, -1);
        }
        t.setStackTrace(trace);
        return t;
    }

    private static Http2Exception wrapped(String simpleClassName, String method, Throwable cause) {
        Http2Exception e = Http2Exception.connectionError(Http2Error.PROTOCOL_ERROR, cause, "error");
        e.setStackTrace(new StackTraceElement[]{
            new StackTraceElement(Http2Exception.class.getName(), "connectionError", null, -1),
            new StackTraceElement("io.netty.handler.codec.http2." + simpleClassName, method, null, -1),
        });
        return e;
    }

    @Test
    void sameInstanceTwice() {
        HttpClientUpgradeHandlerFuzzer fuzzer = new HttpClientUpgradeHandlerFuzzer();
        fuzzer.test(provider("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nContent-Length: 6101\r\n\r\n"));
        fuzzer.test(provider("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n"));
    }

    private static void run(String input) {
        HttpClientUpgradeHandlerFuzzer.fuzzerTestOneInput(provider(input));
    }

    private static CannedFuzzedDataProvider provider(String input) {
        return CannedFuzzedDataProvider.create(List.<Object>of(input.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
