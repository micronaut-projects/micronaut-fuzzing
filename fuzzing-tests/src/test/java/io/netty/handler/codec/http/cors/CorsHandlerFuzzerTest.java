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
package io.netty.handler.codec.http.cors;

import com.code_intelligence.jazzer.api.CannedFuzzedDataProvider;
import io.netty.handler.codec.DecoderException;
import io.netty.handler.codec.http.HttpServerCodecLimits;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorsHandlerFuzzerTest {
    private static final String REQUEST = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

    @Test
    void simpleRequest() {
        run(REQUEST);
    }

    @Test
    void preflightRequest() {
        run("OPTIONS / HTTP/1.1\r\n"
            + "Host: x\r\n"
            + "Origin: http://example.com\r\n"
            + "Access-Control-Request-Method: PUT\r\n"
            + "\r\n");
    }

    @Test
    void tooManyPipelinedRequests() {
        // HttpServerCodec rejects more than 128 pipelined requests, and CorsHandler only answers preflight requests
        RecordingFuzzer fuzzer = new RecordingFuzzer();
        fuzzer.test(provider(REQUEST.repeat(129)));
        assertTrue(fuzzer.ignoredMaxPipelineDepth);
    }

    @Test
    void tooManyPipelinedRequestsAcrossChunks() {
        // the rejection is thrown from channelRead for the chunk that contains the 129th request
        RecordingFuzzer fuzzer = new RecordingFuzzer();
        fuzzer.test(provider((REQUEST.repeat(64) + "SEP").repeat(3)));
        assertTrue(fuzzer.ignoredMaxPipelineDepth);
    }

    @Test
    void maxPipelineDepthNotExceeded() {
        RecordingFuzzer fuzzer = new RecordingFuzzer();
        fuzzer.test(provider(REQUEST.repeat(128)));
        assertFalse(fuzzer.ignoredMaxPipelineDepth);
    }

    @Test
    void otherIllegalStateExceptionReported() {
        CorsHandlerFuzzer fuzzer = new CorsHandlerFuzzer();
        assertThrows(DecoderException.class,
            () -> fuzzer.onException(new DecoderException(new IllegalStateException("other"))));
    }

    @Test
    void sameInstanceTwice() {
        RecordingFuzzer fuzzer = new RecordingFuzzer();
        fuzzer.test(provider(REQUEST.repeat(129)));
        assertTrue(fuzzer.ignoredMaxPipelineDepth);
        fuzzer.ignoredMaxPipelineDepth = false;
        fuzzer.test(provider(REQUEST));
        assertFalse(fuzzer.ignoredMaxPipelineDepth);
    }

    /**
     * Records whether {@link CorsHandlerFuzzer#onException} ignored a maxPipelineDepth rejection.
     */
    private static final class RecordingFuzzer extends CorsHandlerFuzzer {
        boolean ignoredMaxPipelineDepth;

        @Override
        protected void onException(Exception e) {
            super.onException(e);
            if (HttpServerCodecLimits.isMaxPipelineDepthExceeded(e)) {
                ignoredMaxPipelineDepth = true;
            }
        }
    }

    private static void run(String input) {
        CorsHandlerFuzzer.fuzzerTestOneInput(provider(input));
    }

    private static CannedFuzzedDataProvider provider(String input) {
        return CannedFuzzedDataProvider.create(List.<Object>of(input.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
