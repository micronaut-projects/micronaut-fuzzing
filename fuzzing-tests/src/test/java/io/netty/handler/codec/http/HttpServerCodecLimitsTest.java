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

import io.netty.buffer.ByteBuf;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.CorruptedFrameException;
import io.netty.handler.codec.DecoderException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpServerCodecLimitsTest {
    private static final String DECODER = HttpServerCodec.class.getName() + "$HttpServerRequestDecoder";

    @Test
    void realRejectionAccepted() {
        EmbeddedChannel channel = new EmbeddedChannel(new HttpServerCodec());
        try {
            String requests = "GET / HTTP/1.1\r\nHost: x\r\n\r\n".repeat(HttpServerCodec.DEFAULT_MAX_PIPELINE_DEPTH + 1);
            ByteBuf input = channel.alloc().buffer();
            input.writeCharSequence(requests, StandardCharsets.US_ASCII);
            DecoderException e = assertThrows(DecoderException.class, () -> channel.writeInbound(input));
            assertTrue(HttpServerCodecLimits.isMaxPipelineDepthExceeded(e));
        } finally {
            channel.finishAndReleaseAll();
        }
    }

    @Test
    void syntheticRejectionAccepted() {
        assertTrue(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(thrownBy(new IllegalStateException("maxPipelineDepth exceeded: 128"), DECODER, "decode"))));
    }

    @Test
    void otherExceptionsReported() {
        // other message
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(thrownBy(new IllegalStateException("other"), DECODER, "decode"))));
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(thrownBy(new IllegalStateException(), DECODER, "decode"))));
        // thrown somewhere else
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(thrownBy(new IllegalStateException("maxPipelineDepth exceeded: 128"),
                HttpObjectDecoder.class.getName(), "decode"))));
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(thrownBy(new IllegalStateException("maxPipelineDepth exceeded: 128"),
                DECODER, "decodeLast"))));
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(withoutTrace(new IllegalStateException("maxPipelineDepth exceeded: 128")))));
        // other exception types
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            thrownBy(new IllegalStateException("maxPipelineDepth exceeded: 128"), DECODER, "decode")));
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new CorruptedFrameException(thrownBy(new IllegalStateException("maxPipelineDepth exceeded: 128"), DECODER, "decode"))));
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(
            new DecoderException(thrownBy(new IllegalArgumentException("maxPipelineDepth exceeded: 128"), DECODER, "decode"))));
        assertFalse(HttpServerCodecLimits.isMaxPipelineDepthExceeded(new DecoderException("maxPipelineDepth exceeded: 128")));
    }

    private static <T extends Throwable> T thrownBy(T t, String className, String method) {
        t.setStackTrace(new StackTraceElement[]{new StackTraceElement(className, method, null, -1)});
        return t;
    }

    private static <T extends Throwable> T withoutTrace(T t) {
        t.setStackTrace(new StackTraceElement[0]);
        return t;
    }
}
