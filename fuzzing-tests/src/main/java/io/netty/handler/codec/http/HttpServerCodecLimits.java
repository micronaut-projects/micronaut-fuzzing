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

import io.netty.handler.codec.DecoderException;

/**
 * Exceptions that {@link HttpServerCodec} throws on purpose when the client exceeds one of its limits.
 */
public final class HttpServerCodecLimits {
    /**
     * {@code HttpServerCodec.HttpServerRequestDecoder} is a private inner class, so it can only be matched by name.
     */
    private static final String REQUEST_DECODER_CLASS = HttpServerCodec.class.getName() + "$HttpServerRequestDecoder";
    private static final String MAX_PIPELINE_DEPTH_MESSAGE = "maxPipelineDepth exceeded: ";

    private HttpServerCodecLimits() {
    }

    /**
     * Whether the exception is the rejection of too many pipelined requests. Since Netty 4.2.18,
     * {@link HttpServerCodec} throws an {@link IllegalStateException} when a client sends more than
     * {@code maxPipelineDepth} (128 by default) requests without waiting for the responses. Afterwards, it discards
     * the input and closes the connection after the next response. This is a limit against a denial of service, not
     * a bug, but targets that do not answer every request run into it.
     *
     * @param e The exception
     * @return {@code true} if the exception is the rejection of too many pipelined requests
     */
    public static boolean isMaxPipelineDepthExceeded(Throwable e) {
        if (e.getClass() != DecoderException.class) {
            return false;
        }
        Throwable cause = e.getCause();
        if (cause == null || cause.getClass() != IllegalStateException.class) {
            return false;
        }
        String message = cause.getMessage();
        if (message == null || !message.startsWith(MAX_PIPELINE_DEPTH_MESSAGE)) {
            return false;
        }
        StackTraceElement[] trace = cause.getStackTrace();
        return trace.length > 0
            && trace[0].getClassName().equals(REQUEST_DECODER_CLASS)
            && trace[0].getMethodName().equals("decode");
    }
}
