package com.mileworks.security.web;

import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import reactor.core.publisher.Flux;

import java.io.InputStream;
import java.util.Iterator;

/** 将 Reactor DataBuffer 流桥接为阻塞 InputStream（供 boundedElastic 上的流式上传使用） */
public final class FluxStreams {

    private FluxStreams() {
    }

    public static InputStream from(Flux<DataBuffer> flux) {
        return new DataBufferInputStream(flux);
    }

    private static final class DataBufferInputStream extends InputStream {
        private final Iterator<DataBuffer> it;
        private DataBuffer cur;
        private int pos;
        private boolean closed;

        DataBufferInputStream(Flux<DataBuffer> flux) {
            this.it = flux.toIterable().iterator();
        }

        private boolean ensure() {
            while ((cur == null || pos >= cur.readableByteCount()) && it.hasNext()) {
                if (cur != null) DataBufferUtils.release(cur);
                cur = it.next();
                pos = 0;
            }
            return cur != null && pos < cur.readableByteCount();
        }

        @Override
        public int read() {
            if (!ensure()) return -1;
            return cur.getByte(pos++) & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) {
            if (!ensure()) return -1;
            int n = Math.min(len, cur.readableByteCount() - pos);
            for (int i = 0; i < n; i++) b[off + i] = cur.getByte(pos + i);
            pos += n;
            return n;
        }

        @Override
        public void close() {
            if (closed) return;
            closed = true;
            if (cur != null) DataBufferUtils.release(cur);
            while (it.hasNext()) DataBufferUtils.release(it.next());
        }
    }
}
