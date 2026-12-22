package com.mileworks.security.common;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * 读取上限保护流：超过上限立即抛业务异常，避免把超大文件读完之后才拒绝。
 * 用于单文件上传大小限制的真实生效（不是前端校验）。
 */
public class LimitedInputStream extends FilterInputStream {

    private final long limit;
    private long count;

    public LimitedInputStream(InputStream in, long limit) {
        super(in);
        this.limit = limit <= 0 ? Long.MAX_VALUE : limit;
    }

    @Override
    public int read() throws IOException {
        int b = super.read();
        if (b >= 0) check(1);
        return b;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        int n = super.read(b, off, len);
        if (n > 0) check(n);
        return n;
    }

    private void check(int n) {
        count += n;
        if (count > limit) {
            throw Errors.biz(Errors.TOO_LARGE,
                    "文件超过上传大小限制（" + (limit / 1024 / 1024) + " MB）");
        }
    }
}
