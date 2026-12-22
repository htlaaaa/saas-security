package com.mileworks.security.common;

import lombok.Data;

import java.io.Serializable;

/** 统一响应体 */
@Data
public class R<T> implements Serializable {
    private int code;
    private String message;
    private String requestId;
    private T data;

    public static <T> R<T> ok(T data) {
        R<T> r = new R<>();
        r.setCode(0);
        r.setMessage("ok");
        r.setData(data);
        return r;
    }

    public static <T> R<T> ok() {
        return ok(null);
    }

    public static <T> R<T> fail(int code, String message) {
        R<T> r = new R<>();
        r.setCode(code);
        r.setMessage(message);
        return r;
    }
}
