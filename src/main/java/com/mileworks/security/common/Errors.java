package com.mileworks.security.common;

/** 错误码定义 */
public final class Errors {
    private Errors() {}

    public static final int BAD_REQUEST   = 40001;
    public static final int UNAUTHORIZED  = 40101;
    public static final int BAD_SIGNATURE = 40102;
    public static final int TS_OUT_OF_WINDOW = 40103;
    public static final int NONCE_REPLAY = 40002;
    public static final int NO_PERMISSION = 40301;
    public static final int AUTHZ_REVOKED = 40302;
    public static final int DEVICE_DISABLED = 40303;
    public static final int CROSS_TENANT = 40304;
    public static final int PENDING_APPROVAL = 40305;
    public static final int DEVICE_MISMATCH = 40306;
    public static final int AUTH_REJECTED = 40307;
    public static final int FILE_NOT_FOUND = 40401;
    public static final int NOT_FOUND_CODE = 40401;
    public static final int AUTH_TIMEOUT = 40801;
    public static final int CONFLICT = 40901;
    public static final int AUTH_DUPLICATE = 40902;
    public static final int CLIENT_OFFLINE = 40903;
    public static final int TOO_LARGE = 41301;
    public static final int INTERNAL = 50001;
    public static final int DEPENDENCY_UNAVAILABLE = 50301;

    /** 业务异常 */
    public static class BizException extends RuntimeException {
        private final int code;
        public BizException(int code, String message) {
            super(message);
            this.code = code;
        }
        public int getCode() { return code; }
    }

    public static BizException biz(int code, String message) {
        return new BizException(code, message);
    }
}
