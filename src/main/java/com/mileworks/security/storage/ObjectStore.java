package com.mileworks.security.storage;

import java.io.InputStream;

/** 对象存储抽象 */
public interface ObjectStore {
    void put(String objectKey, InputStream in, long size);
    InputStream get(String objectKey);
    void delete(String objectKey);
    boolean exists(String objectKey);
    long size(String objectKey);
    String backend();
}
