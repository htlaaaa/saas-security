package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/** 客户端 WebSocket 在线会话（在线状态与最后心跳） */
@Data
@TableName("sec_client_session")
public class SecClientSession {
    private String id;
    private String tenantId;
    private String deviceId;
    private String sessionId;
    private String clientVersion;
    private String clientIp;
    private String kekId;
    private Integer kekVersion;
    /** ONLINE / OFFLINE */
    private String status;
    private LocalDateTime connectedTime;
    private LocalDateTime lastHeartbeatTime;
    private LocalDateTime disconnectedTime;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
