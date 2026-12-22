package com.mileworks.security.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.service.ClientChannelService;
import com.mileworks.security.service.SessionService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.socket.WebSocketHandler;
import org.springframework.web.reactive.socket.WebSocketMessage;
import org.springframework.web.reactive.socket.WebSocketSession;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 客户端长连接（{@code /api/v1/client/ws}）。
 *
 * <p>认证：握手头 {@code Authorization: Bearer <会话令牌>} + {@code X-Device-Id}；
 * 与设备绑定后注册在线状态。消息体不包含任何 KEK，客户端只回传本次授权 DEK 的密文。</p>
 */
@Slf4j
@Component
public class ClientWebSocketHandler implements WebSocketHandler {

    private final SessionService sessions;
    private final ClientChannelService channel;
    private final ObjectMapper json = new ObjectMapper();

    public ClientWebSocketHandler(SessionService sessions, ClientChannelService channel) {
        this.sessions = sessions;
        this.channel = channel;
    }

    @Override
    public Mono<Void> handle(WebSocketSession ws) {
        HttpHeaders headers = ws.getHandshakeInfo().getHeaders();
        String token = bearer(headers.getFirst("Authorization"));
        String deviceHeader = headers.getFirst("X-Device-Id");

        SessionService.Session s;
        try {
            s = sessions.require(token);
            if (deviceHeader != null && !deviceHeader.isBlank()
                    && !deviceHeader.equals(s.deviceId())) {
                throw Errors.biz(Errors.DEVICE_MISMATCH, "会话与设备不匹配");
            }
        } catch (Errors.BizException e) {
            log.warn("客户端连接被拒: code={}", e.getCode());
            return ws.send(Mono.just(ws.textMessage(errorJson(e.getCode(), e.getMessage()))))
                    .onErrorResume(x -> Mono.empty())
                    .then(ws.close());
        }

        Sinks.Many<String> out = Sinks.many().unicast().onBackpressureBuffer();
        ws.send(out.asFlux().map(ws::textMessage))
                .onErrorResume(e -> Mono.empty())
                .subscribe();

        String ip = ws.getHandshakeInfo().getRemoteAddress() == null ? null
                : ws.getHandshakeInfo().getRemoteAddress().getAddress().getHostAddress();
        ClientChannelService.Conn conn =
                channel.connect(s.tenantId(), s.deviceId(), s.sessionId(), ws, out, ip);

        Map<String, Object> ack = new LinkedHashMap<>();
        ack.put("type", "hello.ack");
        ack.put("deviceId", s.deviceId());
        ack.put("sessionId", s.sessionId());
        ack.put("serverTime", System.currentTimeMillis());
        conn.send(ack);

        return ws.receive()
                .map(WebSocketMessage::getPayloadAsText)
                .doOnNext(text -> onMessage(conn, text))
                .then()
                .doFinally(sig -> {
                    out.tryEmitComplete();
                    channel.disconnect(s.deviceId(), s.sessionId());
                });
    }

    private void onMessage(ClientChannelService.Conn conn, String text) {
        if (text == null || text.isBlank()) return;
        Map<?, ?> body;
        try {
            body = json.readValue(text, Map.class);
        } catch (Exception e) {
            log.warn("客户端消息不是合法 JSON: device={}", conn.deviceId);
            return;
        }
        String type = str(body, "type");
        try {
            switch (type == null ? "" : type) {
                case "hello" -> {
                    channel.heartbeat(conn.deviceId, str(body, "clientVersion"),
                            str(body, "kekId"), intVal(body, "kekVersion"));
                    conn.clientVersion = str(body, "clientVersion");
                    conn.kekId = str(body, "kekId");
                    conn.kekVersion = intVal(body, "kekVersion");
                    conn.send(Map.of("type", "hello.ok", "ts", System.currentTimeMillis()));
                }
                case "heartbeat" -> {
                    channel.heartbeat(conn.deviceId, str(body, "clientVersion"),
                            str(body, "kekId"), intVal(body, "kekVersion"));
                    conn.send(Map.of("type", "heartbeat.ack", "ts", System.currentTimeMillis()));
                }
                case "auth.decision" -> channel.decide(conn.tenantId, conn.deviceId, body);
                default -> log.debug("忽略未知客户端消息类型: {}", type);
            }
        } catch (Errors.BizException e) {
            log.warn("客户端消息处理失败: type={}, device={}, code={}",
                    type, conn.deviceId, e.getCode());
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("type", "error");
            err.put("ofType", type);
            err.put("requestId", str(body, "requestId"));
            err.put("code", e.getCode());
            err.put("message", e.getMessage());
            conn.send(err);
        } catch (Exception e) {
            log.error("客户端消息处理异常: type={}, device={}, err={}",
                    type, conn.deviceId, e.getClass().getSimpleName());
        }
    }

    private String errorJson(int code, String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "error");
        m.put("code", code);
        m.put("message", message);
        try { return json.writeValueAsString(m); } catch (Exception e) { return "{\"type\":\"error\"}"; }
    }

    private static String bearer(String h) {
        if (h == null || !h.startsWith("Bearer ")) return null;
        return h.substring(7);
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m.get(k);
        return v == null ? null : String.valueOf(v);
    }

    private static Integer intVal(Map<?, ?> m, String k) {
        Object v = m.get(k);
        if (v == null) return null;
        try { return Integer.parseInt(String.valueOf(v)); } catch (Exception e) { return null; }
    }
}
