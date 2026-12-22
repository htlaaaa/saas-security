package com.mileworks.security.config;

import com.mileworks.security.web.ClientWebSocketHandler;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.HandlerMapping;
import org.springframework.web.reactive.handler.SimpleUrlHandlerMapping;
import org.springframework.web.reactive.socket.server.support.WebSocketHandlerAdapter;

import java.util.Map;

/**
 * 客户端 WebSocket 通道装配。
 *
 * <p>WebFlux 不自动注册 WebSocketHandlerAdapter，必须显式声明；
 * 同时把 {@code /api/v1/client/ws} 提升到最高优先级，
 * 避免与既有函数式路由/静态资源映射冲突。</p>
 */
@Configuration
public class ClientChannelConfig {

    @Bean
    public HandlerMapping clientWebSocketMapping(ClientWebSocketHandler handler) {
        SimpleUrlHandlerMapping mapping = new SimpleUrlHandlerMapping();
        mapping.setUrlMap(Map.of("/api/v1/client/ws", handler));
        mapping.setOrder(-1);
        return mapping;
    }

    @Bean
    public WebSocketHandlerAdapter webSocketHandlerAdapter() {
        return new WebSocketHandlerAdapter();
    }
}
