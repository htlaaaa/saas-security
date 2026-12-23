package com.mileworks.security.web;

import lombok.SneakyThrows;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

import static org.springframework.web.reactive.function.server.RequestPredicates.*;

/** WebFlux 函数式路由（与 PLM 技术栈一致） */
@Configuration
public class ApiRouter {

    private final SecurityHandler h;
    private final AdminHandler admin;
    private final ClientChannelHandler client;
    private final KeyHandler keys;

    public ApiRouter(SecurityHandler h, AdminHandler admin, ClientChannelHandler client,
                     KeyHandler keys) {
        this.h = h;
        this.admin = admin;
        this.client = client;
        this.keys = keys;
    }

    @Bean
    @SneakyThrows
    public RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> api = RouterFunctions.nest(RequestPredicates.path("/api/v1"),

            // 健康
            RouterFunctions.route(GET("/health"), h::health)

            // 认证与设备
            .andRoute(POST("/devices/register"), h::register)
            .andRoute(POST("/auth/login"), h::login)
            .andRoute(GET("/auth/logout"), h::logout)
            .andRoute(GET("/devices"), h::deviceList)
            .andNest(RequestPredicates.path("/devices"),
                    RouterFunctions.route(POST("/{id}/disable"), h::deviceDisable)
            )

            // 文件
            .andRoute(POST("/files/upload"), h::upload)
            .andRoute(POST("/files/upload-cipher"), h::uploadCipher)
            .andRoute(GET("/crypto/transport-key"), h::transportKey)
            .andRoute(GET("/files"), h::listFiles)
            .andNest(RequestPredicates.path("/files"),
                    RouterFunctions.route(GET("/{id}"), h::getFile)
                            .andRoute(GET("/{id}/download"), h::download)
                            .andRoute(POST("/{id}/sharing"), h::shareFile)
                            .andRoute(POST("/{id}/decrypt"), h::decrypt)
                            .andRoute(GET("/{id}/wrapped-dek"), h::wrappedDek)
                            .andNest(RequestPredicates.path("/{fid}/authorizations"),
                                    RouterFunctions.route(POST("/{uid}"), admin::grant)
                                            .andRoute(DELETE("/{uid}"), h::revokeAuthz)
                            )
            )

            // 授权
            .andRoute(POST("/grants/request"), h::grantRequest)
            .andRoute(POST("/grants/exchange"), h::grantExchange)
            .andRoute(POST("/client-events"), h::clientEvent)

            // 模式二：用户公钥、企业共享 KEK 与密钥包、私钥口令备份
            .andRoute(POST("/plm/requests"), keys::plmRequest)
            .andRoute(GET("/keys/deliveries/{id}/cipher"), keys::plmCipher)
            .andRoute(GET("/keys/me"), keys::me)
            .andRoute(POST("/keys/deliveries/{id}"), keys::deliver)
            .andRoute(POST("/keys/devices/join"), keys::join)
            .andRoute(POST("/keys/devices/decide"), keys::decide)
            .andRoute(GET("/keys/devices/recipients"), keys::recipients)
            .andRoute(POST("/keys/me"), keys::registerMe)
            .andRoute(GET("/keys/me/backup"), keys::getBackup)
            .andRoute(POST("/keys/me/backup"), keys::putBackup)
            .andRoute(GET("/keys/members"), keys::members)
            .andRoute(POST("/keys/shared/activate"), keys::activate)
            .andRoute(POST("/keys/shared"), keys::createShared)
            .andRoute(POST("/keys/shared/envelopes"), keys::grantEnvelope)
            .andNest(RequestPredicates.path("/keys/shared/envelopes"),
                    RouterFunctions.route(POST("/{userId}/revoke"), keys::revokeEnvelope)
            )

            // 客户端通道：KEK 元数据（只收发元数据）与在线状态
            .andRoute(POST("/client-keks"), client::registerKek)
            .andRoute(GET("/client-keks"), client::listKeks)
            .andNest(RequestPredicates.path("/client-keks"),
                    RouterFunctions.route(POST("/{id}/disable"), client::disableKek)
            )
            .andRoute(GET("/client/status"), client::status)
            .andRoute(GET("/client/auth-requests"), client::authRequests)

            // OnlyOffice 受控明文工作区
            .andRoute(POST("/edits/open"), h::editOpen)
            .andRoute(GET("/edits/files/{token}"), h::editFile)
            .andRoute(POST("/edits/{token}/close"), h::editClose)

            // 管理（V1：公开的 /admin/tenants、/admin/keys 已下线；
            // 租户/密钥管理统一走带管理员认证的 /api/v1/console/**）
            .andRoute(GET("/admin/users"), admin::users)
            .andRoute(GET("/admin/audit"), admin::auditList)
            .andRoute(GET("/admin/authorizations"), admin::authorizations)
            .andRoute(GET("/admin/requests"), admin::requests)
            .andRoute(POST("/admin/requests/{no}/approve"), admin::approve)
            .andRoute(POST("/admin/requests/{no}/reject"), admin::reject)
            .andRoute(GET("/admin/dashboard"), admin::dashboard)
        );

        return api;
    }
}
