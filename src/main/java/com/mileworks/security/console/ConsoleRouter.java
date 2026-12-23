package com.mileworks.security.console;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

import static org.springframework.web.reactive.function.server.RequestPredicates.*;

/** 文件安全平台控制台路由：/api/v1/console/** */
@Configuration
public class ConsoleRouter {

    private final ConsoleHandler h;

    public ConsoleRouter(ConsoleHandler h) {
        this.h = h;
    }

    @Bean
    public RouterFunction<ServerResponse> consoleRoutes() {
        return RouterFunctions.nest(RequestPredicates.path("/api/v1/console"),
                RouterFunctions.route(POST("/session"), h::newSession)
                        .andRoute(POST("/logout"), h::logout)
                        .andRoute(GET("/dashboard"), h::dashboard)
                        .andRoute(GET("/overview"), h::overview)
                        .andRoute(GET("/dependencies"), h::dependencies)
                        // 客户端（在线状态 / KEK 元数据 / 反向授权申请）
                        .andRoute(GET("/clients"), h::clients)
                        // 租户
                        .andRoute(GET("/tenants"), h::tenants)
                        .andRoute(POST("/tenants"), h::createTenant)
                        // 用户（平台级列表 / 租户内管理）
                        .andRoute(GET("/users"), h::platformUsers)
                        // 设备（列表 / 恢复被吊销设备）
                        .andRoute(GET("/devices"), h::devices)
                        .andNest(RequestPredicates.path("/tenants"),
                                RouterFunctions.route(GET("/{code}"), h::tenantDetail)
                                        .andRoute(POST("/{code}/status"), h::tenantStatus)
                                        .andRoute(GET("/{code}/users"), h::tenantUsers)
                                        .andRoute(POST("/{code}/users"), h::createTenantUser)
                                        .andRoute(POST("/{code}/users/{userId}/password"), h::memberPassword)
                                        .andRoute(POST("/{code}/users/{userId}/status"), h::tenantUserStatus)
                                        .andRoute(POST("/{code}/devices/{deviceId}/enable"), h::enableDevice)
                                        .andRoute(POST("/{code}/key-mode"), h::keyMode)
                                        .andRoute(POST("/{code}/rotate"), h::rotateKey)
                                        .andRoute(POST("/{code}/rewrap"), h::rewrap)
                                        .andRoute(GET("/{code}/files"), h::listFiles))
                        // 文件
                        .andRoute(GET("/files"), h::searchFiles)
                        .andRoute(POST("/files"), h::upload)
                        .andRoute(POST("/files/batch-delete"), h::batchDeleteFiles)
                        .andNest(RequestPredicates.path("/files"),
                                RouterFunctions.route(GET("/{fileId}"), h::fileDetail)
                                        .andRoute(POST("/{fileId}/sharing"), h::shareFile)
                                        .andRoute(GET("/{fileId}/download"), h::download)
                                        .andRoute(GET("/{fileId}/cipher"), h::cipher)
                                        .andRoute(DELETE("/{fileId}"), h::deleteFile))
                        // 密钥
                        .andRoute(GET("/keys"), h::keys)
                        .andRoute(GET("/keys/{code}"), h::keyDetail)
                        // 审计
                        .andRoute(GET("/audit"), h::audit)
                        .andRoute(GET("/audit/{id}"), h::auditDetail)
                        // 系统设置
                        .andRoute(GET("/settings"), h::settings)
                        .andRoute(PUT("/settings"), h::updateSettings)
                        .andRoute(POST("/settings/cleanup"), h::cleanupTemp)
                        .andRoute(GET("/system/info"), h::systemInfo)
                        .andRoute(POST("/system/test/{target}"), h::testDependency)
        );
    }
}
