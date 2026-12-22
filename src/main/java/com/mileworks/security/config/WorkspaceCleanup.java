package com.mileworks.security.config;

import com.mileworks.security.service.WorkspaceService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** 定时清理受控明文工作区（每 5 分钟） */
@Slf4j
@Component
public class WorkspaceCleanup {
    private final WorkspaceService workspace;
    public WorkspaceCleanup(WorkspaceService workspace) { this.workspace = workspace; }

    @Scheduled(fixedDelayString = "300000", initialDelayString = "60000")
    public void sweep() {
        int n = workspace.sweepExpired();
        if (n > 0) log.warn("已清理过期编辑会话: {}", n);
    }
}
