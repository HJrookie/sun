# ☀️ sun — Illuminate What's Running on Your Linux Box

> 一束毫秒级 X 光，替代 `lsof` + `ss` + `ps` + `pstree` + `systemctl` + `docker inspect` 的碎片化排查体验。

## 为什么做 `sun`？

线上排查故障时，你最常想问的只有几个问题：
1. **这个端口被谁占着？如果是 `docker-proxy`，背后到底是哪个容器？**
2. **它是谁启动的？完整命令、工作目录和二进制文件在哪？（二进制是不是刚更新完还没重启？）**
3. **它现在健康吗？内存多少、跑了多久、文件句柄（FD）快爆了吗？**
4. **它还连着本机哪些数据库或缓存（MySQL / Redis）？**

`sun` 通过 **Rust 原生系统调用 (`Netlink SOCK_DIAG` + 并行 `/proc` dirfd + Unix Socket IPC)**，在 **3ms ~ 25ms** 内一次性看透全部生态。

## 核心特性

- **极速零依赖**：静态编译单二进制（`musl`），零子进程，热路径耗时通常 `< 10ms`。
- **穿透容器代理**：自动穿透 `docker-proxy` / `dockerd` / `rootlessport`，支持 Docker、Podman（含 Rootless），拉出镜像、Compose 项目、挂载卷及容器内部真实进程（自动折叠同名 Worker）。
- **全生态健康体检**：物理内存（RSS）、运行时长、线程数、打开 FD 水位预警（`>=80%`）、`D`/`Z` 异常状态告警。
- **邻接连接拓扑**：分离入站并发与出站连接池，自动反查本地对端服务名。
- **Systemd / OpenRC 识别**：纯内存解析 Unit 文件与 drop-in 覆盖，支持 `-l/--logs` 带硬超时预览最近日志。
- **精准聚光灯交互**：
  - `sun 8080` / `sun :8080`：端口诊断（同时提示同名 PID）
  - `sun 1521` / `sun pid:1521`：无端口后台进程秒查
  - `sun nginx`：模糊匹配进程 / 容器 / 服务（严格防刷屏消歧）
  - `sun /var/log/app.log`：反查打开文件的句柄（含已删除未释放 `(deleted)` 大文件）
  - `sun /var/run/docker.sock`：反查 Unix Domain Socket 监听进程
- **安全边界**：默认对外部 `/proc` 与日志字符串执行 ANSI 转义注入消毒；提供 `--md` 与稳定版本的 `--json` 输出。

## 架构设计（Cargo Workspace）

```text
sun-cli              ──▶ 组装根（CLI 路由 / 依赖注入）
 ├── sun-core        ──▶ 内核核心（Netlink / procfs / vitals / topology / query / 抽象 Traits）
 ├── sun-provider-docker   ──▶ 零异步 HTTP/UnixSocket 容器穿透适配器
 ├── sun-provider-systemd  ──▶ Systemd / OpenRC 零子进程适配器
 ├── sun-render      ──▶ 纯表现层（终端 / JSON / Markdown）
 └── sun-model       ──▶ 纯领域契约（零 I/O / 零系统调用）

```

## 快速构建与测试
```bash
cargo test --workspace
cargo build --release --target x86_64-unknown-linux-musl
# Apple Silicon Mac 交叉编译 ARM64 Linux:
cargo build --release --target aarch64-unknown-linux-musl
```
# 开源协议

Dual-licensed under MIT OR Apache-2.0.
