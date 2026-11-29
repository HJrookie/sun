# ☀️ sun — Illuminate What's Running on Your Linux Box

> 一束毫秒级 X 光，替代 `lsof` + `ss` + `ps` + `pstree` + `systemctl` + `docker inspect` 的碎片化排查体验。  
> **纯静态单文件（~1MB）· 零外部依赖 · 全工程 `#![forbid(unsafe_code)]` · 亚 10ms 极速响应**

---

## 🚀 快速安装（Linux）

### 方式一：官方一键脚本安装（推荐）

自动识别 `x86_64` / `aarch64` 架构，下载 GitHub Release 静态压缩包并**强制校验 `SHA256SUMS`**（非 `root` 用户自动安装到 `~/.local/bin/sun`）：

```bash
curl -fsSL https://vps-craft.com/sun | sh
```

*(备用直连地址 / 指定版本安装：)*

```bash
# 指定版本安装
SUN_VERSION=v0.1.0 curl -fsSL https://vps-craft.com/sun | sh

# 或直接从 GitHub Raw 拉取安装脚本
curl -fsSL https://raw.githubusercontent.com/HJrookie/sun/main/scripts/install.sh | sh
```

### 方式二：手动下载二进制（无需执行脚本）

前往 [GitHub Releases](https://github.com/HJrookie/sun/releases) 下载对应架构的静态包并解压：

```bash
# x86_64 服务器示例（ARM64 请替换为 aarch64-unknown-linux-musl）
curl -fsSLO https://github.com/HJrookie/sun/releases/latest/download/sun-x86_64-unknown-linux-musl.tar.gz
tar -xzf sun-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 sun /usr/local/bin/sun
```

### 方式三：从源码构建（需要 Rust 1.88+）

```bash
git clone https://github.com/HJrookie/sun.git
cd sun
cargo build --release --target x86_64-unknown-linux-musl
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/sun /usr/local/bin/sun
```

### 权限说明与卸载

* **权限提示**：普通用户可直接运行；涉及跨用户读取 `/proc/<pid>/fd` 或 `exe` 时，建议使用 `sudo sun <target>` 获取完整视图。
* **干净卸载**：`sun` 无任何后台常驻守护进程或系统配置污染，一行彻底删除：
  ```bash
  sudo rm -f /usr/local/bin/sun ~/.local/bin/sun
  ```

---

## ⚡ 常用场景速查（零记忆负担）

```bash
sun 8080                  # 查端口占用、穿透 docker-proxy/dockerd、启动链与出站拓扑
sun 8080 -l               # 顺带拉取关联容器或 Systemd 服务的最新 15 行日志
sun 1521                  # 自动识别无端口后台 PID（或显式 sun pid:1521）
sun nginx                 # 模糊匹配进程名 / 容器名 / Systemd 服务（自动折叠 Worker）
sun /var/log/app.log      # 反查文件占用（包括已 rm 删除但句柄未释放的幽灵大文件）
sun /var/run/docker.sock  # 反查 Unix Domain Socket 监听进程
sun 8080 --md             # 导出脱敏 Markdown 排障报告（适合发群或喂给 AI）
sun 8080 --json           # 导出结构化 JSON（Schema v1）
```

> **提示**：对超长命令行（如 Java `-D` 参数或内联脚本）默认折叠，加 `--full` 展开全文；加 `--timings` 可查看各阶段微秒级耗时。

---

## 🌐 网页端拓扑可视化（纯浏览器本地解析）

运行下面的命令导出 JSON：

```bash
sun 8080 --json
```

打开 **[VPS-Craft sun 可视化工作台](https://vps-craft.com/sun)** 并粘贴输出结果，即可在浏览器本地渲染交互式生态拓扑图（入站端口 ➔ 容器/进程 ➔ 出站 MySQL/Redis 依赖）与 FD 水位仪表盘。**所有数据 100% 在浏览器本地处理，绝不上传服务器。**

---

## 🔍 真实输出示例

```text
☀️  SUN X-RAY  │  Target: :18080
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🌐 Socket: TCP 0.0.0.0:18080  (inode=139648, uid=0)

[DOCKER] sun-demo-nginx  [ecd2d2a73773]
   Image  : nginx:alpine  │  State: running  │  MEM: 38.6 MB
   Ports  : 0.0.0.0:18080->80/tcp
   🐳 容器内部真实进程:
      • PID 2817 [nginx]: nginx: master process nginx -g daemon off;
      • ×12 [nginx]: nginx: worker process  (PIDs: 2865..2876)
   📡 Sockets: Listen [80/tcp] │ Inbound Active: 0 conns
   Host Proxy: dockerd(333) (已自动穿透)

⏱  Timings: Netlink 0.15ms │ ProcScan 2.81ms │ ProcEnrich 0.23ms │ Providers 10.85ms │ Topology 1.56ms │ Total 15.61ms
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

## 为什么选择 `sun`？

* **零子进程直连内核**：通过 Netlink `SOCK_DIAG` 过滤排查（在内核态直接跳过海量 `TIME_WAIT`），配合并行 `/proc` dirfd 扫描，热路径普遍 `< 10ms`。
* **真正穿透容器代理**：直连 `/var/run/docker.sock`（兼容 Podman 与 Rootless 容器），穿透 `docker-proxy` / `dockerd` / `rootlessport` 挖出镜像、挂载卷和容器内真实进程。
* **全生态健康体检**：物理内存（RSS）、运行时长、线程数、打开 FD 水位预警（`>=80%`）、`D`/`Z` 异常状态告警。
* **本地邻居关联**：自动区分入站并发与出站连接池，并反查出连向本机数据库/缓存的对端服务名。
* **安全边界**：默认对所有来自 `/proc` 与容器日志的字符串执行 ANSI 控制序列消毒，防止终端逃逸注入攻击。

---

## 架构设计（Cargo Workspace）

```text
sun-cli                    ──▶ 组装根（CLI 路由 / 依赖注入）
 ├── sun-core              ──▶ 内核核心（Netlink / procfs / vitals / topology / query / Traits）
 ├── sun-provider-docker   ──▶ 零异步 HTTP/UnixSocket 容器穿透适配器
 ├── sun-provider-systemd  ──▶ Systemd / OpenRC 零子进程适配器
 ├── sun-render            ──▶ 纯表现层（终端 / JSON / Markdown）
 └── sun-model             ──▶ 纯领域契约（零 I/O / 零系统调用）
```

## 开源协议

Dual-licensed under [MIT](LICENSE-MIT) OR Apache-2.0.
