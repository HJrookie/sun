#![forbid(unsafe_code)]

use clap::Parser;
use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;
use sun_core::InspectOptions;
use sun_core::query::parse_target_arg;
use sun_core::traits::{InitProvider, RuntimeProvider};
use sun_model::TargetQuery;
use sun_provider_docker::DockerProvider;
use sun_provider_systemd::LinuxInitProvider;
use sun_render::RenderOptions;

#[derive(Parser, Debug)]
#[command(
    name = "sun",
    version,
    about = "Illuminate what's running on your Linux box"
)]
struct Cli {
    /// 查询目标：端口(8080 / :8080)、PID(1521 / pid:1521)、服务或容器名(nginx)、文件或Socket路径(/var/log/app.log)
    target: Option<String>,

    /// 按需拉取关联容器或 Systemd 服务的最新 15 行日志
    #[arg(short, long)]
    logs: bool,

    /// 查看进程环境变量（默认自动掩码 KEY/SECRET/TOKEN/PASSWORD 等敏感凭据）
    #[arg(short, long)]
    env: bool,

    /// 配合 --env 使用，明文显示被掩码的敏感环境变量
    #[arg(long, requires = "env")]
    reveal: bool,

    /// 展开超长命令行与完整内部进程列表
    #[arg(long)]
    full: bool,

    /// 输出脱敏的 Markdown 排障报告（适合贴群或问 AI）
    #[arg(long, conflicts_with = "json")]
    md: bool,

    /// 输出稳定版本号的 JSON 格式
    #[arg(long)]
    json: bool,

    /// 打印各阶段微秒级耗时统计
    #[arg(long)]
    timings: bool,
}

fn print_quick_start() {
    println!(
        "\
☀️  sun — 一束光照亮 Linux 进程生态

用法: sun <TARGET> [OPTIONS]

智能查询示例（无需记忆子命令）:
  sun 8080                  查端口占用、启动链、容器穿透与邻接拓扑
  sun :8080                 强制按端口号查询
  sun 1521                  自动识别 PID（无端口进程同样秒查）
  sun pid:1521              强制按 PID 查询
  sun nginx                 模糊匹配进程名、Systemd 服务或 Docker 容器
  sun /var/log/app.log      反查谁占用着文件（含已删除未释放句柄）
  sun /var/run/docker.sock  反查 Unix Domain Socket 监听进程
  sun snapshot --json       导出全机服务生态快照（用于网页大盘）

常用选项:
  -l, --logs                附带展示关联服务/容器的末尾 15 行日志
  -e, --env                 查看环境变量（默认对敏感密钥自动脱敏）
  --reveal                  配合 --env 使用，明文显示敏感凭据
  --full                    展开被折叠的超长命令行
  --md                      导出脱敏 Markdown 排障报告
  --json                    输出结构化 JSON（供脚本 / 网页工作台使用）
  --timings                 打印各阶段微秒级耗时

🌐 网页端生态拓扑可视化与一键安装: https://vps-craft.com/sun"
    );
}

fn main() {
    let cli = Cli::parse();

    let Some(raw_target) = cli.target else {
        print_quick_start();
        return;
    };

    let query = match parse_target_arg(&raw_target) {
        Ok(q) => q,
        Err(msg) => {
            eprintln!("参数错误: {msg}");
            std::process::exit(2);
        }
    };

    let runtime_providers: Vec<Arc<dyn RuntimeProvider>> =
        vec![Arc::new(DockerProvider::auto_discover())];
    let init_providers: Vec<Arc<dyn InitProvider>> = vec![Arc::new(LinuxInitProvider::new())];

    let stdout = std::io::stdout();
    let use_color = stdout.is_terminal() && std::env::var_os("NO_COLOR").is_none();

    let res = if matches!(query, TargetQuery::Snapshot) {
        let snap = sun_core::collect_host_snapshot(
            &runtime_providers,
            &init_providers,
            Duration::from_millis(200),
        );
        if cli.json {
            sun_render::render_snapshot_json(&snap, stdout.lock())
        } else if cli.md {
            sun_render::render_snapshot_markdown(&snap, stdout.lock())
        } else {
            sun_render::render_snapshot_terminal_summary(
                &snap,
                RenderOptions {
                    show_timings: cli.timings,
                    full: cli.full,
                    use_color,
                },
                stdout.lock(),
            )
        }
    } else {
        let report = sun_core::inspect_target_full(
            query,
            &runtime_providers,
            &init_providers,
            InspectOptions {
                provider_budget: Duration::from_millis(120),
                include_logs: cli.logs,
                log_tail: 15,
                include_env: cli.env,
                reveal_secrets: cli.reveal,
            },
        );

        if cli.json {
            sun_render::render_json(&report, stdout.lock())
        } else if cli.md {
            sun_render::render_markdown(&report, cli.full, stdout.lock())
        } else {
            sun_render::render_terminal(
                &report,
                RenderOptions {
                    show_timings: cli.timings,
                    full: cli.full,
                    use_color,
                },
                stdout.lock(),
            )
        }
    };

    if let Err(e) = res {
        eprintln!("output error: {e}");
        std::process::exit(1);
    }
}
