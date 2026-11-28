#![forbid(unsafe_code)]

use clap::Parser;
use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;
use sun_core::traits::RuntimeProvider;
use sun_provider_docker::DockerProvider;

#[derive(Parser, Debug)]
#[command(name = "sun", version, about = "Illuminate what's running on your Linux box")]
struct Cli {
    /// 目标端口号（例如 8080 或 :8080）
    target: String,

    /// 输出稳定版本号的 JSON 格式
    #[arg(long)]
    json: bool,

    /// 打印各阶段微秒级耗时统计
    #[arg(long)]
    timings: bool,
}

fn main() {
    let cli = Cli::parse();
    let cleaned = cli.target.trim().trim_start_matches(':');

    let Ok(port) = cleaned.parse::<u16>() else {
        eprintln!(
            "当前原型支持端口号直查（例如 `sun 8080`），收到: {}",
            cli.target
        );
        std::process::exit(2);
    };

    // 依赖注入组装点：未来只需往此 Vec 追加新的 Provider（如 Containerd / Systemd）
    let providers: Vec<Arc<dyn RuntimeProvider>> = vec![Arc::new(DockerProvider::auto_discover())];

    let report = sun_core::inspect_port_with_providers(
        port,
        &providers,
        Duration::from_millis(120),
    );

    let stdout = std::io::stdout();
    let use_color = stdout.is_terminal() && std::env::var_os("NO_COLOR").is_none();

    let res = if cli.json {
        sun_render::render_json(&report, stdout.lock())
    } else {
        sun_render::render_terminal(&report, cli.timings, use_color, stdout.lock())
    };

    if let Err(e) = res {
        eprintln!("output error: {e}");
        std::process::exit(1);
    }
}
