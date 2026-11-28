#![forbid(unsafe_code)]

use clap::Parser;
use std::io::IsTerminal;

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
            "MVP 阶段当前仅验证端口号直查（例如 `sun 8080`），收到: {}",
            cli.target
        );
        std::process::exit(2);
    };

    let report = sun_core::inspect_port(port);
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
