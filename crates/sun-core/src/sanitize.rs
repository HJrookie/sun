#![forbid(unsafe_code)]

/// 过滤所有不可信外部字符串（如 /proc/<pid>/cmdline）中的控制字符与 ANSI 转义序列，
/// 防止终端界面被破坏或遭受控制序列注入攻击。
pub fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // 跳过 CSI (\x1b[...letter) 或其它单字符转义，避免残留乱码
            if chars.peek() == Some(&'[') {
                chars.next();
                for seq_c in chars.by_ref() {
                    if ('@'..='~').contains(&seq_c) {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_control() {
            if c == '\t' {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_escape_injection() {
        let evil = "nginx\x1b[2J\x1b[H -g daemon off\x07";
        assert_eq!(sanitize_terminal(evil), "nginx -g daemon off");
    }
}
