#![forbid(unsafe_code)]

use sun_model::EnvVarEntry;

/// 过滤所有不可信外部字符串中的控制字符与 ANSI 转义序列，防止终端注入攻击
pub fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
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

/// 精准识别含敏感凭据的环境变量 Key（故意排除 shell 自带的 PWD / OLDPWD，避免误伤工作目录）
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "PWD" | "OLDPWD" | "HOME" | "PATH" | "TERM" | "LANG" | "SHELL"
    ) {
        return false;
    }

    const PATTERNS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASS",
        "CREDENTIAL",
        "PRIVATE_KEY",
        "PRIV_KEY",
        "API_KEY",
        "ACCESS_KEY",
        "AUTH_KEY",
        "JWT",
        "HMAC",
        "COOKIE",
        "SESSION_KEY",
        "SIGNATURE",
        "DATABASE_URL",
        "REDIS_URL",
        "MONGO_URI",
        "DSN",
        "CONNECTION_STRING",
        "_KEY",
        "_AUTH",
        "_PWD",
    ];

    PATTERNS.iter().any(|pat| upper.contains(pat))
}

fn has_url_credentials(val: &str) -> bool {
    if let Some(scheme_pos) = val.find("://") {
        let rest = &val[scheme_pos + 3..];
        let authority = rest.split('/').next().unwrap_or(rest);
        return authority.contains('@') && authority.contains(':');
    }
    false
}

/// 解析 `/proc/<pid>/environ`（NUL 分隔），默认掩码敏感字段并按 Key 排序
pub fn parse_proc_environ(bytes: &[u8], reveal_secrets: bool) -> Vec<EnvVarEntry> {
    let mut entries = Vec::new();
    for item in bytes.split(|&b| b == 0) {
        if item.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(item);
        let Some((raw_k, raw_v)) = s.split_once('=') else {
            continue;
        };
        let key = sanitize_terminal(raw_k);
        if key.is_empty() {
            continue;
        }
        let clean_v = sanitize_terminal(raw_v);
        let sensitive = is_sensitive_env_key(&key) || has_url_credentials(&clean_v);

        let (value, masked) = if sensitive && !reveal_secrets {
            (
                format!("*** (hidden, {} chars)", clean_v.chars().count()),
                true,
            )
        } else {
            (clean_v, false)
        };

        entries.push(EnvVarEntry { key, value, masked });
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_escape_injection() {
        let evil = "nginx\x1b[2J\x1b[H -g daemon off\x07";
        assert_eq!(sanitize_terminal(evil), "nginx -g daemon off");
    }

    #[test]
    fn masks_secrets_but_preserves_pwd_and_safe_vars() {
        let raw = b"PWD=/app\0APP_ENV=prod\0JWT_SECRET=supersecret123\0DB_URI=postgres://admin:123456@127.0.0.1/db\0";
        let masked = parse_proc_environ(raw, false);
        assert_eq!(masked.len(), 4);
        assert_eq!(masked[0].key, "APP_ENV");
        assert!(!masked[0].masked);

        let db = masked.iter().find(|e| e.key == "DB_URI").unwrap();
        assert!(db.masked);
        assert!(db.value.starts_with("***"));

        let jwt = masked.iter().find(|e| e.key == "JWT_SECRET").unwrap();
        assert!(jwt.masked);

        let pwd = masked.iter().find(|e| e.key == "PWD").unwrap();
        assert!(!pwd.masked);
        assert_eq!(pwd.value, "/app");

        let revealed = parse_proc_environ(raw, true);
        let jwt_open = revealed.iter().find(|e| e.key == "JWT_SECRET").unwrap();
        assert!(!jwt_open.masked);
        assert_eq!(jwt_open.value, "supersecret123");
    }
}
