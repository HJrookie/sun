#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum HttpError {
    PermissionDenied(String),
    NotFound,
    Timeout,
    Io(std::io::Error),
    Malformed(String),
    HttpStatus(u16, String),
}

pub fn unix_get_json(
    sock_path: &Path,
    req_path: &str,
    budget: Duration,
) -> Result<Vec<u8>, HttpError> {
    unix_get_bytes(sock_path, req_path, "application/json", budget)
}

pub fn unix_get_bytes(
    sock_path: &Path,
    req_path: &str,
    accept: &str,
    budget: Duration,
) -> Result<Vec<u8>, HttpError> {
    let deadline = Instant::now() + budget;
    let mut stream = UnixStream::connect(sock_path).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => HttpError::PermissionDenied(sock_path.display().to_string()),
        ErrorKind::NotFound => HttpError::NotFound,
        _ => HttpError::Io(e),
    })?;

    stream
        .set_write_timeout(Some(budget))
        .map_err(HttpError::Io)?;
    stream
        .set_read_timeout(Some(budget))
        .map_err(HttpError::Io)?;

    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(map_io_err)?;

    let mut raw = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut status_code: u16 = 0;

    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(HttpError::Timeout);
        };
        let _ = stream.set_read_timeout(Some(remaining));

        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = find_subslice(&raw, b"\r\n\r\n")
                {
                    let hdr_end = pos + 4;
                    header_end = Some(hdr_end);
                    let meta = parse_headers(&raw[..pos])?;
                    status_code = meta.status;
                    content_length = meta.content_length;
                    is_chunked = meta.chunked;
                }
                if let Some(hdr_end) = header_end {
                    let body = &raw[hdr_end..];
                    if is_chunked {
                        if let Some(decoded) = try_decode_chunked(body) {
                            return check_status(status_code, decoded);
                        }
                    } else if let Some(cl) = content_length
                        && body.len() >= cl
                    {
                        return check_status(status_code, body[..cl].to_vec());
                    }
                }
                if raw.len() > 8 * 1024 * 1024 {
                    return Err(HttpError::Malformed("response exceeded 8MB limit".into()));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_io_err(e)),
        }
    }

    let hdr_end =
        header_end.ok_or_else(|| HttpError::Malformed("incomplete HTTP headers".into()))?;
    let body = &raw[hdr_end..];
    let payload = if is_chunked {
        try_decode_chunked(body)
            .ok_or_else(|| HttpError::Malformed("incomplete chunked body".into()))?
    } else {
        body.to_vec()
    };

    check_status(status_code, payload)
}

fn check_status(status: u16, body: Vec<u8>) -> Result<Vec<u8>, HttpError> {
    match status {
        200..=299 => Ok(body),
        404 => Err(HttpError::NotFound),
        403 | 401 => Err(HttpError::PermissionDenied("docker socket rejected".into())),
        _ => Err(HttpError::HttpStatus(
            status,
            String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned(),
        )),
    }
}

fn map_io_err(e: std::io::Error) -> HttpError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => HttpError::Timeout,
        ErrorKind::PermissionDenied => HttpError::PermissionDenied(e.to_string()),
        _ => HttpError::Io(e),
    }
}

struct HeaderMeta {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
}

fn parse_headers(hdr_bytes: &[u8]) -> Result<HeaderMeta, HttpError> {
    let text = std::str::from_utf8(hdr_bytes)
        .map_err(|_| HttpError::Malformed("non-utf8 headers".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| HttpError::Malformed("missing status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HttpError::Malformed("invalid HTTP status".into()))?;

    let mut content_length = None;
    let mut chunked = false;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    Ok(HeaderMeta {
        status,
        content_length,
        chunked,
    })
}

/// 完整 HTTP/1.1 chunked 分块解码器；若分块尚未传输完毕则返回 None
pub fn try_decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let crlf_rel = find_subslice(&body[pos..], b"\r\n")?;
        let size_line = std::str::from_utf8(&body[pos..pos + crlf_rel]).ok()?;
        let hex_part = size_line.split(';').next()?.trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).ok()?;
        pos += crlf_rel + 2;

        if chunk_size == 0 {
            // 最后一块之后至少有 \r\n 结束标志
            if body.get(pos..pos + 2) == Some(b"\r\n")
                || find_subslice(&body[pos..], b"\r\n\r\n").is_some()
            {
                return Some(out);
            }
            return None;
        }

        if pos + chunk_size + 2 > body.len() {
            return None;
        }
        out.extend_from_slice(&body[pos..pos + chunk_size]);
        pos += chunk_size + 2; // 跳过块尾 \r\n
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_multi_chunk_http_body() {
        let raw = b"5\r\nhello\r\n7\r\n world!\r\n0\r\n\r\n";
        assert_eq!(
            try_decode_chunked(raw).as_deref(),
            Some(&b"hello world!"[..])
        );
    }

    #[test]
    fn returns_none_on_incomplete_chunk() {
        let partial = b"5\r\nhel";
        assert_eq!(try_decode_chunked(partial), None);
    }
}
