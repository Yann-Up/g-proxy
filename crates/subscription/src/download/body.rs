use super::*;

pub(super) const SUPPORTED_ACCEPT_ENCODING: &str = "gzip, br, zstd";

pub(super) const ZSTD_HTTP_WINDOW_LIMIT_BYTES: u64 = 8 * 1024 * 1024;

pub(super) const ZSTD_WINDOW_TOO_LARGE_DETAIL: &str = "Frame requires too much memory for decoding";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyEncoding {
    Identity,
    Gzip,
    Brotli,
    Zstd,
}

pub(super) fn parse_content_encoding(
    headers: &reqwest::header::HeaderMap,
) -> Result<BodyEncoding, DownloadError> {
    let mut tokens = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING).iter() {
        let text = value
            .to_str()
            .map_err(|_| DownloadError::UnsupportedEncoding {
                encoding: "non-ascii".to_string(),
            })?;
        for token in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            tokens.push(token);
        }
    }
    if tokens.is_empty() || tokens.iter().all(|t| t.eq_ignore_ascii_case("identity")) {
        return Ok(BodyEncoding::Identity);
    }
    if tokens.len() == 1 {
        let token = tokens[0];
        if token.eq_ignore_ascii_case("gzip") {
            return Ok(BodyEncoding::Gzip);
        }
        if token.eq_ignore_ascii_case("br") {
            return Ok(BodyEncoding::Brotli);
        }
        if token.eq_ignore_ascii_case("zstd") {
            return Ok(BodyEncoding::Zstd);
        }
    }
    Err(DownloadError::UnsupportedEncoding {
        encoding: sanitize_encoding_label(&tokens.join(", ")),
    })
}

pub(super) fn sanitize_encoding_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ' | ','))
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug)]
pub(super) struct RawBodyTooLarge {
    pub(super) limit: u64,
    pub(super) actual: u64,
}

pub(super) async fn read_decompressed_body(
    response: reqwest::Response,
    encoding: BodyEncoding,
    max_body_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let raw_cap = max_body_bytes.saturating_mul(2);
    let mut raw_seen = 0u64;
    let stream = response.bytes_stream().map(move |item| match item {
        Ok(bytes) => {
            raw_seen = raw_seen.saturating_add(bytes.len() as u64);
            if raw_seen > raw_cap {
                Err(io::Error::other(RawBodyTooLarge {
                    limit: raw_cap,
                    actual: raw_seen,
                }))
            } else {
                Ok(bytes)
            }
        }
        Err(err) => {
            let err = err.without_url();
            if err.is_timeout() {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "subscription body read timed out",
                ))
            } else {
                Err(io::Error::other(err.to_string()))
            }
        }
    });
    let reader = StreamReader::new(stream);
    match encoding {
        BodyEncoding::Gzip => {
            let mut decoder = GzipDecoder::new(reader);
            decoder.multiple_members(true);
            read_decoded_capped(decoder, max_body_bytes).await
        }
        BodyEncoding::Brotli => {
            read_decoded_capped(BrotliDecoder::new(reader), max_body_bytes).await
        }
        BodyEncoding::Zstd => {
            let mut decoder = ZstdDecoder::new_for_http(reader);
            decoder.multiple_members(true);
            read_decoded_capped(decoder, max_body_bytes).await
        }
        BodyEncoding::Identity => Err(DownloadError::Transport {
            detail: "internal error: identity body routed to decompressor".to_string(),
        }),
    }
}

pub(super) async fn read_decoded_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    max_body_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let mut body = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await.map_err(map_body_read_error)?;
        if n == 0 {
            break;
        }
        let next_len = body.len().saturating_add(n);
        if next_len as u64 > max_body_bytes {
            return Err(DownloadError::BodyTooLarge {
                limit: max_body_bytes,
                actual: next_len as u64,
            });
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

pub(super) fn map_body_read_error(err: io::Error) -> DownloadError {
    if let Some(raw) = err
        .get_ref()
        .and_then(|source| source.downcast_ref::<RawBodyTooLarge>())
    {
        return DownloadError::BodyTooLarge {
            limit: raw.limit,
            actual: raw.actual,
        };
    }
    if err.kind() == io::ErrorKind::TimedOut {
        return DownloadError::Timeout {
            kind: TimeoutKind::Total,
        };
    }
    if err.kind() == io::ErrorKind::Other && err.to_string().contains(ZSTD_WINDOW_TOO_LARGE_DETAIL)
    {
        return DownloadError::BodyTooLarge {
            limit: ZSTD_HTTP_WINDOW_LIMIT_BYTES,
            actual: ZSTD_HTTP_WINDOW_LIMIT_BYTES.saturating_add(1),
        };
    }
    DownloadError::Transport {
        detail: err.to_string(),
    }
}
