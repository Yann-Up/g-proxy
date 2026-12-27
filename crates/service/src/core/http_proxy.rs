use super::*;

fn scrub_secret_value(v: &mut Value, secret: &str) {
    if secret.is_empty() {
        return;
    }
    match v {
        Value::String(s) => {
            if s.contains(secret) {
                *s = s.replace(secret, "<redacted>");
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_secret_value(item, secret);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                scrub_secret_value(val, secret);
            }
        }
        _ => {}
    }
}

fn timeout_from_query(query: &str) -> Option<Duration> {
    for pair in query.trim_start_matches('?').split('&') {
        let mut kv = pair.splitn(2, '=');
        if kv.next() == Some("timeout")
            && let Some(raw) = kv.next()
            && let Ok(ms) = raw.parse::<u64>()
        {
            let dur = Duration::from_millis(ms).saturating_add(Duration::from_secs(10));
            return Some(dur.min(Duration::from_secs(130)));
        }
    }
    None
}

impl CoreHandle {
    pub async fn core_request(
        &self,
        cmd: &CoreRequestCommand,
    ) -> Result<CoreResponseResult, ServiceError> {
        let validated = cmd.validate()?;
        let ep = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(ep) = ep.filter(|e| {
            e.core_generation == cmd.core_generation
                && self.status().state == ServiceCoreState::Running
        }) else {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "core_request core_generation is not the running instance",
            )
            .with_status(self.status()));
        };

        let base_url = url::Url::parse(&format!("http://127.0.0.1:{}", ep.controller_port))
            .map_err(|_| {
                ServiceError::new(ServiceErrorCode::InvalidPath, "invalid core request URL")
            })?;
        let target = validated.path_and_query();
        let method = match cmd.method {
            CoreMethod::Get => "GET",
            CoreMethod::Put => "PUT",
            CoreMethod::Post => "POST",
            CoreMethod::Patch => "PATCH",
            CoreMethod::Delete => "DELETE",
            CoreMethod::Head => "HEAD",
            CoreMethod::Options => "OPTIONS",
        };
        let req_timeout =
            timeout_from_query(&validated.query).unwrap_or(self.options.request_timeout);
        let body_bytes = match validated.body.as_ref() {
            Some(v) => serde_json::to_vec(v).map_err(|e| {
                ServiceError::new(
                    ServiceErrorCode::InvalidRequest,
                    format!("core request body encode failed: {e}"),
                )
            })?,
            None => Vec::new(),
        };
        let has_body = validated.body.is_some();
        let resp = core_api::http1::send_loopback_request(core_api::http1::LoopbackRequest {
            url: &base_url,
            method,
            path_and_query: &target,
            bearer_secret: Some(self.secret.as_str()),
            content_type: if has_body {
                Some("application/json")
            } else {
                None
            },
            body: &body_bytes,
            connect_timeout: self.options.request_timeout.min(Duration::from_secs(5)),
            total_timeout: req_timeout,
            success_max_bytes: MAX_CORE_HTTP_BODY_BYTES,
            error_max_bytes: MAX_CORE_HTTP_BODY_BYTES,
        })
        .await
        .map_err(|err| match err {
            core_api::http1::HttpClientError::Timeout => ServiceError::new(
                ServiceErrorCode::Timeout,
                "core HTTP request failed: request timed out",
            ),
            core_api::http1::HttpClientError::Transport(detail) => {
                let clean = service_ipc::redact::redact_log_line(&detail, &[self.secret.as_str()]);
                ServiceError::new(
                    ServiceErrorCode::CoreNotRunning,
                    format!("core HTTP request failed: {clean}"),
                )
            }
        })?;
        if resp.exceeded_limit {
            return Err(ServiceError::new(
                ServiceErrorCode::Overloaded,
                "core response body exceeded size limit",
            ));
        }
        let status = resp.status;
        let bytes = resp.body;
        let still_current = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|cur| cur.core_generation == cmd.core_generation)
            .unwrap_or(false);
        if !still_current {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "core_generation changed during core_request",
            )
            .with_status(self.status()));
        }

        let body = if status == 204 || bytes.is_empty() {
            None
        } else if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
            scrub_secret_value(&mut v, self.secret.as_str());
            Some(v)
        } else {
            let text = String::from_utf8_lossy(&bytes);
            // Replace the exact secret on the full body BEFORE truncating so a secret straddling
            // the preview boundary cannot leak a prefix fragment, then run full log redaction on
            // a bounded 16 KiB preview and cap the final output to 4,096 chars.
            let secret_safe = if self.secret.as_str().is_empty() {
                text.into_owned()
            } else {
                text.replace(self.secret.as_str(), "<redacted>")
            };
            let mut cut = NON_JSON_PREVIEW_MAX_BYTES.min(secret_safe.len());
            while !secret_safe.is_char_boundary(cut) {
                cut -= 1;
            }
            let clean: String =
                service_ipc::redact::redact_log_line(&secret_safe[..cut], &[self.secret.as_str()])
                    .chars()
                    .take(4096)
                    .collect();
            Some(Value::String(clean))
        };
        let result = CoreResponseResult { status, body };
        let result_json =
            serde_json::to_vec(&service_ipc::ServiceResult::CoreRequest(result.clone())).map_err(
                |_| ServiceError::new(ServiceErrorCode::Overloaded, "core response encode failed"),
            )?;
        if result_json.len() > service_ipc::MAX_RESPONSE_FRAME_BYTES - 1024 {
            return Err(ServiceError::new(
                ServiceErrorCode::Overloaded,
                "core response exceeds IPC response frame limit",
            ));
        }
        result.validate()?;
        Ok(result)
    }

    pub fn log_tail(&self, cmd: &GetLogTailCommand) -> Result<LogTailResult, ServiceError> {
        cmd.validate()?;
        let slot = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        let matches = slot.core_generation == Some(cmd.core_generation);
        if !matches {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "log tail core_generation does not match current or last core instance",
            )
            .with_status(self.status()));
        }
        let raw: Vec<String> = slot
            .buffer
            .as_ref()
            .map(|b| b.tail(core_manager::logs::MAX_MEMORY_LOG_LINES))
            .unwrap_or_default();
        let mut res = LogTailResult::from_raw_lines(
            cmd.core_generation,
            raw,
            &[self.secret.as_str()],
            cmd.max_lines as usize,
        );
        let fits = |lines: &[String]| {
            serde_json::to_vec(&service_ipc::ServiceResult::GetLogTail(LogTailResult {
                core_generation: cmd.core_generation,
                lines: lines.to_vec(),
                truncated: true,
            }))
            .map(|b| b.len() <= MAX_NORMAL_FRAME_BYTES - 1024)
            .unwrap_or(false)
        };
        while res.lines.len() > 1 && !fits(&res.lines) {
            res.lines.remove(0);
            res.truncated = true;
        }
        if !fits(&res.lines) {
            res.lines.clear();
            res.truncated = true;
        }
        Ok(res)
    }
}
