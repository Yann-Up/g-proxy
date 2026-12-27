//! Dedicated named-pipe roundtrips for UWP loopback IPC against an already-configured service pipe.
//!
//! `core-api::ServiceTransport` owns typed core commands only and cannot be extended outside its
//! crate; these helpers open short-lived, non-subscribed pipe connections to the exact same pipe
//! (`ServiceTransport::pipe_name()`), use canonical `service_ipc` framing and timeouts, and rely on
//! the service pipe DACL and server-side client SID authentication. No UAC or local elevation is ever
//! triggered. `set_uwp_loopback` re-checks server `highest_received_op_seq` on the same connection
//! before sending and handles one bounded `StaleOperation` retry with the same `operation_id`.

use core_api::{ApiError, ApiErrorKind, ServiceTransport};
use service_ipc::{
    FrameError, ListUwpLoopbackResult, ResponseEnvelope, ServiceCommand, ServiceError,
    ServiceErrorCode, ServiceRequest, ServiceResult, SetUwpLoopbackCommand, SetUwpLoopbackResult,
};
use std::time::Duration;

pub(crate) fn uwp_unsupported_api_error() -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code: ServiceErrorCode::MethodDenied,
        message: "this service client does not support UWP loopback IPC".to_string(),
    })
}

fn invalid_resp(detail: &str) -> ApiError {
    ApiError::new(ApiErrorKind::InvalidResponse {
        detail: detail.to_string(),
    })
}

fn map_frame_err(err: &FrameError) -> ApiError {
    match err {
        FrameError::Timeout(_) => ApiError::new(ApiErrorKind::Timeout),
        FrameError::Disconnected | FrameError::TruncatedFrame => {
            ApiError::new(ApiErrorKind::Transport {
                detail: "service pipe closed during UWP loopback IPC".to_string(),
            })
        }
        FrameError::FrameTooLarge { .. } => ApiError::new(ApiErrorKind::ResponseTooLarge {
            limit: service_ipc::MAX_RESPONSE_FRAME_BYTES,
        }),
        _ => invalid_resp("UWP service IPC frame validation failed"),
    }
}

fn map_service_err(err: &ServiceError) -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code: err.code,
        message: err.message.chars().take(512).collect(),
    })
}

struct UwpPipeSession {
    pipe: tokio::net::windows::named_pipe::NamedPipeClient,
    io_timeout: Duration,
    total_timeout: Duration,
}

impl UwpPipeSession {
    async fn connect(transport: &ServiceTransport) -> Result<Self, ApiError> {
        let request_timeout = transport
            .request_timeout()
            .max(Duration::from_secs(12))
            .min(Duration::from_secs(30));
        let connect_timeout = request_timeout.min(Duration::from_secs(5));
        let pipe = gpui_proxy_platform::privilege::connect_service_pipe_client_tokio(
            transport.pipe_name(),
            connect_timeout,
        )
        .await
        .map_err(|_| {
            ApiError::new(ApiErrorKind::Transport {
                detail: "service named pipe is not reachable for UWP loopback IPC".to_string(),
            })
        })?;
        Ok(Self {
            pipe,
            io_timeout: Duration::from_secs(8),
            total_timeout: request_timeout,
        })
    }

    async fn roundtrip(&mut self, req: &ServiceRequest) -> Result<ResponseEnvelope, ApiError> {
        tokio::time::timeout(self.total_timeout.min(Duration::from_secs(15)), async {
            service_ipc::write_request(&mut self.pipe, req, self.io_timeout)
                .await
                .map_err(|e| map_frame_err(&e))?;
            let env = service_ipc::read_response(&mut self.pipe, self.io_timeout)
                .await
                .map_err(|e| map_frame_err(&e))?;
            if env.request_id != Some(req.request_id)
                || (env.operation_id.is_some() && env.operation_id != req.operation_id())
            {
                return Err(invalid_resp("UWP service response correlation mismatch"));
            }
            Ok(env)
        })
        .await
        .map_err(|_| ApiError::new(ApiErrorKind::Timeout))?
    }

    async fn server_highest_op_seq(&mut self) -> Result<u64, ApiError> {
        let req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
        let env = self.roundtrip(&req).await?;
        match env.into_result() {
            Ok(ServiceResult::Status(st)) => Ok(st.highest_received_op_seq),
            Ok(_) => Err(invalid_resp("expected status response before UWP set")),
            Err(e) => Err(map_service_err(&e)),
        }
    }

    async fn set_once(
        &mut self,
        mut cmd: SetUwpLoopbackCommand,
        op_seq: u64,
    ) -> Result<SetUwpLoopbackResult, ApiError> {
        cmd.op_seq = op_seq.max(1);
        cmd.validate().map_err(|e| map_service_err(&e))?;
        let req = ServiceRequest::new(ServiceCommand::SetUwpLoopback(cmd.clone()));
        let env = self.roundtrip(&req).await?;
        if let Some(err) = env.error.as_ref()
            && err.code == ServiceErrorCode::StaleOperation
        {
            return Err(map_service_err(err));
        }
        match env.into_result() {
            Ok(ServiceResult::SetUwpLoopback(r)) => {
                r.validate().map_err(|e| map_service_err(&e))?;
                if !r.container.sid.eq_ignore_ascii_case(&cmd.app_container_sid)
                    || r.container.exempt != cmd.enabled
                {
                    return Err(invalid_resp(
                        "UWP set response did not match requested exemption readback",
                    ));
                }
                Ok(r)
            }
            Ok(ServiceResult::OperationStatus(report)) => {
                if report.state.is_terminal() {
                    if let Some(value) = report.result
                        && let Ok(ServiceResult::SetUwpLoopback(r)) =
                            serde_json::from_value::<ServiceResult>(value)
                        && r.container.sid.eq_ignore_ascii_case(&cmd.app_container_sid)
                        && r.container.exempt == cmd.enabled
                        && r.validate().is_ok()
                    {
                        return Ok(r);
                    }
                    Err(invalid_resp(
                        "UWP operation_status result did not match command",
                    ))
                } else {
                    Err(map_service_err(&ServiceError::new(
                        ServiceErrorCode::Timeout,
                        "UWP operation still in progress; query status to reconcile",
                    )))
                }
            }
            Ok(_) => Err(invalid_resp("expected SetUwpLoopback result from service")),
            Err(e) => Err(map_service_err(&e)),
        }
    }
}

pub(crate) async fn list_uwp_loopback_via_pipe(
    transport: &ServiceTransport,
) -> Result<ListUwpLoopbackResult, ApiError> {
    let mut session = UwpPipeSession::connect(transport).await?;
    let req = ServiceRequest::new(ServiceCommand::ListUwpLoopback { operation_id: None });
    let env = session.roundtrip(&req).await?;
    match env.into_result() {
        Ok(ServiceResult::ListUwpLoopback(r)) => {
            r.validate().map_err(|e| map_service_err(&e))?;
            Ok(r)
        }
        Ok(_) => Err(invalid_resp("expected ListUwpLoopback result from service")),
        Err(e) => Err(map_service_err(&e)),
    }
}

pub(crate) async fn set_uwp_loopback_via_pipe(
    transport: &ServiceTransport,
    cmd: SetUwpLoopbackCommand,
) -> Result<SetUwpLoopbackResult, ApiError> {
    cmd.validate().map_err(|e| map_service_err(&e))?;
    let mut session = UwpPipeSession::connect(transport).await?;
    let high = session.server_highest_op_seq().await?;
    let first_seq = cmd.op_seq.max(high.saturating_add(1)).max(1);
    match session.set_once(cmd.clone(), first_seq).await {
        Err(err) if err.service_code() == Some(ServiceErrorCode::StaleOperation) => {
            let fresh_high = session
                .server_highest_op_seq()
                .await
                .unwrap_or(first_seq.saturating_add(1));
            let retry_seq = first_seq
                .saturating_add(1)
                .max(fresh_high.saturating_add(1));
            session.set_once(cmd, retry_seq).await
        }
        other => other,
    }
}

pub(crate) fn uwp_unsupported_trait_default<'a, T: Send + 'a>()
-> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, ApiError>> + Send + 'a>> {
    Box::pin(async { Err(uwp_unsupported_api_error()) })
}
