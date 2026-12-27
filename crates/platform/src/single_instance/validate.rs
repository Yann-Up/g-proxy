use super::*;

pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    rest.split('-')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && sid.len() <= 128
}

pub fn pipe_name_for_sid(sid: &str) -> Result<String, IpcError> {
    if !is_valid_sid_string(sid) {
        return Err(IpcError::InvalidSid("expected numeric S-1-... format"));
    }
    Ok(format!("{PIPE_PREFIX}{PIPE_BASENAME_PREFIX}{sid}"))
}

pub fn current_user_pipe_name() -> anyhow::Result<String> {
    pipe_name_for_sid(&crate::current_user_sid()?).map_err(anyhow::Error::from)
}

pub fn validate_pipe_name(name: &str) -> Result<(), IpcError> {
    let Some(suffix) = name.strip_prefix(PIPE_PREFIX) else {
        return Err(IpcError::InvalidPipeName(
            "pipe name must start with \\\\.\\pipe\\ (local machine only)",
        ));
    };
    if suffix.is_empty() || name.len() > 200 {
        return Err(IpcError::InvalidPipeName("pipe suffix empty or too long"));
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(IpcError::InvalidPipeName(
            "pipe suffix may only contain ASCII letters, digits, '-', '_' and '.'",
        ));
    }
    Ok(())
}

pub fn pipe_security_sddl(sid: &str) -> Result<String, IpcError> {
    if !is_valid_sid_string(sid) {
        return Err(IpcError::InvalidSid("expected numeric S-1-... format"));
    }
    Ok(format!("D:P(A;;GA;;;{sid})"))
}

pub(super) fn decode_length_prefix(prefix: &[u8]) -> Result<usize, IpcError> {
    if prefix.len() != 4 {
        return Err(IpcError::MalformedFrame("length prefix must be 4 bytes"));
    }
    let raw = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    if raw == 0 {
        return Err(IpcError::FrameEmpty);
    }
    if raw as u64 > MAX_FRAME_BYTES as u64 {
        return Err(IpcError::FrameTooLarge {
            size: raw,
            limit: MAX_FRAME_BYTES,
        });
    }
    Ok(raw as usize)
}

pub fn encode_frame(command: &InstanceCommand) -> Result<Vec<u8>, IpcError> {
    command.validate()?;
    let payload = serde_json::to_vec(command)
        .map_err(|_| IpcError::MalformedFrame("failed to serialize command"))?;
    if payload.is_empty() {
        return Err(IpcError::FrameEmpty);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            size: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            limit: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame_payload(payload: &[u8]) -> Result<InstanceCommand, IpcError> {
    if payload.is_empty() {
        return Err(IpcError::FrameEmpty);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            size: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            limit: MAX_FRAME_BYTES,
        });
    }
    let command: InstanceCommand = serde_json::from_slice(payload)
        .map_err(|_| IpcError::MalformedFrame("JSON schema mismatch"))?;
    command.validate()?;
    Ok(command)
}
