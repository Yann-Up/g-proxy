use super::*;

const GEO_APPLY_TIMEOUT: Duration = Duration::from_secs(120);

impl ServiceTransport {
    pub async fn apply_geo_update(
        &self,
        cmd: ApplyGeoUpdateCommand,
    ) -> Result<ApplyGeoUpdateResult, ApiError> {
        cmd.validate()
            .map_err(|e| self.map_service_error(e, self.core_generation(), None))?;
        let expected_commit = cmd.commit_sha.clone();
        let timeout = self.inner.options.request_timeout.max(GEO_APPLY_TIMEOUT);
        let res = self
            .execute_tracked(ServiceCommand::ApplyGeoUpdate(cmd), timeout)
            .await?;
        match res {
            ServiceResult::ApplyGeoUpdate(r)
                if r.commit_sha == expected_commit && r.validate().is_ok() =>
            {
                Ok(r)
            }
            _ => Err(self.invalid_response(
                "apply_geo_update result failed commit_sha or schema validation",
                self.core_generation(),
            )),
        }
    }

    pub async fn geo_status(&self) -> Result<GeoStatusResult, ApiError> {
        let res = self
            .execute_query(
                ServiceCommand::GetGeoStatus {},
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::GetGeoStatus(r) if r.validate().is_ok() => Ok(r),
            _ => Err(self.invalid_response(
                "get_geo_status result failed schema validation",
                self.core_generation(),
            )),
        }
    }
}
