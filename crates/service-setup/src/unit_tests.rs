#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn elevation_error_codes_distinguish_access_denied_from_uac_cancel() {
        assert_eq!(
            shell_execute_launch_error_code(ERROR_CANCELLED),
            EXIT_UAC_CANCELLED
        );
        assert_eq!(shell_execute_launch_error_code(1223), EXIT_UAC_CANCELLED);
        assert_eq!(
            shell_execute_launch_error_code(5),
            EXIT_ELEVATION_LAUNCH_FAILED
        );
        assert_eq!(
            shell_execute_launch_error_code(2),
            EXIT_ELEVATION_LAUNCH_FAILED
        );
    }

    #[test]
    fn self_elevation_reentry_strips_elevate_flag() {
        let args = vec![
            "--install-service".to_string(),
            "--elevate".to_string(),
            "--result-path".to_string(),
            r"C:\safe\result.json".to_string(),
            "--elevate=true".to_string(),
        ];
        let stripped = strip_elevate_args(&args);
        assert_eq!(
            stripped,
            vec![
                "--install-service".to_string(),
                "--result-path".to_string(),
                r"C:\safe\result.json".to_string(),
            ]
        );
        let joined = quote_windows_args(stripped.iter().map(String::as_str)).unwrap();
        assert!(!joined.contains("--elevate"));
    }
}

#[cfg(test)]
mod r2_tests {
    use crate::*;

    #[test]
    fn containment_normalizes_forward_slash_case_and_prefix_similar_siblings() {
        let win = Path::new(r"C:\Windows");
        assert!(path_is_strictly_inside(
            Path::new("C:/Windows/System32/x.json"),
            win
        ));
        assert!(path_is_strictly_inside(
            Path::new("c:/wInDoWs//sYsTeM32/sub\\x.json"),
            Path::new("c:/WINDOWS")
        ));
        assert!(is_path_at_or_under(Path::new("C:/Windows"), win));
        assert!(!path_is_strictly_inside(Path::new("C:/Windows"), win));

        // Prefix-similar directory names and legal sibling directories must NOT match.
        assert!(!path_is_strictly_inside(
            Path::new(r"C:\WindowsExtra\result.json"),
            win
        ));
        assert!(!path_is_strictly_inside(
            Path::new("C:/Windows-Backup/result.json"),
            win
        ));
        assert!(!is_path_at_or_under(
            Path::new("C:/Program Files Backup/result.json"),
            Path::new(r"C:\Program Files")
        ));

        let pd = Path::new(r"C:\ProgramData\gpui-proxy");
        assert!(is_path_at_or_under(
            Path::new("c:/programdata/GPUI-PROXY/service/out.json"),
            pd
        ));
        assert!(!is_path_at_or_under(
            Path::new("c:/programdata/gpui-proxy-other/out.json"),
            pd
        ));
    }

    #[test]
    fn trusted_prior_binary_value_guard_only_accepts_fixed_service_path() {
        let exe = Path::new(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe");
        assert!(is_trusted_prior_binary_value(
            r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe",
            exe
        ));
        assert!(is_trusted_prior_binary_value(
            r#""C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe""#,
            exe
        ));
        assert!(!is_trusted_prior_binary_value(r"C:\evil\other.exe", exe));
        assert!(!is_trusted_prior_binary_value(
            r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe --extra-arg",
            exe
        ));
        assert!(!is_trusted_prior_binary_value("", exe));
        assert!(!is_trusted_prior_binary_value(
            r"C:\Program Files\gpui-proxy\service\other.exe",
            exe
        ));
    }

    #[test]
    fn result_atomic_overwrite_blocks_temp_writer_and_preserves_prior_on_all_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("result.json");
        let prior_bytes = b"{\"prior\":\"intact-report\"}";
        fs::write(&dst, prior_bytes).unwrap();
        let new_bytes = b"{\"next\":\"complete-new-report-body\"}";

        // Concurrent writer must NOT be able to open the in-flight temp file for writing, and a
        // concurrent writer touching destination during temp staging still ends up atomically
        // replaced by our complete report (never a mixed or partially written file).
        let seen_tmp = std::cell::RefCell::new(PathBuf::new());
        write_result_json_inner(&dst, new_bytes, |stage, tmp_path| {
            if stage == ResultWriteStage::OpenedTemp {
                *seen_tmp.borrow_mut() = tmp_path.to_path_buf();
                let open_write = fs::OpenOptions::new().write(true).open(tmp_path);
                assert!(
                    open_write.is_err(),
                    "in-flight result temp must deny shared write opens"
                );
                // Simulate a concurrent writer modifying destination mid-staging.
                fs::write(&dst, b"{\"concurrent\":\"partial\"}").unwrap();
                assert_eq!(
                    fs::read(&dst).unwrap(),
                    b"{\"concurrent\":\"partial\"}",
                    "prior/old report is untouched until atomic replace"
                );
            }
            Ok(())
        })
        .expect("atomic result write succeeds");
        assert_eq!(fs::read(&dst).unwrap(), new_bytes);
        assert!(
            !seen_tmp.borrow().is_file(),
            "temp file must be gone after atomic replace"
        );
        let names: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["result.json".to_string()]);

        // Failure injection at open/write/sync/before-replace boundaries must preserve the exact
        // prior report bytes and leave zero temporary files behind.
        for fail_at in [
            ResultWriteStage::OpenedTemp,
            ResultWriteStage::WroteTemp,
            ResultWriteStage::SyncedTemp,
            ResultWriteStage::BeforeReplace,
        ] {
            let dst2 = tmp.path().join(format!("result-{fail_at:?}.json"));
            fs::write(&dst2, prior_bytes).unwrap();
            let err = write_result_json_inner(&dst2, new_bytes, |stage, _tmp| {
                if stage == fail_at {
                    return Err(format!("injected failure at {stage:?}"));
                }
                Ok(())
            })
            .unwrap_err();
            assert!(
                err.contains(&format!("injected failure at {fail_at:?}")),
                "expected failure at exact stage {fail_at:?}, got: {err}"
            );
            assert_eq!(
                fs::read(&dst2).unwrap(),
                prior_bytes,
                "prior report must stay byte-identical on {fail_at:?} failure"
            );
            let parent_entries: Vec<String> = fs::read_dir(tmp.path())
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with(".result-tmp-"))
                .collect();
            assert!(
                parent_entries.is_empty(),
                "temp leftovers after {fail_at:?} failure: {parent_entries:?}"
            );
        }
    }
}

#[cfg(test)]
mod wave1_fixup_tests {
    use crate::*;

    #[test]
    fn corrupt_but_pinned_and_reparse_clean_settings_allowed_for_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let settings = tmp.path().join("settings.json");
        fs::write(&settings, b"{not-valid-json-corrupt").unwrap();
        assert!(validate_settings_before_delete(&settings, false).is_ok());
        fs::write(&settings, vec![b'x'; 65 * 1024]).unwrap();
        assert!(validate_settings_before_delete(&settings, false).is_err());
        fs::write(&settings, b"{also-corrupt").unwrap();
        assert!(validate_settings_before_delete(&settings, false).is_ok());

        let target = tmp.path().join("other.json");
        fs::write(&target, b"{}").unwrap();
        let link = tmp.path().join("link-settings.json");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert!(validate_settings_before_delete(&link, false).is_err());
            assert!(target.exists());
        }
    }

    #[test]
    fn stale_staging_junction_removed_with_remove_dir_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let install = tmp.path().join("install");
        let target = tmp.path().join("target-dir");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep.txt"), b"important").unwrap();

        let junction = install.join(".staging-junction");
        let out = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(out.status.success());

        let errors = cleanup_stale_install_artifacts(&install);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(fs::symlink_metadata(&junction).is_err());
        assert_eq!(fs::read(target.join("keep.txt")).unwrap(), b"important");
    }
}

#[cfg(test)]
mod audit_report_tests {
    use crate::*;

    fn sample_report(message: &str) -> SetupReport {
        SetupReport {
            exit_code: EXIT_ROLLED_BACK,
            value: json!({
                "action": "Install",
                "status": "rolled_back",
                "exitCode": EXIT_ROLLED_BACK,
                "message": message,
                "serviceInstalled": true,
                "serviceRunning": true,
                "rolledBack": true,
                "nested": { "detail": "Bearer secret-token-123456789" },
                "items": ["https://sub.example.com/path?token=query-secret-value", "safe-item"]
            }),
        }
    }

    #[test]
    fn audit_path_matches_fixed_programdata_service_logs_location() {
        let paths =
            ServicePaths::from_roots(Path::new(r"C:\Program Files"), Path::new(r"C:\ProgramData"))
                .unwrap();
        assert_eq!(
            audit_report_path(&paths).unwrap(),
            PathBuf::from(r"C:\ProgramData\gpui-proxy\service\logs\last-service-setup.json")
        );

        let mut tampered = paths.clone();
        tampered.logs_dir = PathBuf::from(r"C:\Users\Public\logs");
        assert!(audit_report_path(&tampered).is_err());
        let mut tampered_data = paths;
        tampered_data.data_dir = PathBuf::from(r"C:\ProgramData\gpui-proxy\other");
        assert!(audit_report_path(&tampered_data).is_err());
    }

    #[test]
    fn audit_written_with_and_without_result_path_and_redacted() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = ServicePaths::from_roots(
            &tmp.path().join("Program Files"),
            &tmp.path().join("ProgramData"),
        )
        .unwrap();
        let expected_audit = paths
            .program_data_root
            .join("gpui-proxy")
            .join("service")
            .join("logs")
            .join("last-service-setup.json");

        let msg = "failed https://sub.example.com/api?token=supersecret123 password=hunter42password Authorization: Bearer abcdefghijklmnop";
        let rep = sample_report(msg);

        // 1. Without --result-path: audit record is still written and redacted.
        emit_report_with_audit(&rep, None, &paths, false);
        assert!(expected_audit.is_file(), "default audit file must exist");
        let audit_raw = fs::read_to_string(&expected_audit).unwrap();
        for leaked in [
            "supersecret123",
            "hunter42password",
            "abcdefghijklmnop",
            "secret-token-123456789",
            "query-secret-value",
        ] {
            assert!(
                !audit_raw.contains(leaked),
                "audit leaked {leaked}: {audit_raw}"
            );
        }
        let audit_json: Value = serde_json::from_str(&audit_raw).unwrap();
        assert_eq!(audit_json["exitCode"], json!(EXIT_ROLLED_BACK));
        assert_eq!(audit_json["status"], json!("rolled_back"));
        assert_eq!(audit_json["rolledBack"], json!(true));
        assert_eq!(audit_json["items"][1], json!("safe-item"));
        let ts = audit_json["timestampUtc"].as_str().unwrap();
        assert_eq!(ts.len(), 20, "expected YYYY-MM-DDTHH:MM:SSZ, got {ts}");
        assert!(ts.ends_with('Z') && ts.as_bytes()[4] == b'-' && ts.as_bytes()[10] == b'T');

        // 2. With --result-path: result file bytes are byte-for-byte legacy compact JSON and audit
        //    is independently replaced in logs_dir with zero leftover temp files.
        let result_path = tmp.path().join("caller-result.json");
        let rep2 = base_report(SetupAction::Repair, EXIT_OK, "repaired", "ok", true, true);
        emit_report_with_audit(&rep2, Some(&result_path), &paths, false);
        assert_eq!(
            fs::read(&result_path).unwrap(),
            rep2.json_compact().as_bytes(),
            "--result-path behavior must stay unchanged"
        );
        let audit_after: Value =
            serde_json::from_str(&fs::read_to_string(&expected_audit).unwrap()).unwrap();
        assert_eq!(audit_after["status"], json!("repaired"));
        assert_eq!(audit_after["exitCode"], json!(0));
        let names: Vec<String> = fs::read_dir(expected_audit.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["last-service-setup.json".to_string()]);

        // 3. Existing audit ACL policy is the runtime SYSTEM/Administrators-only SDDL.
        assert_eq!(
            gpui_proxy_platform::privilege::service_runtime_dacl_sddl(),
            "D:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"
        );
    }

    #[test]
    fn audit_refuses_junction_logs_dir_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let paths =
            ServicePaths::from_roots(&tmp.path().join("pf"), &tmp.path().join("pd")).unwrap();
        let real_logs = tmp.path().join("real-logs-target");
        fs::create_dir_all(&real_logs).unwrap();
        fs::create_dir_all(&paths.data_dir).unwrap();
        let junction = paths.data_dir.join("logs");
        let out = std::process::Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real_logs)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(out.success());

        let rep = base_report(
            SetupAction::Install,
            EXIT_FAILED,
            "failed",
            "err",
            false,
            false,
        );
        assert!(write_audit_report(&rep, &paths, false).is_err());
        assert!(
            fs::read_dir(&real_logs).unwrap().next().is_none(),
            "junction target must receive zero audit writes"
        );
        assert!(!junction.join("last-service-setup.json").exists());
    }

    #[test]
    fn audit_oversized_report_rejected_without_corrupting_prior_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let paths =
            ServicePaths::from_roots(&tmp.path().join("pf"), &tmp.path().join("pd")).unwrap();
        let good = base_report(SetupAction::Install, EXIT_OK, "ok", "first", true, true);
        let audit_path = write_audit_report(&good, &paths, false).unwrap();
        let prior = fs::read(&audit_path).unwrap();

        // Strings are bounded per-field by clean_redacted, so build thousands of keys to exceed
        // the total audit byte cap without any single field exceeding 1200 chars.
        let mut map = serde_json::Map::new();
        for i in 0..2000 {
            map.insert(
                format!("extra_field_key_number_{i}"),
                json!("x".repeat(200)),
            );
        }
        let huge = SetupReport {
            exit_code: EXIT_OK,
            value: Value::Object(map),
        };
        assert!(write_audit_report(&huge, &paths, false).is_err());
        assert_eq!(fs::read(&audit_path).unwrap(), prior);
    }
}
