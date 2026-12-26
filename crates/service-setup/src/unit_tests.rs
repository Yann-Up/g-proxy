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
