use super::*;

fn options(args: &[&str]) -> Check<Options> {
    parse(args.iter().map(|s| s.to_string()))
}

#[test]
fn smoke_is_offline_and_does_not_install_by_default() {
    let opt = options(&[]).unwrap();
    assert!(!opt.full && !opt.install && opt.url.is_none() && opt.profile.is_none());
}

#[test]
fn custom_endpoint_requires_https_without_embedded_secrets() {
    for url in [
        "http://example.invalid",
        "https://username:secret@example.invalid",
        "https://example.invalid/?token=test",
        "https://example.invalid/#key",
    ] {
        assert!(options(&["--url", url]).is_err());
    }
    assert!(options(&["--profile", "file"]).is_err());
    assert!(
        options(&[
            "--full",
            "--url",
            "https://example.invalid/probe",
            "--profile",
            "file"
        ])
        .unwrap()
        .full
    );
}

#[test]
fn failures_and_unsupported_cases_are_distinct_and_existing_reports_are_kept() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("report");
    let mut log = Log {
        file: File::create_new(&path).unwrap(),
        passed: 0,
        failed: 0,
        skipped: 0,
    };
    log.case("real", || Ok(())).unwrap();
    log.case("tool", || Err("unsupported")).unwrap();
    log.case("bad", || Err("test_failure")).unwrap();
    assert_eq!((log.passed, log.skipped, log.failed), (1, 1, 1));
    let before = std::fs::read_to_string(&path).unwrap();
    assert_eq!(before.lines().count(), 6);
    assert!(run(Options {
        log: Some(path.clone()),
        ..Options::default()
    })
    .is_err());
    assert_eq!(std::fs::read_to_string(path).unwrap(), before);
}
