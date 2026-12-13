//! Управление отдельным пользовательским правилом постоянного доступа.
use super::*;

/// Проверить, является ли бинарь установленным root-owned системным пакетом `/usr/bin/umiray`
/// (никогда не доверяем dev-сборкам и редактируемым пользователем локальным путям).
pub(super) fn is_trusted_packaged_client(exe: &Path, is_release: bool) -> bool {
    if !is_release {
        return false;
    }
    if exe != Path::new(PACKAGED_CLIENT_PATH) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(exe) else {
        return false;
    };
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    let Some(parent) = exe.parent() else {
        return false;
    };
    verify_root_owned_ancestors(parent, 0).is_ok()
}

pub(super) fn checked_username(name: &str) -> std::result::Result<&str, String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    ok.then_some(name)
        .ok_or_else(|| format!("недопустимое имя пользователя для правила polkit: {name}"))
}

pub(super) fn per_user_rules_filename(uid: u32) -> String {
    format!("49-umiray-helper-{uid}.rules")
}

pub(super) fn per_user_pkla_filename(uid: u32) -> String {
    format!("49-umiray-helper-{uid}.pkla")
}

fn render_polkit_rules(username: &str) -> std::result::Result<String, String> {
    let user = checked_username(username)?;
    Ok(format!(
        r#"// Managed by umiray: allow passwordless network tunnel helper for this active local user only.
// Excludes policy administration and remote/inactive sessions.
polkit.addRule(function(action, subject) {{
    if (action.id === "{HELPER_ACTION_ID}" &&
        subject.local &&
        subject.active &&
        subject.user === "{user}") {{
        return polkit.Result.YES;
    }}
}});
"#
    ))
}

fn render_polkit_pkla(username: &str) -> std::result::Result<String, String> {
    let user = checked_username(username)?;
    Ok(format!(
        "[Allow umiray helper for local active user {user}]\n\
         Identity=unix-user:{user}\n\
         Action={HELPER_ACTION_ID}\n\
         ResultAny=no\n\
         ResultInactive=no\n\
         ResultActive=yes\n"
    ))
}

pub(super) fn packaged_policy_maps_helper(xml: &str) -> bool {
    let path_tag = format!(
        r#"<annotate key="org.freedesktop.policykit.exec.path">{PACKAGED_CLIENT_PATH}</annotate>"#
    );
    let argv_tag =
        format!(r#"<annotate key="org.freedesktop.policykit.exec.argv1">{FLAG}</annotate>"#);
    let action_tag = format!(r#"<action id="{HELPER_ACTION_ID}">"#);
    xml.contains(&action_tag) && xml.contains(&path_tag) && xml.contains(&argv_tag)
}

pub(super) fn check_live_polkit_passwordless(_exe: &Path) -> bool {
    let policy_path = Path::new(POLKIT_ACTIONS_DIR).join(PACKAGED_POLICY_FILE);
    let Ok(xml) = std::fs::read_to_string(&policy_path) else {
        return false;
    };
    if !packaged_policy_maps_helper(&xml) {
        return false;
    }
    let Some(pkcheck) = tool("pkcheck") else {
        return false;
    };
    // Запрос без `-u` / `--allow-user-interaction`: никогда не открывает окно пароля и
    // возвращает код 0 только если polkitd действительно даёт `Result.YES` этому процессу.
    Command::new(pkcheck)
        .args([
            "--action-id",
            HELPER_ACTION_ID,
            "--process",
            &std::process::id().to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn write_rule_file_atomic(
    dir: &Path,
    filename: &str,
    content: &str,
    expected_dir_uid: u32,
) -> std::result::Result<(), String> {
    use std::io::Write;
    let dir_fd = open_dir_nofollow(dir)?;
    let st = fstat_fd(dir_fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || st.st_uid != expected_dir_uid
        || (st.st_mode & 0o022) != 0
    {
        return Err(format!(
            "каталог правил polkit {} имеет небезопасные права",
            dir.display()
        ));
    }
    let tmp_name = format!(".{filename}.{}.tmp", std::process::id());
    let tmp_fd = open_file_at_nofollow(
        dir_fd.as_raw_fd(),
        &tmp_name,
        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
        0o644,
    )
    .map_err(|e| format!("не удалось создать временное правило polkit: {e}"))?;

    let write_res = (|| -> std::result::Result<(), String> {
        let mut file = std::fs::File::from(tmp_fd);
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("не удалось записать правило polkit: {e}"))?;
        // SAFETY: валидный fd.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o644) } != 0 {
            return Err(format!(
                "fchmod правила polkit: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    })();

    let c_tmp = CString::new(tmp_name.as_str()).unwrap();
    let c_target =
        CString::new(filename).map_err(|_| "неверное имя файла правила polkit".to_string())?;
    if let Err(err) = write_res {
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
        return Err(err);
    }
    if unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            c_target.as_ptr(),
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
        return Err(format!("не удалось установить правило polkit: {err}"));
    }
    Ok(())
}

fn remove_rule_file_if_present(
    dir: &Path,
    filename: &str,
    expected_dir_uid: u32,
) -> std::result::Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let dir_fd = open_dir_nofollow(dir)?;
    let st = fstat_fd(dir_fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != expected_dir_uid {
        return Err(format!(
            "каталог правил polkit {} имеет небезопасного владельца",
            dir.display()
        ));
    }
    let c_name =
        CString::new(filename).map_err(|_| "неверное имя файла правила polkit".to_string())?;
    // SAFETY: unlinkat внутри проверенного каталога не следует по симлинкам.
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(format!(
                "не удалось удалить правило polkit {filename}: {err}"
            ));
        }
    }
    Ok(())
}

pub(super) fn install_user_polkit_override(
    rules_dir: &Path,
    pkla_dir: &Path,
    uid: u32,
    username: &str,
    expected_dir_uid: u32,
) -> std::result::Result<(), String> {
    let mut wrote_any = false;
    if rules_dir.is_dir() {
        let content = render_polkit_rules(username)?;
        write_rule_file_atomic(
            rules_dir,
            &per_user_rules_filename(uid),
            &content,
            expected_dir_uid,
        )?;
        wrote_any = true;
    }
    if pkla_dir.is_dir() {
        let content = render_polkit_pkla(username)?;
        if let Err(reason) = write_rule_file_atomic(
            pkla_dir,
            &per_user_pkla_filename(uid),
            &content,
            expected_dir_uid,
        ) {
            if wrote_any {
                remove_rule_file_if_present(
                    rules_dir,
                    &per_user_rules_filename(uid),
                    expected_dir_uid,
                )?;
            }
            return Err(reason);
        }
        wrote_any = true;
    }
    if !wrote_any {
        return Err(
            "не найден каталог правил polkit (/etc/polkit-1/rules.d или localauthority)"
                .to_string(),
        );
    }
    Ok(())
}

pub(super) fn revoke_user_polkit_override(
    rules_dir: &Path,
    pkla_dir: &Path,
    actions_dir: &Path,
    uid: u32,
    expected_dir_uid: u32,
) -> std::result::Result<(), String> {
    remove_rule_file_if_present(rules_dir, &per_user_rules_filename(uid), expected_dir_uid)?;
    remove_rule_file_if_present(pkla_dir, &per_user_pkla_filename(uid), expected_dir_uid)?;
    // Убираем устаревшие файлы dev/local прошлых версий, никогда не трогая пакетный XML.
    for legacy in [
        "com.umiray.client.dev.policy",
        "com.umiray.client.local.policy",
    ] {
        let _ = remove_rule_file_if_present(actions_dir, legacy, expected_dir_uid);
    }
    Ok(())
}

pub(super) fn auth_grant() -> std::result::Result<(), String> {
    let exe = current_client_exe();
    if !is_trusted_packaged_client(&exe, !cfg!(debug_assertions)) {
        return Err(
            "постоянное правило polkit разрешено только для установленного пакета /usr/bin/umiray"
                .to_string(),
        );
    }
    let caller = caller()?;
    if caller.uid == 0 {
        return Err("постоянное правило polkit не требуется для root".to_string());
    }
    install_user_polkit_override(
        Path::new(POLKIT_RULES_DIR),
        Path::new(POLKIT_PKLA_DIR),
        caller.uid,
        &caller.name,
        0,
    )
}

pub(super) fn auth_revoke() -> std::result::Result<(), String> {
    let caller = caller()?;
    revoke_user_polkit_override(
        Path::new(POLKIT_RULES_DIR),
        Path::new(POLKIT_PKLA_DIR),
        Path::new(POLKIT_ACTIONS_DIR),
        caller.uid,
        0,
    )?;
    // Немедленно сворачиваем привилегированный qd пользователя при отзыве прав (T-199 #3).
    sweep_qd_for_caller(caller.uid)?;
    Ok(())
}
