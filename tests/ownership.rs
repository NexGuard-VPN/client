#![allow(dead_code)]
#[path = "../src/profiles.rs"]
mod profiles;

use std::path::{Path, PathBuf};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nexguard-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string())
}

fn alice(uid: u32) -> Option<(PathBuf, u32)> {
    (uid == 1000).then(|| (PathBuf::from("/home/alice"), 1000))
}

const ALICE_DIR: &str = "/home/alice/.nexguard";

#[cfg(unix)]
#[test]
fn sudo_hands_the_users_directory_back_to_the_user() {
    let owner = profiles::delegated_owner(
        0,
        env(&[("SUDO_UID", "1000"), ("SUDO_GID", "1001")]),
        Path::new(ALICE_DIR),
        alice,
    );
    assert_eq!(owner, Some((1000, 1001)));
}

#[cfg(unix)]
#[test]
fn the_daemon_operator_owns_files_in_their_own_directory() {
    let owner = profiles::delegated_owner(
        0,
        env(&[(profiles::OPERATOR_UID_ENV, "1000")]),
        Path::new(ALICE_DIR),
        alice,
    );
    assert_eq!(owner, Some((1000, 1000)));
}

#[cfg(unix)]
#[test]
fn roots_own_directory_stays_roots() {
    let owner = profiles::delegated_owner(
        0,
        env(&[(profiles::OPERATOR_UID_ENV, "1000")]),
        Path::new("/root/.nexguard"),
        alice,
    );
    assert_eq!(owner, None);
}

#[cfg(unix)]
#[test]
fn nothing_changes_hands_without_root_or_without_someone_to_give_it_to() {
    let dir = Path::new(ALICE_DIR);
    assert_eq!(profiles::delegated_owner(1000, env(&[("SUDO_UID", "1000")]), dir, alice), None);
    assert_eq!(profiles::delegated_owner(0, env(&[]), dir, alice), None);
    assert_eq!(profiles::delegated_owner(0, env(&[("SUDO_UID", "0")]), dir, alice), None);
    assert_eq!(profiles::delegated_owner(0, env(&[("SUDO_UID", "nope")]), dir, alice), None);
    assert_eq!(profiles::delegated_owner(0, env(&[("SUDO_UID", "1002")]), dir, alice), None);
}

#[cfg(unix)]
#[test]
fn private_files_are_readable_only_by_their_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("private");
    let path = dir.join("account.token");
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    profiles::write_private(&path, "secret").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "secret");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_save_names_the_file_and_the_fix() {
    let dir = scratch("blocked");
    let path = dir.join("account.token");
    std::fs::create_dir_all(&path).unwrap();
    let error = profiles::save_private(&path, "secret").unwrap_err();
    assert!(error.contains(&path.display().to_string()), "{}", error);
    assert!(error.contains(&profiles::ownership_command(&dir)), "{}", error);
    assert!(error.ends_with('.'));
    assert!(error.chars().next().is_some_and(char::is_uppercase));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_directory_root_left_behind_is_reported_as_unwritable() {
    use std::os::unix::fs::PermissionsExt;
    let home = scratch("home");
    std::env::remove_var("SUDO_USER");
    std::env::set_var("HOME", &home);
    let dir = home.join(".nexguard");
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(profiles::unwritable_config(), None);
    let token = dir.join("account.token");
    std::fs::write(&token, "t").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o400)).unwrap();
    let root = unsafe { libc::geteuid() } == 0;
    assert_eq!(profiles::unwritable_config(), (!root).then(|| token.clone()));
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(profiles::unwritable_config(), (!root).then(|| dir.clone()));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn root_hands_the_users_directory_and_files_back_to_the_user() {
    use std::os::unix::fs::MetadataExt;
    let (Ok(user), Ok(uid)) = (std::env::var("NEXGUARD_TEST_USER"), std::env::var("NEXGUARD_TEST_USER_UID")) else {
        return;
    };
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let uid: u32 = uid.parse().unwrap();
    std::env::set_var("SUDO_USER", &user);
    std::env::set_var("SUDO_UID", uid.to_string());
    let home = PathBuf::from(profiles::passwd_home(&user).unwrap());
    let dir = home.join(".nexguard");
    std::fs::create_dir_all(&dir).unwrap();
    let left_behind = dir.join("mesh.json");
    std::fs::write(&left_behind, "{}").unwrap();
    std::os::unix::fs::chown(&dir, Some(0), Some(0)).unwrap();
    std::os::unix::fs::chown(&left_behind, Some(0), Some(0)).unwrap();

    assert_eq!(profiles::config_dir(), Some(dir.clone()));
    assert_eq!(std::fs::metadata(&dir).unwrap().uid(), uid);
    assert_eq!(std::fs::metadata(&left_behind).unwrap().uid(), uid);

    let written = dir.join("client.key");
    profiles::write_private(&written, "key").unwrap();
    let meta = std::fs::metadata(&written).unwrap();
    assert_eq!(meta.uid(), uid);
    assert_eq!(meta.mode() & 0o777, 0o600);
}
