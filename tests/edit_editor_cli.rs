mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{key, project, stderr};

struct Fixture {
    dir: tempfile::TempDir,
    identity: PathBuf,
    secrets: PathBuf,
    editor: PathBuf,
    ran: PathBuf,
}

fn fixture() -> Fixture {
    let dir = project();
    let key = key(dir.path(), "dev.key");
    let secrets = dir.path().join(".yett/secrets.dev.enc.yaml");
    std::fs::write(
        &secrets,
        yett::sops::encrypt_yaml("db:\n    password: hunter2\n", &key.recipient).unwrap(),
    )
    .unwrap();
    let ran = dir.path().join("editor-ran");
    let editor = dir.path().join("editor.sh");
    std::fs::write(&editor, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
    Fixture {
        identity: key.path,
        dir,
        secrets,
        editor,
        ran,
    }
}

fn edit(f: &Fixture, flags: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_yett"));
    command
        .current_dir(f.dir.path())
        .args(["--identity", f.identity.to_str().unwrap(), "edit"])
        .args(flags)
        .arg("dev")
        .env("EDITOR", &f.editor);
    for name in ["YETT_IDENTITY", "ROPS_AGE", "ROPS_AGE_KEY_FILE"] {
        command.env_remove(name);
    }
    command.envs(env.iter().copied()).output().unwrap()
}

fn ciphertext(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn an_editor_off_the_allowlist_is_refused_before_it_runs() {
    let f = fixture();
    let before = ciphertext(&f.secrets);

    let out = edit(&f, &[], &[]);

    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    for needle in ["plugins", "yett set", "yett get", "--unhardened-editor"] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    assert!(!f.ran.exists(), "the refused editor ran");
    assert_eq!(ciphertext(&f.secrets), before);
}

#[test]
fn no_environment_variable_lifts_the_refusal() {
    let f = fixture();
    let out = edit(
        &f,
        &[],
        &[
            ("YETT_UNHARDENED_EDITOR", "1"),
            ("YETT_EDIT_UNHARDENED", "1"),
        ],
    );

    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("--unhardened-editor"), "{text}");
    assert!(!f.ran.exists(), "the refused editor ran");
}

#[test]
fn the_unhardened_flag_warns_and_runs_the_editor_as_given() {
    let f = fixture();
    let out = edit(&f, &["--unhardened-editor"], &[]);

    let text = stderr(&out);
    assert!(text.contains("warning"), "{text}");
    assert!(text.contains("editor.sh"), "{text}");
    assert!(!text.contains("cannot harden"), "{text}");
    match out.status.code() {
        Some(0) => assert!(f.ran.exists(), "the editor never ran: {text}"),
        _ => assert!(text.contains("RAM-backed"), "{text}"),
    }
}
