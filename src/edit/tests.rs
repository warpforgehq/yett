use std::sync::atomic::Ordering;

use super::signal::{should_forward, INTERRUPTED, SI_QUEUE, SI_USER};
use super::*;

#[test]
fn the_editor_string_keeps_its_own_arguments() {
    assert_eq!(editor_argv(Some("vi"), true).unwrap(), vec!["vi"]);
    assert_eq!(
        editor_argv(Some("code --wait"), true).unwrap(),
        vec!["code", "--wait"]
    );
    assert_eq!(
        editor_argv(Some("  nvim   -u  NONE  "), true).unwrap(),
        vec!["nvim", "-u", "NONE"]
    );
}

#[test]
fn quoted_editor_words_survive_spaces() {
    assert_eq!(
        editor_argv(
            Some("'/Applications/Visual Studio Code.app/bin/code' --wait"),
            true
        )
        .unwrap(),
        vec!["/Applications/Visual Studio Code.app/bin/code", "--wait"]
    );
    assert_eq!(
        editor_argv(Some("code --user-data-dir=\"/tmp/a b\""), true).unwrap(),
        vec!["code", "--user-data-dir=/tmp/a b"]
    );
    let error = editor_argv(Some("code \"unterminated"), true).expect_err("bad quotes");
    assert!(error.to_string().contains("unterminated"), "{error}");
}

#[test]
fn tokenizer_edge_cases_follow_shell_word_rules() {
    assert_eq!(editor_argv(Some("''"), true).unwrap(), vec![""]);
    assert_eq!(
        editor_words(Some("code \"a\\\"b\"")).unwrap(),
        vec!["code", "a\"b"]
    );
    assert_eq!(
        editor_words(Some("code \"a\\\\b\"")).unwrap(),
        vec!["code", "a\\b"]
    );
    assert_eq!(
        editor_words(Some("code \"a\\qb\"")).unwrap(),
        vec!["code", "a\\qb"]
    );
    for source in ["code \\", "code \"abc\\"] {
        let error = editor_words(Some(source)).expect_err("dangling backslash");
        assert!(error.to_string().contains("dangling backslash"), "{error}");
    }
}

#[test]
fn only_self_directed_signals_are_forwarded() {
    assert!(should_forward(SI_USER));
    assert!(should_forward(SI_QUEUE));
    assert!(!should_forward(-12345));
    #[cfg(target_os = "linux")]
    {
        assert!(!should_forward(libc::SI_KERNEL));
    }
}

#[cfg(unix)]
#[test]
fn an_interrupt_before_the_editor_starts_still_kills_it() {
    INTERRUPTED.store(libc::SIGINT, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let status = spawn(&["sleep".to_string(), "30".to_string()]);
    INTERRUPTED.store(0, Ordering::SeqCst);

    let status = status.expect("spawn sleep");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{status}"
    );
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL),
        "{status}"
    );
}

#[test]
fn an_unset_or_blank_editor_is_a_usage_error() {
    for editor in [None, Some(""), Some("   ")] {
        let error = editor_argv(editor, false).expect_err("no editor");
        assert_eq!(error.exit_code(), 1, "{editor:?}");
        assert!(error.to_string().contains("EDITOR"), "{error}");
    }
}
