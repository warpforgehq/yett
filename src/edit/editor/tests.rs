use super::*;

fn words(source: &[&str]) -> Vec<String> {
    source.iter().map(ToString::to_string).collect()
}

fn vim(_program: &str) -> bool {
    true
}

fn not_vim(_program: &str) -> bool {
    false
}

#[test]
fn vim_runs_without_its_own_state_or_plugins() {
    for program in ["vim", "/usr/bin/vim", "vi", "/usr/bin/vi"] {
        assert_eq!(
            command(words(&[program]), false, &vim).unwrap(),
            vec![program, "--clean", "-n", "-i", "NONE"],
            "{program}"
        );
    }
}

#[test]
fn harmless_user_words_are_kept_after_the_hardening() {
    assert_eq!(
        command(words(&["vim", "-O", "--noplugin"]), false, &vim).unwrap(),
        vec!["vim", "--clean", "-n", "-i", "NONE", "-O", "--noplugin"]
    );
    assert_eq!(
        command(words(&["vim", "-p3", "-R"]), false, &vim).unwrap(),
        vec!["vim", "--clean", "-n", "-i", "NONE", "-p3", "-R"]
    );
}

#[test]
fn a_vi_or_vim_that_is_not_vim_is_refused() {
    for program in ["vi", "vim"] {
        let error = command(words(&[program]), false, &not_vim).expect_err("not vim");
        assert_eq!(error.exit_code(), 1, "{error}");
        assert!(error.to_string().contains("yett set"), "{error}");
    }
}

#[test]
fn user_words_that_reload_state_or_config_are_refused() {
    for conflict in [
        &["-u", "~/.vimrc"][..],
        &["-U", "~/.gvimrc"],
        &["-i", "~/.viminfo"],
        &["--cmd", "set undofile"],
        &["-c", "set backup"],
        &["+set undofile"],
        &["-S", "session.vim"],
        &["-w", "keys.log"],
        &["-W", "keys.log"],
        &["-V9verbose.log"],
        &["--remote", "x"],
        &["--remote-silent"],
        &["--remote-tab-wait-silent"],
        &["--remote-send", ":w ~/x<CR>"],
        &["--servername", "VIM"],
        &["-s", "keys.vim"],
        &["-T", "xterm"],
        &["--startuptime", "t.log"],
        &["--log", "c.log"],
        &["-r"],
        &["~/other.yaml"],
        &["--", "-c"],
        &["-ox"],
    ] {
        let mut argv = words(&["vim"]);
        argv.extend(words(conflict));
        let error = command(argv, false, &vim).expect_err("conflict");
        let text = error.to_string();
        assert_eq!(error.exit_code(), 1, "{text}");
        assert!(text.contains(conflict[0]), "{text}");
        assert!(text.contains("--unhardened-editor"), "{text}");
    }
}

#[test]
fn an_editor_off_the_allowlist_is_refused_with_a_reason() {
    for editor in [
        &["nano"][..],
        &["nvim"],
        &["emacs"],
        &["code", "--wait"],
        &["/usr/local/bin/zed", "--wait"],
        &["./editor.sh"],
    ] {
        let error = command(words(editor), false, &vim).expect_err("unknown editor");
        let text = error.to_string();
        assert_eq!(error.exit_code(), 1, "{text}");
        for needle in ["plugins", "yett set", "yett get", "--unhardened-editor"] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
    }
}

#[test]
fn the_unhardened_flag_runs_the_editor_as_given() {
    assert_eq!(
        command(words(&["code", "--wait"]), true, &not_vim).unwrap(),
        vec!["code", "--wait"]
    );
    assert_eq!(
        command(words(&["vim", "-u", "~/.vimrc"]), true, &vim).unwrap(),
        vec!["vim", "-u", "~/.vimrc"]
    );
}

#[test]
fn the_unhardened_warning_names_the_editor_and_the_risk() {
    let text = unhardened_warning(&words(&["code", "--wait"]));
    assert!(text.contains("`code`"), "{text}");
    assert!(text.contains("plugins"), "{text}");
}

#[test]
fn only_a_real_vim_reports_as_vim() {
    assert!(!reports_vim("/nonexistent/yett/vim"));
    assert!(!reports_vim("true"));
}
