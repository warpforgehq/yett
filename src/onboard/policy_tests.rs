use super::tests::{config_home, FakePrompt};
use super::*;

fn assert_refused(passphrase: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (_env, path) = config_home(dir.path());

    let err = keygen("dev", &mut FakePrompt::matching(passphrase), Some(10))
        .expect_err("weak passphrase must be refused");
    let Error::Usage(message) = err else {
        panic!("expected a usage error, got {err:?}");
    };
    assert!(message.contains("12"), "{message}");
    assert!(message.contains("nothing was written"), "{message}");
    assert!(!path.exists());
    assert!(!path.parent().unwrap().exists());
}

fn assert_accepted(passphrase: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (_env, path) = config_home(dir.path());

    keygen("dev", &mut FakePrompt::matching(passphrase), Some(10)).unwrap();
    assert!(path.exists());
}

#[test]
fn keygen_rejects_an_eleven_character_passphrase() {
    assert_refused("abcdefghijk");
}

#[test]
fn keygen_accepts_a_twelve_character_passphrase() {
    assert_accepted("abcdefghijkl");
}

#[test]
fn keygen_rejects_one_repeated_character() {
    assert_refused(&"a".repeat(20));
}

#[test]
fn keygen_counts_multibyte_characters_as_characters() {
    assert_refused("éàüöçñßøåæœ");
    assert_accepted("éàüöçñßøåæœð");
}

#[test]
fn keygen_refusal_suggests_a_multi_word_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let (_env, _path) = config_home(dir.path());
    let err = keygen("dev", &mut FakePrompt::matching("short"), Some(10)).unwrap_err();
    let Error::Usage(message) = err else {
        panic!("expected a usage error");
    };
    assert!(message.contains("several words"), "{message}");
}
