use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::Error;

use super::no_editor;

const VIM_HARDENING: &[&str] = &["--clean", "-n", "-i", "NONE"];
const VIM_SAFE_WORDS: &[&str] = &[
    "-R",
    "-M",
    "-m",
    "-b",
    "-d",
    "-y",
    "-Z",
    "-N",
    "-C",
    "-X",
    "-f",
    "-n",
    "--nofork",
    "--noplugin",
    "--not-a-term",
];
const VIM_WINDOW_WORDS: &[&str] = &["-o", "-O", "-p"];
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) fn command(
    words: Vec<String>,
    unhardened: bool,
    is_vim: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>, Error> {
    if unhardened {
        return Ok(words);
    }
    let mut words = words.into_iter();
    let program = words.next().unwrap_or_default();
    if !matches!(file_name(&program), "vim" | "vi") || !is_vim(&program) {
        return Err(refused(&program));
    }
    let arguments: Vec<String> = words.collect();
    if let Some(word) = arguments.iter().find(|word| !safe(word)) {
        return Err(Error::Usage(format!(
            "`{program}` was given `{word}`, which `yett edit` does not know to be safe: vim arguments can load configuration, run commands, hand the file to another vim or write files, which would undo the hardening that keeps the plaintext off disk; remove it from $EDITOR, or pass --unhardened-editor to run the editor as is"
        )));
    }
    let mut argv = vec![program];
    argv.extend(VIM_HARDENING.iter().map(ToString::to_string));
    argv.extend(arguments);
    Ok(argv)
}

pub(super) fn unhardened_warning(words: &[String]) -> String {
    let program = words.first().map_or("", String::as_str);
    format!(
        "warning: --unhardened-editor runs `{program}` with its own swap, undo, backup and history files and its plugins; they can write the plaintext to disk or upload it"
    )
}

pub(super) fn reports_vim(program: &str) -> bool {
    let Ok(mut child) = Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + VERSION_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    let mut version = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut version);
    }
    version.starts_with("VIM - Vi IMproved")
}

pub(super) fn editor_words(editor: Option<&str>) -> Result<Vec<String>, Error> {
    let Some(text) = editor else {
        return Err(no_editor());
    };
    let mut words = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            } else if open == '"' && character == '\\' {
                match chars.next() {
                    Some(escaped) => {
                        if escaped == '"' || escaped == '\\' {
                            current.push(escaped);
                        } else {
                            current.push('\\');
                            current.push(escaped);
                        }
                    }
                    None => {
                        return Err(Error::Usage(
                            "$EDITOR ends with a dangling backslash".to_string(),
                        ))
                    }
                }
            } else {
                current.push(character);
            }
            continue;
        }
        match character {
            '\'' | '"' => {
                quote = Some(character);
                started = true;
            }
            '\\' => match chars.next() {
                Some(escaped) => {
                    current.push(escaped);
                    started = true;
                }
                None => {
                    return Err(Error::Usage(
                        "$EDITOR ends with a dangling backslash".to_string(),
                    ))
                }
            },
            _ if character.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            _ => {
                current.push(character);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err(Error::Usage(
            "$EDITOR has an unterminated quote; fix the editor command".to_string(),
        ));
    }
    if started {
        words.push(current);
    }
    if words.is_empty() {
        return Err(no_editor());
    }
    Ok(words)
}

fn file_name(program: &str) -> &str {
    Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
}

fn safe(word: &str) -> bool {
    VIM_SAFE_WORDS.contains(&word)
        || VIM_WINDOW_WORDS.iter().any(|prefix| {
            word.strip_prefix(prefix)
                .is_some_and(|count| count.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn refused(program: &str) -> Error {
    Error::Usage(format!(
        "`yett edit` cannot harden `{program}`: an editor's own state (swap, undo, backup and history files) and its plugins can write the plaintext to disk or upload it, and `yett edit` only knows how to switch that off for vim (and vi when it is vim). Use `yett set` and `yett get` instead, set $EDITOR to vim, or pass --unhardened-editor to run `{program}` as is"
    ))
}

#[cfg(test)]
mod tests;
