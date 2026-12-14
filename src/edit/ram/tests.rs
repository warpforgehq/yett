use super::*;

#[test]
fn the_ram_disk_argv_is_built_without_running_anything() {
    assert_eq!(
        attach_argv(),
        vec!["hdiutil", "attach", "-nomount", "ram://32768"]
    );
    assert_eq!(
        format_argv("yett-4242", "/dev/disk7"),
        vec!["newfs_hfs", "-v", "yett-4242", "/dev/disk7"]
    );
    assert_eq!(
        mount_argv("/dev/disk7"),
        vec![
            "diskutil",
            "mount",
            "-mountOptions",
            "owners,nobrowse",
            "/dev/disk7"
        ]
    );
    assert_eq!(
        detach_argv("/dev/disk7"),
        vec!["hdiutil", "detach", "/dev/disk7"]
    );
}

const DEVICE: &[(&str, Option<&str>)] = &[
    ("/dev/disk4          \n", Some("/dev/disk4")),
    ("/dev/disk10\n", Some("/dev/disk10")),
    (
        "/dev/disk4          \tGUID_partition_scheme\t\n",
        Some("/dev/disk4"),
    ),
    ("", None),
    ("\n", None),
    ("hdiutil: attach failed\n", None),
    ("/dev/rdisk4\n", None),
];

#[test]
fn the_attached_device_is_read_out_of_the_hdiutil_line() {
    for (stdout, want) in DEVICE {
        assert_eq!(
            parse_device(stdout).as_deref(),
            *want,
            "{:?}",
            stdout.escape_debug().to_string()
        );
    }
}

#[test]
fn a_missing_backend_points_at_get_and_set() {
    let error = shm_dir(Path::new("/nonexistent/yett/dev/shm")).expect_err("no tmpfs there");
    let text = error.to_string();
    assert_eq!(error.exit_code(), 1, "{text}");
    assert!(text.contains("yett get"), "{text}");
    assert!(text.contains("yett set"), "{text}");
    assert!(!text.contains("TMPDIR"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn the_workspace_file_is_gone_once_the_guard_drops() {
    if let Err(error) = shm_dir(Path::new("/dev/shm")) {
        eprintln!("skipped: {error}");
        return;
    }

    use std::os::unix::fs::PermissionsExt;
    let workspace = Workspace::create("dev").expect("tmpfs workspace");
    let path = workspace.path().to_path_buf();
    workspace.write("db:\n    password: hunter2\n").unwrap();

    assert!(path.starts_with("/dev/shm"), "{}", path.display());
    let file_mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(file_mode & 0o777, 0o600, "{file_mode:o}");
    let directory = workspace.directory.clone().expect("a workspace directory");
    let directory_mode = std::fs::metadata(&directory).unwrap().permissions().mode();
    assert_eq!(directory_mode & 0o777, 0o700, "{directory_mode:o}");

    drop(workspace);
    assert!(!path.exists(), "{} survived the guard", path.display());
    assert!(
        !directory.exists(),
        "{} survived the guard",
        directory.display()
    );
}

const STUCK: &str = "/dev/disk6";
const STUCK_VOLUME: &str = "/Volumes/yett-4242";

fn teardown_with_failures(failing: &[usize]) -> (Result<(), Error>, Vec<Vec<String>>) {
    let calls = std::cell::RefCell::new(Vec::new());
    let runner = |argv: &[String]| {
        let mut calls = calls.borrow_mut();
        calls.push(argv.to_vec());
        if failing.contains(&(calls.len() - 1)) {
            Err(unsupported("refused on purpose"))
        } else {
            Ok(String::new())
        }
    };
    let result = teardown(STUCK, Path::new(STUCK_VOLUME), &runner);
    (result, calls.into_inner())
}

#[test]
fn a_ram_disk_that_detaches_needs_nothing_else() {
    let (result, calls) = teardown_with_failures(&[]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(calls, vec![detach_argv(STUCK)]);
}

#[test]
fn a_stuck_ram_disk_is_force_unmounted_then_detached_again() {
    let (result, calls) = teardown_with_failures(&[0]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        calls,
        vec![
            vec!["hdiutil", "detach", STUCK],
            vec!["diskutil", "unmountDisk", "force", STUCK],
            vec!["hdiutil", "detach", STUCK],
        ]
    );
}

#[test]
fn a_ram_disk_that_stays_attached_is_reported_with_its_mount_point() {
    for failing in [&[0, 2][..], &[0, 1, 2][..]] {
        let (result, calls) = teardown_with_failures(failing);
        let error = result.expect_err("a teardown failure");
        let text = error.to_string();
        assert_eq!(error.exit_code(), 1, "{text}");
        assert!(text.contains(STUCK), "{text}");
        assert!(text.contains(STUCK_VOLUME), "{text}");
        assert_eq!(
            calls,
            vec![
                detach_argv(STUCK),
                force_unmount_argv(STUCK),
                detach_argv(STUCK)
            ]
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn closing_a_workspace_whose_ram_disk_will_not_detach_is_an_error() {
    let missing = "/dev/yett-no-such-disk";
    let workspace = Workspace {
        path: std::env::temp_dir().join(format!("yett-close-{}", unique_suffix())),
        directory: None,
        device: Some(DeviceGuard {
            device: missing.to_string(),
            volume: PathBuf::from(STUCK_VOLUME),
            armed: true,
        }),
    };

    let error = workspace.close().expect_err("a detach failure");
    let text = error.to_string();
    assert_eq!(error.exit_code(), 1, "{text}");
    assert!(text.contains(missing), "{text}");
    assert!(text.contains(STUCK_VOLUME), "{text}");
}

const SWAPS_HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

#[test]
fn an_active_swap_device_earns_a_warning() {
    let active = format!("{SWAPS_HEADER}/dev/nvme0n1p3    partition\t8388604\t\t0\t\t-2\n");
    let warning = swap_warning(&active).expect("a swap warning");
    assert!(warning.contains("swap"), "{warning}");
    assert!(warning.contains("tmpfs"), "{warning}");
}

#[test]
fn no_swap_means_no_warning() {
    assert_eq!(swap_warning(""), None);
    assert_eq!(swap_warning(SWAPS_HEADER), None);
    assert_eq!(swap_warning(&format!("{SWAPS_HEADER}\n")), None);
}

#[cfg(target_os = "macos")]
#[test]
fn the_macos_ram_disk_enforces_ownership_and_stays_out_of_finder() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    const MNT_DONTBROWSE: u32 = 0x0010_0000;
    const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

    let workspace = Workspace::create("dev").expect("macOS RAM disk workspace");
    let path = workspace.path().to_path_buf();
    let volume = path.parent().expect("a volume").to_path_buf();
    let raw = std::ffi::CString::new(volume.as_os_str().as_bytes()).unwrap();
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statfs(raw.as_ptr(), &mut stats) }, 0);
    let flags = stats.f_flags;
    let volume_mode = std::fs::metadata(&volume).unwrap().permissions().mode();
    let file_mode = std::fs::metadata(&path).unwrap().permissions().mode();
    let spotlight = std::process::Command::new("mdutil")
        .arg("-s")
        .arg(&volume)
        .output()
        .unwrap();
    let spotlight = String::from_utf8_lossy(&spotlight.stdout).into_owned();
    drop(workspace);

    assert!(
        !spotlight.contains("Indexing enabled"),
        "Spotlight indexes the RAM disk: {spotlight}"
    );
    assert_eq!(
        flags & MNT_IGNORE_OWNERSHIP,
        0,
        "ownership ignored: {flags:#x}"
    );
    assert_ne!(flags & MNT_DONTBROWSE, 0, "visible in Finder: {flags:#x}");
    assert_eq!(volume_mode & 0o777, 0o700, "{volume_mode:o}");
    assert_eq!(file_mode & 0o777, 0o600, "{file_mode:o}");
    assert!(!volume.exists(), "{} survived the guard", volume.display());
}

#[cfg(target_os = "macos")]
fn assert_detached_after_failing(program: &str) {
    let device = std::cell::RefCell::new(None);
    let failing = |argv: &[String]| {
        if argv[0] == program {
            return Err(unsupported(&format!("{program} failed on purpose")));
        }
        let stdout = run(argv)?;
        if argv == attach_argv().as_slice() {
            *device.borrow_mut() = parse_device(&stdout);
        }
        Ok(stdout)
    };

    let error = Workspace::create_with("dev", &failing)
        .err()
        .expect("a failure");
    let device = device.into_inner().expect("hdiutil attached a device");

    assert!(error.to_string().contains(program), "{error}");
    assert!(!Path::new(&device).exists(), "{device} is still attached");
}

#[cfg(target_os = "macos")]
#[test]
fn a_failed_format_detaches_the_ram_disk() {
    assert_detached_after_failing("newfs_hfs");
}

#[cfg(target_os = "macos")]
#[test]
fn a_failed_mount_detaches_the_ram_disk() {
    assert_detached_after_failing("diskutil");
}
