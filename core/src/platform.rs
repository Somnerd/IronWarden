use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

fn resolve_existing_path(path: &Path) -> &Path {
    if path.exists() {
        path
    } else if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if parent.exists() {
            parent
        } else {
            Path::new(".")
        }
    } else {
        Path::new(".")
    }
}

/// Queries total and caller-available disk capacity for the filesystem containing `path`.
/// Returns `None` if capacity cannot be queried on the current platform or path.
#[cfg(unix)]
pub fn disk_space_for_path(path: &Path) -> Option<DiskSpace> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let resolved = resolve_existing_path(path);
    let c_path = CString::new(resolved.as_os_str().as_bytes()).ok();

    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let res = match c_path {
        Some(ref p) => unsafe { libc::statvfs(p.as_ptr(), &mut stat) },
        None => -1,
    };
    let res = if res != 0 {
        unsafe { libc::statvfs(c".".as_ptr(), &mut stat) }
    } else {
        res
    };

    if res == 0 {
        // Casts keep behavior uniform across 32-bit/64-bit Unix targets where statvfs field widths vary.
        #[allow(clippy::unnecessary_cast)]
        let total_bytes = (stat.f_blocks as u64).saturating_mul(stat.f_frsize as u64);
        #[allow(clippy::unnecessary_cast)]
        let available_bytes = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
        Some(DiskSpace {
            total_bytes,
            available_bytes,
        })
    } else {
        None
    }
}

/// Queries total and caller-available disk capacity for the volume containing `path`.
/// Returns `None` if capacity cannot be queried on the current platform or path.
#[cfg(windows)]
pub fn disk_space_for_path(path: &Path) -> Option<DiskSpace> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let resolved = resolve_existing_path(path);
    let dir = if resolved.is_file() {
        resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        resolved
    };

    let wide: Vec<u16> = OsStr::new(dir.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;

    let ok =
        unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_avail, &mut total, &mut total_free) };
    if ok != 0 {
        Some(DiskSpace {
            total_bytes: total,
            available_bytes: free_avail,
        })
    } else {
        None
    }
}

#[cfg(not(any(unix, windows)))]
pub fn disk_space_for_path(_path: &Path) -> Option<DiskSpace> {
    None
}
