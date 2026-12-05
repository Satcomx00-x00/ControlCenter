//! Live metrics and the inventory snapshot.

use std::time::Instant;

use cc_proto::{DiskInfo, DiskUsage, Inventory, Metrics, NetInterface, NetRate, Software};
use sysinfo::{Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System};

/// Skips pseudo filesystems that only add noise (Linux / macOS).
fn interesting_disk(fs: &str, mount: &str) -> bool {
    !matches!(
        fs,
        "tmpfs" | "devtmpfs" | "overlay" | "squashfs" | "devfs" | "autofs" | "efivarfs"
    ) && !mount.starts_with("/snap/")
        && !mount.starts_with("/System/Volumes/")
        && !mount.starts_with("/boot/efi")
}

fn disk_list(disks: &Disks) -> impl Iterator<Item = (String, String, u64, u64)> + '_ {
    disks.iter().filter_map(|d| {
        let mount = d.mount_point().display().to_string();
        let fs = d.file_system().to_string_lossy().into_owned();
        interesting_disk(&fs, &mount).then(|| (mount, fs, d.total_space(), d.available_space()))
    })
}

/// Keeps state between samples (CPU and network rates need two readings).
pub struct Sampler {
    sys: System,
    disks: Disks,
    nets: Networks,
    last: Instant,
}

impl Sampler {
    pub fn new() -> Option<Self> {
        let mut sys = System::new().ok()?;
        sys.refresh_cpu_usage();
        Some(Self {
            sys,
            disks: Disks::new_with_refreshed_list().ok()?,
            nets: Networks::new_with_refreshed_list().ok()?,
            last: Instant::now(),
        })
    }

    pub fn sample(&mut self) -> Metrics {
        let secs = self.last.elapsed().as_secs_f64().max(0.001);
        self.last = Instant::now();
        let sys = &mut self.sys;
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let processes = sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        self.disks.refresh(true);
        self.nets.refresh(true);
        let mut net: Vec<NetRate> = self
            .nets
            .iter()
            .map(|(name, d)| NetRate {
                name: name.to_string_lossy().into_owned(),
                rx: (d.received() as f64 / secs) as u64,
                tx: (d.transmitted() as f64 / secs) as u64,
            })
            .collect();
        net.sort_by(|a, b| a.name.cmp(&b.name));
        Metrics {
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64),
            cpu: sys.global_cpu_usage(),
            cpu_per_core: sys.cpus().iter().map(|c| c.usage()).collect(),
            mem_used: sys.used_memory(),
            mem_total: sys.total_memory(),
            swap_used: sys.used_swap(),
            swap_total: sys.total_swap(),
            load: (!cfg!(windows))
                .then(System::load_average)
                .and_then(Result::ok)
                .map(|l| [l.one, l.five, l.fifteen]),
            uptime: System::uptime().unwrap_or(0),
            processes: processes as u32,
            disks: disk_list(&self.disks)
                .map(|(mount, _, total, available)| DiskUsage {
                    mount,
                    total,
                    available,
                })
                .collect(),
            net,
        }
    }
}

/// Collects the inventory snapshot. Blocking (runs package managers).
pub fn inventory() -> Inventory {
    let mut sys = System::new().ok();
    if let Some(sys) = sys.as_mut() {
        sys.refresh_cpu_usage();
        sys.refresh_memory();
    }
    let disks = Disks::new_with_refreshed_list().ok();
    let nets = Networks::new_with_refreshed_list().ok();

    let mut interfaces: Vec<NetInterface> = nets
        .iter()
        .flat_map(|n| n.iter())
        .map(|(name, d)| {
            let mac = d.mac_address();
            NetInterface {
                name: name.to_string_lossy().into_owned(),
                mac: (!mac.is_unspecified()).then(|| mac.to_string()),
                addrs: d
                    .ip_networks()
                    .iter()
                    .map(|ip| format!("{}/{}", ip.addr, ip.prefix))
                    .collect(),
            }
        })
        .collect();
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));

    let mut software = software::list();
    software.sort();
    software.dedup();

    let cpus = sys.as_ref().map(|s| s.cpus()).unwrap_or_default();
    Inventory {
        collected_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64),
        hostname: System::host_name().unwrap_or_default(),
        os_name: System::long_os_version()
            .or_else(|_| System::name())
            .unwrap_or_default(),
        os_version: System::os_version().unwrap_or_default(),
        kernel: System::kernel_version().unwrap_or_default(),
        arch: System::cpu_arch(),
        cpu_model: cpus
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default(),
        cpu_cores: cpus.len() as u32,
        mem_total: sys.as_ref().map_or(0, |s| s.total_memory()),
        disks: disks
            .iter()
            .flat_map(disk_list)
            .map(|(mount, fs, total, _)| DiskInfo { mount, fs, total })
            .collect(),
        interfaces,
        software,
    }
}

mod software {
    use super::*;

    /// Installed software: registry (Windows), dpkg / rpm / pacman / apk
    /// (Linux), application bundles (macOS).
    pub fn list() -> Vec<Software> {
        #[cfg(windows)]
        return windows();
        #[cfg(target_os = "linux")]
        return linux();
        #[cfg(target_os = "macos")]
        return macos();
        #[allow(unreachable_code)]
        Vec::new()
    }

    #[allow(dead_code)]
    fn run(cmd: &str, args: &[&str]) -> Option<String> {
        let out = std::process::Command::new(cmd).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Lines of `name<TAB>version`.
    #[allow(dead_code)]
    pub(super) fn parse_tab(text: &str) -> Vec<Software> {
        text.lines()
            .filter_map(|l| {
                let (name, version) = l.split_once('\t')?;
                let name = name.trim();
                (!name.is_empty()).then(|| Software {
                    name: name.to_string(),
                    version: Some(version.trim().to_string()).filter(|v| !v.is_empty()),
                })
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn linux() -> Vec<Software> {
        if let Some(t) = run(
            "dpkg-query",
            &["-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n"],
        ) {
            // Only installed packages ("ii ").
            let rows: String = t
                .lines()
                .filter_map(|l| l.strip_prefix("ii \t"))
                .map(|l| format!("{l}\n"))
                .collect();
            return parse_tab(&rows);
        }
        if let Some(t) = run("rpm", &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]) {
            return parse_tab(&t);
        }
        if let Some(t) = run("pacman", &["-Q"]) {
            return parse_tab(&t.replace(' ', "\t"));
        }
        if let Some(t) = run("apk", &["list", "--installed"]) {
            // "name-1.2.3-r0 x86_64 {origin} (license) [installed]": keep the first word.
            return t
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(|n| Software {
                    name: n.to_string(),
                    version: None,
                })
                .collect();
        }
        Vec::new()
    }

    #[cfg(target_os = "macos")]
    fn macos() -> Vec<Software> {
        let mut out = Vec::new();
        for dir in [
            "/Applications",
            "/Applications/Utilities",
            "/System/Applications",
        ] {
            let Ok(items) = std::fs::read_dir(dir) else {
                continue;
            };
            for item in items.flatten() {
                let path = item.path();
                if path.extension().and_then(|e| e.to_str()) != Some("app") {
                    continue;
                }
                let name = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // XML Info.plist only; binary plists give no version.
                let version = std::fs::read_to_string(path.join("Contents/Info.plist"))
                    .ok()
                    .and_then(|p| {
                        let i = p.find("<key>CFBundleShortVersionString</key>")?;
                        let rest = &p[i..];
                        let s = rest.find("<string>")? + 8;
                        let e = rest[s..].find("</string>")?;
                        Some(rest[s..s + e].trim().to_string())
                    });
                out.push(Software { name, version });
            }
        }
        out
    }

    #[cfg(windows)]
    fn windows() -> Vec<Software> {
        use windows_sys::Win32::{
            Foundation::ERROR_SUCCESS,
            System::Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey,
                RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
            },
        };

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        fn string_value(key: HKEY, sub: &[u16], name: &str) -> Option<String> {
            let name = wide(name);
            let mut buf = vec![0u16; 1024];
            let mut len = (buf.len() * 2) as u32;
            let r = unsafe {
                RegGetValueW(
                    key,
                    sub.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            (r == ERROR_SUCCESS).then(|| {
                let n = (len as usize / 2).saturating_sub(1);
                String::from_utf16_lossy(&buf[..n]).trim().to_string()
            })
        }

        fn dword_value(key: HKEY, sub: &[u16], name: &str) -> Option<u32> {
            let name = wide(name);
            let mut v = 0u32;
            let mut len = 4u32;
            let r = unsafe {
                RegGetValueW(
                    key,
                    sub.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_DWORD,
                    std::ptr::null_mut(),
                    (&mut v as *mut u32).cast(),
                    &mut len,
                )
            };
            (r == ERROR_SUCCESS).then_some(v)
        }

        let mut out = Vec::new();
        for path in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ] {
            let mut key: HKEY = std::ptr::null_mut();
            if unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    wide(path).as_ptr(),
                    0,
                    KEY_READ,
                    &mut key,
                )
            } != ERROR_SUCCESS
            {
                continue;
            }
            for i in 0.. {
                let mut name = [0u16; 256];
                let mut len = name.len() as u32;
                let r = unsafe {
                    RegEnumKeyExW(
                        key,
                        i,
                        name.as_mut_ptr(),
                        &mut len,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if r != ERROR_SUCCESS {
                    break;
                }
                let sub: Vec<u16> = name[..len as usize]
                    .iter()
                    .copied()
                    .chain(std::iter::once(0))
                    .collect();
                // Hidden entries: updates and components of other products.
                if dword_value(key, &sub, "SystemComponent") == Some(1)
                    || string_value(key, &sub, "ParentKeyName").is_some()
                {
                    continue;
                }
                if let Some(n) = string_value(key, &sub, "DisplayName").filter(|n| !n.is_empty()) {
                    out.push(Software {
                        name: n,
                        version: string_value(key, &sub, "DisplayVersion")
                            .filter(|v| !v.is_empty()),
                    });
                }
            }
            unsafe { RegCloseKey(key) };
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_package_lists() {
        let s = software::parse_tab("bash\t5.2-1\nlibc6\t\n\t1.0\n");
        assert_eq!(s.len(), 2);
        assert_eq!(
            s[0],
            Software {
                name: "bash".into(),
                version: Some("5.2-1".into())
            }
        );
        assert_eq!(s[1].version, None);
    }

    #[test]
    fn samples_and_collects() {
        let mut s = Sampler::new().expect("sampler");
        let m = s.sample();
        assert!(m.mem_total > 0 && !m.cpu_per_core.is_empty() && m.processes > 0);
        let inv = inventory();
        assert!(!inv.hostname.is_empty() && inv.cpu_cores > 0 && !inv.software.is_empty());
    }
}
