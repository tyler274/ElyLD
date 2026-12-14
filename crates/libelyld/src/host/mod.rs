//! Host-specific services used by `libelyld`.
//!
//! All host `cfg` selection and native OS API calls in `libelyld` are isolated here.

#[cfg(test)]
pub(crate) mod os {
    pub(crate) const IS_UNIX: bool = cfg!(unix);
    #[cfg(feature = "macho")]
    pub(crate) const IS_MACOS: bool = cfg!(target_os = "macos");
    pub(crate) const SANDBOXED: bool = cfg!(target_os = "wasi");
}

pub(crate) mod linker_plugin {
    pub(crate) const SUPPORTED: bool = cfg!(all(feature = "plugins", unix));
}

pub(crate) mod fs {
    use crate::error::{Context as _, Result};
    use std::path::Path;

    pub(crate) fn create_symlink(target: &Path, dest_path: &Path) -> Result {
        #[cfg(unix)]
        let result = std::os::unix::fs::symlink(target, dest_path);
        #[cfg(windows)]
        let result = if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, dest_path)
        } else {
            std::os::windows::fs::symlink_file(target, dest_path)
        };
        #[cfg(not(any(unix, windows)))]
        let result = Err(std::io::Error::from(std::io::ErrorKind::Unsupported));
        result.with_context(|| {
            format!(
                "Failed to symlink {} to {}",
                dest_path.display(),
                target.display()
            )
        })
    }
}

pub(crate) mod perf {
    use crate::args::CounterKind;
    use crate::timing::CounterSnapshot;

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) struct CounterList {
        counters: Vec<Option<perf_event::Counter>>,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl CounterList {
        pub(crate) fn from_kinds(opts: &[CounterKind]) -> Self {
            let counters = opts
                .iter()
                .map(|kind| {
                    let mut counter = perf_event::Builder::new()
                        .inherit(true)
                        .kind(counter_to_perf_event(*kind))
                        .build()
                        .ok()?;
                    counter.enable().ok()?;
                    Some(counter)
                })
                .collect();

            CounterList { counters }
        }

        #[allow(clippy::unused_self, clippy::needless_pass_by_ref_mut)]
        pub(crate) fn read(&mut self) -> Vec<Option<CounterSnapshot>> {
            self.counters
                .iter_mut()
                .map(|counter| {
                    let reading = counter.as_mut()?.read_count_and_time().ok()?;
                    Some(CounterSnapshot {
                        count: reading.count,
                        time_enabled: reading.time_enabled,
                        time_running: reading.time_running,
                    })
                })
                .collect()
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn counter_to_perf_event(kind: CounterKind) -> perf_event::events::Event {
        match kind {
            CounterKind::Cycles => perf_event::events::Hardware::CPU_CYCLES.into(),
            CounterKind::Instructions => perf_event::events::Hardware::INSTRUCTIONS.into(),
            CounterKind::CacheMisses => perf_event::events::Hardware::CACHE_MISSES.into(),
            CounterKind::BranchMisses => perf_event::events::Hardware::BRANCH_MISSES.into(),
            CounterKind::PageFaults => perf_event::events::Software::PAGE_FAULTS.into(),
            CounterKind::PageFaultsMinor => perf_event::events::Software::PAGE_FAULTS_MIN.into(),
            CounterKind::PageFaultsMajor => perf_event::events::Software::PAGE_FAULTS_MAJ.into(),
            CounterKind::L1dRead => perf_event::events::Cache {
                which: perf_event::events::WhichCache::L1D,
                operation: perf_event::events::CacheOp::READ,
                result: perf_event::events::CacheResult::ACCESS,
            }
            .into(),
            CounterKind::L1dMiss => perf_event::events::Cache {
                which: perf_event::events::WhichCache::L1D,
                operation: perf_event::events::CacheOp::READ,
                result: perf_event::events::CacheResult::MISS,
            }
            .into(),
        }
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(crate) struct CounterList;

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    impl CounterList {
        pub(crate) fn from_kinds(_opts: &[CounterKind]) -> Self {
            Self
        }

        #[allow(clippy::unused_self, clippy::needless_pass_by_ref_mut)]
        pub(crate) fn read(&mut self) -> Vec<Option<CounterSnapshot>> {
            Vec::new()
        }
    }
}

pub(crate) mod process {
    use crate::error::Result;

    pub(crate) const CAN_FORK: bool = cfg!(all(feature = "fork", unix));

    #[allow(dead_code)]
    pub(crate) enum LinkerFork {
        Child(ParentNotifier),
        Parent(i32),
        Failed,
    }

    #[cfg(unix)]
    pub(crate) struct ParentNotifier {
        fds: [std::ffi::c_int; 2],
    }

    #[cfg(unix)]
    impl ParentNotifier {
        pub(crate) fn notify_done(self) {
            unsafe {
                libc::close(self.fds[0]);
                let stream = libc::fdopen(self.fds[1], c"w".as_ptr().cast::<libc::c_char>());
                let bytes: [u8; 1] = *b"X";
                libc::fwrite(bytes.as_ptr().cast::<std::ffi::c_void>(), 1, 1, stream);
                libc::fclose(stream);
                libc::close(libc::STDOUT_FILENO);
                libc::close(libc::STDERR_FILENO);
            }
        }
    }

    #[cfg(unix)]
    pub(crate) unsafe fn fork_linker() -> Result<LinkerFork> {
        use crate::bail;
        use crate::error::Context as _;

        let mut fds: [std::ffi::c_int; 2] = [0, 0];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            bail!(
                "Error creating pipe. Errno = {:?}",
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
            );
        }

        match unsafe { libc::fork() } {
            0 => Ok(LinkerFork::Child(ParentNotifier { fds })),
            -1 => {
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                Ok(LinkerFork::Failed)
            }
            child_pid => {
                let code = unsafe {
                    libc::close(fds[1]);
                    let stream = libc::fdopen(fds[0], c"r".as_ptr().cast::<libc::c_char>());
                    let mut response: [u8; 1] = [0u8; 1];
                    let received = libc::fread(
                        response.as_mut_ptr().cast::<std::ffi::c_void>(),
                        1,
                        1,
                        stream,
                    );
                    libc::fclose(stream);
                    if received == 1 {
                        0
                    } else {
                        let mut status: libc::c_int = -1i32;
                        while libc::waitpid(child_pid, &raw mut status, 0) == -1 {
                            let error = std::io::Error::last_os_error();
                            if error.kind() != std::io::ErrorKind::Interrupted {
                                return Err(error).context("Failed to wait for linker subprocess");
                            }
                        }
                        if libc::WIFEXITED(status) {
                            libc::WEXITSTATUS(status)
                        } else if libc::WIFSIGNALED(status) {
                            128 + libc::WTERMSIG(status)
                        } else {
                            bail!("Unexpected linker subprocess wait status: {status}")
                        }
                    }
                };
                Ok(LinkerFork::Parent(code))
            }
        }
    }

    #[cfg(not(unix))]
    pub(crate) struct ParentNotifier;

    #[cfg(not(unix))]
    impl ParentNotifier {
        #[allow(clippy::unused_self)]
        pub(crate) fn notify_done(self) {}
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) unsafe fn fork_linker() -> Result<LinkerFork> {
        Ok(LinkerFork::Failed)
    }
}
