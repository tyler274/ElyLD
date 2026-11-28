use crate::error::{Context as _, Result};
use crate::{Args, bail};
use libc::{c_char, fork, pid_t};
use std::ffi::{c_int, c_void};

/// Runs the linker, in a subprocess if possible, prints any errors, then exits.
///
/// This is done by forking a sub-process which runs the linker and waits for communication back
/// from the sub-process (via a pipe) when the main link task is done (the output file has been
/// written, but some shutdown tasks remain.
///
/// Don't call `setup_tracing` or `setup_thread_pool` if using this function, these will be called
/// for you in the subprocess.
///
/// # Safety
/// Must not be called once threads have been spawned. Calling this function from main is generally
/// the best way to ensure this.
pub unsafe fn run_in_subprocess(args: Args) -> ! {
    // The host fork lives in `elyld-elf` and isn't re-exported, so the capability check stays with
    // the cfg that selects this module over `subprocess_unsupported`.
    if !cfg!(feature = "fork") || !cfg!(unix) {
        let exit_code = match crate::run(args) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{}", error.to_string());
                -1
            }
        };
        std::process::exit(exit_code);
    }

    let exit_code = match subprocess_result(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{}", error.to_string());
            -1
        }
    };
    std::process::exit(exit_code);
}

fn subprocess_result(mut args: Args) -> Result<i32> {
    let mut fds: [c_int; 2] = [0, 0];
    // create the pipe used to communicate between the parent and child processes - exit on failure
    make_pipe(&mut fds).context("make_pipe")?;

    // Safety: The function we're in is private to this module and is only called from
    // run_in_subprocess, which imposed the requirement that threads have not yet been started on
    // its caller.
    match unsafe { fork() } {
        0 => {
            // Fork success in child - Run linker in this process.

            crate::setup_tracing(&args)?;
            let thread_pool = args.common_mut().build_thread_pool()?;
            thread_pool.pool.install(|| -> Result {
                let linker = crate::Linker::new();
                let _outputs = linker.run(&args)?;
                crate::timing::finalise_perfetto_trace()?;
                inform_parent_done(&fds);
                Ok(())
            })?;
            Ok(0)
        }
        -1 => {
            // Fork failure in the parent - Fallback to running linker in this process

            crate::run(args)?;
            Ok(0)
        }
        child_pid => {
            // Fork success in the parent - the child has signalled us that it's done
            Ok(wait_for_child_done(&fds, child_pid)?)
        }
    }
}

/// Inform the parent process that work of linker is done and that it succeeded.
fn inform_parent_done(fds: &[c_int]) {
    unsafe {
        libc::close(fds[0]);
        let stream = libc::fdopen(fds[1], c"w".as_ptr().cast::<c_char>());
        let bytes: [u8; 1] = *b"X";
        libc::fwrite(bytes.as_ptr().cast::<c_void>(), 1, 1, stream);
        libc::fclose(stream);
        libc::close(libc::STDOUT_FILENO);
        libc::close(libc::STDERR_FILENO);
    }
}

/// Wait for the child process to signal it is done, by sending a byte on the pipe. In the case the
/// child crashes, or exits via some path that doesn't send a byte, then the pipe will be closed and
/// we'll then wait for the subprocess to exit, returning its exit code.
fn wait_for_child_done(fds: &[c_int], child_pid: pid_t) -> Result<i32> {
    unsafe {
        // close our sending end of the pipe
        libc::close(fds[1]);
        // open the other end of the pipe for reading
        let stream = libc::fdopen(fds[0], c"r".as_ptr().cast::<c_char>());

        // Wait for child to send a byte via the pipe or for the pipe to be closed.
        let mut response: [u8; 1] = [0u8; 1];
        let received = libc::fread(response.as_mut_ptr().cast::<c_void>(), 1, 1, stream);
        libc::fclose(stream);
        if received == 1 {
            // Child sent a byte, which indicates that it succeeded and is now shutting down in the
            // background.
            Ok(0)
        } else {
            // Child closed pipe without sending a byte - get the process exit_status
            let mut status: libc::c_int = -1i32;
            while libc::waitpid(child_pid, &raw mut status, 0) == -1 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error).context("Failed to wait for linker subprocess");
                }
            }
            if libc::WIFEXITED(status) {
                Ok(libc::WEXITSTATUS(status))
            } else if libc::WIFSIGNALED(status) {
                Ok(128 + libc::WTERMSIG(status))
            } else {
                bail!("Unexpected linker subprocess wait status: {status}")
            }
        }
    }
}

/// Create a pipe for communication between parent and child processes.
/// If successful it will return Ok and `fds` will have file descriptors for reading and writing
/// If errors it will return an error message with the errno set, if it can be read or -1 if not
fn make_pipe(fds: &mut [c_int; 2]) -> Result {
    match unsafe { libc::pipe(fds.as_mut_ptr()) } {
        0 => Ok(()),
        _ => bail!(
            "Error creating pipe. Errno = {:?}",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        ),
    }
}
