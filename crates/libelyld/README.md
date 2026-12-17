# libelyld

Embed [ElyLD](https://github.com/tyler274/ElyLD), a parallel linker derived from
[Wild](https://github.com/wild-linker/wild), in a Rust application. Use `cargo add libelyld@1`
for the library or `cargo install --locked elyld` for the standalone executable.

## Run the linker

Supply a repeatable argument iterator **including the program name**. The first pass selects the
linker flavor; the second parses the options. This example prints the version without opening any
object files:

```rust
use libelyld::{Args, run};

fn main() -> libelyld::error::Result {
    let argv = || ["elyld", "-flavor", "gnu", "--version"].into_iter();
    let mut args = Args::new(argv)?;
    args.parse(argv)?;
    run(args)
}
```

For a relocatable ELF link, replace the iterator contents with
`["elyld", "-flavor", "gnu", "-r", "input.o", "-o", "combined.o"]`. The linker reads `input.o`
and writes `combined.o`; it does not compile source files or supply a compiler driver's startup
objects and system libraries. Pass trusted arguments: these operations can overwrite files.

`run` configures a Rayon pool and waits for cleanup. Use `run_with_file_system` to provide a
filesystem implementation, or `Linker::run` to use an existing Rayon pool and defer cleanup.
Install a warning handler between `Args::new` and `Args::parse` to intercept diagnostics.
Tracing is optional and uses a process-global subscriber.

The library enables `zstd` by default. Enable `plugins` for linker plugins or `wasm` for WebAssembly.
Mach-O (`macho`) and PE/COFF (`coff`) support is experimental. See the
[usage guide](https://github.com/tyler274/ElyLD/blob/main/USAGE.md) for linker options.
