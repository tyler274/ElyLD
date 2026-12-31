use crate::{ArgumentParser, CommonArgs, Modifiers, OptionSyntax};
use elyld_error::bail;
use elyld_error::error::Result;
use elyld_platform as platform;
use elyld_platform::Args as _;
use std::path::Path;
use std::sync::Arc;

/// Supported PE/COFF target machine architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoffMachine {
    X86_64,
    AArch64,
    RiscV64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    Console,
    Windows,
    EfiApplication,
    EfiBootServiceDriver,
    EfiRuntimeDriver,
    EfiRom,
}

impl Subsystem {
    #[must_use]
    pub const fn pe_value(self) -> u16 {
        match self {
            Self::Windows => object::pe::IMAGE_SUBSYSTEM_WINDOWS_GUI.0,
            Self::Console => object::pe::IMAGE_SUBSYSTEM_WINDOWS_CUI.0,
            Self::EfiApplication => object::pe::IMAGE_SUBSYSTEM_EFI_APPLICATION.0,
            Self::EfiBootServiceDriver => object::pe::IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER.0,
            Self::EfiRuntimeDriver => object::pe::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER.0,
            Self::EfiRom => object::pe::IMAGE_SUBSYSTEM_EFI_ROM.0,
        }
    }

    #[must_use]
    pub const fn is_uefi(self) -> bool {
        matches!(
            self,
            Self::EfiApplication
                | Self::EfiBootServiceDriver
                | Self::EfiRuntimeDriver
                | Self::EfiRom
        )
    }
}

#[derive(Debug)]
pub struct CoffArgs {
    pub common: CommonArgs,
    pub entry: Option<String>,
    pub subsystem: Option<Subsystem>,
    pub subsystem_version: Option<(u16, u16)>,
    pub is_dll: bool,
    pub machine: CoffMachine,
    /// Whether `/MACHINE:` was explicitly specified on the command line.
    pub machine_explicit: bool,
    pub base_address: Option<u64>,
    pub fixed: bool,
    pub dynamic_base: bool,
    pub high_entropy_va: bool,
    pub nxcompat: bool,
    pub gc_sections: bool,
    /// Symbols forced as GC roots via `/INCLUDE:<symbol>`.
    pub include_symbols: Vec<String>,
    pub lib_search_path: Vec<Box<Path>>,
    pub default_libraries: Vec<String>,
    /// Libraries named by `/NODEFAULTLIB:name`.
    pub excluded_default_libraries: Vec<String>,
    /// Set by a bare `/NODEFAULTLIB`, which ignores every default library.
    pub no_default_libraries: bool,
}

impl CoffArgs {
    pub fn new() -> Result<Self> {
        Ok(Self {
            common: CommonArgs::from_env()?,
            ..Default::default()
        })
    }
}

impl Default for CoffArgs {
    fn default() -> Self {
        Self {
            common: CommonArgs::default(),
            entry: None,
            subsystem: None,
            subsystem_version: None,
            is_dll: false,
            machine: CoffMachine::X86_64,
            machine_explicit: false,
            base_address: None,
            fixed: false,
            dynamic_base: true,
            high_entropy_va: true,
            nxcompat: true,
            gc_sections: true,
            include_symbols: Vec::new(),
            lib_search_path: Vec::new(),
            default_libraries: Vec::new(),
            excluded_default_libraries: Vec::new(),
            no_default_libraries: false,
        }
    }
}

impl crate::HasCommonArgs for CoffArgs {
    fn common(&self) -> &CommonArgs {
        &self.common
    }

    fn common_mut(&mut self) -> &mut CommonArgs {
        &mut self.common
    }
}

impl platform::Args for CoffArgs {
    fn parse<S, I>(&mut self, input: I) -> Result
    where
        S: AsRef<str>,
        I: Iterator<Item = S>,
    {
        parse(self, input)
    }

    crate::impl_platform_args_from_common!();

    fn should_strip_debug(&self) -> bool {
        todo!()
    }

    fn should_strip_all(&self) -> bool {
        false
    }

    fn entry_point<'a>(
        &'a self,
        _linker_script_entry: Option<&'a [u8]>,
    ) -> platform::EntryPoint<'a> {
        self.entry
            .as_deref()
            .map_or(platform::EntryPoint::None, |entry| {
                platform::EntryPoint::Symbol(entry.as_bytes())
            })
    }

    fn lib_search_path(&self) -> &[Box<Path>] {
        &self.lib_search_path
    }

    fn should_export_all_dynamic_symbols(&self) -> bool {
        todo!()
    }

    fn should_export_dynamic(&self, _lib_name: &[u8]) -> bool {
        todo!()
    }

    fn loadable_segment_alignment(&self) -> elyld_util::alignment::Alignment {
        // PE section alignment is 4 KiB on both x86_64 and AArch64.
        match self.architecture() {
            elyld_util::arch::Architecture::X86_64 | elyld_util::arch::Architecture::AArch64 => {
                elyld_util::alignment::PE_SECTION_ALIGNMENT
            }
            _ => unimplemented!(),
        }
    }

    fn should_merge_sections(&self) -> bool {
        // TODO
        true
    }

    fn should_output_executable(&self) -> bool {
        // TODO
        true
    }

    fn should_gc_sections(&self) -> bool {
        self.gc_sections
    }

    fn architecture(&self) -> elyld_util::arch::Architecture {
        match self.machine {
            CoffMachine::X86_64 => elyld_util::arch::Architecture::X86_64,
            CoffMachine::AArch64 => elyld_util::arch::Architecture::AArch64,
            CoffMachine::RiscV64 => elyld_util::arch::Architecture::RiscV64,
        }
    }

    fn allow_multiple_definitions(&self) -> bool {
        false
    }

    fn image_base(&self) -> Option<u64> {
        Some(self.base_address.unwrap_or(0x1_4000_0000))
    }

    fn is_ignored_flag(&self, flag: &str) -> bool {
        // `flag` has had its prefix stripped, but still carries any attached value and the case the
        // user wrote, e.g. `WHOLEARCHIVE:foo.lib`.
        let name = flag.split_once(':').map_or(flag, |(name, _value)| name);

        IGNORED_FLAGS.contains(&name.to_ascii_lowercase().as_str())
    }
}

// Parse the supplied input arguments, which should not include the program name.
pub fn parse<S: AsRef<str>, I: Iterator<Item = S>>(args: &mut CoffArgs, mut input: I) -> Result {
    let mut modifier_stack = vec![Modifiers::default()];

    let arg_parser = setup_argument_parser();
    while let Some(arg) = input.next() {
        let arg = arg.as_ref();

        arg_parser.handle_argument(args, &mut modifier_stack, arg, &mut input)?;
    }

    args.common.report_unrecognized()?;

    Ok(())
}

/// link.exe spells its options differently to the GNU-style linkers: names are case-insensitive,
/// take either a `/` or a `-` prefix and carry their value as `NAME:value`, with no separate-token
/// form.
const COFF_OPTION_SYNTAX: OptionSyntax = OptionSyntax {
    prefixes: &["/", "-"],
    value_separator: ':',
    case_insensitive: true,
    allows_separate_value: false,
};

/// Options that rustc's MSVC/UEFI linker driver emits that we ignore without comment, because they
/// affect only outputs we don't produce yet, or because ignoring them already matches what we do.
/// These appear on virtually every link line, so warning about them would be pure noise. The value,
/// if any, is ignored too.
const SILENTLY_IGNORED_FLAGS: &[&str] = &[
    // PDB paths and debugger visualisers, which relate to debug info we don't emit.
    "pdb",
    "pdbaltpath",
    "natvis",
    // Manifest generation and warnings-as-errors, e.g. `/MANIFEST:EMBED`, `/MANIFESTUAC:NO`,
    // `/MANIFESTINPUT:foo.manifest`, `/WX:NO`.
    "manifest",
    "manifestinput",
    "manifestuac",
    "wx",
    // Reproducibility / environment / compatibility flags common in lld-link invocations.
    "brepro",
    "lldignoreenv",
    "timestamp",
    "largeaddressaware",
    "tsaware",
    "appcontainer",
];

/// Options that we accept but that change either the output or the set of linked inputs when
/// ignored, so we warn rather than silently dropping them. These deliberately aren't declared on
/// the parser: leaving them undeclared routes them through the unrecognized-option fallback, which
/// reports them via [`platform::Args::is_ignored_flag`] with the spelling the user wrote. That
/// fallback passes the name with its value still attached, so `is_ignored_flag` splits it itself.
const IGNORED_FLAGS: &[&str] = &[
    // Control-flow guard, which we don't emit. `/DEBUG` is handled separately, since its `NONE`
    // value requests exactly what we do.
    "guard",
    // An import library and a module definition file, which we don't produce.
    "implib",
    "def",
    // Changes which archive members get linked, e.g. `/WHOLEARCHIVE:foo.lib`.
    "wholearchive",
];

/// Ignored options that take no value, so `/NOLOGO:x` is an error just like `/DLL:x` is.
const IGNORED_NO_VALUE_FLAGS: &[&str] = &["nologo"];

fn setup_argument_parser() -> ArgumentParser<CoffArgs> {
    let mut parser = ArgumentParser::<CoffArgs>::with_syntax(COFF_OPTION_SYNTAX);

    parser
        .declare_with_param()
        .long("out")
        .help("Set the output filename")
        .execute(|args, _modifier_stack, value| {
            args.common.output = Arc::from(Path::new(value));
            args.common.output_from_cli = true;
            Ok(())
        });

    parser
        .declare_with_param()
        .long("entry")
        .help("Set the entry point symbol")
        .execute(|args, _modifier_stack, value| {
            args.entry = Some(value.to_owned());
            Ok(())
        });

    parser
        .declare_with_param()
        .long("subsystem")
        .help("Set the subsystem, optionally with a version")
        .execute(|args, _modifier_stack, value| {
            let (subsystem, version) = parse_subsystem(value)?;
            args.subsystem = Some(subsystem);
            args.subsystem_version = version;
            Ok(())
        });

    parser
        .declare_with_param()
        .long("base")
        .help("Set the preferred image base address")
        .execute(|args, _modifier_stack, value| {
            let addr_str = value.split_once(',').map_or(value, |(addr, _)| addr);
            args.base_address = Some(parse_coff_u64(addr_str, "/BASE")?);
            Ok(())
        });

    parser
        .declare_with_optional_param()
        .long("fixed")
        .help("Disable base relocations")
        .execute(|args, _modifier_stack, value| {
            args.fixed = parse_optional_bool_flag(value, "/FIXED")?;
            Ok(())
        });

    parser
        .declare_with_optional_param()
        .long("dynamicbase")
        .help("Enable or disable ASLR (IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)")
        .execute(|args, _modifier_stack, value| {
            args.dynamic_base = parse_optional_bool_flag(value, "/DYNAMICBASE")?;
            Ok(())
        });

    parser
        .declare_with_optional_param()
        .long("highentropyva")
        .help("Enable or disable high-entropy 64-bit ASLR")
        .execute(|args, _modifier_stack, value| {
            args.high_entropy_va = parse_optional_bool_flag(value, "/HIGHENTROPYVA")?;
            Ok(())
        });

    parser
        .declare_with_optional_param()
        .long("nxcompat")
        .help("Enable or disable DEP/NX compatibility")
        .execute(|args, _modifier_stack, value| {
            args.nxcompat = parse_optional_bool_flag(value, "/NXCOMPAT")?;
            Ok(())
        });

    parser
        .declare_with_optional_param()
        .long("opt")
        .help("Control linker optimizations (e.g. REF, NOREF, ICF, NOICF)")
        .execute(|args, _modifier_stack, value| {
            if let Some(value) = value {
                for item in value.split(',') {
                    if item.eq_ignore_ascii_case("ref") {
                        args.gc_sections = true;
                    } else if item.eq_ignore_ascii_case("noref") {
                        args.gc_sections = false;
                    }
                }
            }
            Ok(())
        });

    parser
        .declare()
        .long("dll")
        .help("Build a DLL rather than an executable")
        .execute(|args, _modifier_stack| {
            args.is_dll = true;
            Ok(())
        });

    parser
        .declare_with_param()
        .long("machine")
        .help("Set the target machine")
        .execute(|args, _modifier_stack, value| {
            if value.eq_ignore_ascii_case("x64") || value.eq_ignore_ascii_case("amd64") {
                args.machine = CoffMachine::X86_64;
                args.machine_explicit = true;
            } else if value.eq_ignore_ascii_case("arm64") || value.eq_ignore_ascii_case("aarch64") {
                args.machine = CoffMachine::AArch64;
                args.machine_explicit = true;
            } else if value.eq_ignore_ascii_case("riscv64") {
                args.machine = CoffMachine::RiscV64;
                args.machine_explicit = true;
            } else {
                bail!(
                    "unsupported /MACHINE value `{value}`; only X64, ARM64, and RISCV64 are supported"
                );
            }
            Ok(())
        });

    parser
        .declare_with_param()
        .long("include")
        .help("Force symbol to be included as a GC root")
        .execute(|args, _modifier_stack, value| {
            args.include_symbols.push(value.to_owned());
            Ok(())
        });

    parser
        .declare_with_param()
        .long("libpath")
        .help("Add directory to library search path")
        .execute(|args, _modifier_stack, value| {
            args.common.handle_file(value);
            args.lib_search_path.push(Box::from(Path::new(value)));
            Ok(())
        });

    parser
        .declare_with_param()
        .long("defaultlib")
        .help("Add a default library")
        .execute(|args, _modifier_stack, value| {
            args.default_libraries.push(value.to_owned());
            Ok(())
        });

    // `/NODEFAULTLIB:lib` excludes one library, a bare `/NODEFAULTLIB` excludes all of them.
    // Precedence over `/DEFAULTLIB` is applied when default libraries are resolved.
    parser
        .declare_with_optional_param()
        .long("nodefaultlib")
        .help("Ignore one default library, or all of them if no library is named")
        .execute(|args, _modifier_stack, value| {
            match value {
                // An empty value is a malformed library name rather than a bare `/NODEFAULTLIB`.
                Some("") => bail!("missing value for /NODEFAULTLIB"),
                Some(value) => args.excluded_default_libraries.push(value.to_owned()),
                None => args.no_default_libraries = true,
            }
            Ok(())
        });

    // `/DEBUG:NONE` asks for no debug info, which is what we produce, so only the forms that
    // request a PDB warn.
    parser
        .declare_with_optional_param()
        .long("debug")
        .execute(|args, _modifier_stack, value| {
            match value {
                Some(value) if value.eq_ignore_ascii_case("none") => {}
                Some(value) => args.warn_unsupported(&format!("/DEBUG:{value}"))?,
                None => args.warn_unsupported("/DEBUG")?,
            }
            Ok(())
        });

    add_silently_ignored_flags(&mut parser);

    parser
}

fn add_silently_ignored_flags(parser: &mut ArgumentParser<CoffArgs>) {
    for flag in SILENTLY_IGNORED_FLAGS {
        parser
            .declare_with_optional_param()
            .long(flag)
            .execute(|_args, _modifier_stack, _value| Ok(()));
    }

    for flag in IGNORED_NO_VALUE_FLAGS {
        parser
            .declare()
            .long(flag)
            .execute(|_args, _modifier_stack| Ok(()));
    }
}

fn parse_optional_bool_flag(value: Option<&str>, flag_name: &str) -> Result<bool> {
    match value {
        None => Ok(true),
        Some(v) if v.eq_ignore_ascii_case("no") => Ok(false),
        Some(v) => bail!("invalid {flag_name} value `{v}`; expected bare flag or `:NO`"),
    }
}

fn parse_coff_u64(value: &str, flag_name: &str) -> Result<u64> {
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    };
    parsed.map_err(|_| elyld_error::error!("invalid numeric value `{value}` for {flag_name}"))
}

/// Parses `/SUBSYSTEM:name[,major[.minor]]`.
fn parse_subsystem(value: &str) -> Result<(Subsystem, Option<(u16, u16)>)> {
    let (name, version) = value
        .split_once(',')
        .map_or((value, None), |(name, version)| (name, Some(version)));

    let parsed_version = if let Some(version) = version {
        let (major, minor) = version
            .split_once('.')
            .map_or((version, None), |(major, minor)| (major, Some(minor)));

        if major.is_empty()
            || !major.bytes().all(|b| b.is_ascii_digit())
            || minor
                .is_some_and(|minor| minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()))
        {
            bail!("invalid /SUBSYSTEM version `{version}`; expected `major[.minor]`");
        }
        let major_num: u16 = major
            .parse()
            .map_err(|_| elyld_error::error!("invalid /SUBSYSTEM major version `{major}`"))?;
        let minor_num: u16 = minor
            .map(|m| {
                m.parse::<u16>()
                    .map_err(|_| elyld_error::error!("invalid /SUBSYSTEM minor version `{m}`"))
            })
            .transpose()?
            .unwrap_or(0);
        Some((major_num, minor_num))
    } else {
        None
    };

    let subsystem = match name.to_ascii_lowercase().as_str() {
        "console" => Subsystem::Console,
        "windows" => Subsystem::Windows,
        "efi_application" => Subsystem::EfiApplication,
        "efi_boot_service_driver" => Subsystem::EfiBootServiceDriver,
        "efi_runtime_driver" => Subsystem::EfiRuntimeDriver,
        "efi_rom" => Subsystem::EfiRom,
        _ => bail!(
            "unsupported subsystem `{name}`; supported values are CONSOLE, WINDOWS, \
             EFI_APPLICATION, EFI_BOOT_SERVICE_DRIVER, EFI_RUNTIME_DRIVER, and EFI_ROM"
        ),
    };

    Ok((subsystem, parsed_version))
}

#[cfg(test)]
mod tests {
    use super::{CoffArgs, Subsystem, parse};
    use crate::InputSpec;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    /// A link line of the shape that rustc emits when targeting `x86_64-pc-windows-msvc`.
    const RUSTC_LINK_LINE: &[&str] = &[
        "/NOLOGO",
        "/OUT:target\\debug\\hello.exe",
        "/LIBPATH:sdk\\lib\\x64",
        "/DEFAULTLIB:msvcrt.lib",
        "/NODEFAULTLIB:libcmt.lib",
        "/SUBSYSTEM:CONSOLE",
        "/MACHINE:X64",
        "hello.o",
        "kernel32.lib",
    ];

    fn parse_args<'a>(args: impl IntoIterator<Item = &'a str>) -> CoffArgs {
        let mut coff_args = CoffArgs::default();
        parse(&mut coff_args, args.into_iter()).unwrap();
        coff_args
    }

    fn input_paths(args: &CoffArgs) -> Vec<&Path> {
        args.common
            .inputs
            .iter()
            .map(|input| match &input.spec {
                InputSpec::File(path) => path.as_ref(),
                InputSpec::Lib(_) | InputSpec::Search(_) | InputSpec::Framework(_) => {
                    panic!("unexpected input spec")
                }
            })
            .collect()
    }

    #[test]
    fn parses_rustc_link_line() {
        let args = parse_args(RUSTC_LINK_LINE.iter().copied());

        assert_eq!(&*args.common.output, Path::new("target\\debug\\hello.exe"));
        assert_eq!(args.subsystem, Some(Subsystem::Console));
        assert_eq!(args.lib_search_path[0].as_ref(), Path::new("sdk\\lib\\x64"));
        assert_eq!(args.default_libraries, ["msvcrt.lib"]);
        assert_eq!(args.excluded_default_libraries, ["libcmt.lib"]);
        assert!(!args.no_default_libraries);
        assert!(!args.is_dll);
        assert_eq!(
            input_paths(&args),
            [Path::new("hello.o"), Path::new("kernel32.lib")]
        );
    }

    #[test]
    fn option_names_are_case_insensitive() {
        let args = parse_args(["/oUt:a.exe", "-ENTRY:main", "/dll"]);

        assert_eq!(&*args.common.output, Path::new("a.exe"));
        assert_eq!(args.entry.as_deref(), Some("main"));
        assert!(args.is_dll);
    }

    #[test]
    fn accepts_both_slash_and_dash_prefixes() {
        let slash = parse_args(["/OUT:a.exe", "/LIBPATH:lib"]);
        let dash = parse_args(["-OUT:a.exe", "-LIBPATH:lib"]);

        assert_eq!(slash.common.output, dash.common.output);
        assert_eq!(slash.lib_search_path, dash.lib_search_path);
    }

    fn parse_error<'a>(args: impl IntoIterator<Item = &'a str>) -> String {
        let mut coff_args = CoffArgs::default();
        parse(&mut coff_args, args.into_iter())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn values_must_be_attached_to_the_option() {
        for arg in ["/OUT", "/ENTRY", "/LIBPATH", "/DEFAULTLIB", "/SUBSYSTEM"] {
            let message = parse_error([arg, "main.obj"]);
            assert!(
                message.contains("missing value for"),
                "for {arg}: {message}"
            );
        }

        let message = parse_error(["/OUT:", "/DLL", "main.obj"]);
        assert!(message.contains("missing value for /OUT"), "{message}");
    }

    #[test]
    fn empty_value_does_not_consume_the_following_token() {
        let message = parse_error(["/LIBPATH:", "main.obj"]);

        assert!(message.contains("missing value for /LIBPATH"), "{message}");
    }

    #[test]
    fn options_taking_no_value_reject_one() {
        for arg in ["/DLL:x", "/NOLOGO:x"] {
            let message = parse_error([arg]);
            assert!(
                message.contains("does not take a value"),
                "for {arg}: {message}"
            );
        }
    }

    #[test]
    fn unknown_options_with_a_dot_are_not_treated_as_inputs() {
        let message = parse_error(["/DEBUG.FOO"]);

        assert!(message.contains("unrecognized option(s)"), "{message}");
    }

    #[test]
    fn parses_subsystem_with_optional_version() {
        for arg in [
            "/SUBSYSTEM:windows",
            "/SUBSYSTEM:WINDOWS,6",
            "/SUBSYSTEM:windows,6.2",
        ] {
            assert_eq!(
                parse_args([arg]).subsystem,
                Some(Subsystem::Windows),
                "{arg}"
            );
        }
        for arg in ["/SUBSYSTEM:CONSOLE", "/subsystem:console,10.0"] {
            assert_eq!(
                parse_args([arg]).subsystem,
                Some(Subsystem::Console),
                "{arg}"
            );
        }

        let mut args = CoffArgs::default();
        let message = parse(&mut args, ["/SUBSYSTEM:CONSOLE,x"].into_iter())
            .unwrap_err()
            .to_string();
        assert!(message.contains("invalid /SUBSYSTEM version"), "{message}");
    }

    #[test]
    fn parses_uefi_subsystems() {
        for (arg, expected) in [
            ("/SUBSYSTEM:efi_application", Subsystem::EfiApplication),
            ("/SUBSYSTEM:EFI_APPLICATION", Subsystem::EfiApplication),
            (
                "/SUBSYSTEM:efi_boot_service_driver",
                Subsystem::EfiBootServiceDriver,
            ),
            ("/SUBSYSTEM:efi_runtime_driver", Subsystem::EfiRuntimeDriver),
            ("/SUBSYSTEM:efi_rom", Subsystem::EfiRom),
        ] {
            let parsed = parse_args([arg]);
            assert_eq!(parsed.subsystem, Some(expected), "{arg}");
            assert!(expected.is_uefi());
        }
    }

    #[test]
    fn other_subsystems_are_unsupported_rather_than_unrecognized() {
        for name in ["NATIVE", "BOOT_APPLICATION", "POSIX"] {
            let mut args = CoffArgs::default();
            let message = parse(&mut args, [&format!("/SUBSYSTEM:{name}")].into_iter())
                .unwrap_err()
                .to_string();

            assert!(
                message.contains("unsupported subsystem"),
                "unexpected error for {name}: {message}"
            );
        }
    }

    #[test]
    fn parses_supported_machines_and_rejects_others() {
        for machine in [
            "/MACHINE:X64",
            "/MACHINE:x64",
            "/MACHINE:amd64",
            "/machine:AMD64",
        ] {
            let args = parse_args([machine]);
            assert_eq!(args.machine, super::CoffMachine::X86_64);
            assert!(args.machine_explicit);
        }

        for machine in [
            "/MACHINE:ARM64",
            "/machine:arm64",
            "/MACHINE:AARCH64",
            "/machine:aarch64",
        ] {
            let args = parse_args([machine]);
            assert_eq!(args.machine, super::CoffMachine::AArch64);
            assert!(args.machine_explicit);
        }

        for machine in ["/MACHINE:RISCV64", "/machine:riscv64"] {
            let args = parse_args([machine]);
            assert_eq!(args.machine, super::CoffMachine::RiscV64);
            assert!(args.machine_explicit);
        }

        for machine in ["X86", "ARM64EC", "arm64x", "ARM", "mips"] {
            let mut args = CoffArgs::default();
            let message = parse(&mut args, [&format!("/MACHINE:{machine}")].into_iter())
                .unwrap_err()
                .to_string();

            assert!(
                message.contains("only X64, ARM64, and RISCV64 are supported"),
                "unexpected error for {machine}: {message}"
            );
        }
    }

    #[test]
    fn bare_nodefaultlib_excludes_all_default_libraries() {
        let args = parse_args(["/NODEFAULTLIB"]);

        assert!(args.no_default_libraries);
        assert_eq!(args.excluded_default_libraries, Vec::<String>::new());
    }

    /// An empty value is a malformed library name, not the bare form, so link.exe rejects it.
    #[test]
    fn nodefaultlib_rejects_an_empty_value() {
        let message = parse_error(["/NODEFAULTLIB:"]);

        assert!(message.contains("missing value"), "{message}");
    }

    #[test]
    fn unknown_options_are_an_error() {
        for arg in ["/FOO", "-FOO:bar"] {
            let mut args = CoffArgs::default();
            let message = parse(&mut args, [arg].into_iter()).unwrap_err().to_string();

            assert!(
                message.contains("unrecognized option(s)"),
                "unexpected error for {arg}: {message}"
            );
        }
    }

    #[test]
    fn unknown_options_are_reported_together_with_valid_ones() {
        let mut args = CoffArgs::default();
        let message = parse(&mut args, ["/OUT:a.exe", "/FOO", "main.obj"].into_iter())
            .unwrap_err()
            .to_string();

        assert!(message.contains("/FOO"), "{message}");
    }

    /// Parses `args`, returning the parsed arguments along with any warnings that were emitted.
    fn parse_capturing_warnings<'a>(
        args: impl IntoIterator<Item = &'a str>,
    ) -> (CoffArgs, Vec<String>) {
        let mut coff_args = CoffArgs::default();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let warnings_clone = warnings.clone();
        coff_args.common.warning_callback = Box::new(move |warning| {
            warnings_clone
                .lock()
                .unwrap()
                .push(warning.warning().to_owned());
        });

        parse(&mut coff_args, args.into_iter()).unwrap();

        let warnings = warnings.lock().unwrap().clone();
        (coff_args, warnings)
    }

    #[test]
    fn rustc_silently_ignored_options_are_accepted() {
        let ignored = [
            "/NOLOGO",
            "/DEBUG:NONE",
            "/NXCOMPAT",
            "/NXCOMPAT:NO",
            "/DYNAMICBASE",
            "/DYNAMICBASE:NO",
            "/OPT:REF,NOICF",
            "/PDBALTPATH:%_PDB%",
            "/PDB:out.pdb",
            "/NATVIS:types.natvis",
            "/MANIFEST",
            "/MANIFEST:EMBED",
            "/MANIFEST:NO",
            "/MANIFESTINPUT:x/y.xml",
            "/MANIFESTUAC:NO",
            "/WX",
            "/WX:NO",
        ];

        for arg in ignored {
            let (args, warnings) = parse_capturing_warnings([arg, "main.obj"]);

            assert_eq!(input_paths(&args), [Path::new("main.obj")], "for {arg}");
            assert!(args.common.unrecognized_options.is_empty(), "for {arg}");
            assert!(
                warnings.is_empty(),
                "unexpected warning for {arg}: {warnings:?}"
            );
        }
    }

    #[test]
    fn unsupported_options_warn() {
        let unsupported = [
            "/DEBUG",
            "/DEBUG:FULL",
            "/IMPLIB:out.lib",
            "/DEF:exports.def",
            "/WHOLEARCHIVE",
            "/WHOLEARCHIVE:foo.lib",
            "/guard:cf",
        ];

        for arg in unsupported {
            let (args, warnings) = parse_capturing_warnings([arg, "main.obj"]);

            assert_eq!(input_paths(&args), [Path::new("main.obj")], "for {arg}");
            assert!(args.common.unrecognized_options.is_empty(), "for {arg}");
            // These spellings are already canonical, so both warning paths agree on the text.
            assert_eq!(
                warnings,
                [format!("{arg} is not yet supported")],
                "for {arg}"
            );
        }
    }

    /// The two warning paths quote the option differently. Flags in `IGNORED_FLAGS` reach
    /// `warn_unsupported` through the unrecognized-option fallback, which still has the whole
    /// argument, so they echo the user's spelling. `/DEBUG` is declared, so its handler sees only
    /// the value and has to rebuild the name in canonical form.
    #[test]
    fn warnings_quote_the_users_spelling_except_for_debug() {
        let (_args, warnings) = parse_capturing_warnings(["/wholearchive:Foo.lib"]);
        assert_eq!(warnings, ["/wholearchive:Foo.lib is not yet supported"]);

        let (_args, warnings) = parse_capturing_warnings(["/debug:full"]);
        assert_eq!(warnings, ["/DEBUG:full is not yet supported"]);
    }

    #[test]
    fn unsupported_options_warn_with_a_dash_prefix() {
        let (_args, warnings) = parse_capturing_warnings(["-WHOLEARCHIVE:foo.lib"]);

        assert_eq!(warnings, ["-WHOLEARCHIVE:foo.lib is not yet supported"]);
    }

    #[test]
    fn unknown_options_with_a_path_like_value_are_not_treated_as_inputs() {
        for arg in ["/BOGUSFLAG:a/b", "/BOGUSFLAG:a\\b"] {
            let message = parse_error([arg]);

            assert!(
                message.contains("unrecognized option(s)"),
                "unexpected error for {arg}: {message}"
            );
        }
    }

    #[test]
    fn options_whose_value_contains_a_separator_are_still_options() {
        let args = parse_args(["/LIBPATH:some/dir"]);

        assert_eq!(args.lib_search_path[0].as_ref(), Path::new("some/dir"));
        assert_eq!(args.common.inputs, []);
    }

    #[test]
    fn unprefixed_tokens_are_inputs() {
        let args = parse_args(["./x.obj", "foo.lib", "sub\\dir\\y.obj", "/OUT:a.exe"]);

        assert_eq!(
            input_paths(&args),
            [
                Path::new("./x.obj"),
                Path::new("foo.lib"),
                Path::new("sub\\dir\\y.obj")
            ]
        );
        assert_eq!(&*args.common.output, Path::new("a.exe"));
    }

    /// On Unix hosts, cross-linking UEFI/PE with `rustc` passes absolute paths like
    /// `/tmp/foo.obj` or `/home/.../libcore.rlib`. Matching `lld-link`, unmatched `/`-prefixed
    /// tokens containing another `/` before any `:` are parsed as positional input paths.
    #[test]
    fn unix_absolute_paths_are_treated_as_inputs() {
        let args = parse_args([
            "/entry:efi_main",
            "/subsystem:efi_application",
            "/tmp/foo.obj",
            "/usr/lib/libcore.rlib",
            "/OUT:/tmp/out.efi",
            "/NODEFAULTLIB",
        ]);

        assert_eq!(args.entry.as_deref(), Some("efi_main"));
        assert_eq!(args.subsystem, Some(Subsystem::EfiApplication));
        assert!(args.no_default_libraries);
        assert_eq!(&*args.common.output, Path::new("/tmp/out.efi"));
        assert_eq!(
            input_paths(&args),
            [
                Path::new("/tmp/foo.obj"),
                Path::new("/usr/lib/libcore.rlib")
            ]
        );
    }

    #[test]
    fn bare_inputs_are_literal_paths() {
        // rustc passes libraries with the `.lib` suffix already applied, so we never append one.
        let args = parse_args(["foo", "foo.lib"]);

        assert_eq!(input_paths(&args), [Path::new("foo"), Path::new("foo.lib")]);
    }

    #[test]
    fn parses_full_rustc_style_link_line() {
        let args = parse_args([
            "/NOLOGO",
            "/NXCOMPAT",
            "/LIBPATH:C:\\lib",
            "main.o",
            "/OUT:main.exe",
            "/DEBUG",
            "/OPT:REF,NOICF",
            "/SUBSYSTEM:CONSOLE",
            "foo.lib",
        ]);

        assert_eq!(&*args.common.output, Path::new("main.exe"));
        assert_eq!(args.subsystem, Some(Subsystem::Console));
        assert_eq!(args.lib_search_path[0].as_ref(), Path::new("C:\\lib"));
        assert_eq!(
            input_paths(&args),
            [Path::new("main.o"), Path::new("foo.lib")]
        );
        assert_eq!(args.common.unrecognized_options, Vec::<String>::new());
        assert!(!args.is_dll);
    }
}
