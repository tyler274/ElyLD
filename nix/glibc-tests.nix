{
  stdenvNoCC,
  glibc,
  linuxHeaders,
  python3,
  bison,
  texinfo,
  gawk,
  perl,
  gettext,
  gnum4,
  flex,
  gcc,
  binutils-unwrapped-all-targets,
  gnumake,
  coreutils,
  findutils,
  diffutils,
  gnused,
  gnugrep,
  gnutar,
  gzip,
  xz,
  writeShellApplication,
}:
let
  # Read-only upstream source from the same nixpkgs as the rest of the shell.
  # Out-of-tree GNU configure writes into ELYLD_GLIBC_BUILD, not here.
  glibcSrc = stdenvNoCC.mkDerivation {
    name = "glibc-${glibc.version}-src";
    src = glibc.src;
    dontConfigure = true;
    dontBuild = true;
    dontFixup = true;
    preferLocalBuild = true;
    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      cp -a . "$out/"
      runHook postInstall
    '';
  };

  headers = "${linuxHeaders}/include";

  # Unwrapped GCC 15: the Nix wrapper injects -D_FORTIFY_SOURCE=3 after any
  # -U_FORTIFY_SOURCE, which breaks glibc's syslog.c always_inline aliases.
  gccUnwrapped = "${gcc.cc}/bin/gcc";
  gxxUnwrapped = "${gcc.cc}/bin/g++";
  # Shared libgcc lives in gcc's lib output, which unwrapped `gcc -print-file-name`
  # does not search. Glibc tests link `-lgcc_s`.
  libgccLib = "${gcc.cc.lib}/lib";

  # Two builds of the same tree:
  #
  # - `wild-build-glibc` links with GNU ld on purpose. Its DSOs are the oracle
  #   the relink tests (`cargo test -- glibc`) diff against.
  # - `elyld-build-glibc` makes ElyLD the linker for every glibc link step
  #   (libc.so, ld.so, crt objects via `ld -r`, test programs), then installs
  #   to a sysroot the boot loop's initramfs links static programs against.
  #
  # Glibc configure only accepts GNU ld / gold / LLD version strings; ElyLD's
  # --version first line is GNU ld compatible.
  mkBuildGlibc =
    {
      name,
      useElyld,
    }:
    writeShellApplication {
      inherit name;
      runtimeInputs = [
        coreutils
        findutils
        diffutils
        gnused
        gnugrep
        gawk
        gnutar
        gzip
        xz
        gnumake
        gnum4
        python3
        bison
        texinfo
        perl
        gettext
        flex
        binutils-unwrapped-all-targets
      ];
      text = ''
        use_elyld=${if useElyld then "1" else "0"}
        usage() {
          echo "usage: ${name} [--force]" >&2
          if [ "$use_elyld" = 1 ]; then
            echo "  Build glibc with ElyLD as the linker and install it to \$ELYLD_GLIBC_ELYLD_BUILD/sysroot." >&2
            echo "  ELYLD (ElyLD binary), ELYLD_GLIBC_TREE, ELYLD_GLIBC_ELYLD_BUILD, ELYLD_GLIBC_HEADERS must be set." >&2
          else
            echo "  GNU-configure and build libc.so / ld.so for ElyLD's opt-in glibc tests." >&2
            echo "  ELYLD_GLIBC_TREE, ELYLD_GLIBC_BUILD, ELYLD_GLIBC_HEADERS must be set." >&2
          fi
        }

        force=0
        while [ "$#" -gt 0 ]; do
          case "$1" in
            --force) force=1 ;;
            -h|--help)
              usage
              exit 0
              ;;
            *)
              usage
              exit 1
              ;;
          esac
          shift
        done

        tree=''${ELYLD_GLIBC_TREE:?ELYLD_GLIBC_TREE is not set}
        if [ "$use_elyld" = 1 ]; then
          build=''${ELYLD_GLIBC_ELYLD_BUILD:?ELYLD_GLIBC_ELYLD_BUILD is not set}
        else
          build=''${ELYLD_GLIBC_BUILD:?ELYLD_GLIBC_BUILD is not set}
        fi
        hdrs=''${ELYLD_GLIBC_HEADERS:?ELYLD_GLIBC_HEADERS is not set}

        if [ ! -f "$tree/configure" ] || [ ! -f "$tree/Makerules" ]; then
          echo "ELYLD_GLIBC_TREE=$tree is not a glibc source tree" >&2
          exit 1
        fi

        mkdir -p "$build"
        build=$(realpath "$build")
        jobs=''${ELYLD_BUILD_JOBS:-$(nproc)}

        export NIX_HARDENING_ENABLE=""
        export NIX_CFLAGS_COMPILE="-U_FORTIFY_SOURCE"
        export CC="${gccUnwrapped}"
        export CXX="${gxxUnwrapped}"
        export LIBRARY_PATH="${libgccLib}''${LIBRARY_PATH:+:$LIBRARY_PATH}"
        unset LD

        if [ "$use_elyld" = 1 ]; then
          elyld=''${ELYLD:?ELYLD must point at the ElyLD binary}
          repo=''${ELYLD_REPO:-$PWD}
          ldlog=$build/ld.log
          touch "$ldlog"
          # gcc -B<prefix> makes collect2 run <prefix>/ld; glibc's own `$(LD) -r`
          # steps use LD directly.
          ldprefix=$("$repo/scripts/elyld-ld-prefix.sh" "$elyld" "$build/ld-prefix" "$ldlog")
          export CC="$CC -B$ldprefix"
          export CXX="$CXX -B$ldprefix"
          export LD="$ldprefix/ld"
        fi

        cc_stamp=$build/.wild-build-glibc-cc
        build_stamp=$build/.elyld-build-inputs
        inputs=$(printf '%s\n' "$CC" "$tree" "$hdrs")
        if [ "$use_elyld" = 1 ]; then
          inputs=$(printf '%s\n%s\n' "$inputs" "$(sha256sum "$elyld")")
        fi
        if [ ! -f "$build_stamp" ] || [ "$(cat "$build_stamp")" != "$inputs" ]; then
          echo "build inputs changed; cleaning and reconfiguring glibc"
          if [ -f "$build/Makefile" ]; then
            make -C "$build" clean
          fi
          if [ "$use_elyld" = 1 ]; then : >"$ldlog"; fi
          force=1
        fi
        if [ "$force" -eq 0 ] && [ -f "$build/libc.so" ] && [ -f "$build/elf/ld.so" ] \
          && { [ "$use_elyld" = 0 ] || [ -f "$build/sysroot/lib/libc.a" ]; }; then
          echo "glibc already built in $build (pass --force to rebuild)"
          exit 0
        fi
        # Only successful builds may be reused, including after a failed --force.
        rm -f "$build_stamp"

        if [ "$force" -eq 1 ] || [ ! -f "$build/config.make" ]; then
          echo "configuring glibc in $build with $CC"
          ( cd "$build" && "$tree/configure" \
              --prefix=/usr \
              --disable-werror \
              --disable-profile \
              --disable-build-nscd \
              --disable-nscd \
              --with-headers="$hdrs" )
          printf '%s\n' "$CC" > "$cc_stamp"
        fi

        echo "building glibc in $build"
        make -C "$build" -j"$jobs"

        if [ ! -f "$build/libc.so" ] || [ ! -f "$build/elf/ld.so" ]; then
          echo "build finished but $build is missing libc.so / elf/ld.so" >&2
          exit 1
        fi

        if [ "$use_elyld" = 1 ]; then
          for f in libc.so elf/ld.so math/libm.so; do
            if ! readelf -p .comment "$build/$f" | grep -q 'Linker: ElyLD'; then
              echo "$build/$f was not linked by ElyLD" >&2
              exit 1
            fi
          done
          sysroot=$build/sysroot
          if [ -d "$sysroot" ]; then chmod -R u+w "$sysroot"; fi
          rm -rf "$sysroot"
          make -C "$build" install DESTDIR="$build/install" -j"$jobs" >/dev/null
          mkdir -p "$sysroot/lib"
          cp -a "$build/install/usr/include" "$sysroot/"
          # x86_64 installs to lib64; flatten both into sysroot/lib.
          for d in "$build/install/usr/lib" "$build/install/usr/lib64" "$build/install/lib64"; do
            if [ -d "$d" ]; then cp -a "$d/." "$sysroot/lib/"; fi
          done
          # Kernel UAPI headers glibc's headers include.
          # The UAPI headers come from the read-only store; keep the sysroot removable.
          cp -rn --no-preserve=mode "$hdrs/." "$sysroot/include/"
          echo "ElyLD-linked glibc ($(wc -l <"$ldlog") ElyLD link steps) installed to $sysroot"
          echo "Boot it: ./scripts/build-initramfs.sh --glibc-sysroot $sysroot"
        else
          echo "glibc ready. Relink with ElyLD:"
          echo "  cargo test -p elyld --test integration_tests -- glibc"
          echo "Then: wild-glibc-check"
        fi
        printf '%s\n' "$inputs" >"$build_stamp"
      '';
    };

  wild-build-glibc = mkBuildGlibc {
    name = "wild-build-glibc";
    useElyld = false;
  };
  elyld-build-glibc = mkBuildGlibc {
    name = "elyld-build-glibc";
    useElyld = true;
  };

  # Swap Wild-linked glibc DSOs into the GNU build and run a `make test`
  # subset. Always restores the GNU oracles so relink diffs stay valid.
  wild-glibc-check = writeShellApplication {
    name = "wild-glibc-check";
    runtimeInputs = [
      coreutils
      gnumake
      gnused
      gnugrep
      python3
    ];
    text = ''
      set -euo pipefail
      build=''${ELYLD_GLIBC_BUILD:?ELYLD_GLIBC_BUILD is not set}
      repo=''${ELYLD_REPO:-$PWD}
      artifacts=$repo/crates/elyld/tests/build/elf/x86_64
      libc_wild=$artifacts/glibc-libc/libc.so.wild
      ldso_wild=$artifacts/glibc-ldso/ld.so.wild

      if [ ! -f "$libc_wild" ] || [ ! -f "$ldso_wild" ]; then
        echo "missing Wild relink artifacts. Run:" >&2
        echo "  cargo test -p elyld --test integration_tests -- glibc" >&2
        exit 1
      fi

      tests=(
        elf/tst-tls1
        elf/tst-tls9
        elf/tst-tls13
        elf/tst-tlsalign
        elf/tst-gnu2-tls1
        elf/tst-array1
        elf/tst-array2
        elf/tst-array3
        elf/tst-array4
        elf/tst-array5
        elf/tst-main1
        elf/tst-initorder
        elf/tst-initorder2
        elf/tst-align
        elf/tst-auxv
        elf/tst-dlopen-self
        elf/ifuncmain1
        elf/tst-relr
        elf/tst-relr2
        malloc/tst-malloc
        malloc/tst-malloc-usable
        stdlib/tst-strtol
        stdlib/tst-strtod
        string/test-strcpy
        string/test-strlen
        string/test-memcpy
        string/test-memcmp
        nptl/tst-mutex1
        nptl/tst-basic1
        nptl/tst-stack1
        stdio-common/tst-printf
        stdio-common/tst-sprintf
        math/basic-test
        rt/tst-timer
        elf/reldep
        elf/next
        elf/nodelete
        elf/tst-audit1
        elf/ifuncmain5
        elf/ifuncmain9
        nptl/tst-cond1
        nptl/tst-once1
        nptl/tst-join1
        nptl/tst-exit1
        posix/bug-getopt1
        posix/bug-regex1
        io/test-stat
        io/test-utime
        time/tst-clock
        time/tst-strptime
        signal/tst-signal
        signal/tst-raise
        dirent/opendir-tst1
        misc/tst-dirname
        misc/tst-tsearch
        nss/tst-getpw
        nss/test-netdb
        resolv/tst-aton
        resolv/tst-inet_ntop
        setjmp/tst-setjmp
        stdlib/test-canon
        string/test-strcmp
        malloc/tst-mallocfork
        elf/reldep2
        elf/reldep4
        elf/reldep6
        elf/reldep8
        elf/filter
        elf/global
        elf/initfirst
        elf/loadfail
        elf/origtest
        elf/preloadtest
        elf/tst-dlmopen1
        elf/tst-dlmopen-twice
        elf/tst-audit-tlsdesc
        elf/tst-audit2
        elf/tst-audit8
        elf/tst-absolute-sym
        elf/tst-absolute-zero
        elf/tst-gnu2-tls2
        elf/tst-unique1
        elf/tst-tls-ie
        elf/tst-tls10
        elf/tst-nodeps1
        elf/tst-filterobj
        elf/tst-hash-collision1
        nptl/tst-rwlock1
        nptl/tst-sem1
        nptl/tst-barrier1
        nptl/tst-cond16
        nptl/tst-mutex7
        nptl/tst-once3
        nptl/tst-tls3
        nptl/tst-stack2
        malloc/tst-mallocfork2
        stdio-common/tst-unbputc
        posix/tst-fnmatch
        time/tst-mktime
        elf/ifuncmain2
        elf/ifuncmain4
        elf/ifuncmain7
        math/test-misc
        nptl/tst-mutex2
        nptl/tst-cond2
        nptl/tst-join2
        nptl/tst-sem2
        nptl/tst-rwlock2
        nptl/tst-once2
        nptl/tst-basic2
        nptl/tst-exit2
        string/test-memset
        string/test-memmove
        string/test-strchr
        malloc/tst-calloc
        posix/bug-getopt2
        stdlib/tst-strtoll
        nss/testgrp
        nss/tst-nss-hash
        time/tst-strftime
        time/tst-ctime
        time/tst-gmtime
        signal/tst-sigaction
        stdio-common/bug1
        io/test-lfs
        dirent/tst-seekdir
        wctype/test_wctype
      )

      restore() {
        local dest
        for dest in \
          "$build/libc.so" \
          "$build/elf/ld.so" \
          "$build/math/libm.so" \
          "$build/resolv/libresolv.so" \
          "$build/mathvec/libmvec.so" \
          "$build/nptl/libpthread.so" \
          "$build/dlfcn/libdl.so" \
          "$build/rt/librt.so" \
          "$build/nis/libnsl.so" \
          "$build/nptl_db/libthread_db.so" \
          "$build/malloc/libc_malloc_debug.so" \
          "$build/nss/libnss_compat.so" \
          "$build/nss/libnss_db.so" \
          "$build/hesiod/libnss_hesiod.so" \
          "$build/locale/libBrokenLocale.so" \
          "$build/login/libutil.so" \
          "$build/resolv/libanl.so" \
          "$build/malloc/libmemusage.so" \
          "$build/debug/libpcprofile.so"
        do
          if [ -e "$dest.gnu-oracle" ]; then
            rm -f "$dest"
            cp -a "$dest.gnu-oracle" "$dest"
          fi
        done
      }
      trap restore EXIT

      swap_dso() {
        local wild=$1 dest=$2 soname=$3
        if [ ! -f "$wild" ]; then
          return 0
        fi
        if [ ! -e "$dest.gnu-oracle" ]; then
          cp -a "$dest" "$dest.gnu-oracle"
        fi
        cp -a "$wild" "$dest"
        # Unversioned sonames (libmemusage.so) match the dest basename; a
        # self-symlink would loop.
        local dest_base
        dest_base=$(basename "$dest")
        if [ "$dest_base" != "$soname" ]; then
          ln -sfn "$dest_base" "$(dirname "$dest")/$soname"
        fi
      }

      swap_dso "$libc_wild" "$build/libc.so" libc.so.6
      swap_dso "$ldso_wild" "$build/elf/ld.so" ld-linux-x86-64.so.2
      swap_dso "$artifacts/glibc-libm/libm.so.wild" "$build/math/libm.so" libm.so.6
      swap_dso "$artifacts/glibc-libresolv/libresolv.so.wild" "$build/resolv/libresolv.so" libresolv.so.2
      swap_dso "$artifacts/glibc-libmvec/libmvec.so.wild" "$build/mathvec/libmvec.so" libmvec.so.1
      swap_dso "$artifacts/glibc-libpthread/libpthread.so.wild" "$build/nptl/libpthread.so" libpthread.so.0
      swap_dso "$artifacts/glibc-libdl/libdl.so.wild" "$build/dlfcn/libdl.so" libdl.so.2
      swap_dso "$artifacts/glibc-librt/librt.so.wild" "$build/rt/librt.so" librt.so.1
      swap_dso "$artifacts/glibc-libnsl/libnsl.so.wild" "$build/nis/libnsl.so" libnsl.so.1
      swap_dso "$artifacts/glibc-libthread_db/libthread_db.so.wild" "$build/nptl_db/libthread_db.so" libthread_db.so.1
      swap_dso "$artifacts/glibc-libc_malloc_debug/libc_malloc_debug.so.wild" "$build/malloc/libc_malloc_debug.so" libc_malloc_debug.so.0
      swap_dso "$artifacts/glibc-libnss_compat/libnss_compat.so.wild" "$build/nss/libnss_compat.so" libnss_compat.so.2
      swap_dso "$artifacts/glibc-libnss_db/libnss_db.so.wild" "$build/nss/libnss_db.so" libnss_db.so.2
      swap_dso "$artifacts/glibc-libnss_hesiod/libnss_hesiod.so.wild" "$build/hesiod/libnss_hesiod.so" libnss_hesiod.so.2
      swap_dso "$artifacts/glibc-libBrokenLocale/libBrokenLocale.so.wild" "$build/locale/libBrokenLocale.so" libBrokenLocale.so.1
      swap_dso "$artifacts/glibc-libutil/libutil.so.wild" "$build/login/libutil.so" libutil.so.1
      swap_dso "$artifacts/glibc-libanl/libanl.so.wild" "$build/resolv/libanl.so" libanl.so.1
      swap_dso "$artifacts/glibc-libmemusage/libmemusage.so.wild" "$build/malloc/libmemusage.so" libmemusage.so
      swap_dso "$artifacts/glibc-libpcprofile/libpcprofile.so.wild" "$build/debug/libpcprofile.so" libpcprofile.so

      export LIBRARY_PATH="${libgccLib}''${LIBRARY_PATH:+:$LIBRARY_PATH}"
      export NIX_HARDENING_ENABLE=""
      export CC="${gccUnwrapped}"
      export CXX="${gxxUnwrapped}"

      if [ "''${ELYLD_GLIBC_FULL_CHECK:-}" = 1 ]; then
        echo "ELYLD_GLIBC_FULL_CHECK=1: running make check"
        make -C "$build" check
        exit $?
      fi

      pass=0
      fail=0
      failed=()
      for t in "''${tests[@]}"; do
        rm -f "$build/$t.out" "$build/$t.test-result"
        if make -C "$build" test "t=$t"; then
          pass=$((pass + 1))
        else
          fail=$((fail + 1))
          failed+=("$t")
        fi
      done

      echo "wild-glibc-check: $pass passed, $fail failed"
      if [ "$fail" -ne 0 ]; then
        echo "failed: ''${failed[*]}" >&2
        exit 1
      fi
    '';
  };
in
{
  inherit
    glibcSrc
    wild-build-glibc
    elyld-build-glibc
    wild-glibc-check
    ;
  version = glibc.version;

  packages = [
    python3
    bison
    texinfo
    gawk
    perl
    gettext
    gnum4
    flex
    wild-build-glibc
    elyld-build-glibc
    wild-glibc-check
  ];

  shellHook = ''
    if [ -z "''${ELYLD_GLIBC_TREE:-}" ]; then
      export ELYLD_GLIBC_TREE="${glibcSrc}"
    fi
    if [ -z "''${ELYLD_GLIBC_BUILD:-}" ]; then
      export ELYLD_GLIBC_BUILD="$PWD/target/glibc-gnu"
    fi
    if [ -z "''${ELYLD_GLIBC_ELYLD_BUILD:-}" ]; then
      export ELYLD_GLIBC_ELYLD_BUILD="$PWD/target/glibc-elyld"
    fi
    export ELYLD_GLIBC_HEADERS="''${ELYLD_GLIBC_HEADERS:-${headers}}"
    # Unwrapped GCC cannot find libgcc_s; glibc tests need it to link.
    export LIBRARY_PATH="${libgccLib}''${LIBRARY_PATH:+:$LIBRARY_PATH}"
  '';
}
