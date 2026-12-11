{
  description = "ARMv8.2-A (non-PAC) compatibility base layer for AFK-surf/xnulinux and arm64e Mach-O binaries";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.zst";
    xnulinux = {
      url = "git+https://github.com/AFK-surf/xnulinux.git?rev=1d2af515b3d83e4825bab9a597937136f882061e";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, xnulinux }:
    let
      system = "aarch64-linux";
      pkgs = import nixpkgs { inherit system; };

      # Apply our non-PAC patches and install the single-source pac_rewrite.h
      # into xnu-ko/ while preserving xnulinux's GPLv2 (fki-ko) / APSL-2.0 (xnu-ko) split.
      xnulinuxSrc = pkgs.stdenvNoCC.mkDerivation {
        pname = "xnulinux-nopac-src";
        version = "1d2af51";
        src = xnulinux;
        patches = [
          ./patches/xnulinux/0001-nopac-support.patch
          ./patches/xnulinux/0002-event-driven-net.patch
          ./patches/xnulinux/0003-hostdisk-direct.patch
        ];
        postPatch = ''
          cp ${./include/pac_rewrite.h} xnu-ko/pac_rewrite.h
        '';
        dontBuild = true;
        installPhase = ''
          cp -r . "$out"
        '';
      };

      # Reusable builder so downstream flakes (e.g. nix-darwin-builder) can build
      # fki.ko and xnu.ko for any chosen NixOS Linux kernel.
      mkXnulinuxKmods = { kernel ? pkgs.linuxPackages.kernel }:
        pkgs.stdenv.mkDerivation {
          pname = "xnulinux-nopac-kmods";
          version = "1d2af51-${kernel.version}";
          src = xnulinuxSrc;
          nativeBuildInputs = kernel.moduleBuildDependencies;
          hardeningDisable = [ "pic" "format" ];

          buildPhase = ''
            runHook preBuild
            KDIR=${kernel.dev}/lib/modules/${kernel.modDirVersion}/build
            make -C "$KDIR" M="$PWD/fki-ko" modules
            cp "$PWD/fki-ko/Module.symvers" "$PWD/xnu-ko/Module.symvers"
            make -C "$KDIR" M="$PWD/xnu-ko" KBUILD_EXTRA_SYMBOLS="$PWD/fki-ko/Module.symvers" modules
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            mkdir -p "$out/lib/modules/${kernel.modDirVersion}/extra"
            cp fki-ko/fki.ko xnu-ko/xnu.ko "$out/lib/modules/${kernel.modDirVersion}/extra/"
            runHook postInstall
          '';
        };

      rewriteMachoTree = pkgs.stdenv.mkDerivation {
        pname = "rewrite-macho-tree";
        version = "0.1.0";
        src = ./.;
        buildPhase = ''
          $CC -O2 -Wall -Wextra -Iinclude -o rewrite_macho_tree tools/rewrite_macho_tree.c
        '';
        installPhase = ''
          mkdir -p "$out/bin"
          cp rewrite_macho_tree "$out/bin/rewrite-macho-tree"
        '';
      };

      rewriteDyldCache = pkgs.stdenv.mkDerivation {
        pname = "rewrite-dyld-cache";
        version = "0.1.0";
        src = ./.;
        buildPhase = ''
          $CC -O2 -Wall -Wextra -Werror -Iinclude -o rewrite_dyld_cache tools/rewrite_dyld_cache.c
        '';
        installPhase = ''
          mkdir -p "$out/bin"
          cp rewrite_dyld_cache "$out/bin/rewrite-dyld-cache"
        '';
      };

      rewriteDyldCacheFixture = pkgs.runCommand "rewrite-dyld-cache-fixture" {
        nativeBuildInputs = [ pkgs.python3 ];
      } ''
        mkdir work
        python3 -I ${./tests/dyld_cache_fixture.py} ${rewriteDyldCache}/bin/rewrite-dyld-cache "$PWD/work"
        touch "$out"
      '';

      scanPac = pkgs.writeScriptBin "scan-pac" ''
        #!${pkgs.python3}/bin/python3
        ${builtins.readFile ./tools/scan_pac.py}
      '';

      benchPac = pkgs.stdenv.mkDerivation {
        pname = "bench-pac";
        version = "0.1.0";
        src = ./.;
        buildPhase = ''
          $CC -O2 -Iinclude -o bench_pac benchmarks/bench_pac.c
        '';
        installPhase = ''
          mkdir -p "$out/bin"
          cp bench_pac "$out/bin/bench-pac"
        '';
      };

      cpuBench = pkgs.stdenv.mkDerivation {
        pname = "cpu-bench";
        version = "0.1.0";
        src = ./.;
        buildPhase = ''
          $CC -O2 -fno-stack-protector -pthread -o cpu_bench benchmarks/cpu_bench.c
        '';
        installPhase = ''
          mkdir -p "$out/bin"
          cp cpu_bench "$out/bin/cpu-bench"
        '';
      };

      zlibBench = pkgs.stdenv.mkDerivation {
        pname = "zlib-bench";
        version = "0.1.0";
        src = ./.;
        buildInputs = [ pkgs.zlib ];
        buildPhase = ''
          $CC -O2 -fno-stack-protector -o zlib_bench benchmarks/zlib_bench.c -lz
        '';
        installPhase = ''
          mkdir -p "$out/bin"
          cp zlib_bench "$out/bin/zlib-bench"
        '';
      };
    in
    {
      lib.${system} = {
        inherit mkXnulinuxKmods;
      };

      packages.${system} = {
        default = rewriteMachoTree;
        rewrite-macho-tree = rewriteMachoTree;
        rewrite-dyld-cache = rewriteDyldCache;
        scan-pac = scanPac;
        bench-pac = benchPac;
        cpu-bench = cpuBench;
        zlib-bench = zlibBench;
        xnulinux-src = xnulinuxSrc;
        xnulinux-kmods = mkXnulinuxKmods { };
      };

      checks.${system} = {
        inherit rewriteMachoTree rewriteDyldCache benchPac cpuBench zlibBench;
        rewrite-dyld-cache-fixture = rewriteDyldCacheFixture;
        xnulinux-kmods = mkXnulinuxKmods { };
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          clang_21
          lld_21
          llvm_21
          python3
          qemu_kvm
          gptfdisk
          hfsprogs
          apfs-fuse
          ipsw
          cpio
        ];
      };
    };
}
