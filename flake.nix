{
  description = "rustkeybase - standalone Keybase chat client in Rust";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
      # Loaded at runtime via dlopen by winit/softbuffer/cosmic-text.
      runtimeLibs = pkgs: with pkgs; [
        libxkbcommon wayland libx11 libxcursor libxi libxrandr libxcb
        fontconfig freetype
        # rfd's file dialogs talk to the xdg-desktop-portal through a dlopen'ed libdbus.
        dbus.lib
      ];
    in {
      packages = forAll (pkgs: let
        src = pkgs.lib.cleanSourceWith {
          src = ./.;
          filter = p: t: !(pkgs.lib.hasInfix "/target" p) && !(pkgs.lib.hasInfix "/docs" p);
        };
        licenses = pkgs.lib.concatStringsSep " " [
          "LICENSE" "LICENSE-KEYBASE" "crates/kbgui/assets/fonts/Figtree-OFL.txt"
          "crates/kbgui/assets/fonts/SourceCodePro-OFL.txt"
          "crates/kbgui/assets/fonts/NotoColorEmoji-OFL.txt"
          "crates/kbgui/assets/emoji/emoji-datasource-LICENSE.txt" "crates/kbgui/assets/emoji/CLDR-LICENSE.txt"
          "packaging/THIRD-PARTY-NOTICES.txt"
        ];
        # These come from the compiler used for this build, so a toolchain update
        # cannot accidentally ship notices from an older standard library.
        installRustNotices = ''
          install -Dm644 ${pkgs.rustc.doc}/share/doc/rustc/COPYRIGHT-library.html $out/share/licenses/rustkeybase/RUST-STANDARD-LIBRARY.html
          for notice in ${pkgs.rustc.doc}/share/doc/rustc/licenses/*; do
            install -Dm644 "$notice" "$out/share/licenses/rustkeybase/RUST-$(basename "$notice")"
          done
        '';
        checkNotices = ''
          python3 packaging/collect-notices.py --check --nix-vendor-dir "$cargoDeps"
        '';
        rustTarget = pkgs.stdenv.hostPlatform.rust.rustcTarget;
      in rec {
        # A plain ELF (no wrapper script): the dlopen'ed libraries are found through its
        # RUNPATH, which applies to dlopen calls made from the executable, so programs it
        # starts (xdg-open, the file manager) inherit no LD_LIBRARY_PATH from us.
        rustkeybase = pkgs.rustPlatform.buildRustPackage {
          pname = "rustkeybase";
          version = "0.1.0";
          inherit src;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config pkgs.python3 ];
          buildInputs = runtimeLibs pkgs;
          preBuild = checkNotices;
          postInstall = ''
            install -Dm644 -t $out/share/licenses/rustkeybase ${licenses}
          '' + installRustNotices;
          # After the fixup hooks (patchelf --shrink-rpath would drop these: nothing links them).
          postFixup = ''
            patchelf --add-rpath ${pkgs.lib.makeLibraryPath (runtimeLibs pkgs)} $out/bin/rustkeybase
          '';
          meta.mainProgram = "rustkeybase";
          meta.license = pkgs.lib.licenses.mit;
        };
        default = rustkeybase;

        # For ordinary glibc distributions outside nix: built with cargo-zigbuild against
        # glibc 2.28 symbol versions, standard ELF interpreter, no RUNPATH, no nix store
        # paths; X11/Wayland/xkbcommon are dlopen'ed by soname from the host.
        portable = pkgs.rustPlatform.buildRustPackage {
          pname = "rustkeybase-portable";
          version = "0.1.0";
          inherit src;
          cargoLock.lockFile = ./Cargo.lock;
          # No pkg-config and no X11 libraries: x11-dl and tiny-xlib would otherwise bake
          # their nix store libdirs into the binary as dlopen paths.
          nativeBuildInputs = [ pkgs.cargo-zigbuild pkgs.zig pkgs.patchelf pkgs.python3 ];
          preBuild = checkNotices;
          buildPhase = ''
            runHook preBuild
            export HOME=$TMPDIR XDG_CACHE_HOME=$TMPDIR/cache ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig-cache
            # zig links build scripts too (host == target): give everything nix's loader so
            # they run in the sandbox, and set the standard one on the shipped binaries below.
            export RUSTFLAGS="-C link-arg=-Wl,--dynamic-linker=$(cat $NIX_CC/nix-support/dynamic-linker) --remap-path-prefix=$NIX_BUILD_TOP=/build"
            cargo zigbuild --offline --release --target ${rustTarget}.2.28 -p kbgui -p kbcore --bins
            runHook postBuild
          '';
          doCheck = false;
          installPhase = ''
            runHook preInstall
            for b in rustkeybase kbcli; do
              install -Dm755 target/${rustTarget}/release/$b $out/bin/$b
              patchelf --set-interpreter ${if pkgs.stdenv.hostPlatform.isx86_64 then "/lib64/ld-linux-x86-64.so.2" else "/lib/ld-linux-aarch64.so.1"} --remove-rpath $out/bin/$b
            done
            install -Dm644 -t $out/share/licenses/rustkeybase ${licenses}
            ${installRustNotices}
            install -Dm644 ${pkgs.zig}/lib/zig/libunwind/LICENSE.TXT $out/share/licenses/rustkeybase/ZIG-LIBUNWIND-LICENSE.txt
            install -Dm644 packaging/README-portable.txt $out/share/doc/rustkeybase/README-portable.txt
            runHook postInstall
          '';
          dontPatchELF = true;
          meta.mainProgram = "rustkeybase";
          meta.license = pkgs.lib.licenses.mit;
        };

        portable-tarball = pkgs.runCommand "rustkeybase-portable-tarball" { } ''
          d=rustkeybase-0.1.0-${pkgs.stdenv.hostPlatform.parsed.cpu.name}-linux
          mkdir -p $d $out
          cp ${portable}/bin/rustkeybase ${portable}/bin/kbcli $d/
          cp ${portable}/share/licenses/rustkeybase/* ${portable}/share/doc/rustkeybase/README-portable.txt $d/
          chmod -R u+w $d
          tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1 -czf $out/$d.tar.gz $d
        '';
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ cargo rustc rustfmt clippy rust-analyzer pkg-config cargo-deny cargo-audit ];
          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (runtimeLibs pkgs);
          RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (runtimeLibs pkgs);
        };
      });
    };
}
