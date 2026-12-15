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
      packages = forAll (pkgs: rec {
        rustkeybase = pkgs.rustPlatform.buildRustPackage {
          pname = "rustkeybase";
          version = "0.1.0";
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = p: t: !(pkgs.lib.hasInfix "/target" p) && !(pkgs.lib.hasInfix "/docs" p);
          };
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config pkgs.makeWrapper ];
          buildInputs = runtimeLibs pkgs;
          postInstall = ''
            install -Dm644 -t $out/share/licenses/rustkeybase LICENSE \
              crates/kbgui/assets/fonts/Figtree-OFL.txt crates/kbgui/assets/fonts/SourceCodePro-OFL.txt \
              crates/kbgui/assets/fonts/kb-LICENSE.txt
          '';
          postFixup = ''
            # The app removes RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH's entries from the
            # LD_LIBRARY_PATH of the host programs it starts (xdg-open, the file manager).
            wrapProgram $out/bin/rustkeybase \
              --prefix LD_LIBRARY_PATH : ${pkgs.lib.makeLibraryPath (runtimeLibs pkgs)} \
              --set RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH ${pkgs.lib.makeLibraryPath (runtimeLibs pkgs)} \
              --set-default RUSTKEYBASE_EXTRA_FONTS ${pkgs.noto-fonts-color-emoji}/share/fonts/noto
          '';
          meta.mainProgram = "rustkeybase";
          meta.license = pkgs.lib.licenses.mit;
        };
        default = rustkeybase;
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ cargo rustc rustfmt clippy rust-analyzer pkg-config cargo-deny cargo-audit ];
          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (runtimeLibs pkgs);
          RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (runtimeLibs pkgs);
          RUSTKEYBASE_EXTRA_FONTS = "${pkgs.noto-fonts-color-emoji}/share/fonts/noto";
        };
      });
    };
}
