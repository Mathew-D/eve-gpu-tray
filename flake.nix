{
  description = "EVE Online per-client GPU tray monitor (Rust/ksni)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      rustPlatform = pkgs.rustPlatform;
      cargoDeps = rustPlatform.fetchCargoVendor {
        src = pkgs.lib.cleanSource ./.;
        hash = "sha256-offmoAkpLVxG+cvR6LW5S3Oi8HXTs/VhWWSJ1gt2tyg=";
      };
    in {
      packages.${system}.default = rustPlatform.buildRustPackage {
        pname = "eve-gpu-tray";
        version = "1.0.0";
        src = pkgs.lib.cleanSource ./.;
        cargoDeps = cargoDeps;

        nativeBuildInputs = [ pkgs.makeWrapper ];

        installPhase = ''
          runHook preInstall
          mkdir -p $out/bin $out/share/eve-gpu-tray $out/share/applications
          cp target/x86_64-unknown-linux-gnu/release/eve-gpu-tray $out/bin/eve-gpu-tray-bin
          cp scripts/eve-gpu-poll.py scripts/eve-gpu-diagnostic.py \
            $out/share/eve-gpu-tray/
          cp eve-gpu-tray.desktop $out/share/applications/eve-gpu-tray.desktop
          makeWrapper $out/bin/eve-gpu-tray-bin $out/bin/eve-gpu-tray \
            --set EVE_GPU_HOME $out/share/eve-gpu-tray \
            --prefix PATH : ${pkgs.lib.makeBinPath [
              pkgs.libnotify      # notify-send
              pkgs.zenity         # alert popup + report viewer
              pkgs.python3        # diagnostic capture script
              pkgs.procps         # kill (quit cleanup)
              # NOTE: pkexec/sudo intentionally NOT included — nix store
              # binaries aren't setuid; NixOS provides working setuid
              # wrappers at /run/wrappers/bin and /usr/bin instead.
            ]}
          runHook postInstall
        '';
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = [
          pkgs.cargo
          pkgs.rustc
          pkgs.python3
        ];
      };
    };
}
