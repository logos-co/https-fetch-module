{
  description = "https_fetch_module: Sandboxed HTTPS/TLS lcn.storage_fetch provider on logos-sdk-cpp";

  inputs = {
    logos-sdk-common.url = "github:logos-co/logos-sdk-common/8753cb7596f724f2d32d4e4f2a028af7d46e21ec";
    logos-sdk-cpp = {
      url = "github:logos-co/logos-sdk-cpp/2d1eb1b5a0df1290ebb4b924bd6d7fa43adf5928";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
    };
    nixpkgs.follows = "logos-sdk-common/nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      logos-sdk-common,
      logos-sdk-cpp,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems f;

      perSystem =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          ext = if isDarwin then "dylib" else "so";
          expExt = if isDarwin then "exp" else "map";
          stdenv = if isDarwin then pkgs.llvmPackages_21.stdenv else pkgs.gcc15Stdenv;

          lcnCommon = logos-sdk-common.packages.${system}.lcn-common;
          lcnConform = logos-sdk-common.packages.${system}.lcn-conform;
          logosSdkCpp = logos-sdk-cpp.packages.${system}.logos-sdk-cpp;
          storageFetchCddl = "${logos-sdk-common}/logos_sdk_common/contracts/lcn_storage_fetch.cddl";

          # Self-contained static PIC OpenSSL (`no-shared`, `no-dso`, `no-engine`, `no-tests`)
          # so `liblogos_https_fetch_module.{so,dylib}` links TLS 1.2/1.3 + SHA-256 with ZERO
          # non-GLIBC dynamic library dependencies and passes `logos-module-check --placement direct`.
          opensslStaticFor =
            openssl:
            (openssl.override {
              static = true;
            }).overrideAttrs
              (old: {
                pname = "openssl-static-pic";
                configureFlags = (old.configureFlags or [ ]) ++ [
                  "no-shared"
                  "no-dso"
                  "no-engine"
                  "no-tests"
                  "-fPIC"
                ];
                doCheck = false;
                dontDisableStatic = true;
              });
          opensslStaticPic = opensslStaticFor pkgs.openssl;
          opensslFlags = openssl: [
            "-DLOGOS_OPENSSL_INCLUDE_DIR=${openssl.dev}/include"
            "-DLOGOS_OPENSSL_SSL_LIB=${openssl.out}/lib/libssl.a"
            "-DLOGOS_OPENSSL_CRYPTO_LIB=${openssl.out}/lib/libcrypto.a"
          ];

          # 1. Describe contract + configuration schema, verify with `lcn-common describe --check`,
          #    and render C++20 provider & client bindings.
          generated = pkgs.runCommand "https-fetch-module-generated"
            {
              nativeBuildInputs = [
                lcnCommon
                logosSdkCpp
                pkgs.python3
              ];
            }
            ''
              set -euo pipefail
              mkdir -p $out

              lcn-common describe \
                --interface:${storageFetchCddl} \
                --configuration:${./contracts/https_fetch_module_configuration.cddl} \
                --configuration-root:https_fetch.config.configuration \
                --out:$out \
                ${./contracts/https_fetch_module.cddl}

              # Verify deterministic round-trip with `lcn-common describe --check`
              lcn-common describe \
                --check \
                --interface:${storageFetchCddl} \
                --configuration:${./contracts/https_fetch_module_configuration.cddl} \
                --configuration-root:https_fetch.config.configuration \
                --out:$out \
                ${./contracts/https_fetch_module.cddl}

              logos-cpp-gen render $out/https_fetch_module.lcnbd --out:$out
              logos-cpp-gen client $out/https_fetch_module.lcnbd --out:$out

              python3 - "$out/https_fetch_module_types.h" "LOGOS_DOCUMENT_https_fetch_ROOT" "$out/https_fetch_module.root" <<'PY'
              import re, sys
              text = open(sys.argv[1]).read()
              prefix = sys.argv[2]
              words = [re.search(rf"#define {prefix}_{i} 0x([0-9a-fA-F]+)ULL", text).group(1).zfill(16) for i in range(4)]
              open(sys.argv[3], "w").write("".join(words).lower())
              PY

              test -s $out/https_fetch_module.lcnbd
              test -s $out/https_fetch_module.hpp
              test -s $out/https_fetch_module_module.cpp
              test -s $out/https_fetch_module.${expExt}
              test -s $out/https_fetch_module.root
            '';

          # 2. Generate `configuration-declaration.cbor` + `conform-config-input.hex`
          configDeclaration = stdenv.mkDerivation {
            name = "https-fetch-module-config-declaration";
            dontUnpack = true;
            buildPhase = ''
              set -eo pipefail
              c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
                -I${logosSdkCpp}/include \
                -I${generated} \
                -o gen_config_decl ${./tools/gen_config_decl.cpp}
              ./gen_config_decl ${./contracts/https_fetch_module_configuration.cddl} \
                configuration-declaration.cbor \
                conform-config-input.hex
              test -s configuration-declaration.cbor
              test -s conform-config-input.hex
            '';
            installPhase = ''
              install -Dm644 configuration-declaration.cbor $out/configuration-declaration.cbor
              install -Dm644 conform-config-input.hex $out/conform-config-input.hex
            '';
          };

          # 3. Build `liblogos_https_fetch_module.{so,dylib}` via `mkLogosCppModule`
          #    (runs `logos-module-check --lang cpp --placement direct` in checkPhase).
          moduleLib = logos-sdk-cpp.lib.mkLogosCppModule {
            inherit system stdenv;
            pname = "logos-https-fetch-module";
            version = "0.1.0";
            src = ./.;
            moduleName = "https_fetch_module";
            libName = "logos_https_fetch_module";
            exportsFile = "${generated}/https_fetch_module.${expExt}";
            descFile = "${generated}/https_fetch_module.lcnbd";
            placement = "direct";
            sharedRuntime = false;
            runConform = false;
            cmakeFlags = [ "-DLOGOS_GENERATED_DIR=${generated}" ] ++ opensslFlags opensslStaticPic;
          };

          # 4. Conformance check via `lcn-conform` with minimal default configuration
          conformCheck = pkgs.runCommand "https-fetch-module-conform" { } ''
            set -euo pipefail
            ${lcnConform}/bin/lcn-conform check \
              "${moduleLib}/lib/liblogos_https_fetch_module.${ext}" \
              --module:https_fetch_module \
              --desc:${generated}/https_fetch_module.lcnbd \
              --config:"$(cat ${configDeclaration}/conform-config-input.hex)" \
              | tee report.txt
            mkdir -p $out
            cp report.txt $out/
          '';

          # 5. Unit + SSRF + real loopback HTTP server + C ABI dlopen contract tests, and the certificates.
          buildTests =
            { openssl, flags }:
            ''
              set -eo pipefail
              for test in test_https_fetch test_tls; do
                $CXX -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror ${flags} \
                  -I${./.}/include \
                  -I${logosSdkCpp}/include \
                  -I${generated} \
                  -I${openssl.dev}/include \
                  -o $test \
                  ${./.}/tests/$test.cpp \
                  $(find ${./.}/src -name '*.cpp' ! -name https_fetch_module.cpp) \
                  ${openssl.out}/lib/libssl.a \
                  ${openssl.out}/lib/libcrypto.a \
                  $LIBS
              done
            '';
          unitAndContractTests = stdenv.mkDerivation {
            name = "https-fetch-module-tests";
            dontUnpack = true;
            LIBS = lib.optionalString (!isDarwin) "-ldl";
            buildPhase = ''
              ${buildTests {
                openssl = opensslStaticPic;
                flags = "-pthread";
              }}
              ./test_https_fetch "${moduleLib}/lib/liblogos_https_fetch_module.${ext}" | tee report.txt
              grep -q '^HTTPS_FETCH_TESTS_OK' report.txt
              ./test_tls | tee tls.txt
              grep -q '^TLS_TESTS_OK' tls.txt
            '';
            installPhase = ''
              mkdir -p $out
              cp report.txt tls.txt $out/
            '';
          };

          # 6. Packaged module output
          https-fetch-module = pkgs.runCommand "https-fetch-module"
            {
              passthru = {
                inherit
                  moduleLib
                  generated
                  configDeclaration
                  conformCheck
                  unitAndContractTests
                  ;
              };
              meta = {
                description = "Sandboxed HTTPS/TLS lcn.storage_fetch module (Logos Core Team)";
                license = lib.licenses.mit;
              };
            }
            ''
              set -euo pipefail
              mkdir -p $out/lib $out/contracts
              cp ${moduleLib}/lib/liblogos_https_fetch_module.${ext} $out/lib/
              cp ${./contracts/https_fetch_module.cddl} $out/contracts/https_fetch_module.cddl
              cp ${./contracts/https_fetch_module_configuration.cddl} $out/contracts/https_fetch_module_configuration.cddl
              cp ${configDeclaration}/configuration-declaration.cbor $out/configuration-declaration.cbor
              cp ${generated}/https_fetch_module.lcnbd $out/https_fetch_module.lcnbd
              cp ${generated}/https_fetch_module.root $out/https_fetch_module.root
            '';

          # 7. The module as a DLL for x86_64 Windows, and its tests, built on x86_64 Linux with the compiler of
          #    `windowsPkgs`: the package that the module goes into gives its own set. `logos-module-check` reads the
          #    DLL here. The tests run on a Windows machine (tests/windows/run-tests.ps1).
          windowsFor =
            { windowsPkgs }:
            let
              openssl = opensslStaticFor windowsPkgs.openssl;
            in
            rec {
              moduleLib = logos-sdk-cpp.lib.mkLogosCppModule {
                inherit system windowsPkgs;
                pname = "logos-https-fetch-module-windows";
                version = "0.1.0";
                src = ./.;
                moduleName = "https_fetch_module";
                libName = "logos_https_fetch_module";
                exportsFile = "${generated}/https_fetch_module.map";
                cmakeFlags = [ "-DLOGOS_GENERATED_DIR=${generated}" ] ++ opensslFlags openssl;
              };
              # As `https-fetch-module`: the files beside the library are the same on every system.
              https-fetch-module = pkgs.runCommand "https-fetch-module-windows" { } ''
                mkdir -p $out/lib
                for each in ${self.packages.${system}.https-fetch-module}/*; do
                  [ "$(basename "$each")" = lib ] || cp -r "$each" $out/
                done
                cp ${moduleLib}/lib/liblogos_https_fetch_module.dll $out/lib/
              '';
              tests = windowsPkgs.stdenv.mkDerivation {
                name = "https-fetch-module-tests-windows";
                dontUnpack = true;
                LIBS = "-lcrypt32 -lws2_32 -ladvapi32 -lbcrypt -luser32 -lgdi32";
                buildPhase = buildTests {
                  inherit openssl;
                  flags = "-static -I${./tests/windows}";
                };
                installPhase = ''
                  mkdir -p $out
                  cp test_https_fetch.exe test_tls.exe ${moduleLib}/lib/liblogos_https_fetch_module.dll $out/
                  cp ${./tests/windows/run-tests.ps1} $out/run-tests.ps1
                '';
              };
            };
          onWindows = windowsFor { windowsPkgs = pkgs.pkgsCross.ucrt64; };
          buildsForWindows = system == "x86_64-linux";
        in
        {
          lib = lib.optionalAttrs buildsForWindows { inherit windowsFor; };
          packages = {
            inherit https-fetch-module;
            default = https-fetch-module;
          }
          // lib.optionalAttrs buildsForWindows {
            https-fetch-module-windows = onWindows.https-fetch-module;
            https-fetch-module-tests-windows = onWindows.tests;
          };
          checks = {
            describe-check = generated;
            logos-module-check = moduleLib;
            lcn-conform = conformCheck;
            unit-and-contract-tests = unitAndContractTests;
          };
          devShells.default = pkgs.mkShell {
            packages = [
              pkgs.cmake
              pkgs.python3
              opensslStaticPic
              lcnCommon
              lcnConform
              logosSdkCpp
            ];
          };
        };

      bySystem = forAllSystems perSystem;
    in
    {
      lib = forAllSystems (s: bySystem.${s}.lib);
      packages = forAllSystems (s: bySystem.${s}.packages);
      checks = forAllSystems (s: bySystem.${s}.checks);
      devShells = forAllSystems (s: bySystem.${s}.devShells);
    };
}
