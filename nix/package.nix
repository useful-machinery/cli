{
  # Defaults to the hash part of the release source's store path, so the
  # identity changes with the files the release binary builds from.
  buildIdentity ? null,
  cacert,
  cargo-nextest,
  craneLib,
  darwin,
  git,
  jq,
  lib,
  # The CLI toolchain with Clippy. Only the passthru lint derivation uses it,
  # so the package, its dependency artifacts and its tests do not depend on it.
  lintCraneLib,
  python3,
  releaseCraneLib ? craneLib,
  releaseTarget ? null,
  stdenv,
  version,
}:

let
  releaseFiles = [
    ../Cargo.lock
    ../Cargo.toml
    ../crates
    ../docs/workflow-v1.md
    ../schemas
    ../src
    ../vendor
  ];

  processDriverConfigFiles = [
    ../tests/.config
    ../tests/Cargo.lock
    ../tests/Cargo.toml
  ];

  # The coverage inventory checks the process-suite files, including cli.rs, as
  # data. Exclude the standalone driver's Cargo and Nextest configuration and
  # the native-free checks from the workspace test source.
  testFiles = releaseFiles ++ [
    ../.config/nextest.toml
    ../docs/command-migration.md
    ../docs/output-style.md
    ../examples
    (lib.fileset.difference ../tests (
      lib.fileset.unions (processDriverConfigFiles ++ [ ../tests/native-free ])
    ))
  ];

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions releaseFiles;
  };

  # Use the same workspace test source to build the tests and run nextest so
  # Cargo can reuse the artifacts against its recorded source paths.
  testSrc = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions testFiles;
  };

  resolvedBuildIdentity =
    if buildIdentity != null then
      buildIdentity
    else
      builtins.head (
        lib.splitString "-" (baseNameOf (builtins.unsafeDiscardStringContext (toString src)))
      );

  commonArgs = {
    pname = "useful";
    inherit src;
    strictDeps = true;
  };

  # The dependency-only build is keyed on crate manifests and vendored sources. The
  # build identity changes with every CLI source change and must not reach this
  # derivation, or the cached dependency artifacts would be invalidated by
  # every source change.
  dependencyArgs = commonArgs // {
    version = "0.0.0-deps";
    # Keep the workspace's registry patch real when Crane stubs local crates.
    extraDummyScript = ''
      rm -rf "$out/vendor/rustls-platform-verifier"
      cp -R ${../vendor/rustls-platform-verifier} "$out/vendor/rustls-platform-verifier"
    '';
  };

  canRunRelease = releaseTarget == null || stdenv.buildPlatform.canExecute releaseTarget.platform;
  releaseTargetArgs = lib.optionalAttrs (releaseTarget != null) (
    let
      target = releaseTarget.platform.rust.rustcTarget;
      cargoTarget = lib.toUpper (lib.replaceStrings [ "-" ] [ "_" ] target);
      compiler = releaseTarget.compiler;
      tool = name: "${compiler}/bin/${compiler.targetPrefix}${name}";
    in
    {
      # Cargo still uses the native stdenv for its build scripts and proc macros.
      CARGO_BUILD_TARGET = target;
      "CARGO_TARGET_${cargoTarget}_LINKER" = tool "cc";
      "CARGO_TARGET_${cargoTarget}_RUSTFLAGS" = "-C target-feature=+crt-static";
      TARGET_CC = tool "cc";
      TARGET_AR = tool "ar";
    }
  );

  cargoArtifacts = releaseCraneLib.buildDepsOnly (dependencyArgs // releaseTargetArgs);

  testProfileEnv = {
    CARGO_PROFILE_DEV_DEBUG = "0";
    CARGO_PROFILE_TEST_DEBUG = "0";
  };

  # Test and release dependency artifacts use different compiler profiles.
  # This input contains manifests and the patched vendor source. A workspace
  # source change always rebuilds the real test binaries and runs nextest.
  testCargoArtifacts = craneLib.buildDepsOnly (
    dependencyArgs
    // {
      pname = "useful-test";
      CARGO_PROFILE = "";
      env = testProfileEnv;
      buildPhaseCargoCommand = "cargo build --locked --workspace --all-targets --all-features";
      doCheck = false;
    }
  );

  certificateEnv = {
    SSL_CERT_FILE = "${cacert}/etc/ssl/certs/ca-bundle.crt";
  };

  # The test builds use fixed version and identity values. The process suite
  # checks those values on its candidate; the package's postInstall checks the
  # release binary's own version and identity.
  testVersion = "0.0.0-dev.0+rev.0000000000000000000000000000000000000000";
  testBuildIdentity = "0000000000000000000000000000000000000000";

  testArgs = commonArgs // {
    src = testSrc;
    version = testVersion;
    nativeBuildInputs = [
      git
      python3
    ]
    ++ lib.optionals stdenv.hostPlatform.isDarwin [ darwin.ps ];
    env = certificateEnv // {
      USEFUL_BUILD_IDENTITY = testBuildIdentity;
      USEFUL_VERSION = testVersion;
    };
  };

  # The workspace compiled once: every target with every feature, in Cargo's dev
  # and test profiles, over the test dependency artifacts. `nextestTests` runs
  # the suite from its artifacts without compiling again. Its `bin/useful` is
  # the `useful` bin target of this build, so the runner's, execution's and
  # support's `test-fixtures` features are compiled in; the Gateway's process
  # checks start it (a variable such as USEFUL_TEST_METADATA_CLEANUP_IDENTITY
  # changes it only when set). It needs only the compile, never a passing test.
  testBuild = craneLib.mkCargoDerivation (
    testArgs
    // {
      pname = "cli-test-build";
      # Crane defaults CARGO_PROFILE to release. The empty value passes no
      # --cargo-profile, so the tests are built in Cargo's test profile,
      # unoptimized with debug assertions and overflow checks, as check-suite
      # does.
      CARGO_PROFILE = "";
      cargoArtifacts = testCargoArtifacts;
      env = testArgs.env // testProfileEnv;
      # A plain build, unlike `cargo nextest run`, also compiles the ordinary
      # internal-worker example, which tests that spawn internal workers need.
      buildPhaseCargoCommand = "cargo build --locked --workspace --all-targets --all-features";
      doInstallCargoArtifacts = true;
      installPhaseCommand = ''
        mkdir -p "$out/bin"
        cp "''${CARGO_TARGET_DIR:-target}/debug/useful" "$out/bin/useful"
      '';
    }
  );

  # Run the workspace crate tests and the architecture test from the test build.
  nextestTests = craneLib.cargoNextest (
    testArgs
    // {
      cargoExtraArgs = "--locked --workspace --all-targets --all-features";
      CARGO_PROFILE = "";
      cargoArtifacts = testBuild;
      doInstallCargoArtifacts = false;
      env = testArgs.env // testProfileEnv;
      # Cargo leaves the workspace compiled: it compares sources with dep-info.
      preBuild = ''
        export USEFUL_TEST_INTERNAL_WORKER_EXECUTABLE="$(realpath "''${CARGO_TARGET_DIR:-target}/debug/examples/internal-worker")"
      '';
    }
  );
  # check-suite's lint gate over the test source and the Clippy configuration,
  # in Cargo's dev and test profiles as the suite runs it. Clippy checks the
  # dependencies in its own metadata-only mode, so it starts from the test
  # dependency artifacts, which already hold the build scripts and procedural
  # macros of that profile.
  clippy = lintCraneLib.cargoClippy (
    testArgs
    // {
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions (testFiles ++ [ ../clippy.toml ]);
      };
      cargoArtifacts = testCargoArtifacts;
      cargoExtraArgs = "--locked --workspace";
      cargoClippyExtraArgs = "--all-targets --all-features --keep-going -- -D warnings";
      CARGO_PROFILE = "";
      doInstallCargoArtifacts = false;
      env = testArgs.env // testProfileEnv;
      installPhaseCommand = "mkdir -p $out";
    }
  );
  # A derivation over the test source that starts from the test dependency
  # artifacts in Cargo's test profile, as `nextestTests` does, for a check that
  # runs its own Cargo commands against the workspace and the process-suite
  # driver (`scripts/test-e2e`): both locks are vendored and nextest is on PATH.
  # `args` supplies at least `pname` and `buildPhaseCargoCommand`; its `env` and
  # `nativeBuildInputs` extend the test source's.
  mkTestDerivation =
    args:
    craneLib.mkCargoDerivation (
      testArgs
      // {
        src = lib.fileset.toSource {
          root = ../.;
          fileset = lib.fileset.unions (testFiles ++ processDriverConfigFiles ++ [ ../scripts/test-e2e ]);
        };
        cargoArtifacts = testCargoArtifacts;
        cargoVendorDir = craneLib.vendorMultipleCargoDeps {
          cargoLockList = [
            ../Cargo.lock
            ../tests/Cargo.lock
          ];
        };
        CARGO_PROFILE = "";
        doInstallCargoArtifacts = false;
        installPhaseCommand = "mkdir -p $out";
      }
      // args
      // {
        env = testArgs.env // testProfileEnv // (args.env or { });
        nativeBuildInputs =
          testArgs.nativeBuildInputs ++ [ cargo-nextest ] ++ (args.nativeBuildInputs or [ ]);
      }
    );
  # Build the driver against its own lock. Run the entire process suite against
  # the test build's `useful` and two smoke tests against the packaged release
  # binary.
  # Keep the implementation out of the driver's build sandbox. The executable
  # enters separately below, just as a rewrite candidate would.
  e2eSourceFiles = [
    (lib.fileset.difference ../tests ../tests/native-free)
    ../scripts/test-e2e
    ../docs/command-migration.md
    ../docs/output-style.md
    ../docs/workflow-v1.md
    ../examples
    ../schemas
  ];
  e2eVendorDir = craneLib.vendorCargoDeps { cargoLock = ../tests/Cargo.lock; };
  e2eTests = craneLib.mkCargoDerivation {
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions e2eSourceFiles;
    };
    pname = "useful-e2e";
    inherit version;
    cargoArtifacts = null;
    cargoVendorDir = e2eVendorDir;
    nativeBuildInputs = [
      cargo-nextest
      git
      python3
    ]
    ++ lib.optionals stdenv.hostPlatform.isDarwin [ darwin.ps ];
    # The candidate builds its HTTP client before reading local runs.
    env =
      certificateEnv
      // testProfileEnv
      // {
        USEFUL_TEST_VERSION = testVersion;
        USEFUL_TEST_BUILD_IDENTITY = testBuildIdentity;
      };
    buildPhaseCargoCommand = ''
      bash scripts/test-e2e ${testBuild}/bin/useful --features candidate-checkpoints --no-fail-fast
      bash scripts/test-e2e ${package}/bin/useful \
        -E 'test(installed_command_tree_has_the_declared_paths_visibility_and_options) | test(validate_create_list_show_and_view_follow_the_same_local_run)'
    '';
    installPhaseCommand = "mkdir -p $out";
    doInstallCargoArtifacts = false;
  };

  # check-suite's lint gate over the standalone process-suite driver, which
  # builds against its own manifest and lock.
  e2eClippy = lintCraneLib.mkCargoDerivation {
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions (e2eSourceFiles ++ [ ../clippy.toml ]);
    };
    pname = "useful-e2e-clippy";
    inherit version;
    cargoArtifacts = null;
    cargoVendorDir = e2eVendorDir;
    env = testProfileEnv;
    buildPhaseCargoCommand = "cargo clippy --locked --manifest-path tests/Cargo.toml --all-targets --all-features --keep-going -- -D warnings";
    installPhaseCommand = "mkdir -p $out";
    doInstallCargoArtifacts = false;
  };

  # THIRD-PARTY-NOTICES.txt against the vendored crates of Cargo.lock and this
  # toolchain's own notices. Cargo reads each crate's license files from the
  # vendor directory, so the comparison needs no network.
  thirdPartyNotices = craneLib.mkCargoDerivation {
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions (
        releaseFiles
        ++ [
          ../THIRD-PARTY-NOTICES.txt
          ../scripts/generate-third-party-notices
          ../third-party-notices
        ]
      );
    };
    pname = "useful-third-party-notices";
    version = "0.0.0-notices";
    cargoArtifacts = null;
    nativeBuildInputs = [ python3 ];
    buildPhaseCargoCommand = "python3 scripts/generate-third-party-notices --check --require-toolchain-notices";
    installPhaseCommand = "mkdir -p $out";
    doInstallCargoArtifacts = false;
  };

  package = releaseCraneLib.buildPackage (
    commonArgs
    // releaseTargetArgs
    // {
      inherit cargoArtifacts version;
      doCheck = false;

      nativeBuildInputs = [ jq ];

      env = certificateEnv // {
        USEFUL_BUILD_IDENTITY = resolvedBuildIdentity;
        USEFUL_VERSION = version;
      };

      passthru = {
        inherit
          cargoArtifacts
          clippy
          e2eClippy
          mkTestDerivation
          nextestTests
          testBuild
          testCargoArtifacts
          e2eTests
          thirdPartyNotices
          ;
      };

      postInstall = lib.optionalString canRunRelease ''
        expected="useful ${version}"
        for invocation in "version" "--version"; do
          actual="$($out/bin/useful "$invocation")"
          if [ "$actual" != "$expected" ]; then
            echo "unexpected version output for $invocation: $actual" >&2
            echo "expected: $expected" >&2
            exit 1
          fi
        done

        json="$($out/bin/useful version --json)"
        if ! printf '%s\n' "$json" | jq --exit-status \
          --arg buildIdentity ${lib.escapeShellArg resolvedBuildIdentity} \
          --arg executablePath "$out/bin/useful" \
          --arg version ${lib.escapeShellArg version} \
          '. == {
            "schemaVersion": 1,
            "command": "useful",
            "version": $version,
            "executablePath": $executablePath,
            "buildIdentity": $buildIdentity
          }' >/dev/null; then
          echo "unexpected JSON version output: $json" >&2
          exit 1
        fi
      '';

      meta = {
        description = "Command-line interface and runner for Useful Machinery";
        license = lib.licenses.asl20;
        mainProgram = "useful";
        platforms = lib.platforms.unix;
      };
    }
  );
in
package
