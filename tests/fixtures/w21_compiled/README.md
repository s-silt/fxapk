# Optional compiled parser fixture

This source-only fixture builds an unsigned APK-shaped archive from benign toy
sources. It is for offline parser checks only; it is not installed or executed.
Normal CI and runtime dependencies are unchanged.

Use the existing project environment and point to trusted local tools:
```text
python -B tests/fixtures/w21_compiled/build_verify.py --jdk <jdk-root> --build-tools <android-build-tools-dir> --hermesc <hermesc-path> --out <fresh-output-dir>
```

The build-tools directory must contain AAPT2 and `lib/d8.jar`. Locally verified
versions: JDK 21, Android Build Tools 35.0.0 directory distribution
(AAPT2 build 11948202), Hermes 0.12.0 (HBC 89). Two fresh builds with the same
tools should match hashes. `--clang <clang-path>` additionally compiles the toy
C library with a local Clang + LLD that supports ARM64 Android; this is optional.
Neither tool downloads dependencies nor deploys the fixture.

The checks cover ZIP integrity, binary AndroidManifest.xml identity, DEX
checksum/signature and parsed marker, and the existing Hermes HBC string parser.
When requested, optional ELF verification checks ELF64 little-endian
AArch64 shared-object identity and the toy marker. The printed archive hash is
not an APK signature.

References: [AAPT2](https://developer.android.com/tools/aapt2),
[DEX format](https://source.android.com/docs/core/runtime/dex-format),
[NDK ABIs](https://developer.android.com/ndk/guides/abis.html).
