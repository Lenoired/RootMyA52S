# RootMyA52S

An experimental, **runtime-only** root app for one firmware build of the Samsung Galaxy A52s 5G: **SM-A528B, Android 13, A528BXXU1DVK5**. It uses CVE-2023-33107 in Qualcomm's Adreno KGSL driver. This is a device-specific research project, not a general Android rooting tool.

## Supported target

| | Target |
|---|---|
| Device | Samsung Galaxy A52s 5G, **SM-A528B** |
| SoC / GPU | Snapdragon 778G (SM7325), **Qualcomm Adreno / KGSL** |
| Android build | Android 13, `A528BXXU1DVK5` |
| Kernel | `5.4.147-qgki-25280849-abA528BXXU1DVK5` |
| Fingerprint | `samsung/a52sxqxx/a52sxq:13/TP1A.220624.014/A528BXXU1DVK5:user/release-keys` |
| Security patch | `2022-11-01` |

The exploit offsets, `init` arguments, and DEFEX module are tied to this build. **Do not try it on another model, GPU, Android build, or kernel.** In particular, the exploit requires Qualcomm's Adreno KGSL interface (`/dev/kgsl-3d0`); it does not support Exynos or non-Qualcomm GPUs. The vulnerable kernel must also lack the December 2023 CVE-2023-33107 fix. The app declares min SDK 26, but that is not a compatibility claim: only the target above is intended.

## What the app does

The app offers separate steps, or **Run everything**:

1. **Get root:** races the KGSL bug to obtain kernel read/write, sets SELinux to `Permissive`, patches the in-memory arguments for `init`'s `snapuserd_proxy` service, and starts a root command servant (`uid=0`, `u:r:shell:s0`).
2. **Disable DEFEX:** loads the included, kernel-matched `defex_unlock.ko` for this boot.
3. **Install su:** bind-mounts a copy of `/system_ext/bin` with a small `su` client added. It is not Magisk and has no per-app approval prompt.

No bootloader unlock, computer, ADB/USB debugging, or enabled Developer options are required. The exploit runs locally from the app. Install the APK, open it, then tap **Get root** or **Run everything**; installation by itself does not start the root process. Depending on how the APK is installed, Android may still require permission to install apps from that source.

Root, permissive SELinux, the module, and the `su` bind mount are **not persistent**: reboot removes them. The exploit is guarded to one attempt per boot. It can panic the kernel, so save your work and use a device you can afford to recover.

## Observed reliability

On the specified A528B DVK5 firmware, the reported root-chain success rate is roughly **80–90% per attempt**. The KGSL race and page-reclaim stage are probabilistic, so a compatible phone can still miss; the one-attempt-per-boot guard means reboot before trying again. A failed run is not risk-free and can still destabilize the kernel.

DEFEX disable has been reported to succeed on **all observed attempts (about 100%)** on this exact kernel, once root is available. Unlike the root step, it does not depend on winning the KGSL race; it relies on loading a module matched to this kernel and changing its DEFEX rules-load state. These are project testing estimates, not results from a published, controlled benchmark. They do not imply support or the same reliability on other builds.

## Knox

The app does not unlock the bootloader, flash a partition, or write the Knox warranty fuse. The intended changes are in memory and disappear on reboot; this does not guarantee that Samsung services or other apps will consider a rooted session safe. While active, SELinux is permissive device-wide and an unauthenticated root command service is exposed. Knox-dependent apps, Secure Folder, Wallet, and banking apps may detect root or refuse to run.

## DEFEX module

Samsung DEFEX can prevent a privileged process from executing a binary on a writable path, such as `/data`. The module in `native/defex_data.c` is built for the exact DVK5 kernel. It derives the kernel's KASLR slide from `printk`, then changes DEFEX's writable `.bss` rules-loading state: it sets `load_rules_late.in_progress` and clears `load_flags`. This makes the rule lookup take its permissive “rules not loaded” path; the module does not patch kernel text or read-only data. It is a live-kernel change, not a persistent one, and disappears on reboot. Do not load it on another kernel.

## Build

Required tools: Android-targeting `clang` and `ld.lld`; `javac`, `keytool`, `aapt`, `dx` (or `d8`), `zipalign`, and `apksigner`; plus an Android platform jar. Termux's Android toolchain is supported. With a standard SDK, set `ANDROID_HOME` (or `ANDROID_SDK_ROOT`); if discovery does not find the jars, set `ANDROID_JAR` and `ANDROID_RES` explicitly.

```sh
./native/build.sh   # optional: rebuild probe, patchinit, propset, DEFEX module
./app/build.sh      # creates app/build/a52s-root.apk
```

If the native build is skipped, the prebuilt assets in `app/assets/` are packaged. `rootserv` and `suc` are included as binaries; their original C sources were not recovered. The APK build creates a local signing key under `app/keystore/` if needed; it is ignored by git. To use your own existing key:

```sh
KEYSTORE=/path/to/key.keystore KS_PASS='your-password' KS_ALIAS=your-alias ./app/build.sh
```

The prebuilt v1.0 APK and checksum are in [`release/`](release/). The signing key is not published, so a locally rebuilt APK will have a different signature unless you provide the matching key. Installing over that release then requires uninstalling the old app first.

## Technical write-up

The [full technical write-up](WRITEUP.md) covers the app architecture, CVE-2023-33107, observed device state, compatibility limits, and security findings.

## Security notes

This is a proof-of-concept with serious trade-offs: SELinux is disabled globally for the session, the root servant uses a world-writable command channel under `/data/local/tmp`, and `su` does not ask for consent. Keep it off daily-use devices and sensitive accounts. The APK requests no `INTERNET` permission.

The exploit is based on public research into CVE-2023-33107. See [Google Project Zero's analysis](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2023/CVE-2023-33107.html) and the [original Xperia project](https://github.com/Risuntsy/CVE-2023-33107_xperia). License: Apache-2.0; see [`LICENSE`](LICENSE).
