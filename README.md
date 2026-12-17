# A52s Root

Runtime-only root for the **Samsung Galaxy A52s 5G (SM-A528B)** on Android 13, built around
**CVE-2023-33107** — an integer-overflow bug in Qualcomm's Adreno/KGSL GPU driver that yields
kernel read/write, disables SELinux, and starts a root shell (servant) through Android `init`.

## What it gives you

The app has four buttons:

- **Get root** — wins the KGSL race, turns the stale GPU mapping into kernel read/write,
  sets SELinux to `Permissive`, rewrites `init`'s `snapuserd_proxy` service arguments, and
  starts a root command servant (`uid=0`, `u:r:shell:s0`).
- **Disable DEFEX** — loads `defex_unlock.ko` for the current boot so root processes may
  execute binaries stored on writable paths (e.g. `/data`, app native helpers).
- **Install su** — bind-mounts a copy of `/system_ext/bin` with a thin `su` script added
  over the original, putting `su` in `PATH`. This is not Magisk; it reports a Magisk-shaped
  version string for app compatibility and has **no approval prompt**.
- **Run everything** — root → DEFEX → su.

Everything is **runtime-only**: a reboot clears root, SELinux goes back to enforcing, the
kernel module is unloaded, and the bind mount is gone. No bootloader unlock, no flashing,
no Magisk/KernelSU/APatch.

## Compatibility — read before flashing anything

This is **not a generic root tool**. It is hardcoded to one device and one firmware build:
task_struct offsets, kernel symbol addresses, `init` argument strings, and the module
`vermagic` are all specific to this kernel.

| Item | Required target |
|---|---|
| Device | Samsung Galaxy A52s 5G **SM-A528B** |
| SoC / GPU | Snapdragon 778G (SM7325) — **Qualcomm Adreno / KGSL only** |
| Android | **Android 13** (SDK 33), build `A528BXXU1DVK5` |
| Kernel | `5.4.147-qgki-25280849-abA528BXXU1DVK5` |
| Fingerprint | `samsung/a52sxqxx/a52sxq:13/TP1A.220624.014/A528BXXU1DVK5:user/release-keys` |
| Security patch | `2022-11-01` (must predate the December 2023 CVE-2023-33107 fix) |

It will not work on other Samsung models, Exynos devices (A52/A52 5G), other GPUs, other
Android versions, or updated A52s firmware. Running it on a mismatched kernel can panic or
corrupt the device. The app itself declares `minSdk 26` / `targetSdk 28`, but only the
Android 13 `DVK5` build above is supported.

## Knox and warranty bit

It does **not** trip the Knox eFuse: the bootloader stays locked, nothing is flashed or
written to system/vbmeta partitions, and `ro.boot.warranty_bit` / verified boot state are
left untouched. A reboot returns the phone to its stock software state.

While rooted, however, SELinux is globally **Permissive** and `su` is available without
authentication, so Knox-dependent apps, Secure Folder, Samsung Wallet, banking apps, and
similar software may detect or refuse to run. Use a dedicated test device.

## How the DEFEX module works

Samsung DEFEX restricts which files privileged processes may execute on this kernel; with
it enabled, a uid-0 process cannot exec binaries from writable paths and dies with a
`safeplace violation`.

`defex_unlock.ko` (`native/defex_data.c`) is a tiny **data-only** module matched to the
exact kernel `vermagic`. It computes the KASLR slide from `&printk` minus its link-time
address, then writes two existing fields in DEFEX's writable `.bss` rules-load state:

```
load_rules_late.in_progress = 1
load_flags                  = 0
```

With `load_flags == 0`, `rules_lookup()` takes the "rules not loaded yet" path and calls
`load_rules_late()`; because `in_progress` is already 1, that function returns immediately.
Safeplace and PED lookups then take their permissive path, and integrity/immutable lookups
report no violation. No kernel text or read-only data is patched. The change is boot-scoped
and disappears on reboot.

## Build

### Prerequisites

- An Android-targeting `clang` and `ld.lld` (Termux `clang` works; NDK clang works too).
- APK build tools: `javac`, `keytool`, `aapt`, `dx` (or `d8`), `zipalign`, `apksigner`.
- Android platform jar (`ANDROID_JAR`) and framework-res jar (`ANDROID_RES`). On Termux the
  build script uses its default locations; on a standard SDK set `ANDROID_HOME` or pass the
  two variables explicitly.

### Commands

```sh
./native/build.sh     # rebuild probe, patchinit, propset, defex_unlock.ko
./app/build.sh        # builds app/build/a52s-root.apk
```

`app/build.sh` copies any fresh native outputs into `app/assets/` before packaging.
If you skip `native/build.sh`, the prebuilt assets already in `app/assets/` are used.

The build script generates a local signing keystore at `app/keystore/` if none exists
(ignored by git). You can supply an existing one:

```sh
KEYSTORE=/path/to/key.keystore KS_PASS=... KS_ALIAS=... ./app/build.sh
```

Install with `adb install -r app/build/a52s-root.apk`. The signed APK from the original
build is in [`release/`](release/) with `SHA256SUMS`; it was signed with a key that is not
committed, so rebuilding without that key produces an APK with a different signature
(uninstall the old app first, or sign with your own key).

### Notes on native sources

- `probe` is built from `native/kgsl_krw_probe.c`, `native/endgame.c`, and `native/src/`.
- `patchinit` and `propset` are built from their standalone `.c` files.
- `app/assets/rootserv` and `app/assets/suc` are **prebuilt binaries only**; their original
  C source was not recovered.
- The exploit targets Qualcomm's KGSL driver (`/dev/kgsl-3d0`), so it is inherently
  Adreno/Qualcomm-specific.

## Usage

Open **A52s Root** and press **Run everything** (or run the three steps in order). The app
checks for at least ~1.2 GB of available memory before starting the spray and allows one
exploit attempt per boot. If it fails or asks for a reboot, reboot the phone before trying
again. The exploit process can panic the kernel if the stale KGSL mapping is torn down
badly — save your work and expect occasional reboots.

The APK requests no `INTERNET` permission.

## Repository layout

```
app/       Android app sources, manifest, scripts/assets, and APK build script
native/    C sources for the exploit, endgame, patchinit, propset, and DEFEX module
release/   Signed v1.0 APK and its SHA-256 checksum
```

## Security and legal notes

- Root here means device-wide SELinux permissive mode, a world-writable command channel
  under `/data/local/tmp`, and an unauthenticated `su` client. Do not treat a rooted boot as
  a secure environment.
- The exploit relies on an unpatched kernel (CVE-2023-33107); it is intended for your own
  device, research, and testing. Check local laws before use.
- Credits: CVE-2023-33107 analysis by Google Project Zero; original exploit base from
  `Risuntsy/CVE-2023-33107_xperia`. Licensed under Apache-2.0 (see `LICENSE`).
