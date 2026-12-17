# RootMyA52S 1.0: application architecture and CVE-2023-33107 analysis

**Audit date:** 2026-12-16
**Subject:** `com.a52s.root` version `1.0` (version code `1`), built and installed on a Samsung Galaxy A52s 5G (`SM-A528B`)
**Artifact reviewed:** `release/a52s-root-v1.0.apk`, SHA-256 `2ff05c0a3499fc4c4f361df2231c6c7fe7054ae1be59829ede56262e0c3877d9`
**Scope:** static review of the app, its bundled scripts and native source, plus read-only inspection of the device state. This is a security analysis, not a build or exploitation guide. It deliberately omits payload parameters, kernel offsets/layouts, and exact byte values that would turn the report into a reproduction recipe.

## 1. Executive summary

A52s Root is a single Android app that packages a target-specific Qualcomm Adreno/KGSL kernel exploit and several mechanisms for making the resulting root access convenient:

1. **Get root** starts a native `probe` binary from the app's private data directory. The source and prior log describe a CVE-2023-33107-derived KGSL technique that obtains kernel memory access, changes SELinux enforcement state, and assists in changing how Android's `init` launches a service. The intended result is for `init` to run a bundled shell script as `uid=0` in the `u:r:shell:s0` domain. The chain was not re-run as part of this audit.
2. **Disable DEFEX** loads a prebuilt kernel module, `defex_unlock.ko`, to relax Samsung's DEFEX executable-file restrictions for the current boot. It is optional for the app's own `su` front end but matters for apps that execute native helpers from writable storage.
3. **Install su** exposes a small shell-script `su` client by bind-mounting a copy of `/system_ext/bin` with that client added. It is a facade over the root command service, not a full Magisk installation.
4. **Run everything** performs those steps in order. Each accepted action runs on a background thread; a shared `busy` guard is intended to prevent overlap. A foreground service and partial wake lock try to keep the process alive during the work.

The compiled manifest contains **no `INTERNET` permission**. No remote endpoint or advertising/analytics integration was identified in the reviewed source and strings. That is not an exhaustive malware clearance: the native assets were not fully reverse-engineered, source-to-binary equivalence was not established for every component, and privileged commands are not confined by the app's original manifest permissions. Native components use local Unix sockets. The intended root path makes SELinux permissive globally and sets up a root command service. The shell file-command queue has no caller check; the unavailable native socket-server source leaves any socket-side peer check unverified.

CVE-2023-33107 is a **CWE-190 integer-overflow vulnerability**, not fundamentally a reference-counting use-after-free. The app's comments often call the overall sequence a “KGSL race”, “KGSL UAF”, or “use-after-free”; those terms describe the corrupted IOMMU mapping and freed pages exploited downstream. The initial defect is a wraparound in Qualcomm's shared-virtual-memory overlap calculation. The Android build installed on this device reports security patch level **2022-11-01**, before the December 2023 Android fix (2023-12-05 patch level), and the app hardcodes layout knowledge for exactly this kernel build.

The app's identity, signature, contents, installed-copy hash, and device state were checked. At inspection time, the boot had root/permissive state and a running root service, but the probe PID recorded in its anchor was gone; its log records that it had reached the parked-engine milestone earlier. The exploit was not replayed, and no reboot, reinstall, or controlled end-to-end run was performed. Exploit-path details below are based on source, logs, and the cited documentation rather than a run conducted for this audit.

## 2. What the app actually is

### 2.1 Package and signing identity

`aapt dump badging` and `apksigner verify --verbose` give the following:

| Property | Value |
|---|---|
| Package | `com.a52s.root` |
| Version name / code | `1.0` / `1` |
| App label | `A52s Root` |
| Min SDK | 26 |
| Target SDK | 28 |
| Compile SDK | 33 |
| Native libraries in `lib/` | None; no JNI library is packaged |
| Signing | APK Signature Scheme v2 and v3, one signer; v1 verification reports false |
| ZIP integrity | Passes CRC check; one `classes.dex` |

The reviewed APK and the installed `/data/app/.../com.a52s.root-.../base.apk` were byte-identical and both matched the SHA-256 above.

The APK was signed with a project key that is not included in this repository. A fresh local build generates a different key unless a matching keystore is supplied, so it cannot update an installation signed with the release key. The signing key for the published APK is not available in the repository.

### 2.2 Manifest and exposed surface

The manifest declares:

- `WRITE_EXTERNAL_STORAGE` (with its implied read permission), `FOREGROUND_SERVICE`, `POST_NOTIFICATIONS`, and `WAKE_LOCK`. The APK declares no `INTERNET`, `ACCESS_NETWORK_STATE`, location, contacts, SMS, or camera permission.
- One launcher `MainActivity`, `exported="true"`, with a normal `MAIN`/`LAUNCHER` intent filter. There are no exported receivers or providers.
- One `WorkService`, `exported="false"`.
- `android:allowBackup="false"`.
- No application icon resource, and no XML layout files: the entire interface is built programmatically in Java.

`targetSdkVersion="28"` is deliberate according to source comments, which state that it keeps the process in the `u:r:untrusted_app_27` domain and permits execution of binaries from app data. The process domain was not independently observed during execution, so this remains a source explanation rather than a measured fact. The low target SDK also preserves legacy external-storage behavior on Android 13, matching the direct `/sdcard/...` paths used by the app; the package dump confirms legacy-storage flags and granted storage/media permissions.

No runtime permission request was found in the Java source. The package dump showed storage and notification grants on the inspected installation, but those grants do not establish that the app works or predict permissions on a fresh installation. Android 13 does not require `POST_NOTIFICATIONS` merely to launch a foreground service, although the service must supply a notification and denial changes its visibility. For apps targeting API 32 or lower, Android controls notification-prompt timing; the absence of an explicit request in Java does not establish that no system prompt can appear.

### 2.3 Bundled components

The APK's `assets/` contains text scripts and six ELF assets. None is a conventional `lib/<abi>/*.so` JNI library; they are binaries copied into writable directories and executed or loaded later.

| Asset | Size | Role |
|---|---:|---|
| `probe` | 107,880 bytes | AArch64 PIE executable; contains KGSL exploitation logic and compiled endgame routines. |
| `patchinit` | 10,520 bytes | AArch64 helper that walks `init`'s page tables and edits service-argument strings in its user-space memory. |
| `propset` | 7,608 bytes | AArch64 helper that talks the Android property socket protocol directly. |
| `defex_unlock.ko` | 8,352 bytes | Prebuilt, version-matched Samsung DEFEX kernel module; ELF relocatable object/kernel module. |
| `servant.sh` | 4,241 bytes | Root command-loop script started by `init`; reads/writes control files under `/data/local/tmp`. |
| `su` | 7,101 bytes | Shell-script `su` front end staged into `/system_ext/bin` through a bind mount. |
| `rootserv` | 16,944 bytes | AArch64 native helper for an event-driven/socket mode of the root service. |
| `suc` | 7,776 bytes | AArch64 native client used by the `su` script to talk to `rootserv`'s socket. |
| `defex.sh` | 1,428 bytes | Loads the DEFEX module and interprets its kernel-log verdict. |
| `install-su.sh` | 2,185 bytes | Stages `su`/`rootserv`/`suc` and bind-mounts a modified `/system_ext/bin`. |

The port's Java and native source is under `app/src/` and `native/`. The exploit derives from the public `Risuntsy/CVE-2023-33107_xperia` project, with A52s-specific target data and an in-process endgame. The original C sources for `rootserv` and `suc` were not recovered; those assets are prebuilt binaries. The APK build refreshes `probe`, `patchinit`, `propset`, and `defex_unlock.ko` from `native/`, while `rootserv`, `suc`, and the scripts remain packaged assets. The audit of `rootserv` and `suc` is therefore limited to ELF metadata, imports and strings, scripts, and observed runtime files rather than complete source.

## 3. Target device and compatibility boundaries

The inspected device reports:

| Property | Observed value |
|---|---|
| Model | `SM-A528B` |
| SoC | `SM7325` (system property; Samsung identifies the A52s 5G as Snapdragon 778G) |
| Fingerprint | `samsung/a52sxqxx/a52sxq:13/TP1A.220624.014/A528BXXU1DVK5:user/release-keys` |
| Android release | 13 |
| Kernel release | `5.4.147-qgki-25280849-abA528BXXU1DVK5` |
| Reported security patch | `2022-11-01` |
| Verified boot state / flash lock property | `green` / `1` |
| SELinux at inspection | `Permissive` |

The target profile in `native/src/targets/a52s-dvk5/target.h` is built around that same model, fingerprint, kernel release, and a specific set of kernel structure offsets. `MainActivity` also hardcodes a link-time symbol address for the kernel task walk; the prebuilt module embeds a `vermagic` string for the exact `DVK5` kernel and kernel-module CRC expectations.

This is not a generic Android root tool. No runtime model/firmware comparison was found in the reviewed active path. Target strings are stored in the profile; the broader inherited entry point prints some of them, but the app probe uses its own entry point and compiled layout. Other firmware can have incompatible layouts. This establishes the intended target and supporting observations, not comprehensive “known-good” certification, a measured success rate, or support for every Snapdragon 778G device.

The old reported patch level is consistent with the device lacking the December 2023 fix. That alone is not a binary-level proof that every relevant patch is absent, because vendors can backport fixes without changing the displayed date. The target-specific exploit constants and the live state show why this build is the intended one.

## 4. Application architecture and interface

### 4.1 UI lifecycle

`MainActivity` extends plain `Activity` and constructs a `FrameLayout` containing an animated `AuroraView` background and a `ScrollView` of cards and a monospaced log. `AuroraView` draws a vertical gradient and two drifting radial glows on a hardware-accelerated view layer; `RingView` draws a status ring with `IDLE`, `BUSY`, `DONE`, and `FAIL` states and invalidates itself while busy. Neither uses XML resources or bitmaps.

The four tappable cards are created in `MainActivity.onCreate()`:

- **Get root** → `doRoot()` / `rootChain()`
- **Disable DEFEX** → `doDefex()`
- **Install su** → `doSu()`
- **Run everything** → `doAll()`

Small status pills at the top summarize the app's root, DEFEX, and `su` checks. The log receives native probe output through a drain thread, native helper summaries, and the app's own annotations. `refreshStatus()` runs after each worker finishes and on activity creation.

### 4.2 Worker serialization and lifespan handling

All four actions use `bg(RingView, Runnable)`. It keeps one `busy` boolean, sets it on the UI thread, starts the foreground `WorkService`, acquires a 600-second non-reference-counted partial wake lock, and starts a new `Thread("step")`. The `finally` block clears `busy`, releases the wake lock, stops the foreground service, sets the ring to `DONE` or `FAIL`, and refreshes status pills. A second tap while busy prints `another step is running` and returns.

`WorkService` is a minimal foreground service. On start it creates a low-importance notification channel with sound/vibration disabled, calls `startForeground()` with an ongoing notification whose content intent opens `MainActivity`, and returns `START_STICKY`. On the app's stop action it calls `stopForeground(true)` and `stopSelf()`. The comments explain why: Samsung's freezer can suspend a backgrounded app, and the probe holds a live corrupted KGSL mapping that must not be left half-finished. A notification is therefore part of normal execution, not an optional progress indicator.

Three implementation details matter when interpreting the UI:

1. **A green ring means “the worker returned”, not “the step succeeded.”** The individual action runnables catch exceptions and log `FAILED: ...`; `doAll()` also returns normally after a failed intermediate stage. Since no exception escapes `body.run()`, `bg()` sets the ring to `DONE` even when the log says root failed or an install did not report success. Only an uncaught `Throwable` outside those catches sets `FAIL` or `RingView.FAIL`.
2. **`doRoot()` does not throw on a failed verification.** `rootChain()` returns after logging missing/stale output or failed patch steps, so the caller sees normal completion.
3. **`restartRootApps()` is a narrow kill list.** It looks for two ZArchiver package names, sends `SIGKILL` to matching PIDs through the root servant, and logs “restarted”, although it does not relaunch them. This is a workaround for root-detection caching and does not affect other root apps.

The shared `busy` flag is a plain, non-`volatile` boolean. The UI checks it on the main thread; the worker clears it on its own thread and then posts a UI update. This is an unsynchronized read/write in the Java memory model. A stale read could leave the UI rejecting a tap after the action has finished; because the worker clears the flag only after its action body completes, this code review does not establish that actions can overlap. No such failure was reproduced.

`AuroraView` has a minor performance/comment mismatch: its class comment says `onDraw()` avoids allocations, but `drawGlow()` constructs two new `RadialGradient` objects per frame. This is a UI performance issue, not a root-path defect.

The wake lock is released in `finally`, but native helper execution has no per-step timeout around `patchinit`/`propset` reads in the same way that `Servant.run()` has a budget. A hung native helper can therefore hold the worker until the user force-stops the process; the 600-second wake lock is not an execution deadline.

## 5. How “Get root” works

The root path has five distinct parts: target-specific KGSL exploitation, kernel memory access and SELinux changes, an `init` argument rewrite, triggering an existing service path, and a root script that provides a command interface. They are deliberately separated across `probe`, `patchinit`, the app, and `servant.sh`.

### 5.1 Guards and staging

Before running anything, `rootChain()` checks two boot-scoped guards:

- The app's `/sdcard/.a52s_last_boot` marker stores `/proc/sys/kernel/random/boot_id` after a successful engine creation. It lives on shared storage so uninstalling the app does not clear it.
- The probe's private `files/kgsl_last_boot` marker is checked by the app before launch. The native `guard_single_run()` also takes an exclusive nonblocking `flock` on `files/kgsl_run.lock`, compares the current boot ID with `kgsl_last_boot`, and writes the current boot ID **before** attempting. A failed attempt therefore consumes the guard until reboot; the app checks this and tells the user to reboot rather than launching a probe that will refuse.

The app also reads `/proc/meminfo` and refuses to launch when available memory is below a 1,200 MB threshold (if a numeric value is available). Comments say the child spray needs on that order of memory. This check is a resource safeguard, not an exploit precondition.

`stageAll()` creates `/sdcard/.a52s`, copies the module, scripts, and `su`-side native helpers there, and copies `servant.sh` to `/sdcard/rs`. The short `/sdcard/rs` path is intentional: the original comment explains that it must fit in a fixed-size `init` argument slot previously occupied by a longer service option. The interpreter reads the shell script, so the shared volume's `noexec` property does not prevent `/system/bin/sh` from running it. The app then copies `probe`, `patchinit`, and `propset` into its private `filesDir` and starts the probe with that directory as its working directory.

**Fresh-install execute-bit risk.** `copyAsset()` creates/truncates the destination and calls only `dst.setReadable(true, false)`; it never calls `setExecutable()`. A newly created file normally lacks execute permission, so the subsequent `ProcessBuilder` launches of `probe`, `patchinit`, and `propset` can fail with permission denied if those files start without an executable bit. On the inspected device, those three files under `/data/user/0/com.a52s.root/files` are `-rwxr-xr-x`. The source does not explain how they acquired that mode; prior mode preservation or external setup are possibilities, not verified facts. The APK's `extractNativeLibs` setting does not help because these helpers are assets, not packaged JNI libraries.

### 5.2 Native probe: from KGSL corruption to kernel read/write

The shipped `probe` retains file symbols for `kgsl_krw_probe.c`, `addr_limit_route.c`, `endgame.c`, and `target_profile.c`, plus function symbols such as `main` and `exploit_main`. The probe source includes `main.c` after renaming its entry point; this does not create a separately verified `main.c` file symbol. The APK's `probe` is byte-identical to `app/assets/probe`, but this is not a reproducible-build attestation. The custom `main(void)` in `kgsl_krw_probe.c` prepares the kernel read/write engine and calls the in-process endgame; it does not call the renamed `exploit_main`. The inherited `main.c` route and `su_runtime` symbols in the ELF do not establish that every inherited mode is exercised by this launcher. The following flow is supported by the source, symbols, and prior progress log:

1. **Arrange the KGSL mappings and win the race.** It opens `/dev/kgsl-3d0`, allocates GPU objects for a vulnerable region, an overlapping mapping, and a placeholder, and performs the wrapping user-address mapping that triggers CVE-2023-33107. The probe retries the race with varying timing, then frees an affected GPU object while the IOMMU still has stale page-table entries. The details are in `native/src/main.c` and the Project Zero analysis cited in §6.
2. **Pressure the driver and reclaim pages.** It drains the KGSL pool and forks a large number of child processes whose `task_struct` allocations can reclaim the freed physical pages. The source also applies a memory floor and checks several task identity fields rather than trusting a single marker. GPU commands are then submitted to the still-valid IOMMU mappings to read and write the reclaimed pages.
3. **Turn one reclaimed task into a kernel read/write service.** Once it finds a child's `task_struct` through the dangling GPU view, the probe overwrites that child's `addr_limit` (the kernel's user/kernel address boundary) with `KERNEL_DS`. On this kernel, I/O syscalls with `KERNEL_DS` treat buffers as kernel pointers. The selected child is woken through shared memory and enters a loop serving kernel reads/writes through inherited file descriptors; it does not perform ordinary logging or syscalls with user pointers. The parent now has an arbitrary kernel read/write path through a shared-memory request slot and the helper's file descriptors.
4. **Finish in-process.** `endgame_run()` walks the kernel task list from the probe's own task to `init_task` and `init`, derives the KASLR slide by checking `init_task->real_cred` against the known `init_cred` address, and sanity-checks the slide against `selinux_enforcing`. It reads the runtime linear-map base from `memstart_addr`. It then clears the kernel's SELinux enforcement flag and also updates the SELinux status page that user-space `libselinux` reads, because `init` and other long-running processes cache part of their enforcing state. `getenforce` reading `Permissive` is therefore backed by both kernel state and updated user-space-visible state, not merely a shell command trick.
5. **Publish an anchor and park.** On the success path, the probe atomically writes `files/anchor` with its own PID, slide, state-array location, and a few related values, then deliberately sleeps forever. Exiting would unwind the corrupted KGSL mappings; the comments state that teardown can reset the SoC. `patchinit` uses the anchor to talk to the probe's shared state through `/proc/<probe pid>/mem`, which the same-UID app process can access while that probe is running.

`addr_limit_route.c` also contains a legacy credential-writing route inherited from the upstream project, but it is not the route used by this app's endgame. The app's probe does not modify `cred` fields to gain root; it uses kernel memory access to make SELinux permissive and arrange an `init` handoff. Credential-write diagnostics and inherited helper paths should not be confused with the active in-process `endgame.c` packaged in the APK.

### 5.3 Patching `init` and starting the root servant

The app waits up to 240 seconds for `files/anchor` to contain a `slide`, or until the child exits. On the intended producer path, publication follows successful endgame processing. The app treats that field as its readiness signal and then writes its boot marker; file presence alone is not independent proof of kernel state. Deletion of a pre-existing anchor is attempted but its return value is ignored.

The app assumes an Android `init` service named `snapuserd_proxy` is available; the inspected device reports `init.svc.snapuserd_proxy=running`. The effective service declaration was not located for inspection. The app does not rewrite an on-disk system partition or patch kernel text. Instead it runs `patchinit` repeatedly. This helper:

- Receives engine information as command-line arguments from `MainActivity`, which reads the anchor. `patchinit` does not itself parse the anchor file. It uses that information to communicate with the engine and locate `init`.
- Walks `init`'s page tables to find the physical pages backing `init`'s own user-space mappings.
- Finds and replaces a small number of argument strings in those mappings: the executable/helper path, the shell command, the short handoff argument that becomes `/sdcard/rs`, and the SELinux label used for the resulting service. It only patches a replacement when it fits within the original string's allocated slot, and returns success only if at least one match was patched.
- Prints `MATCH`/`SUMMARY` lines, which the app forwards selectively to its log.

`patchinit` is driven by the app process, not by root. It has kernel read/write access only because the parked probe exposes the engine. The source comments say target SDK 28 is intended to select `untrusted_app_27`, but that app process domain was not directly observed during this audit.

The app next invokes the native `propset` helper, which connects to Android's property-service Unix socket and sends the legacy `PROP_MSG_SETPROP` format. A zero exit status means the helper connected and wrote the expected byte count; it receives no acknowledgement of service startup. The intended earlier SELinux changes remove an access obstacle, but do not guarantee that `init` accepts the request or launches the intended service. The source comments explain a preference for a direct client over toolbox; invoking `propset` still creates a child process, so this does not eliminate process spawning.

On the intended successful path, `init` starts the service using the modified arguments. The servant writes identity, enforcement mode, and process context to `root_id`. After three seconds, the app checks that this file is not more than two seconds older than the trigger and looks for `uid=0` and `u:r:shell:s0`. This is a startup witness, not authenticated proof: the file is made world-writable, and neither its text nor its timestamp establishes a live responding process. Separately, `doSu()` and `doAll()` attempt an actual identity command through the installed client from the app process; those checks were not exercised during this audit.

At inspection time, the boot showed the resulting state: `root_id` contained `uid=0(root)`, `Permissive`, and a shell context; `/system_ext/bin/su` existed; the `defexoff` module was loaded; and `/data/local/tmp/su.sock` existed with root ownership and mode `srw-rw-rw-`. These artifacts were consistent with a previous run of the chain on that boot and were not created or refreshed during the audit.

## 6. CVE-2023-33107 in depth

### 6.1 Identifier, severity, and status

| Attribute | Published information |
|---|---|
| CVE | **CVE-2023-33107** |
| Assigning CNA | Qualcomm, Inc. |
| Published | 2023-12-05 |
| Title | Integer Overflow or Wraparound in Graphics Linux |
| CNA description | Memory corruption in Graphics Linux while assigning a shared virtual memory region during an IOCTL call |
| Weakness | **CWE-190: Integer Overflow or Wraparound** |
| CVSS 3.1 | **8.4 High** — `AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (CNA score) |
| Products | Qualcomm lists the Snapdragon 778G 5G Mobile Platform among many affected chipsets; Samsung specifies the A52s 5G as Snapdragon 778G (SM7325). Actual affectedness of this vendor kernel is not established solely by the SoC name. |
| Android bulletin | Android Security Bulletin, December 2023; A-299649795 / QC-CR#3611296 appears under the **2023-12-05** patch-level section |
| Exploitation status | CISA Known Exploited Vulnerabilities catalog entry added 2023-12-05, due 2023-12-26 |
| Public detailed analysis | Google Project Zero, “CVE-2023-33107: Qualcomm Adreno GPU KGSL_IOCTL_GPUOBJ_IMPORT integer overflow”, by Benoît Sevens and Jann Horn |

The Android bulletin notes indications that this CVE, along with CVE-2023-33063 and CVE-2023-33106, may have been under limited, targeted exploitation. Project Zero says its analysis was informed by an exploit sample. That is public threat context; the app reviewed here is a separate, locally installed root tool.

### 6.2 Root cause

Qualcomm's KGSL driver manages GPU virtual memory and Shared Virtual Memory (SVM), where user-space addresses, GPU addresses, and IOMMU mappings are related by the driver. The vulnerable path is driven from user space through `IOCTL_KGSL_GPUOBJ_IMPORT` with the user-address memory type, or through a similar path in `IOCTL_KGSL_MAP_USER_MEM`.

When those paths set up an SVM region, `kgsl_iommu_set_svm_region()` checks whether a requested address range overlaps existing entries in an IOMMU red-black tree. The validation helper `iommu_addr_in_svm_ranges()` checks that the start address and `gpuaddr + size` each lie in the expected SVM windows. It does not verify that the computed end address is greater than the start address. A user-supplied size can therefore make `gpuaddr + size` wrap in 64-bit arithmetic, so the end appears to be below the start while passing the range checks.

`kgsl_iommu_set_svm_region()` temporarily inserts this bogus wrapped range into the tree. A second thread concurrently requests an `mmap()` of an object whose range overlaps the original mapping. Normally the overlap check would reject it, but the malformed tree and comparison logic can cause the lookup to miss the overlap and insert a second range. The oversized bogus mapping subsequently fails and its tree entry is removed; separately, the overlapping object's later page-table map fails and its error cleanup incorrectly unmaps a range that includes an already-existing PTE belonging to the original GPU object.

The important downstream interaction is in the IOMMU page-table mapping code. When mapping the overlapping range, errors from `arm_lpae_init_pte()` were not checked before the mapped-entry count was incremented. On failure, cleanup unmapped entries that included the first PTE of the original object, even though that PTE already existed. Freeing the original GPU object then walked its mapping in a way that stopped at the missing first entry, so it freed the backing pages without deleting the remaining IOMMU PTEs. This is the source of the app's “UAF” terminology: user space no longer owns the GPU object and the physical pages have been returned to the kernel allocator, while stale GPU/IOMMU mappings still point at them.

To exploit the stale view, the freed pages are pressure-reclaimed into the normal page allocator and reclaimed as kernel objects. The public Project Zero analysis used sprayed `task_struct` objects. GPU commands through the dangling IOMMU entries can read and write the reclaimed pages even though the CPU kernel now uses them for task structures. The app's probe does exactly this class of reclaim and scan: it looks for its child processes' task metadata and then uses a GPU instruction stream to access the corresponding fields. Writing the address-limit field is what turns the GPU page access into a broader kernel read/write capability.

So there are two related bugs and a multi-stage corruption chain:

1. **Primary CVE defect:** unchecked 64-bit wraparound when validating an SVM range, allowing a bogus tree entry during a race.
2. **Contributing mapping bug:** failure to check a page-table initialization result, which turns the overlap into wrongly deleted IOMMU PTEs.
3. **Exploit consequence:** freed pages remain GPU-readable/writable and can be reclaimed as kernel objects, yielding memory corruption and arbitrary kernel access.

Calling the entire thing “KGSL UAF” is a description of the weaponizable state, not the CWE assigned to the root cause. It is more precise to say “CVE-2023-33107, an integer overflow leading to stale IOMMU mappings and use-after-free of backing pages”.

### 6.3 Fixes and why they close the route

The primary Qualcomm/CodeLinaro fix is commit `d66b799c804083ea5226cfffac6d6c4e7ad4968b`, titled **“msm: kgsl: Prevent wrap around during user address mapping”**. It computes `end = gpuaddr + size` once and rejects a mapping when `end <= gpuaddr`, which catches both wraparound and zero-length degenerate ranges before any tree insertion.

A second commit, `de59b74d74c7b523b116cf1149a1111ceb56f6a0`, titled **“iommu: Fix missing return check of arm_lpae_init_pte”**, checks the return value of the PTE initialization call and avoids counting a failed initialization as a successfully mapped entry. Project Zero notes that this companion fix breaks the particular exploit technique because the failed overlapping map no longer causes the first original PTE to be removed during error cleanup.

The device reports patch level `2022-11-01`, well before the Android bulletin's `2023-12-05` patch level. This is a strong indicator that the public fix was not included through the declared Android patch level, not a conclusive audit of the vendor kernel binary: an OEM can backport fixes independently. The tool's compiled profile and prior-success log are supporting evidence that the targeted driver behaved as expected on this build, but the previous run was not independently reproduced here.

### 6.4 Provenance of the app's implementation

The upstream project is a Sony Xperia 5 II root implementation using the same CVE class on a different Qualcomm platform and kernel. The A52s port retains the KGSL race/reclaim approach but adds:

- target offsets and kernel symbol data for the `SM-A528B` `DVK5` 5.4.147 QGKI kernel;
- the in-process `endgame` that derives the slide, clears SELinux, and publishes the anchor;
- `patchinit`, which uses the engine to edit `init`'s user pages and service arguments;
- the `servant.sh` command loop, the `propset` service trigger, and a root shell context that is not a normal app-installed `su`;
- the prebuilt DEFEX module and the bind-mounted `su` client.

The packaged `probe` is byte-identical to `app/assets/probe`. Its symbols support the association with the published `native/` source, but do not constitute a reproducible-build attestation. The endgame source is `native/endgame.c`; `native/src/` also contains inherited code paths not exercised by the app-specific probe entry point. Descriptions here follow that entry point and its callers rather than assuming every compiled function or source comment belongs to the active flow.

## 7. The root command plane

### 7.1 `servant.sh`

`servant.sh` is the interface installed and started by the `init` service. It runs as root in `u:r:shell:s0` and writes `/data/local/tmp/root_id` before entering its loop. Its comments identify it as version 5 and describe the improvements over earlier versions: FIFO wakeups instead of CPU-burning short polling, a FIFO read return-code fix, and client-side locking around a single command/output slot.

Its protocol is file based:

- `/data/local/tmp/cmd2` holds a command line.
- The loop copies `cmd2` to `/data/local/tmp/run2` before executing it, truncates `cmd2` and `out2`, runs `/system/bin/sh` on the copy, and writes stdout/stderr to `/data/local/tmp/out2`.
- `/data/local/tmp/done` contains a monotonically increasing completion counter. Clients remember the previous value, write a command, wait for `done` to change, then read `out2`.
- `/data/local/tmp/.rs_wait` is an optional FIFO. Clients write a short line to wake the script immediately; the script falls back to a two-second timeout if the FIFO is unavailable.
- `/data/local/tmp/.rsl/busy` is a directory used as an atomic `mkdir` lock shared by `Servant.java`, the `su` script, and other clients. A lock older than 30 seconds can be stolen. If the lock root is unavailable, clients proceed unlocked rather than failing.
- The script chmods its control files to world-readable/writable (`0666`), creates the lock root `0777`, and makes the FIFO `0666` where possible. It also keeps running when DEFEX blocks root execution of native binaries by serving commands entirely in shell.

If `/sys/module/defexoff` exists and `/data/local/tmp/rootserv` is executable, the script hands off once to the native `rootserv --preserve-done` mode. `rootserv` contains `inotify` and Unix-socket strings (`su.sock`, `cmd2`, `done`). The shell `su` client tries `/data/local/tmp/suc` against `su.sock` when DEFEX is off or when it is not already root, and otherwise falls back to the file queue. Because the original source for `rootserv` and `suc` was not recovered, their exact framing and concurrency policy cannot be fully audited from this tree; their names, usage strings, symbols, and live sockets establish the broad transport design.

`Servant.java`'s `run(String, budgetMs, Log)` takes the shared lock when available, records the previous `done` value, writes the command, bumps the FIFO if present, polls `done` every 10 ms until the budget expires, and reads all of `out2` when the counter changes. `runLogged()` also mirrors output to the app log. This is a root-shell command API available to any process able to traverse `/data/local/tmp` and open its world-writable control files. The files are `0666`; directory traversal and filesystem rules still apply, but there is no app-level caller check in this queue path.

### 7.2 What the status pills actually mean

`Servant.isUp()` does not inspect a running process, connect to a root daemon, or call `su -c id`. It checks that `cmd2` is writable, `out2` and `done` are readable, and `/data/local/tmp/root_id` exists. It then tries a boot-ID witness at `/data/local/tmp/.a52s_root_boot`; if that does not match or cannot be read, it falls back to comparing `root_id`'s modification time with an approximate boot wall-clock time (`now - elapsedRealtime`), allowing a five-second margin. `Servant.noteRoot()` attempts to write the witness after `verify()` sees `uid=0` and `u:r:shell:s0`, but silently ignores write errors.

This is a stale-file heuristic, not proof of a live root service. The files survive in `/data/local/tmp` across reboots and can be left by previous runs; the app itself cannot use normal process inspection in its domain. On this device, `/data/local/tmp` is `0771 shell:shell`, so the app UID cannot create `.a52s_root_boot` there using ordinary DAC permissions. The witness file was absent when inspected, consistent with `noteRoot()`'s ignored write failing; the code therefore depends on the timestamp fallback in this observed configuration. The check can misclassify a file left over or modified by another local process, and a successful `isUp()` does not mean the subsequently submitted command executed correctly. Similarly:

- `Servant.defexOff()` only checks whether `/sys/module/defexoff` is a directory. That says a module with that name is loaded; it does not independently verify that rules are disabled for a particular process.
- `Servant.suInstalled()` only checks `File("/system_ext/bin/su").canExecute()`. It does not prove the file is the expected script, that it is bind-mounted from the intended staging directory, or that executing it yields root.
- `verify()` does check freshness and the expected root identity, which is stronger than the pills, but `rootChain()` still returns normally after a failed check.

The design is therefore best understood as convenience status indicators around a stateful, privileged debugging mechanism, not as a security boundary or authoritative health check.

## 8. Optional components

### 8.1 DEFEX unlock module

Samsung DEFEX is an out-of-tree security feature that restricts which files privileged processes may execute, particularly binaries from writable/non-system paths. On this Samsung 5.4 kernel, the shipped `defex_unlock.ko` manipulates writable rule-loading state. Its own source comments say this makes safeplace/PED lookups permissive and causes integrity/immutable lookups to return “no violation”; describing it as affecting only two checks would be too narrow. The exact behavior of downstream Samsung DEFEX code was not independently tested.

`defex_data.c` describes a data-state approach instead of patching kernel text or read-only data. The implementation derives build-relative locations, changes writable rules-loading state, and reads that state back before logging success. Its comments say safeplace/PED queries then take an exception-like path and integrity/immutable lookups return “no violation.” This appears broader than just relaxing executable-path checks. Actual downstream enforcement semantics have not been independently established against matching Samsung DEFEX source or a complete behavioral test; the observed loaded module proves presence, not the exact scope of every enforcement change.

The module is not generic. It embeds:

- exact `vermagic` for `5.4.147-qgki-25280849-abA528BXXU1DVK5` and `SMP preempt mod_unload modversions aarch64`;
- module-layout and `printk` version CRCs;
- a minimal synthetic `__this_module` layout and a CFI-check stub that match this Samsung build;
- hardcoded link-time addresses for the DEFEX data fields.

`defex.sh` reports `MISSING` if its staged module file is absent. If the `defexoff` module directory already exists, it reports `OFF` immediately without a log check. Otherwise it attempts to clear the kernel ring buffer with `dmesg -c`, loads the module, and uses the `DEFEX OFF ok` log text to report `OFF`; the remaining path reports `FAILED`. The Java `REFUSING` branch is not produced by this version of the script. `doAll()` continues after a DEFEX result that does not report success, although an exception or hung command can still prevent continuation. Clearing the ring buffer is a real side effect of pressing this action; the audit did not execute it.

Because the module has no clean unload path in the ordinary flow and modifies live kernel data, it is a boot-scoped change with a significant blast radius for kernel stability or other Samsung security features. It is loaded in the inspected boot (`lsmod` shows `defexoff`, and `/sys/module/defexoff` is present). A reboot is the normal way that state disappears.

### 8.2 `su` installation and behaviour

`install-su.sh` is simpler than a conventional root manager:

1. It copies `suc` and `rootserv` from `/sdcard/.a52s` into temporary staging names under `/data/local/tmp`, sets ownership/mode, verifies that the staged copy is non-empty, and renames them into place. Those files then let the servant hand off to the socket-based native helper when DEFEX is off.
2. If `/system_ext/bin` is already a mount point, it tries to unmount it first.
3. It removes and recreates `/data/local/xbin2`, copies the contents of `/system_ext/bin/.` there, writes the staged `su` script into the copy, sets it `0755` and `root:root`, and bind-mounts `/data/local/xbin2` over `/system_ext/bin`.
4. It succeeds only if `/system_ext/bin/su` is executable after the mount, printing `RESULT: INSTALLED`.

The install script's bind mount shadows the system-ext directory without itself writing its backing image. Read-only inspection confirmed a mount at the canonical `/system/system_ext/bin` path backed by `/data/local/xbin2`; both visible `su` paths had matching device/inode numbers and matched the APK script hash. The claim that earlier overlayfs and writable remount attempts failed comes from comments in `install-su.sh`, not from tests performed here. Reboot normally removes such runtime mounts; that is not proof that all prior privileged activity elsewhere on the device is undone.

The installed `su` is explicitly modelled on Magisk's client shape but is not Magisk. It:

- answers `-v`/`--version` with the literal string `25.2:MAGISK` (or `SU_VERSION` if set), and `-h`/`--help` with its own usage. The app's `suVersion()` reads the staged script file and regex-matches that version string, so the displayed “version” is text scraped from the script, not a version embedded in a native `su` binary. The hardcoded version is there to make third-party root apps take their normal root code path. The `su_noversion` marker can suppress the version answer for compatibility with apps whose native fallback is DEFEX-blocked.
- Implements a limited argument parser: `-c`, `-s`, and `-` are consumed as special first arguments, and a first `0`, `root`, or `shell` token can be discarded. It joins the remaining arguments into a shell command; it does not establish complete conventional `su` user-selection semantics. If the resulting command is empty, it invokes `timeout 0.3 cat` on stdin.
- Has a `#@#` compatibility mode that performs at most 24 additional reads. Each invokes `timeout 5 cat`, and the counter is incremented by five per iteration rather than measured from a clock. These are total-duration timeouts for each `cat`, not inactivity-reset timers. Command execution and IPC can add arbitrary time, so “a 120-second persistent session with five-second idle timeouts” was inaccurate.
- Tries the native socket client when eligible; it falls back from that attempted client only for the specific status tested in the script. Other client statuses are returned rather than universally retried over files. On the file path, successful submission eventually reads output and returns zero even if completion never arrived; command failures and timeout can therefore appear successful. Full socket exit-status semantics remain unverified without a deeper audit of `suc`/`rootserv`.
- Attempts to append every command to `/data/local/tmp/su_log` on line 81 without checking the `su_log_on` gate that the preceding debug block uses. Depending on file ownership and permissions, this append may fail silently, but if the path is writable it records command arguments in plaintext. The comment claiming logging is opt-in is inconsistent with the actual unconditional append. Callers should not assume secrets passed to this `su` will stay out of local logs.

Most importantly, the `su` front end has **no user approval prompt, package allowlist, or per-request consent**. The shell file-queue path has no caller-authentication check: the app's Java client and the `su` fallback write arbitrary command text to control files that the root servant executes as shell commands. The observed `/data/local/tmp` directory is `0771 shell:shell` (traversable by others), while `cmd2` and related files are `0666`. A process with path access can use the file queue directly, without relying on `su.sock`. The socket path is separately `0666`, but whether the binary `rootserv` applies peer-credential checks cannot be established from its missing source. The inspected `su` script itself does not authenticate or ask for approval before sending a command.

## 9. Security assessment

### 9.1 Intended capability versus residual risk

The tool intentionally performs kernel memory corruption to obtain root. The visible design establishes substantial local exposure. No remote endpoint or telemetry mechanism was identified in the reviewed material, but the manifest and a string scan cannot prove the absence of a backdoor in all native behavior, particularly after root. The following assessment concerns the observable design rather than a malware-free certification:

- **SELinux becomes permissive device-wide.** Every process on the device gets the benefit of disabled mandatory access control, not just A52s Root. Android's app sandbox then relies largely on Unix DAC and kernel isolation rather than SELinux policy. This is a large increase in attack surface for every other installed app and for any local code execution bug.
- **The file-command queue is unauthenticated and ambient.** The servant executes queued text as root shell commands without checking the submitting app. Its world-readable/writable control files and lock directory are deliberate coordination mechanisms; any process able to traverse the path can submit a command. The separate native socket is `srw-rw-rw-`; its protocol-side peer checks are unknown because `rootserv` source is unavailable.
- **The exploit process is designed to remain parked, but was not running at inspection.** The source says the successful probe path must stay alive to keep its KGSL read/write engine from being torn down. At audit time, the PID recorded in `files/anchor` was absent from `/proc`, and no spray-child processes were found. The root servant, permissive SELinux state, DEFEX module, and `su` mount remained active. Interrupting a live chain is not safe; the one-run guards are reliability controls, not security boundaries.
- **Shared-storage staging has a conditional integrity risk.** Root-executed files are staged under `/sdcard/.a52s` and then consumed by `init` or `insmod`; the app does not verify their hashes before use. The directory was mode `2770` and owned by a different app UID plus `media_rw` at inspection. Cross-app write access was not tested, so mutability by another app is plausible but unconfirmed. Any process able to alter the staged scripts or module could substitute content later consumed with root authority. The file-command queue is confirmed unauthenticated; the native socket is world-writable, but its peer checks are unknown.
- **Signing-key handling remains important.** The release signing key is excluded from the public repository. Anyone who obtains that private key can sign an update Android accepts as the same `com.a52s.root` app; the key should be kept protected and the app identity rotated if it is compromised.

### 9.2 Reliability and correctness findings

The following are code-level findings from this audit, not claims that every one occurred during the live run:

| Finding | Effect |
|---|---|
| `copyAsset()` does not set execute permission | A fresh file without an existing execute bit may fail to launch as a native helper. The inspected copies are `0755`, but their mode history is unknown. |
| Green ring is not success | Caught failures still produce `DONE`; users must read the log or independently verify root. |
| Worker guard is not formally synchronized | `busy` is a plain boolean read on the UI thread and written by a worker. A stale read could reject a tap after completion; no overlapping-action failure was reproduced. |
| Status pills are existence/heuristic checks | Stale or crafted files can make root/DEFEX/su look present; they do not establish a live, correct service. |
| No runtime permission request in Java | A new install's storage grant depends on the installer/system permission flow. Notification permission affects Android 13 notification visibility; denial alone does not prevent starting a foreground service. |
| Defex result branch mismatch | The Java code checks for a `REFUSING` string that the current shell script never emits; rejected loads fall through to generic failure handling. |
| Unconditional `su` append | The script claims debug logging is opt-in but its command-log append is unconditional; if writable, it can retain sensitive command text. |
| Limited app-specific workaround | `restartRootApps()` kills only two Zarchiver package processes; it does not provide a general root-app refresh mechanism. |
| Boot guards persist imperfectly | The probe guard under app-private storage is removed by clearing app data/uninstalling, while only the successful-engine marker lives on `/sdcard`; the guards reduce accidental duplicate runs but should not be treated as tamper-proof safety constraints. |

### 9.3 Evidence collected

| Check | Result |
|---|---|
| Built APK hash | `2ff05c0a3499fc4c4f361df2231c6c7fe7054ae1be59829ede56262e0c3877d9` |
| Installed APK hash | Same hash; byte-identical copy |
| APK ZIP check | No CRC failures |
| Signature check | v2 and v3 verified; one signer; v1 not reported as verified |
| `probe` header | ELF64, little-endian, AArch64, PIE executable |
| Manifest permissions | No `INTERNET`; storage, foreground service, notifications, wake lock only |
| Device build | SM-A528B, Android 13, `5.4.147-qgki-25280849-abA528BXXU1DVK5`, fingerprint `A528BXXU1DVK5` |
| Reported security patch | `2022-11-01` |
| Live SELinux | `Permissive` |
| Live DEFEX state | `/sys/module/defexoff` present; `defexoff` in `lsmod` |
| Live root artifacts | Root-owned `/system_ext/bin/su` (7,101 bytes), confirmed bind-mounted from `/data/local/xbin2`; `/data/local/tmp/su.sock` (`srw-rw-rw-`); `/data/local/tmp/rootserv` executable and running; `root_id` reports root/Permissive/shell context |
| App private staging | `probe`, `patchinit`, `propset` currently `0755`; `anchor` and `krw_progress` exist, and `kgsl_last_boot` matches this boot ID. The PID stored in `anchor` is absent and no spray children were found. |
| Boot witness | `/data/local/tmp/.a52s_root_boot` absent; directory is `0771 shell:shell`, so app-UID creation is blocked by DAC and the code silently ignores the failure |
| Controlled exploit / reboot test | Not performed |

The stored progress log records `endgame: DONE`, `anchor published`, and `engine parked`; its timestamps and the matching boot guards support a previous successful run on this boot. Those records are mutable local artifacts, not independent proof of historical execution. At review time the recorded probe PID no longer existed while `rootserv` was running. The historical cause of the probe's disappearance was not established. Current process and enforcement observations support current root/permissive state, not a continuously live KGSL engine or a new exploitation run during this audit.

## 10. Trust assessment and claim-by-claim basis

This document is a static architectural and CVE analysis, not a complete binary audit or proof that the exploit remains live. The CVE root cause is strongly corroborated by Qualcomm's CNA record and bulletin, the Android bulletin, Project Zero's RCA, and the matching patch. The app path is supported by the installed APK, its Java callers, native symbols and source, scripts, and a prior-run progress log. Runtime findings are read-only snapshots; the saved probe PID was absent, and the historical cause of its disappearance is unknown.

| Claim | Assessment | Evidence and boundary |
|---|---|---|
| The installed package is `com.a52s.root` v1.0 and matches the reviewed APK | **Directly confirmed** | `aapt` metadata, signature verification, ZIP CRC test, and identical SHA-256 for built and installed APKs. |
| The intended target is the inspected SM-A528B / SM7325 / DVK5 kernel | **Confirmed target; compatibility unproven elsewhere** | Device properties and kernel release match `target.h`, probe asset, fixed Java symbol value, and module `vermagic`. No runtime model/fingerprint comparison was found in the app-specific entry point. Samsung identifies the A52s 5G as Snapdragon 778G (SM7325). |
| CVE-2023-33107 is an integer overflow that can create stale IOMMU mappings | **Strongly corroborated** | Qualcomm CNA CVE record and bulletin, Android's 2023-12-05 patch-level section, Project Zero's RCA, and matching KGSL code path in the port. The report summarizes the public analysis; it is not an independent kernel source audit. |
| The packaged probe implements this exploit family | **Strong source/binary correspondence; no rebuild attestation** | The APK's `probe` is byte-identical to `app/assets/probe`; its ELF symbols and published probe source show KGSL race/reclaim logic and `endgame` code. The APK was not rebuilt from source for this audit, and source-to-binary identity was not established for every line. |
| The app's root chain performs kernel access, changes SELinux state, patches `init` arguments, then triggers an init service | **Source-supported, not replayed** | `MainActivity.rootChain()`, `probe` symbols/log, `patchinit`, `propset`, and `servant.sh` support this design. No new run was launched during review. |
| SELinux is permissive and a root command service is currently active | **Directly observed at inspection time** | `getenforce`, `root_id`, `init.svc.snapuserd_proxy`, loaded `defexoff`, and the running `rootserv` process. These facts do not prove who started the chain. |
| The KGSL kernel read/write engine is currently alive | **Not supported by current process evidence** | The progress log records a prior `engine parked` message, but the PID in `anchor` no longer exists and no spray children were found. The current root service and permissive state outlive that process. |
| The app's boot-ID witness is written successfully | **Contradicted for the observed DAC setup** | `/data/local/tmp/.a52s_root_boot` was absent and its parent is `0771 shell:shell`; the app UID cannot create a file there using ordinary DAC. `noteRoot()` suppresses the write error, so the timestamp fallback is used. |
| A clean installation definitely fails to run its helper binaries | **Conditional risk, not demonstrated** | `copyAsset()` never sets execute permission. Current staged helpers are `0755`; their mode history is unknown. A newly created copy without execute bits would fail. |
| Other Android apps can modify `/sdcard/.a52s` on this device | **Unverified risk** | The FUSE directory was `2770`, owned by another app UID and `media_rw`. No second-app write test was run. Root consumes files from this path without hash verification, so write access would be consequential. |
| `rootserv` and `suc` are fully audited | **Not established** | Their shipped ELF files and strings were inspected, but corresponding source is absent from the recovered tree. Exact framing and socket authorization behavior beyond observed mode/scripts remain uncertain. |
| The installed `su` path is the bind-mounted script | **Directly confirmed** | `/proc/self/mountinfo` shows `/data/local/xbin2` mounted over the system-ext bin path; both visible `su` files share device/inode and the APK script hash. |
| No network or malicious behavior exists in any native code | **Not established** | The manifest lacks `INTERNET`, and no remote endpoint was found in reviewed Java/source/strings. Some ELF data contains an LLVM project build-metadata URL, not evidence of a network client. Native binaries were not exhaustively disassembled or dynamically monitored. |

Important qualifications include: the APK contains six ELF assets; `AuroraView` uses a hardware layer; the probe process was absent at inspection; the probe does not expose a separate `main.c` file symbol; `patchinit` receives anchor values from Java rather than parsing the anchor file; notification permission denial is not a foreground-service launch blocker; shared-storage tampering is conditional rather than demonstrated; and `root_id` is a writable startup witness, not authenticated proof of a live daemon. The patch-level inference and DEFEX scope are also qualified.

### Source anchors for independent checking

| Subject | Repository source |
|---|---|
| Manifest, target SDK, permissions, exported components | `app/AndroidManifest.xml:7-42` |
| UI actions, worker/ring behavior, foreground service and wake lock | `app/src/com/a52s/root/MainActivity.java:89-157, 381-452`; `WorkService.java:22-69` |
| Asset staging, boot guards, KGSL wait, init patch and verification | `MainActivity.java:459-507, 511-547, 607-735` |
| Root status, witness write and file-command protocol | `Servant.java:35-61, 119-193` |
| Packaged probe structure and endgame | `native/kgsl_krw_probe.c:173-341`; `native/endgame.c:69-224` |
| Target constants and the separate inherited native route | `native/src/targets/a52s-dvk5/target.h:4-46`; `native/src/main.c:2759-2799` |
| `init` memory patch helper and property client | `native/patchinit.c`; `native/propset.c`; `MainActivity.java:702-734` |
| Root-servant file queue and `su` interface | `app/assets/servant.sh:27-120`; `app/assets/su:12-200`; `Servant.java:119-230` |
| DEFEX module source and loader | `native/defex_data.c:1-38, 83-125`; `app/assets/defex.sh:19-49` |
| `su` bind mount | `app/assets/install-su.sh:18-71` |
| Build and signing setup | `app/build.sh:20-68` |

## 11. Limitations of this audit and recommendations

- The review covered the APK, Java, scripts, and published native source. It did not rebuild every native asset. The `rootserv` and `suc` ELF sources are unavailable, so their internal protocol is only partially verified.
- The exploit's low-level behaviour is attributed to the published CVE record/Project Zero analysis plus correspondence with the target-specific source. This report does not include the payload constants, addresses, or step-by-step trigger required to reproduce CVE-2023-33107.
- No app action, kernel race, reboot, or fresh installation was performed for this audit. Findings about fresh-install permissions and UI success reporting are static code conclusions; device-state findings are read-only observations.
- Current live root state proves the device has been modified this boot, not that the current APK's every optional step is healthy. In particular, stale control files can affect status heuristics.

### Recommendations

The following changes would reduce the identified risks:

1. Keep A52s Root on a dedicated test device with no sensitive accounts, and assume any device where it runs has lost SELinux separation and bears local unauthenticated root exposure. Reboot clears the observed in-memory state, module, and bind mount; it does not delete staged files or logs. Restore a verified stock image and confirm the vendor's fix status rather than relying on the SoC name alone.
2. Never execute root helpers/modules directly from shared storage without integrity verification. Move privileged staging to app-private or root-controlled directories, verify SHA-256 or signatures before `init`/`insmod`, and use restrictive ownership/modes for the command channel rather than world-writable control files.
3. Replace the unauthenticated `su`/servant design with an explicit local authorization policy, or limit the servant to a narrow fixed-purpose control interface. Avoid exposing `su.sock` world-writable. Treat any command logging as sensitive data and make it genuinely opt-in.
4. Fix staging permissions explicitly (`setExecutable` or equivalent) and request/handle runtime storage and notification permissions so fresh installs behave predictably.
5. Make the UI report verified outcomes rather than thread completion, and replace existence heuristics with explicit state/handshake checks. Handle DEFEX's actual result strings and verify service health instead of relying only on `/sys/module/defexoff`.
6. Keep the release signing key protected and rotate the app identity if the key is compromised. Add a runtime build/fingerprint preflight so an accidental launch on another firmware cannot reach target-specific kernel writes.
7. If researching the vulnerability, use the Android/Qualcomm fixes and Project Zero analysis as primary references, validate patched kernels at or after the fixed SPL, and keep reproduction work isolated from daily-use devices.

## 12. References

- CVE record (Qualcomm CNA), MITRE CVE Services API: <https://cveawg.mitre.org/api/cve/CVE-2023-33107>
- Qualcomm Product Security Bulletin, December 2023: <https://www.qualcomm.com/company/product-security/bulletins/december-2023-bulletin>
- Qualcomm Product Security Bulletin, October 2023 (targeted exploitation notice): <https://docs.qualcomm.com/product/publicresources/securitybulletin/october-2023-bulletin.html>
- CISA Known Exploited Vulnerabilities JSON feed (entry for CVE-2023-33107): <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>
- Android Security Bulletin, December 2023: <https://source.android.com/docs/security/bulletin/2023-12-01>
- Samsung Newsroom, Galaxy A52s 5G and Snapdragon 778G (SM7325): <https://news.samsung.com/uk/the-samsung-galaxy-a52s-5g-provides-enriched-entertainment-at-excellent-value>
- Google Project Zero, “CVE-2023-33107: Qualcomm Adreno GPU KGSL_IOCTL_GPUOBJ_IMPORT integer overflow”: <https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2023/CVE-2023-33107.html>
- Primary CodeLinaro patch, “msm: kgsl: Prevent wrap around during user address mapping”: <https://git.codelinaro.org/clo/la/kernel/msm-4.19/-/commit/d66b799c804083ea5226cfffac6d6c4e7ad4968b>
- Companion CodeLinaro patch, “iommu: Fix missing return check of arm_lpae_init_pte”: <https://git.codelinaro.org/clo/la/kernel/msm-4.19/-/commit/de59b74d74c7b523b116cf1149a1111ceb56f6a0>
- Repository evidence: `app/AndroidManifest.xml`, `app/src/com/a52s/root/*.java`, `app/assets/*`, `native/src/main.c`, `native/src/addr_limit_route.c`, `native/endgame.c`, `native/defex_data.c`, `native/patchinit.c`, `native/propset.c`, and `app/build.sh`.
