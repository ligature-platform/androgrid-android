<p align="center">
  <img src="docs/assets/androgrid-logo.svg" alt="AndroGrid Logo" width="160" height="160" />
</p>

# AndroGrid Android Worker Node

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Android](https://img.shields.io/badge/Platform-Android%2014%2B%20(API%2034)-green.svg)](https://developer.android.com)
[![MinSDK](https://img.shields.io/badge/Min%20SDK-API%2028-yellow.svg)](https://developer.android.com)
[![Kotlin](https://img.shields.io/badge/Kotlin-2.0%2B-purple.svg)](https://kotlinlang.org)
[![gRPC](https://img.shields.io/badge/gRPC-Kotlin%201.4-blue.svg)](https://github.com/grpc/grpc-kotlin)
[![WASI](https://img.shields.io/badge/Engine-Chicory%20%2F%20WASI%20P1-orange.svg)](https://github.com/dylibso/chicory)

The distributed mobile edge compute worker for **AndroGrid**: executing isolated WebAssembly (WASI Preview 1) modules and privileged shell tasks on Android devices orchestrated by a central Rust control plane over mutual-TLS 1.3.

---

## Key Capabilities

- **Zero Inbound Mobile Ports (`[INV-001]`):** The worker node never binds to, listens on, or exposes server sockets. All cluster communication originates outbound from the mobile device to the control plane.
- **Zero Cellular Keepalive and Rapid Channel Teardown (`[INV-003]`, `[NFR-POW-001]`):** When operating over metered Cellular WAN, the worker actively terminates underlying gRPC HTTP/2 channels within 200 ms of task receipt, avoiding background keepalives and allowing baseband modems to enter carrier-managed RRC idle sleep during local execution.
- **Android 14+ Typed Foreground Services (`[REQ-VER-001]`):** Implements modern foreground service architectures using `FOREGROUND_SERVICE_TYPE_DATA_SYNC` with backward compatibility down to Android 9 (API 28).
- **In-Memory WebAssembly Sandbox (`[INV-006]`, `[REQ-VER-003]`):** Unrooted devices execute compute payloads strictly inside an embedded pure-JVM Chicory WebAssembly/WASI Preview 1 interpreter. Bytecode is evaluated entirely in memory without writing, emitting, or executing dynamic shared libraries (`.so`) on writable storage, strictly upholding Android SELinux W^X memory policies.
- **Dual-Route Interface Monitoring:** Dynamically transitions between high-throughput Wi-Fi declarative state loops and ephemeral cellular unary requests.
- **Thermal and Battery Admission Gating:** Defers new task acquisition when battery temperature exceeds 38 C or OS reports severe thermal throttling (`THERMAL_STATUS_SEVERE`). AndroGrid does not enforce a universal hardware charging ceiling; users may configure OEM charging protection (such as 80% battery limits on Android 14+ or vendor settings) independently.

---

## Platform Compatibility and Verification Matrix

| Category | Specification | Details |
| :--- | :--- | :--- |
| **Declared Minimum SDK** | Android 9.0 (API Level 28) | Manifest baseline (`minSdk=28`). Fallback services without typed FGS flags. |
| **Recommended Runtime** | Android 14+ (API Level 34+) | Full platform support with typed foreground service (`FOREGROUND_SERVICE_TYPE_DATA_SYNC`). |
| **Target SDK** | Android 14 (API Level 34) | Compiles against Android 14 platform APIs. |
| **Earlier Development Testbed** | Google Pixel 8 (Android 17 Preview) | Historical development coverage. Verify the installed release and runtime on your own device. |
| **Earlier Legacy Testbed** | Xiaomi Redmi Note 5 (Android 9.0) | Historical foreground service and WASI coverage. Cluster connections also require a TLS 1.3-capable provider. |
| **Uncalibrated Sensor Fallback** | Devices lacking battery thermal probes | Battery temperatures <= 0 C are treated as uncalibrated; thermal guard falls back to OS PowerManager thermal status. |

---

## Technical Stack

- **Target OS:** Android 14+ (API Level 34)
- **Minimum OS:** Android 9.0 (API Level 28)
- **Language and Concurrency:** Kotlin 2.0+, Coroutines, Kotlin Flow
- **Background Orchestration:** Jetpack WorkManager 2.9+, AndroidX ServiceCompat
- **RPC and Transport:** `grpc-kotlin-stub`, `grpc-protobuf-lite`, OkHttp Transport with TLS 1.3
- **Compute Sandboxes:** Chicory Pure-JVM WASI Preview 1 Interpreter (in-memory execution), Toybox unprivileged user shell, Root shell (rooted hardware only)

---

## Quick Download & Install (Alpha Testers)

The [official Android alpha.7 release](https://github.com/ligature-platform/androgrid-android/releases/tag/v0.0.1-alpha.7) provides the ARM64 APK (version code 7). Verify the APK against [SHA256SUMS.txt](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/SHA256SUMS.txt) and the official signing certificate before installing. The [native companion guide](https://ligature-platform.github.io/androgrid-backend/getting_started/alpha_start_here.html) covers the backend, CLI and first workload.

<p align="center">
  <a href="https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/androgrid-worker.apk">
    <img src="docs/assets/download-qr.png" alt="Scan to Download AndroGrid Worker APK" width="180" height="180" />
  </a>
  <br />
  <a href="https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/androgrid-worker.apk">
    <strong>Download androgrid-worker.apk (Direct Release Asset)</strong>
  </a>
</p>

1. **Download:** Scan the QR code with your mobile device or tap the direct APK link.
2. **Sideload:** Tap the downloaded APK and toggle "Allow from this source" when prompted.
3. **Update:** Stop compute participation before updating. For an in-place update, use a compatible APK signed with the same official signing lineage and verify its checksum. A development-signed APK cannot replace the official APK in place. See [what to check after an in-place update](docs/worker-guide.md#after-an-in-place-update).

For detailed onboarding, pairing walkthroughs, and OEM battery configurations, see the [Worker Onboarding Guide](docs/worker-guide.md).

---

## Getting Started

### Prerequisites
- **Android Studio:** Hedgehog (2023.1.1) or newer
- **Java Development Kit:** OpenJDK 17 or 21
- **Android SDK:** Platform API 34, Build Tools 34.0.0

### Building the Application
```bash
# Clone the repository
git clone https://github.com/ligature-platform/androgrid-android.git
cd androgrid-android

# Assemble debug APK
./gradlew assembleDebug

# Run unit and Robolectric tests
./gradlew testDebugUnitTest
```

---

## Project Structure

```text
androgrid-android/
├── app/
│   ├── src/main/
│   │   ├── proto/            # Canonical Protocol Buffer contracts
│   │   ├── kotlin/           # Worker services, network watchers, and UI
│   │   │   └── com/androgrid/
│   │   │       ├── service/  # Typed Foreground Services & WorkManager
│   │   │       ├── network/  # Dual-route transport & TLS 1.3 channel
│   │   │       └── engine/   # Chicory WASI sandbox & execution engines
│   │   └── AndroidManifest.xml
│   └── src/test/             # Robolectric & Coroutines test suites
├── gradle/                   # Gradle wrapper
└── build.gradle.kts          # Top-level build configuration
```

---

## Community and Governance

See [SUPPORT.md](SUPPORT.md) for alpha feedback and private security reporting.

We welcome contributions to AndroGrid! Please review our community guidelines:

- [CONTRIBUTING.md](CONTRIBUTING.md): Contribution workflow, testing requirements, and branch standards.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): Contributor Covenant v2.1 standards.
- [SECURITY.md](SECURITY.md): Responsible disclosure policy for security vulnerabilities.

---

## License

This project is licensed under the [MIT License](LICENSE).
