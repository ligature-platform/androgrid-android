# Android Worker Node Onboarding & Contributor Guide

Welcome to the **AndroGrid Mobile Worker** onboarding manual. This guide walks you through provisioning an Android device (physical smartphone, tablet, or emulator) to participate as a distributed edge-compute worker node in the AndroGrid cluster.

Traceability: `[REQ-OP-001]`, `[REQ-OP-002]`, `[REQ-OP-003]`, `[REQ-VER-001]`, `[REQ-VER-002]`, `[INV-001]`, `[INV-002]`, `[INV-003]`, `[NFR-POW-001]`.

---

## Device Prerequisites & Compatibility Matrix

**Alpha release scope.** The [official alpha.7 release](https://github.com/ligature-platform/androgrid-android/releases/tag/v0.0.1-alpha.7) provides the ARM64 APK (version code 7) with Android 9 (API 28) as its installation floor. Cluster connections require a TLS 1.3-capable provider. Android's default provider supports TLS 1.3 starting at API 29. See [Android TLS protocol support](https://developer.android.com/reference/javax/net/ssl/SSLSocket#default-configuration-for-different-android-versions) and the [native companion guide](https://ligature-platform.github.io/androgrid-backend/getting_started/alpha_start_here.html).

Before enrolling a device, verify that it meets the following hardware and operating system requirements:

| Metric | Minimum Requirement | Recommended Specification | Rationale & Traceability |
| :--- | :--- | :--- | :--- |
| **Android platform** | API 28 to install, TLS 1.3 to connect | API 29 or later with the default TLS provider | Installation and connection requirements are separate. API 34+ enforces typed foreground services (`[REQ-VER-001]`). |
| **Processor Architecture** | ARM64 (arm64-v8a) | ARM64-v8.2A+ (8 cores) | Required for hardware AES, 16 KB memory paging, and high-performance in-memory WASI execution. |
| **RAM** | 2.0 GB Total RAM | 4.0 GB+ LPDDR4X | Ensures sufficient head-room for in-memory WebAssembly bytecode execution without triggering Android low-memory killer (LMK). |
| **Free Storage** | 500 MB | 2.0 GB | Storage for local WASM bytecode cache and execution logs. |
| **Network Interfaces** | Wi-Fi (802.11n/ac) or Cellular 4G/5G | Dual Wi-Fi 6 + 5G NR | Supports dual-route operation: high-bandwidth Wi-Fi sync and low-power cellular spot execution. |
| **Root Status** | Unrooted (`is_rooted = false`) | Rooted or Unrooted | Unrooted devices safely execute WASM payloads within the in-process sandbox (`[INV-006]`). Rooted devices can optionally execute unprivileged shell benchmarks. |

---

## Step 1: Installing the Worker APK

### Option A (Recommended): 2-Step QR Sideloading Walkthrough

For alpha testers and standalone physical devices, install the worker application directly from GitHub Releases without developer tools:

![Scan to Download AndroGrid Worker APK](assets/download-qr.png)

[**Download the alpha.7 worker APK**](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/androgrid-worker.apk)

1. **Step 1: Scan QR Code and Tap "Download":**
   - Point your phone camera or QR scanner at the code above, or tap the direct download link in your mobile browser.
   - The signed `androgrid-worker.apk` binary (under 25 MB) will download to your device's `Download` directory.
   - Verify the APK against the [alpha.7 checksum ledger](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/SHA256SUMS.txt). In `apksigner verify --print-certs` output, check that the certificate SHA-256 is `754d59244fd968c6db88e45d0f100bf5356543b4d8d13160c057ae9a0a86c381`.

2. **Step 2: Toggle "Allow from this source" and Complete Installation:**
   - Tap the completed download notification or open the APK in your device's Files/Downloads app.
   - If prompted by Android with *"For your security, your phone is not allowed to install unknown apps from this source"*, tap **Settings** and toggle **Allow from this source** to ON.
   - Tap **Install** on the system package prompt.
   - Once installed, open **AndroGrid Worker**. Before updating a participating worker, use **Stop Compute Participation** and verify it is idle. Verify the published checksum and signer before applying a compatible same-signer update. Official and development builds use different signing lineages. Do not uninstall to resolve a signer mismatch unless the data and enrollment loss is an intentional, separately approved step.

---

### Option B (Developer & CI): Installing the Worker APK via ADB

For a fresh developer install, select the debug APK and use a device without an installed worker:

```bash
adb devices
adb install ./app/build/outputs/apk/debug/app-debug.apk
```

For an in-place update, stop participation and verify the candidate package name, version, checksum and signer against the installed worker. Use the actual verified APK path:

```bash
adb install -r ./verified-worker.apk
```

The `-r` flag requests replacement when the Android package manager accepts the update. Verify app state after installation. Do not use `-g` as a blanket grant or uninstall a worker to get around a signing mismatch.

### After an in-place update

Start participation with the saved credentials and verify the intended worker in the operator inventory as described in Step 5. If the worker registers, keep using its existing identity.

If it remains unregistered, check the configured endpoint and cluster CA first. If registration still fails and the operator authorizes fresh enrollment for that worker, select **Stop Compute Participation** and verify it is idle. Obtain a current pairing payload for the same intended worker and follow the enrollment flow in Step 2. The update leaves saved keys in place. Fresh enrollment replaces the existing local enrollment key and can fail, so do not rely on the prior key for rollback. Verify the same worker identity in inventory before submitting work.

---

## Step 2: Provisioning mTLS 1.3 Keystore Identity

All control plane communications require Mutual TLS 1.3 (`[INV-002]`, `[NFR-SEC-001]`). The Android client generates an on-device ECDSA NIST P-256 key pair anchored inside the Android KeyStore and acquires a certificate signed by the cluster Root CA.

### Option A: QR Enrollment

Generate a short-lived pairing payload through the operator flow for your cluster. Use **Scan Enrollment QR Code** to enroll the worker. Keep the payload private. Confirm dashboard-created pairing sessions with the operator PIN in the dashboard before enrolling. See the [operator quickstart](https://ligature-platform.github.io/androgrid-backend/getting_started/quickstart.html).

1. **Generate a pairing QR code on the host.** Make the operator CLI for your backend available as `androgrid-cli` on your PATH. Run from the backend checkout and set `CLUSTER_ENDPOINT` to the operator's chosen TLS URL, including its port. Use the selected cluster's CA and operator certificate and key. Replace the paths if your PKI is stored elsewhere.

   ```bash
   androgrid-cli \
     --endpoint "${CLUSTER_ENDPOINT}" \
     --ca-cert ./deploy/pki/runtime/ca.crt \
     --client-cert ./deploy/pki/operator/admin.crt \
     --client-key ./deploy/pki/operator/admin.key \
     pair --expires-in 300
   ```

   The terminal prints a QR payload with the cluster endpoint, CA fingerprint and a single-use token. If the handset cannot reach the operator endpoint, add `--san WORKER_HOST:PORT` to the `pair` command with an address the handset can reach and verify against the server certificate.

2. **Scan with the Worker Application:**
   - Launch the **AndroGrid Worker** app.
   - Tap **Scan Enrollment QR Code** on the main dashboard or within **Settings**.
   - Align the viewfinder over the terminal QR code.

3. **AndroidKeyStore provisioning:**
   - The app generates a P-256 key pair in AndroidKeyStore and signs its PKCS#10 certificate signing request using the non-exportable key.
   - Hardware backing has not been established for the supported device scope.
   - The bootstrap client connects to the orchestrator over TLS pinned to the Root CA fingerprint, submits the CSR and single-use pairing token, and receives the signed client certificate.
   - The issued certificate is installed into AndroidKeyStore. Enrollment and registration are separate events. Verify registration from the host inventory after participation starts. Alpha.7 changes the policy of newly generated enrollment keys. Updating the APK does not migrate an existing key.

---

### Option B: Manual In-App Enrollment

Open **Manual Endpoint Connect**. Enter the reachable host and port, the cluster CA fingerprint and the short-lived pairing token through the app fields, then select **Probe & Connect**. Keep credentials out of screenshots and reports.

### Historical Developer Examples: PKCS#12 Archive or Direct PKI Files

The following source-build examples are retained for specialized lab work. They are outside the current physical-device enrollment route.

For headless CI test runners, automation environments, or emulators lacking camera hardware, you can provision credentials using either `androgrid-cli cert worker` or OpenSSL:

#### Method B1: Native `androgrid-cli` Worker PKI Generation (Recommended)

Generate worker credentials natively in pure Rust without external OpenSSL dependencies:

```bash
# Generate worker keypair, CSR, and signed certificate in ./pki/worker:
androgrid-cli cert worker --node-id node_pixel_7_01 --ca-dir ./deploy/pki --out ./pki/worker
```

##### Headless Provisioning to Device Storage

For non-rooted debug builds, direct `adb push` to `/data/user/0/...` fails with `Permission denied`. Stage the files into `/data/local/tmp` and copy them into application storage using `run-as`:

```bash
# 1. Stage files into public temporary directory:
adb push ./pki/worker/client.crt /data/local/tmp/client.crt
adb push ./pki/worker/client.key /data/local/tmp/client.key
adb push ./pki/worker/ca.crt /data/local/tmp/ca.crt

# 2. Create private PKI directory and copy files via run-as (debug builds only):
adb shell run-as com.androgrid.worker mkdir -p files/pki
adb shell run-as com.androgrid.worker cp /data/local/tmp/client.crt files/pki/client.crt
adb shell run-as com.androgrid.worker cp /data/local/tmp/client.key files/pki/client.key
adb shell run-as com.androgrid.worker cp /data/local/tmp/ca.crt files/pki/ca.crt

# 3. Clean up temporary staged files from /data/local/tmp:
adb shell rm /data/local/tmp/client.crt /data/local/tmp/client.key /data/local/tmp/ca.crt
```

For rooted development devices or emulators with root access:

```bash
adb root
adb shell mkdir -p /data/user/0/com.androgrid.worker/files/pki
adb push ./pki/worker/client.crt /data/user/0/com.androgrid.worker/files/pki/client.crt
adb push ./pki/worker/client.key /data/user/0/com.androgrid.worker/files/pki/client.key
adb push ./pki/worker/ca.crt /data/user/0/com.androgrid.worker/files/pki/ca.crt
```

> [!TIP]
> After provisioning, remove private keys from the host workstation to maintain credential hygiene:
> ```bash
> rm -f ./pki/worker/client.key
> ```

#### Method B2: Generating the Client Key and Certificate with OpenSSL

If generating manually with OpenSSL for node `node_pixel_7_01`:

```bash
# 1. Generate an unencrypted ECDSA private key using the NIST P-256 curve:
openssl ecparam -name prime256v1 -genkey -noout -out client_node_pixel_7_01.key

# 2. Create a Certificate Signing Request (CSR) specifying the device identity:
openssl req -new -key client_node_pixel_7_01.key \
  -out client_node_pixel_7_01.csr \
  -subj "/CN=node_pixel_7_01/O=AndroGrid Worker/OU=Edge Compute"

# 3. Sign the CSR with the cluster Root CA (valid for 365 days):
openssl x509 -req -in client_node_pixel_7_01.csr \
  -CA deploy/pki/ca.crt -CAkey deploy/pki/ca.key -CAcreateserial \
  -out client_node_pixel_7_01.crt -days 365 -sha256

# 4. Package the certificate, private key, and Root CA into an encrypted PKCS#12 bundle:
# Replace <PASSWORD> with an operator-chosen strong password.
openssl pkcs12 -export \
  -inkey client_node_pixel_7_01.key \
  -in client_node_pixel_7_01.crt \
  -certfile deploy/pki/ca.crt \
  -out client.p12 \
  -password pass:<OPERATOR_CHOSEN_PASSWORD>
```

### OpenSSL Argument Reference

| Flag / Option | Cryptographic Purpose & Architectural Significance |
| :--- | :--- |
| `ecparam -name prime256v1` | Selects NIST curve P-256 (FIPS 186-4). Provides 128-bit security with fast scalar multiplication on mobile ARM processors. |
| `-genkey -noout` | Directly emits the private key in SEC1/PKCS#8 PEM format without printing curve parameter metadata. |
| `-subj "/CN=.../OU=Edge Compute"` | Sets X.509 Distinguished Name fields. Enforces `OU=Edge Compute` (`[INV-002]`). |
| `-export -out client.p12` | Constructs a PKCS#12 (PFX) cryptographic archive containing both the public certificate chain and the private key. |
| `-password pass:<OPERATOR_CHOSEN_PASSWORD>` | Encrypts the PKCS#12 keystore using password-based encryption, protecting the private key in transit. |

### Provisioning `client.p12` to the Android Device

Push the generated `client.p12` to the device storage or import via the in-app settings UI:

```bash
# Push PKCS#12 file to device downloads folder:
adb push client.p12 /sdcard/Download/client.p12
```

In the AndroGrid Worker application:
1. Open **Settings** (gear icon in the top right).
2. Tap **Import PKCS#12 (.p12) KeyStore**.
3. Select `/sdcard/Download/client.p12` and enter the chosen password.
4. The app extracts the certificate and private key into the settings fields. Tap **Save Settings** to apply them. Hardware backing for this legacy import is unverified.
5. After saving, remove the temporary bundle and the workstation private-key copy:
   ```bash
   adb shell rm -f /sdcard/Download/client.p12
   rm -f client.p12 client_node_pixel_7_01.key
   ```

---

## Step 3: Connecting to the Control Plane Orchestrator

In the application settings, configure the orchestrator target endpoint:

- **Local Machine Testing with Physical Device over USB (ADB Reverse Tunnel):**
  Use `127.0.0.1:50051`. Because physical hardware connected over USB resides in an isolated network namespace, reverse port forwarding must be configured from the host workstation:
  ```bash
  # Forward control plane mTLS gRPC traffic from phone to host:
  adb reverse tcp:50051 tcp:50051

  # Forward HTTP static artifact & pairing token traffic:
  adb reverse tcp:50052 tcp:50052
  ```
  This routes connections made on the device to `127.0.0.1:50051` directly back to the orchestrator listening on the host machine.
- **Local Machine Testing with Podman (Android Emulator):**
  Use `https://10.0.2.2:50051`. In the Android emulator, `10.0.2.2` automatically routes to host machine `localhost` where Podman publishes port `50051`.
- **Local Machine Testing with Podman (Physical Device over Wi-Fi):**
  Use `https://192.168.1.100:50051` (replace with your workstation local LAN IP address).
- **Remote Cellular WAN Ingress (Cloudflare Tunnel):**
  Use `https://grpc.cluster.domain.com`.

---

## Step 4: OEM Battery Optimization Exemption Guidelines

Android device manufacturers (OEMs) implement aggressive proprietary battery managers that terminate background foreground services unless explicitly whitelisted.

### 1. Samsung (One UI)
- Open **Settings** -> **Apps** -> **AndroGrid Worker**.
- Tap **Battery** -> Select **Unrestricted**.
- Go to **Device Care** -> **Battery** -> **Background usage limits** -> Add AndroGrid Worker to **Never sleeping apps**.
- **Troubleshooting One UI Background Suspension:**
  - If tasks halt when the screen turns off, navigate to **Settings** -> **Device Care** -> **Battery** -> **More battery settings** and disable **Adaptive battery**.
  - In **Device Care** -> **Memory**, check if **RAM Plus** or aggressive memory cleaning is killing background foreground services; add AndroGrid Worker to **Excluded apps**.

### 2. Xiaomi / Redmi / POCO (MIUI & HyperOS)
- Open **Settings** -> **Apps** -> **Manage Apps** -> **AndroGrid Worker**.
- Enable **Autostart** toggle.
- Under **Battery saver**, select **No restrictions**.
- In the Recents app switcher, long-press AndroGrid Worker and tap the **Lock icon** to prevent task clearance.
- **Troubleshooting HyperOS Process Eviction:**
  - In the **Security** app -> **Manage apps** -> **Permissions** -> **Autostart in background**, ensure AndroGrid Worker is enabled.
  - Avoid toggling off MIUI / System optimizations in Developer Options; on modern HyperOS builds, disabling system optimizations can break the Android system package installer and runtime permission dialogs, blocking subsequent OTA updates.

### 3. Huawei / Honor (EMUI & MagicOS)
- Open **Settings** -> **Battery** -> **App Launch**.
- Find **AndroGrid Worker**, toggle off **Manage automatically**, and ensure **Auto-launch**, **Secondary launch**, and **Run in background** are all enabled.

### 4. Google Pixel & Motorola (Stock Android)
- Open **Settings** -> **Apps** -> **See all apps** -> **AndroGrid Worker**.
- Tap **App battery usage** -> Select **Unrestricted**.

---

## Step 5: Verifying Worker Enrollment

Once started:
1. If participation is idle, tap **Start Compute Participation**.
2. A foreground notification indicates local participation. Confirm the worker's actual registration with the operator CLI.
3. On your host machine, use the same `androgrid-cli`, `CLUSTER_ENDPOINT` and operator credentials selected for pairing:
   ```bash
   androgrid-cli \
     --endpoint "${CLUSTER_ENDPOINT}" \
     --ca-cert ./deploy/pki/runtime/ca.crt \
     --client-cert ./deploy/pki/operator/admin.crt \
     --client-key ./deploy/pki/operator/admin.key \
     nodes
   ```
4. Confirm the intended worker identity appears in the active node inventory. Enrollment success or an active notification alone does not establish registration.

---

## Step 6: Over-the-Air (OTA) Node Upgrades & Unattended Root Stdin Streaming

Supported rooted deployments can use unattended installation from orchestrator upgrade directives. On an unrooted device, follow the normal Android installation flow.

### 1. Root Stdin Streaming Architecture (`pm install -r -S`)
Modern Android platform security forbids `system_server` from reading application-private directories (`neverallow system_server app_data_file:file read`).
The worker executes upgrades by streaming the downloaded APK payload directly into the standard input of the package manager:
```bash
su -c "pm install -r -S <byteSize>" < <privateApkStream>
```
This avoids staging the APK in world-readable storage. The Android package manager determines whether the update is accepted.

### 2. Headless Service Revival & Battery Exemption
- **Post-install broadcast:** Android sends `android.intent.action.MY_PACKAGE_REPLACED` when the package is updated. The receiver attempts to restart the worker only if enrollment credentials exist and participation was saved as active. If you stopped participation before updating, the receiver does not resume it.
- **WorkManager fallback:** If the receiver is eligible to restart the service and the direct start fails, it can schedule `PackageReplacedRecoveryWorker`. Background execution remains subject to Android and device policies.

### 3. Signing Lineage & Rollback Protection
- **Pre-Install Signature Verification:** APK signatures are checked against the installed certificate lineage before initiating root shell commands. Mismatched or corrupted APKs are rejected immediately.
- **Anti-Rollback Enforcement:** Production builds strictly omit the `-d` downgrade flag, enforcing monotonic platform version increments.

### 4. Direct Cluster Blob Hosting vs. GitHub 302 Redirect Policy
- **Cluster Artifact Store:** Declarative OTA node upgrades are dispatched over cluster control plane directives (`NodeUpgradeDirective`) referencing the cluster artifact store (`/v1/blobs/<sha256>`).
- **SSRF and Redirect Prevention:** `UpgradeManager.downloadApkStream()` strictly disables HTTP redirects (`followRedirects(false)`) to protect against Server-Side Request Forgery (SSRF) and transport hijacking. Because GitHub Release download URLs issue HTTP 302 redirects, OTA directives must always target the authoritative cluster blob endpoint rather than external redirecting URLs. GitHub Releases serves strictly as the initial manual sideloading channel for human testers.

## Get help

Use the [alpha feedback form](https://github.com/ligature-platform/androgrid-android/issues/new?template=alpha-feedback.yml) for installation, enrollment, or task problems. Send suspected vulnerabilities through the [private reporting route](https://github.com/ligature-platform/androgrid-android/security/advisories/new).
