from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: str  # critical | high | medium | low | info
    patterns: list[str]
    recommendation: str
    min_matches: int = 1


# Rule-based signatures. Patterns are case-insensitive regexes matched against log text.
RULES: list[Rule] = [
    Rule(
        id="enrollment-blocked-80180002",
        title="Enrollment blocked by policy or MDM not allowed",
        category="Enrollment",
        severity="high",
        patterns=[r"0x80180002", r"80180002", r"MDM enrollment.*blocked"],
        recommendation=(
            "Check Azure AD/Entra MDM user scope and device restrictions in Intune. "
            "Confirm the user is licensed and allowed to enroll, and that device type/platform restrictions permit enrollment."
        ),
    ),
    Rule(
        id="enrollment-not-supported-80180014",
        title="Device type not supported or MDM enrollment not supported",
        category="Enrollment",
        severity="high",
        patterns=[r"0x80180014", r"80180014", r"not supported for MDM"],
        recommendation=(
            "Verify the device platform/edition supports Intune MDM and that enrollment restrictions allow this device type. "
            "For Windows, confirm Pro/Enterprise/Education edition and MDM enrollment URLs are reachable."
        ),
    ),
    Rule(
        id="enrollment-terms-8018000a",
        title="Terms of Use / enrollment restriction issue",
        category="Enrollment",
        severity="high",
        patterns=[r"0x8018000a", r"8018000a"],
        recommendation=(
            "Review Intune enrollment restrictions and Terms of Use configuration. "
            "Ensure the user has accepted required terms and the device is not blocked by platform restrictions."
        ),
    ),
    Rule(
        id="enrollment-aad-801c0003",
        title="Azure AD join / enrollment authentication issue",
        category="Enrollment",
        severity="high",
        patterns=[r"0x801c0003", r"801c0003", r"user not allowed to join"],
        recommendation=(
            "Check Entra ID device settings (Users may join devices to Azure AD), user permissions, and device join limits. "
            "Also confirm network access to Entra ID endpoints."
        ),
    ),
    Rule(
        id="enrollment-generic-failed",
        title="MDM enrollment failure detected",
        category="Enrollment",
        severity="high",
        patterns=[r"MDM Enroll: Failed", r"EnrollDevice.*failed", r"AutoEnroll.*failed", r"Enrollment failed"],
        recommendation=(
            "Review the MDM diagnostics and DeviceManagement-Enterprise-Diagnostics-Provider logs around the failure time. "
            "Correlate the error code with enrollment restrictions, network, and AAD configuration."
        ),
    ),
    Rule(
        id="ime-app-install-failed",
        title="Intune Management Extension app install failure",
        category="App Deployment",
        severity="high",
        patterns=[r"Win32App.*Failed", r"App installation failed", r"Installation failed", r"Detection failed", r"0x87D1"],
        recommendation=(
            "Check IME logs (IntuneManagementExtension.log, AppWorkload.log) for the app ID, detection rule, exit code, and command line. "
            "Validate install/uninstall commands, detection logic, prerequisites, and run context (system/user)."
        ),
    ),
    Rule(
        id="ime-download-failed",
        title="App/content download failure",
        category="App Deployment",
        severity="medium",
        patterns=[r"Download failed", r"Failed to download", r"0x80072", r"BackgroundTransfer.*failed", r"BITS.*error"],
        recommendation=(
            "Verify endpoint connectivity/proxy to Intune/Delivery Optimization/CDN endpoints. "
            "Check BITS/DO service health and proxy/firewall rules."
        ),
    ),
    Rule(
        id="auth-token-failed",
        title="Authentication or token acquisition failure",
        category="Authentication",
        severity="high",
        patterns=[r"Token acquisition failed", r"AcquireToken.*failed", r"AADSTS\d+", r"0xCAA", r"MSAL.*error"],
        recommendation=(
            "Check sign-in/token errors (AADSTS code), user license assignment, conditional access, and broker/SSO state. "
            "On Windows review AAD Operational logs; on Linux/macOS check Microsoft Identity Broker logs."
        ),
    ),
    Rule(
        id="sync-failed",
        title="MDM sync/check-in failure",
        category="Sync",
        severity="medium",
        patterns=[r"Sync failed", r"Checkin failed", r"Session.*failed", r"OMADM.*error", r"0x80072f9a", r"0x80072ee7"],
        recommendation=(
            "Confirm network connectivity to Intune/MDM endpoints and proxy settings. "
            "Check device time, certificates, and last successful sync time."
        ),
    ),
    Rule(
        id="cert-issue",
        title="Certificate or trust issue detected",
        category="Certificates",
        severity="high",
        patterns=[r"certificate.*error", r"cert.*not trusted", r"0x800b0109", r"0x800b0101", r"SCEP.*failed", r"Ndes.*failed"],
        recommendation=(
            "Validate certificate chain/trust, SCEP/NDES configuration, device certificate profile assignment, and time validity on the endpoint."
        ),
    ),
    Rule(
        id="policy-conflict",
        title="Policy conflict or not applicable",
        category="Policy",
        severity="medium",
        patterns=[r"Conflict", r"Not applicable", r"Policy.*conflict", r"remediation failed"],
        recommendation=(
            "Review Intune policy assignment and conflict reports in the admin portal. "
            "Check whether multiple policies set the same setting with different values or the device doesn't meet applicability rules."
        ),
    ),
    Rule(
        id="access-denied",
        title="Access denied / permission issue",
        category="Permissions",
        severity="medium",
        patterns=[r"Access is denied", r"0x80070005", r"ERROR_ACCESS_DENIED", r"permission denied"],
        recommendation=(
            "Confirm the action's run context (SYSTEM vs user), local permissions, and whether antivirus/endpoint protection is blocking the operation."
        ),
    ),
    Rule(
        id="not-found",
        title="Missing file/path/resource",
        category="Configuration",
        severity="medium",
        patterns=[r"The system cannot find the file specified", r"0x80070002", r"No such file or directory", r"FileNotFound"],
        recommendation=(
            "Verify the referenced path/package exists on the endpoint. For Win32 apps, confirm install media, working directory, and detection paths."
        ),
    ),
    Rule(
        id="timeout",
        title="Timeout detected",
        category="Connectivity",
        severity="medium",
        patterns=[r"timed out", r"timeout", r"0x800705b4"],
        recommendation=(
            "Check network latency/proxy, endpoint reachability, and whether the operation exceeds Intune/IME timeouts. "
            "For app installs, consider increasing install timeout or optimizing the installer."
        ),
    ),
    Rule(
        id="service-not-running",
        title="Required Intune service appears stopped or missing",
        category="Service",
        severity="high",
        patterns=[r"IntuneManagementExtension.*STOPPED", r"intune-daemon.*inactive", r"intune-agent.*inactive", r"service.*not running"],
        recommendation=(
            "Ensure the Intune MDM agent/IME service is installed and running. Restart the service and review logs for startup crashes."
        ),
    ),
    Rule(
        id="remediation-script-failed",
        title="Remediation/script execution failure",
        category="Scripts",
        severity="medium",
        patterns=[r"Remediation.*failed", r"Script.*failed", r"PowerShell script.*error", r"ExitCode\s*[:=]\s*[1-9]"],
        recommendation=(
            "Review script output/exit code in IME logs. Validate script execution policy, bitness (32/64), run-as context, and signature requirements."
        ),
    ),
    Rule(
        id="win32-detection-mismatch",
        title="Win32 app detection mismatch / not detected",
        category="App Deployment",
        severity="medium",
        patterns=[r"Detection.*not detected", r"App not detected", r"ProductCode.*not found", r"detection rule.*failed"],
        recommendation=(
            "Compare the configured detection rule with the actual post-install state (file/registry/MSI product code/version). "
            "Ensure the app actually installed under the expected context."
        ),
    ),
    Rule(
        id="license-issue",
        title="Possible license/assignment issue",
        category="Licensing",
        severity="medium",
        patterns=[r"not licensed", r"license.*required", r"0x80180012"],
        recommendation=(
            "Confirm the user/device has the required Intune/Microsoft Entra ID P1/P2 license and that the policy/app is assigned to the correct group."
        ),
    ),
]


KNOWN_ERROR_CODES = {
    "0x80180002": "MDM enrollment blocked (MDM user scope / device restriction).",
    "0x8018000a": "Enrollment restriction or Terms of Use issue.",
    "0x80180012": "License required / not assigned.",
    "0x80180014": "Device not supported for MDM enrollment or restriction mismatch.",
    "0x801c0003": "Azure AD join/enrollment not permitted or limit reached.",
    "0x80070002": "File/path not found.",
    "0x80070005": "Access denied.",
    "0x800705b4": "Timeout.",
    "0x80072ee7": "DNS/name resolution or endpoint unreachable.",
    "0x80072f9a": "Connectivity/SSL/TLS issue reaching service.",
    "0x80072efe": "Connection aborted / network connectivity issue.",
    "0x87d13ba2": "Win32 app download/timeout or requirement not met (common IME code).",
    "0x87d1041c": "Win32 app install failed (installer returned error).",
    "0x87d1fde8": "Remediation/script failed or dependency not met (context-dependent).",
    "0xcaa2000c": "AAD token broker/SSO issue (WAM/broker).",
}
