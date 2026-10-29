//! Force-removal of Kabosu's own stale wintun TUN adapter.
//!
//! Why this exists: mihomo creates its Windows TUN interface with the userspace
//! `wintun.dll`. When the core is force-killed (an in-app update replacing the
//! binary, a crash, or Task-Manager), it never calls `WintunCloseAdapter`, so
//! the adapter stays registered as a PnP network device. On the next start the
//! core calls `WintunCreateAdapter`, which fails with **"access is denied"**
//! whenever a stale adapter with the same name is still registered *or* the new
//! `wintun.dll` refuses to adopt an adapter created by an older one. This
//! survives a reboot and a service reinstall, because a registered PnP device is
//! untouched by either — only an explicit device removal clears it.
//!
//! The unprivileged desktop app cannot remove a network PnP device; the SYSTEM
//! service can. This module is that removal, exposed over IPC as
//! [`IpcCommand::RemoveTun`](super::command::IpcCommand::RemoveTun).
//!
//! Only our own adapter goes: a wintun adapter whose name the app passes (its
//! TUN device, "SlothClash" by default) and that is not up, i.e. no live core
//! holds it. Other apps use wintun too (WireGuard, Tailscale, O+Connect's
//! vgate0), so matching by driver alone would take their adapters down. Only
//! the device is removed, never the wintun driver package. On non-Windows there
//! is no wintun and this is a no-op.

use serde::Deserialize;

/// Number of wintun adapters removed by a [`remove_tun_adapters`] call.
pub type RemovedCount = u32;

/// The adapter name the app has always used; what an app too old to send its
/// names gets.
const DEFAULT_ADAPTER: &str = "SlothClash";

/// Body of `DELETE /tun/remove`; apps before 0.1.1-beta.3 send none.
#[derive(Debug, Default, Deserialize)]
pub struct RemoveTunRequest {
    /// Names of the app's own TUN adapters.
    #[serde(default)]
    pub names: Vec<String>,
}

/// The names to look for: the requested ones that are plain adapter names
/// (they go into a PowerShell script), else the default.
fn adapter_names(requested: &[String]) -> Vec<String> {
    let names: Vec<String> = requested
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| {
            !n.is_empty()
                && n.len() <= 64
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        })
        .collect();
    if names.is_empty() {
        vec![DEFAULT_ADAPTER.to_string()]
    } else {
        names
    }
}

/// One PowerShell pass over the adapters named like ours that are not up (no
/// live core holds them) and run on the wintun driver, removing each by its PnP
/// instance id. It prints one "REMOVED <id>" line per success and a final
/// "COUNT <n>", so the count needs no parsing of pnputil's localized output.
fn removal_script(names: &[String]) -> String {
    let list = names
        .iter()
        .map(|n| format!("'{n}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$names = @({list})
$removed = 0
Get-NetAdapter -IncludeHidden -EA SilentlyContinue | Where-Object {{ $names -contains $_.Name -and $_.Status -ne 'Up' }} | ForEach-Object {{
    $id = $_.PnPDeviceID
    if (-not $id) {{ return }}
    $desc = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_DriverDesc' -EA SilentlyContinue).Data
    if ($desc -like '*Wintun*') {{
        & pnputil /remove-device $id | Out-Null
        if ($LASTEXITCODE -eq 0) {{
            $removed++
            Write-Output ("REMOVED " + $id)
        }}
    }}
}}
Write-Output ("COUNT " + $removed)
"#
    )
}

#[cfg(target_os = "windows")]
pub async fn remove_tun_adapters(requested: &[String]) -> anyhow::Result<RemovedCount> {
    use tokio::process::Command;

    let names = adapter_names(requested);
    // `-NonInteractive -NoProfile` keeps this deterministic under the SYSTEM
    // token; every lookup is `-ErrorAction SilentlyContinue` so a single flaky
    // device never aborts the pass.
    let output = Command::new("powershell.exe")
        .args([
            "-NonInteractive",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &removal_script(&names),
        ])
        .output()
        .await?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let count = stdout
        .lines()
        .find_map(|line| {
            line.strip_prefix("COUNT ")
                .and_then(|n| n.trim().parse().ok())
        })
        .unwrap_or(0);

    if !output.status.success() {
        // pnputil / PowerShell failing is not fatal to the caller — the app will
        // simply see the create still fail and surface its guidance. Log the
        // detail so a failed pass is diagnosable from the service log.
        tracing::warn!(
            "remove_tun_adapters: powershell exited {:?}; stderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    } else {
        tracing::info!("remove_tun_adapters: removed {count} stale adapter(s) named {names:?}");
    }

    Ok(count)
}

#[cfg(not(target_os = "windows"))]
pub async fn remove_tun_adapters(_requested: &[String]) -> anyhow::Result<RemovedCount> {
    // No wintun outside Windows — mihomo tears its own tun/utun down on stop, and
    // the app's disable-before-kill path handles the graceful case. Nothing to do.
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_names_reach_the_script() {
        let names = adapter_names(&[
            " Kabosu TUN ".into(),
            "x'; Remove-Item C:\\ -Recurse; '".into(),
            "".into(),
            "a".repeat(65),
        ]);
        assert_eq!(names, vec!["Kabosu TUN".to_string()]);
        assert_eq!(adapter_names(&[]), vec![DEFAULT_ADAPTER.to_string()]);
        assert_eq!(
            adapter_names(&["$(evil)".into()]),
            vec![DEFAULT_ADAPTER.to_string()]
        );
    }

    #[test]
    fn the_script_targets_named_stale_wintun_adapters_only() {
        let script = removal_script(&["SlothClash".into(), "My TUN".into()]);
        assert!(script.contains("$names = @('SlothClash','My TUN')"));
        assert!(script.contains("$names -contains $_.Name -and $_.Status -ne 'Up'"));
        assert!(script.contains("-like '*Wintun*'"));
        // The device is removed, never the driver package.
        assert!(script.contains("pnputil /remove-device"));
        assert!(!script.contains("delete-driver"));
        assert!(!script.contains("Get-PnpDevice -Class Net"));
    }

    #[test]
    fn an_old_app_without_a_body_gets_the_default_name() {
        let req: RemoveTunRequest = serde_json::from_str("{}").unwrap();
        assert!(req.names.is_empty());
        assert_eq!(adapter_names(&req.names), vec![DEFAULT_ADAPTER.to_string()]);
    }
}
