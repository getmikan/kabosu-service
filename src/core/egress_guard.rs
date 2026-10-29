//! Egress guard: while a TUN session is up, keep IP forwarding and weak host
//! send off on the physical interface the core's own traffic leaves through.
//!
//! With either flag on that interface Windows ignores `IP_UNICAST_IF`, which
//! the core binds its outbound sockets with, and routes them by destination
//! alone: into the TUN default route. The core then loops into itself
//! ("reject loopback connection", "dns resolve failed") and the tunnel stays
//! dead until the flag is cleared. Internet Connection Sharing and Mobile
//! Hotspot turn forwarding on, and some apps leave it on after sharing stops
//! (O+Connect does on every start of its service).
//!
//! The original values go to a state file next to the service binary before
//! anything changes, and are put back on disarm, on service stop and on the
//! next start after a crash: unlike the kill switch's WFP session, interface
//! settings do not revert when the process dies.

// The guard logic is shared, but only the Windows backend drives it.
#![cfg_attr(not(windows), allow(dead_code))]

use anyhow::Result;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// wintun and other software adapters: never the physical egress.
const IF_TYPE_PROP_VIRTUAL: u32 = 53;

/// Something turning the flags back on this often is connection sharing at
/// work: the guard steps aside instead of fighting it.
const FIX_WINDOW: Duration = Duration::from_secs(60);
const FIX_LIMIT: usize = 5;

/// Request body of `PUT /egress-guard`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressGuardRequest {
    /// Interface alias of the core's TUN adapter (e.g. "SlothClash"), never
    /// taken for the egress.
    #[serde(default)]
    pub tun_interface: String,
}

/// Body of `GET /egress-guard` (and the answer to PUT/DELETE).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressGuardStatus {
    pub supported: bool,
    pub active: bool,
    /// Alias of the interface the core's traffic leaves through.
    pub interface: String,
    /// What the guard turned off this session, e.g. "Ethernet: IPv4 forwarding".
    pub turned_off: Vec<String>,
    /// Flags something kept turning back on (connection sharing), left alone.
    pub gave_up: Vec<String>,
}

/// A default route, with what the guard needs to know about its interface.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    luid: u64,
    family: u16,
    alias: String,
    if_type: u32,
    up: bool,
    connected: bool,
    /// Route metric plus interface metric.
    metric: u32,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Flags {
    forwarding: bool,
    weak_host_send: bool,
}

impl Flags {
    fn any(self) -> bool {
        self.forwarding || self.weak_host_send
    }
}

/// A value the guard changed, kept in the state file for a crash restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Original {
    luid: u64,
    family: u16,
    alias: String,
    forwarding: bool,
    weak_host_send: bool,
}

impl Original {
    fn flags(&self) -> Flags {
        Flags {
            forwarding: self.forwarding,
            weak_host_send: self.weak_host_send,
        }
    }
}

/// What the guard needs from the OS; faked in tests.
trait Platform {
    fn default_routes(&self) -> Vec<Route>;
    /// `None` when the interface is gone or has no such address family.
    fn flags(&self, luid: u64, family: u16) -> Option<Flags>;
    fn set_flags(&self, luid: u64, family: u16, flags: Flags) -> Result<()>;
    fn save(&self, originals: &[Original]) -> Result<()>;
    fn load(&self) -> Vec<Original>;
    fn clear(&self);
}

/// The interface the core binds its sockets to, picked the way sing-tun's
/// default interface monitor does: the cheapest IPv4 default route (IPv6 when
/// there is none) on an interface that is up, connected and neither the TUN,
/// another virtual adapter nor loopback.
fn pick_egress<'a>(routes: &'a [Route], tun_alias: &str) -> Option<&'a Route> {
    [AF_INET, AF_INET6].into_iter().find_map(|family| {
        routes
            .iter()
            .filter(|r| {
                r.family == family
                    && r.up
                    && r.connected
                    && r.if_type != IF_TYPE_PROP_VIRTUAL
                    && r.if_type != IF_TYPE_SOFTWARE_LOOPBACK
                    && !r.alias.eq_ignore_ascii_case(tun_alias)
            })
            .min_by_key(|r| r.metric)
    })
}

fn describe(alias: &str, family: u16, flags: Flags) -> String {
    let family = if family == AF_INET6 { "IPv6" } else { "IPv4" };
    let what = match (flags.forwarding, flags.weak_host_send) {
        (true, true) => "forwarding and weak host send",
        (true, false) => "forwarding",
        _ => "weak host send",
    };
    format!("{alias}: {family} {what}")
}

#[derive(Default)]
struct Guard {
    tun_interface: String,
    interface: String,
    originals: Vec<Original>,
    fixes: HashMap<(u64, u16), Vec<Instant>>,
    left_on: HashSet<(u64, u16)>,
    turned_off: Vec<String>,
    gave_up: Vec<String>,
}

impl Guard {
    /// Turn the flags off on the current egress, saving what they were first.
    fn check(&mut self, platform: &impl Platform, now: Instant) {
        let routes = platform.default_routes();
        let Some(egress) = pick_egress(&routes, &self.tun_interface).cloned() else {
            self.interface.clear();
            return;
        };
        self.interface = egress.alias.clone();
        for family in [AF_INET, AF_INET6] {
            let key = (egress.luid, family);
            let Some(flags) = platform.flags(egress.luid, family) else {
                continue;
            };
            if !flags.any() || self.left_on.contains(&key) {
                continue;
            }
            let what = describe(&egress.alias, family, flags);
            let fixes = self.fixes.entry(key).or_default();
            fixes.retain(|at| now.duration_since(*at) < FIX_WINDOW);
            if fixes.len() >= FIX_LIMIT {
                tracing::error!(
                    "egress guard: {what} keeps coming back (connection sharing?), leaving it on: \
                     the core's own traffic can loop back into TUN"
                );
                self.left_on.insert(key);
                self.gave_up.push(what);
                continue;
            }
            fixes.push(now);
            if !self.originals.iter().any(|o| (o.luid, o.family) == key) {
                self.originals.push(Original {
                    luid: egress.luid,
                    family,
                    alias: egress.alias.clone(),
                    forwarding: flags.forwarding,
                    weak_host_send: flags.weak_host_send,
                });
                if let Err(e) = platform.save(&self.originals) {
                    tracing::warn!("egress guard: save state for a crash restore: {e}");
                }
            }
            match platform.set_flags(egress.luid, family, Flags::default()) {
                Ok(()) => {
                    tracing::warn!(
                        "egress guard: turned off {what} while TUN is up: with it on, Windows \
                         ignores the interface binding and the core's own traffic loops back into TUN"
                    );
                    if !self.turned_off.contains(&what) {
                        self.turned_off.push(what);
                    }
                }
                Err(e) => tracing::error!("egress guard: turn off {what}: {e}"),
            }
        }
    }

    fn status(&self) -> EgressGuardStatus {
        EgressGuardStatus {
            supported: cfg!(windows),
            active: true,
            interface: self.interface.clone(),
            turned_off: self.turned_off.clone(),
            gave_up: self.gave_up.clone(),
        }
    }
}

/// Put `originals` back where the interface still exists and nothing turned
/// the flags on again since, then drop the state file.
fn restore(platform: &impl Platform, originals: &[Original]) {
    for original in originals {
        let what = describe(&original.alias, original.family, original.flags());
        match platform.flags(original.luid, original.family) {
            Some(current) if !current.any() => {
                match platform.set_flags(original.luid, original.family, original.flags()) {
                    Ok(()) => tracing::info!("egress guard: restored {what}"),
                    Err(e) => tracing::warn!("egress guard: restore {what}: {e}"),
                }
            }
            _ => tracing::info!("egress guard: left {what} as it is now"),
        }
    }
    platform.clear();
}

/// The armed guard. Only blocking threads lock it: the OS calls block.
static GUARD: Lazy<Mutex<Option<Guard>>> = Lazy::new(|| Mutex::new(None));

/// Serializes arm/disarm and owns the change watcher.
#[cfg(windows)]
static WATCHER: Lazy<tokio::sync::Mutex<Option<win::Watcher>>> =
    Lazy::new(|| tokio::sync::Mutex::new(None));

fn guard() -> MutexGuard<'static, Option<Guard>> {
    GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

fn inactive() -> EgressGuardStatus {
    EgressGuardStatus {
        supported: cfg!(windows),
        ..Default::default()
    }
}

pub async fn status() -> EgressGuardStatus {
    tokio::task::spawn_blocking(|| guard().as_ref().map_or_else(inactive, Guard::status))
        .await
        .unwrap_or_else(|_| inactive())
}

/// Arm the guard for a TUN session, or rebind it to a recreated TUN adapter.
pub async fn arm(req: EgressGuardRequest) -> Result<EgressGuardStatus> {
    #[cfg(windows)]
    {
        let mut watcher = WATCHER.lock().await;
        if watcher.is_none() {
            *watcher = Some(win::Watcher::start()?);
        }
        let status = tokio::task::spawn_blocking(move || {
            let mut slot = guard();
            let armed = slot.get_or_insert_with(Guard::default);
            armed.tun_interface = req.tun_interface.trim().to_string();
            armed.check(&win::Windows, Instant::now());
            armed.status()
        })
        .await?;
        tracing::info!("egress guard armed (egress: {})", status.interface);
        Ok(status)
    }
    #[cfg(not(windows))]
    {
        let _ = req;
        Ok(inactive())
    }
}

/// Disarm the guard and put back everything it turned off.
pub async fn disarm() -> Result<EgressGuardStatus> {
    #[cfg(windows)]
    {
        let mut watcher = WATCHER.lock().await;
        // Stop watching first, so no late check turns a flag off after the restore.
        *watcher = None;
        tokio::task::spawn_blocking(|| {
            if let Some(armed) = guard().take() {
                restore(&win::Windows, &armed.originals);
                tracing::info!("egress guard disarmed");
            }
        })
        .await?;
    }
    Ok(inactive())
}

/// Boot-time cleanup: put back whatever a previous (crashed) run left off.
pub async fn recover() {
    #[cfg(windows)]
    {
        let _ = tokio::task::spawn_blocking(|| {
            let left = win::Windows.load();
            if !left.is_empty() {
                tracing::info!(
                    "egress guard: restoring {} value(s) a previous run left",
                    left.len()
                );
                restore(&win::Windows, &left);
            }
        })
        .await;
    }
}

#[cfg(windows)]
mod win {
    use super::{AF_INET, AF_INET6, Flags, Original, Platform, Route, guard};
    use anyhow::{Context, Result, bail};
    use core::ffi::c_void;
    use once_cell::sync::Lazy;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange, NotifyRouteChange2, SetIpInterfaceEntry,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    /// Let a burst of changes (an adapter coming up, ICS reconfiguring) settle.
    const DEBOUNCE: Duration = Duration::from_millis(100);

    /// ZeroTier's fake default gateway; sing-tun skips it too.
    const ZEROTIER_GATEWAY: [u8; 4] = [25, 255, 255, 254];

    static POKE: Lazy<Notify> = Lazy::new(Notify::new);

    pub struct Windows;

    fn ip_interface(luid: u64, family: u16) -> Option<MIB_IPINTERFACE_ROW> {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: NET_LUID_LH { Value: luid },
            ..Default::default()
        };
        (unsafe { GetIpInterfaceEntry(&mut row) } == 0).then_some(row)
    }

    fn zerotier_gateway(row: &MIB_IPFORWARD_ROW2) -> bool {
        unsafe {
            row.NextHop.si_family == AF_INET
                && row.NextHop.Ipv4.sin_addr.S_un.S_addr == u32::from_ne_bytes(ZEROTIER_GATEWAY)
        }
    }

    fn route_of(row: &MIB_IPFORWARD_ROW2, family: u16) -> Option<Route> {
        let luid = unsafe { row.InterfaceLuid.Value };
        let mut ifrow: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        ifrow.InterfaceLuid = row.InterfaceLuid;
        if unsafe { GetIfEntry2(&mut ifrow) } != 0 {
            return None;
        }
        let ipif = ip_interface(luid, family)?;
        let alias_len = ifrow
            .Alias
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(ifrow.Alias.len());
        Some(Route {
            luid,
            family,
            alias: String::from_utf16_lossy(&ifrow.Alias[..alias_len]),
            if_type: ifrow.Type,
            up: ifrow.OperStatus == IfOperStatusUp,
            connected: ipif.Connected,
            metric: row.Metric.saturating_add(ipif.Metric),
        })
    }

    /// Next to the service binary: Program Files is writable by administrators
    /// only, and SYSTEM writes these values back on start.
    fn state_path() -> Option<PathBuf> {
        Some(
            std::env::current_exe()
                .ok()?
                .parent()?
                .join("egress-guard.json"),
        )
    }

    impl Platform for Windows {
        fn default_routes(&self) -> Vec<Route> {
            let mut routes = Vec::new();
            for family in [AF_INET, AF_INET6] {
                let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
                if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
                    continue;
                }
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        (*table).Table.as_ptr(),
                        (*table).NumEntries as usize,
                    )
                };
                routes.extend(
                    rows.iter()
                        .filter(|row| {
                            row.DestinationPrefix.PrefixLength == 0 && !zerotier_gateway(row)
                        })
                        .filter_map(|row| route_of(row, family)),
                );
                unsafe { FreeMibTable(table as *const c_void) };
            }
            routes
        }

        fn flags(&self, luid: u64, family: u16) -> Option<Flags> {
            let row = ip_interface(luid, family)?;
            Some(Flags {
                forwarding: row.ForwardingEnabled,
                weak_host_send: row.WeakHostSend,
            })
        }

        fn set_flags(&self, luid: u64, family: u16, flags: Flags) -> Result<()> {
            let Some(mut row) = ip_interface(luid, family) else {
                bail!("the interface is gone");
            };
            row.ForwardingEnabled = flags.forwarding;
            row.WeakHostSend = flags.weak_host_send;
            if family == AF_INET {
                // SetIpInterfaceEntry wants SitePrefixLength 0 for IPv4.
                row.SitePrefixLength = 0;
            }
            let rc = unsafe { SetIpInterfaceEntry(&mut row) };
            if rc != 0 {
                bail!("SetIpInterfaceEntry failed: 0x{rc:08x}");
            }
            Ok(())
        }

        fn save(&self, originals: &[Original]) -> Result<()> {
            let path = state_path().context("no service directory")?;
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_vec(originals)?)?;
            std::fs::rename(&tmp, &path)?;
            Ok(())
        }

        fn load(&self) -> Vec<Original> {
            state_path()
                .and_then(|path| std::fs::read(path).ok())
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default()
        }

        fn clear(&self) {
            if let Some(path) = state_path() {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    unsafe extern "system" fn on_interface_change(
        _: *const c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        POKE.notify_one();
    }

    unsafe extern "system" fn on_route_change(
        _: *const c_void,
        _: *const MIB_IPFORWARD_ROW2,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        POKE.notify_one();
    }

    /// Re-checks the egress on every interface or route change: a forwarding
    /// flip arrives as an interface change within milliseconds.
    pub struct Watcher {
        interface_handle: HANDLE,
        route_handle: HANDLE,
        task: tokio::task::JoinHandle<()>,
    }

    // The handles are only used behind the service's async mutex.
    unsafe impl Send for Watcher {}

    impl Watcher {
        pub fn start() -> Result<Self> {
            let mut interface_handle: HANDLE = null_mut();
            let rc = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(on_interface_change),
                    null(),
                    false,
                    &mut interface_handle,
                )
            };
            if rc != 0 {
                bail!("NotifyIpInterfaceChange failed: 0x{rc:08x}");
            }
            let mut route_handle: HANDLE = null_mut();
            let rc = unsafe {
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(on_route_change),
                    null(),
                    false,
                    &mut route_handle,
                )
            };
            if rc != 0 {
                unsafe { CancelMibChangeNotify2(interface_handle) };
                bail!("NotifyRouteChange2 failed: 0x{rc:08x}");
            }
            let task = tokio::spawn(async {
                loop {
                    POKE.notified().await;
                    tokio::time::sleep(DEBOUNCE).await;
                    let _ = tokio::task::spawn_blocking(|| {
                        if let Some(armed) = guard().as_mut() {
                            armed.check(&Windows, Instant::now());
                        }
                    })
                    .await;
                }
            });
            Ok(Watcher {
                interface_handle,
                route_handle,
                task,
            })
        }
    }

    impl Drop for Watcher {
        fn drop(&mut self) {
            unsafe {
                CancelMibChangeNotify2(self.interface_handle);
                CancelMibChangeNotify2(self.route_handle);
            }
            self.task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        routes: Vec<Route>,
        flags: RefCell<HashMap<(u64, u16), Flags>>,
        saved: RefCell<Vec<Original>>,
        sets: RefCell<usize>,
    }

    impl Platform for Fake {
        fn default_routes(&self) -> Vec<Route> {
            self.routes.clone()
        }
        fn flags(&self, luid: u64, family: u16) -> Option<Flags> {
            self.flags.borrow().get(&(luid, family)).copied()
        }
        fn set_flags(&self, luid: u64, family: u16, flags: Flags) -> Result<()> {
            match self.flags.borrow_mut().get_mut(&(luid, family)) {
                Some(slot) => *slot = flags,
                None => anyhow::bail!("the interface is gone"),
            }
            *self.sets.borrow_mut() += 1;
            Ok(())
        }
        fn save(&self, originals: &[Original]) -> Result<()> {
            *self.saved.borrow_mut() = originals.to_vec();
            Ok(())
        }
        fn load(&self) -> Vec<Original> {
            self.saved.borrow().clone()
        }
        fn clear(&self) {
            self.saved.borrow_mut().clear();
        }
    }

    const ETHERNET: u64 = 6;
    const WIFI: u64 = 7;
    const TUN: u64 = 22;
    const FORWARDING: Flags = Flags {
        forwarding: true,
        weak_host_send: false,
    };
    const BOTH: Flags = Flags {
        forwarding: true,
        weak_host_send: true,
    };
    const OFF: Flags = Flags {
        forwarding: false,
        weak_host_send: false,
    };

    fn route(luid: u64, alias: &str, metric: u32) -> Route {
        Route {
            luid,
            family: AF_INET,
            alias: alias.into(),
            if_type: 6,
            up: true,
            connected: true,
            metric,
        }
    }

    fn fake(routes: Vec<Route>, flags: &[((u64, u16), Flags)]) -> Fake {
        Fake {
            routes,
            flags: RefCell::new(flags.iter().copied().collect()),
            ..Default::default()
        }
    }

    #[test]
    fn egress_is_the_cheapest_physical_default_route() {
        let tun = Route {
            if_type: IF_TYPE_PROP_VIRTUAL,
            ..route(TUN, "SlothClash", 0)
        };
        let other_wintun = Route {
            if_type: IF_TYPE_PROP_VIRTUAL,
            ..route(9, "vgate0", 5)
        };
        let down = Route {
            up: false,
            ..route(8, "Ethernet 2", 1)
        };
        let routes = vec![
            tun,
            other_wintun,
            down,
            route(WIFI, "Wi-Fi", 50),
            route(ETHERNET, "Ethernet", 25),
        ];
        assert_eq!(
            pick_egress(&routes, "SlothClash").map(|r| r.luid),
            Some(ETHERNET)
        );
    }

    #[test]
    fn egress_skips_the_tun_by_name_and_falls_back_to_ipv6() {
        let named_tun = route(TUN, "SlothClash", 0);
        let v6 = Route {
            family: AF_INET6,
            ..route(ETHERNET, "Ethernet", 10)
        };
        assert_eq!(
            pick_egress(&[named_tun.clone(), v6], "slothclash").map(|r| r.family),
            Some(AF_INET6)
        );
        assert_eq!(pick_egress(&[named_tun], "SlothClash"), None);
    }

    #[test]
    fn check_turns_flags_off_and_restore_puts_them_back() {
        let platform = fake(
            vec![route(ETHERNET, "Ethernet", 25)],
            &[
                ((ETHERNET, AF_INET), FORWARDING),
                ((ETHERNET, AF_INET6), BOTH),
            ],
        );
        let mut guard = Guard::default();
        guard.check(&platform, Instant::now());
        assert_eq!(platform.flags(ETHERNET, AF_INET), Some(OFF));
        assert_eq!(platform.flags(ETHERNET, AF_INET6), Some(OFF));
        assert_eq!(guard.status().interface, "Ethernet");
        assert_eq!(
            guard.status().turned_off,
            [
                "Ethernet: IPv4 forwarding",
                "Ethernet: IPv6 forwarding and weak host send"
            ]
        );
        assert_eq!(
            platform.load().len(),
            2,
            "originals saved before the change"
        );

        guard.check(&platform, Instant::now());
        assert_eq!(*platform.sets.borrow(), 2, "nothing left to turn off");

        restore(&platform, &guard.originals);
        assert_eq!(platform.flags(ETHERNET, AF_INET), Some(FORWARDING));
        assert_eq!(platform.flags(ETHERNET, AF_INET6), Some(BOTH));
        assert!(platform.load().is_empty(), "state file dropped");
    }

    #[test]
    fn clean_interface_is_left_alone() {
        let platform = fake(
            vec![route(ETHERNET, "Ethernet", 25)],
            &[((ETHERNET, AF_INET), OFF)],
        );
        let mut guard = Guard::default();
        guard.check(&platform, Instant::now());
        assert_eq!(*platform.sets.borrow(), 0);
        assert!(guard.originals.is_empty());
        assert!(platform.load().is_empty());
    }

    #[test]
    fn guard_steps_aside_when_something_keeps_turning_it_on() {
        let platform = fake(
            vec![route(ETHERNET, "Ethernet", 25)],
            &[((ETHERNET, AF_INET), FORWARDING)],
        );
        let mut guard = Guard::default();
        let start = Instant::now();
        for i in 0..FIX_LIMIT * 2 {
            platform
                .flags
                .borrow_mut()
                .insert((ETHERNET, AF_INET), FORWARDING);
            guard.check(&platform, start + Duration::from_secs(i as u64));
        }
        assert_eq!(*platform.sets.borrow(), FIX_LIMIT);
        assert_eq!(guard.status().gave_up, ["Ethernet: IPv4 forwarding"]);

        restore(&platform, &guard.originals);
        assert_eq!(
            platform.flags(ETHERNET, AF_INET),
            Some(FORWARDING),
            "not ours to touch any more"
        );
        assert_eq!(*platform.sets.borrow(), FIX_LIMIT);
    }

    #[test]
    fn fixes_spread_over_time_are_not_a_fight() {
        let platform = fake(
            vec![route(ETHERNET, "Ethernet", 25)],
            &[((ETHERNET, AF_INET), FORWARDING)],
        );
        let mut guard = Guard::default();
        let start = Instant::now();
        for i in 0..FIX_LIMIT * 2 {
            platform
                .flags
                .borrow_mut()
                .insert((ETHERNET, AF_INET), FORWARDING);
            guard.check(&platform, start + FIX_WINDOW * i as u32);
        }
        assert_eq!(*platform.sets.borrow(), FIX_LIMIT * 2);
        assert!(guard.status().gave_up.is_empty());
    }

    #[test]
    fn restore_skips_gone_interfaces_and_still_clears_state() {
        let platform = fake(
            vec![route(ETHERNET, "Ethernet", 25)],
            &[((ETHERNET, AF_INET), BOTH)],
        );
        let mut guard = Guard::default();
        guard.check(&platform, Instant::now());
        platform.flags.borrow_mut().clear();
        restore(&platform, &guard.originals);
        assert_eq!(*platform.sets.borrow(), 1);
        assert!(platform.load().is_empty());
    }

    #[test]
    fn crash_restore_uses_the_saved_originals() {
        let platform = fake(
            vec![route(ETHERNET, "Ethernet", 25)],
            &[((ETHERNET, AF_INET), FORWARDING)],
        );
        Guard::default().check(&platform, Instant::now());
        // The service dies here; the next start restores from the state file.
        let left = platform.load();
        restore(&platform, &left);
        assert_eq!(platform.flags(ETHERNET, AF_INET), Some(FORWARDING));
    }

    #[test]
    fn status_wire_format_matches_the_app() {
        let json = serde_json::to_value(EgressGuardStatus {
            supported: true,
            active: true,
            interface: "Ethernet".into(),
            turned_off: vec!["Ethernet: IPv4 forwarding".into()],
            gave_up: vec![],
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "supported": true,
                "active": true,
                "interface": "Ethernet",
                "turned_off": ["Ethernet: IPv4 forwarding"],
                "gave_up": []
            })
        );
        let req: EgressGuardRequest =
            serde_json::from_str(r#"{"tun_interface":"SlothClash"}"#).unwrap();
        assert_eq!(req.tun_interface, "SlothClash");
    }

    // Read-only pass over the real routing table: the structures must line up
    // with the OS. Nothing is changed, so it needs no admin rights.
    #[cfg(windows)]
    #[test]
    fn windows_backend_reads_the_live_egress() {
        let routes = win::Windows.default_routes();
        let Some(egress) = pick_egress(&routes, "") else {
            println!("no default route on this machine, nothing to read");
            return;
        };
        println!("egress: {} ({} default routes)", egress.alias, routes.len());
        assert!(!egress.alias.is_empty());
        assert!(
            win::Windows.flags(egress.luid, egress.family).is_some(),
            "the egress must report its {} settings",
            egress.family
        );
    }
}
