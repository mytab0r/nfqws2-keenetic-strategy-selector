use crate::kernel::profile_supported;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

/// Выбор движка AmneziaWG.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(
    dead_code,
    reason = "public API for engine selection, used by launcher and tests"
)]
pub enum EngineChoice {
    /// Нативный путь прошивки (Keenetic nwg* или kernel amneziawg).
    NativeFirmware,
    /// Userspace Rust-движок (awgtun-cli).
    RustUserspace,
    /// Kernel-модуль kmod-amneziawg (OpenWrt).
    KernelModule,
    /// Движок недоступен с причиной.
    None(String),
}

/// Порядок движков по умолчанию для чистой функции выбора без документа.
/// Go-движок удалён и в default не входит.
fn default_order() -> Vec<String> {
    vec![
        crate::engine_order::ENGINE_FIRMWARE.into(),
        crate::engine_order::ENGINE_AWGTUN.into(),
    ]
}

/// Чистая функция выбора движка по порядку из настроек.
/// `firmware_probe` — результат capability-пробы пути прошивки/ядра:
/// `false` означает «не поддерживает», выбор переходит к следующему движку.
#[allow(
    dead_code,
    reason = "public API for engine selection, used by launcher and tests"
)]
pub(crate) fn select_engine_ordered(
    native: &Value,
    kernel: bool,
    artifact: Option<&Path>,
    occupied: &[String],
    order: &[String],
    firmware_probe: bool,
) -> EngineChoice {
    // Конфликт занятых имён nwg* с нативным путём ядра — явная ошибка выбора,
    // а не тихий fallback на KernelModule.
    if kernel && occupied.iter().any(|name| name.starts_with("nwg")) {
        return EngineChoice::None(
            "конфликт имени с nwg*/kernel: интерфейс занят, выбор движка невозможен".to_string(),
        );
    }
    let detected = native
        .get("detected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let obfs_module = native
        .get("obfs_module")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    for name in order {
        match name.as_str() {
            crate::engine_order::ENGINE_FIRMWARE if firmware_probe => {
                if crate::kernel::native_firmware_eligible(native) {
                    return EngineChoice::NativeFirmware;
                }
                if kernel {
                    return EngineChoice::KernelModule;
                }
            }
            crate::engine_order::ENGINE_AWGTUN if artifact.is_some() => {
                return EngineChoice::RustUserspace;
            }
            _ => {}
        }
    }
    let reason = if !detected {
        "нативный AmneziaWG не обнаружен"
    } else if !obfs_module {
        "xt_WGOBFS не загружен"
    } else if artifact.is_none() {
        "артефакт Rust-движка отсутствует"
    } else {
        "движок недоступен"
    };
    EngineChoice::None(reason.to_string())
}

/// Чистая функция выбора движка с порядком по умолчанию.
/// - `native` — результат `detect_native_awg` / `native_awg`.
/// - `kernel` — режим ядра (kmod-amneziawg загружен).
/// - `artifact` — путь к userspace артефакту (awgtun-cli).
/// - `occupied` — занятые имена интерфейсов (проверка конфликтов вынесена в launcher).
#[allow(
    dead_code,
    reason = "public API for engine selection, used by launcher and tests"
)]
pub(crate) fn select_engine(
    native: &Value,
    kernel: bool,
    artifact: Option<&Path>,
    occupied: &[String],
) -> EngineChoice {
    select_engine_ordered(native, kernel, artifact, occupied, &default_order(), true)
}

/// 3.2.1: выбор движка с проверкой профиля ядром. Когда `kernel=true` и artifact есть,
/// пробуем `awg setconf` (rc=0 → supported). Если профиль поддерживается → `KernelModule`,
/// иначе `RustUserspace` (есть artifact) или `None` (без артефакта).
/// При `kernel=false` или нет артефакта — fallback к обычному выбору.
#[allow(
    clippy::too_many_arguments,
    dead_code,
    reason = "public API covered by unit tests; launch path selects via kernel::apply"
)]
pub(crate) fn select_engine_probed(
    run: &dyn nfqws2_router_command::Runner,
    native: &Value,
    kernel: bool,
    artifact: Option<&Path>,
    occupied: &[String],
    order: &[String],
    firmware_probe: bool,
    iface: &str,
    conf: &str,
    deadline: Instant,
) -> io::Result<EngineChoice> {
    if kernel {
        match profile_supported(run, iface, conf, deadline)? {
            true => return Ok(EngineChoice::KernelModule),
            false => {
                if artifact.is_some() {
                    return Ok(EngineChoice::RustUserspace);
                }
                return Ok(EngineChoice::None(
                    "артефакт Rust-движка отсутствует".to_string(),
                ));
            }
        }
    }
    let choice = select_engine_ordered(native, kernel, artifact, occupied, order, firmware_probe);
    Ok(choice)
}

/// Запустить userspace-движок, только если выбран `RustUserspace`.
/// При `NativeFirmware` собственный движок не стартует — `runner` не
/// вызывается, набор выполненных команд пуст.
pub fn run_userspace_engine(
    choice: &EngineChoice,
    runner: &dyn nfqws2_router_command::Runner,
    program: &str,
    args: &[&str],
    deadline: Instant,
) -> io::Result<Option<String>> {
    match choice {
        EngineChoice::RustUserspace => runner.run(program, args, deadline).map(Some),
        _ => Ok(None),
    }
}

#[cfg(any(test, target_os = "linux"))]
mod ipv6;

pub(crate) const TARGET: &str = "v3.1.20260828";
pub(crate) const REV: &str = "b5928efb6ca19f0153958460c3d141f04abc5c2e";
/// Имя бинарника userspace-движка, доставляемого пакетом awgtun (awgtun-cli).
pub const ENGINE_BIN: &str = "awgtun-cli";
const MAGIC: &[u8] = b"\xff Go buildinf:";
fn string(r: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let mut n = 0usize;
    for i in 0..4 {
        let mut b = [0];
        r.read_exact(&mut b)?;
        n |= usize::from(b[0] & 127) << (7 * i);
        if n > max {
            return Err(io::Error::other("oversized Go build info"));
        }
        if b[0] < 128 {
            let mut buf = vec![0; n];
            r.read_exact(&mut buf)?;
            return Ok(buf);
        }
    }
    Err(io::Error::other("invalid Go build info"))
}
fn go_build_info(path: &Path) -> io::Result<(String, String)> {
    let mut file = File::open(path)?;
    let mut off = 0u64;
    let mut chunk = vec![0; 32768];
    loop {
        let n = file.read(&mut chunk)?;
        if n < 32 {
            break;
        }
        for i in (0..=n - 32).step_by(16) {
            if chunk[i..].starts_with(MAGIC)
                && matches!(chunk[i + 14], 4 | 8)
                && chunk[i + 15] & 2 != 0
            {
                file.seek(SeekFrom::Start(off + i as u64 + 32))?;
                if let Ok(ver) = string(&mut file, 128) {
                    if ver.starts_with(b"go1.") {
                        let v = string(&mut file, 1 << 20)?;
                        if v.len() >= 32 {
                            return Ok((
                                String::from_utf8_lossy(&ver).into_owned(),
                                String::from_utf8_lossy(&v[16..v.len() - 16]).into_owned(),
                            ));
                        }
                    }
                }
            }
        }
        if n < chunk.len() {
            break;
        }
        off += n as u64 - 32;
        file.seek(SeekFrom::Start(off))?;
    }
    Err(io::Error::other("не удалось прочитать Go build info"))
}
fn release(s: &str) -> Option<semver::Version> {
    let s = s.trim_start_matches("go").trim_start_matches('v');
    let s = if s.split('.').count() == 2 {
        format!("{s}.0")
    } else {
        s.into()
    };
    semver::Version::parse(&s).ok()
}
fn inspect(ver: &str, mods: &str) -> Value {
    let mut path = "";
    let mut version = "";
    let mut rev = "";
    let mut mem = false;
    let mut deps = std::collections::BTreeMap::new();
    let mut last_dep = None;
    for l in mods.lines() {
        let mut w = l.split('\t');
        match w.next() {
            Some("mod") => {
                path = w.next().unwrap_or_default();
                version = w.next().unwrap_or_default();
                last_dep = None;
            }
            Some("dep") => {
                let name = w.next().unwrap_or_default();
                deps.insert(name, w.next().unwrap_or_default());
                last_dep = Some(name);
            }
            Some("=>") => {
                if let Some(orig) = last_dep.take() {
                    let name = w.next().unwrap_or_default();
                    deps.insert(
                        orig,
                        if name == orig {
                            w.next().unwrap_or_default()
                        } else {
                            ""
                        },
                    );
                }
            }
            Some("build") => {
                let setting = w.next().unwrap_or_default();
                if let Some(v) = setting.strip_prefix("vcs.revision=") {
                    rev = v;
                }
                if let Some(tags) = setting.strip_prefix("-tags=") {
                    mem = tags
                        .trim_matches('"')
                        .split(|c: char| c == ',' || c.is_whitespace())
                        .any(|s| s == "n2s_router_memory_v1");
                }
            }
            _ => (),
        }
    }
    // compat: buildinfo читается только у бинарника старого Go-движка;
    // встроенный движок — Rust, у него Go buildinfo нет.
    let is_v3 = path == "github.com/amnezia-vpn/amneziawg-go/v3"
        && (rev == REV || release(version).is_some_and(|v| v >= semver::Version::new(3, 1, 0)));
    if matches!(version, "" | "(devel)") && rev == REV {
        version = TARGET;
    }
    let current_go = release(ver)
        .is_some_and(|v| v >= semver::Version::new(1, 26, 11) && (v.minor != 27 || v.patch >= 4));
    let current_deps = [
        ("golang.org/x/crypto", 57),
        ("golang.org/x/net", 59),
        ("golang.org/x/sys", 48),
    ]
    .iter()
    .all(|(name, min)| {
        deps.get(name)
            .and_then(|v| release(v))
            .is_some_and(|v| v >= semver::Version::new(0, *min, 0))
    });
    json!({"installed":true,"awg_version":version,"awg3_supported":is_v3,"target_version":TARGET,"update_available":!(is_v3&&mem&&current_go&&current_deps)})
}
type EngineCache = Option<(u64, Option<SystemTime>, Value)>;
pub struct Runtime {
    #[cfg(target_os = "linux")]
    ipv6_probe: ipv6::Cache,
    pub(crate) deployment: Mutex<()>,
    pub(crate) deploy_history: super::deploy::history::History,
    route_inspector: std::sync::OnceLock<RouteInspector>,
    route_cache: Mutex<Option<(std::time::Instant, u64, Value)>>,
    pub(crate) remote: super::remote::State,
    pub(crate) root: PathBuf,
    pub(crate) engine: PathBuf,
    pub(crate) clients: super::client::Clients,
    pub(crate) dashboard_cache: Mutex<super::view::DashboardCache>,
    cache: Mutex<EngineCache>,
    probe_cache: Mutex<HashMap<String, bool>>,
    engine_enabled: std::sync::atomic::AtomicBool,
    runner: Box<dyn nfqws2_router_command::Runner>,
}
pub type RouteInspector = fn(&nfqws2_store::Store) -> io::Result<Value>;
impl Runtime {
    pub fn new(root: &Path, engine: PathBuf) -> Self {
        Self {
            #[cfg(target_os = "linux")]
            ipv6_probe: Default::default(),
            deployment: Mutex::new(()),
            deploy_history: Default::default(),
            route_inspector: Default::default(),
            route_cache: Default::default(),
            remote: Default::default(),
            root: root.into(),
            engine,
            clients: Default::default(),
            dashboard_cache: Default::default(),
            cache: Mutex::new(None),
            probe_cache: Mutex::new(HashMap::new()),
            engine_enabled: std::sync::atomic::AtomicBool::new(true),
            runner: Box::new(nfqws2_router_command::System),
        }
    }
    pub fn register_routing(&self, read: RouteInspector) {
        let _ = self.route_inspector.set(read);
    }
    pub(crate) fn allow_legacy_keenetic_routed(&self, doc: &Value) -> bool {
        doc["rust_static_routing"].is_null()
            && nfqws2_config::platform(&self.root) == nfqws2_config::Firmware::Keenetic
    }
    pub fn invalidate_routing(&self) {
        self.route_cache.lock().unwrap().take();
    }
    pub(crate) fn routing(&self, db: &nfqws2_store::Store, revision: u64) -> Option<Value> {
        let read = self.route_inspector.get()?;
        let mut cache = self.route_cache.lock().unwrap();
        if let Some((_, _, v)) = cache
            .as_ref()
            .filter(|(t, r, _)| *r == revision && t.elapsed() < Duration::from_secs(3))
        {
            return Some(v.clone());
        }
        let v = read(db)
            .unwrap_or_else(|e| json!({"active":false,"ready":false,"error":e.to_string()}));
        *cache = Some((std::time::Instant::now(), revision, v.clone()));
        Some(v)
    }
    pub fn routing_peer(
        &self,
        config: &Value,
        iface: &str,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>)> {
        self.routing_peer_with_budget(config, iface, Duration::from_secs(1))
    }
    /// Only routing policy needs to check public IPv6 reachability. Dashboard
    /// and DNS inventory reads keep their existing latency budget.
    pub fn routing_policy_peer(
        &self,
        config: &Value,
        iface: &str,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>, u32, bool)> {
        let peer = self.marked_routing_peer(config, iface, Duration::from_secs(1))?;
        #[cfg(target_os = "linux")]
        {
            let (endpoint, mut allowed, mark) = peer;
            let reachable = self.routing_policy_ipv6(config, iface, endpoint, &mut allowed);
            Ok((endpoint, allowed, mark, reachable))
        }
        #[cfg(not(target_os = "linux"))]
        Ok((peer.0, peer.1, peer.2, false))
    }

    pub fn routing_policy_ipv6(
        &self,
        config: &Value,
        iface: &str,
        endpoint: std::net::SocketAddr,
        allowed: &mut Vec<String>,
    ) -> bool {
        #[cfg(target_os = "linux")]
        {
            let reach = if allowed.iter().any(|cidr| cidr == "::/0") {
                self.ipv6_probe
                    .reach(iface, super::s(config, "public_key"), endpoint)
            } else {
                ipv6::Reach::Split
            };
            if reach == ipv6::Reach::Offline
                && config["client"]["double_tunnel_mode"] != "permanent"
            {
                allowed.retain(|cidr| !cidr.contains(':'));
            }
            reach == ipv6::Reach::Online
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config, iface, endpoint, allowed);
            false
        }
    }

    /// Sample the exact peer on a kernel-verified device-bound probe path.
    /// Retain its raw grants while reporting whether TCP was actually tried.
    pub fn routing_policy_peer_with_fresh_ipv6_probe(
        &self,
        config: &Value,
        iface: &str,
        expected: std::net::SocketAddr,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>, u32, Option<bool>)> {
        let (endpoint, allowed, mark) =
            self.marked_routing_peer_inner(config, iface, Duration::from_secs(1), false, false)?;
        #[cfg(target_os = "linux")]
        let fresh = if self.root == Path::new("/")
            && endpoint == expected
            && matches!(mark, 0 | crate::DIRECT_SOCKET_MARK)
            && allowed.iter().any(|net| net == "::/0")
            && self.has_usable_ipv6(iface)
        {
            self.ipv6_probe
                .fresh_bound(iface, super::s(config, "public_key"), endpoint)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let fresh = {
            let _ = expected;
            None
        };
        Ok((endpoint, allowed, mark, fresh))
    }
    /// A still-running Go panel owns packet handling. Snapshot its authenticated
    /// UAPI peer and socket mark without originating a connectivity check.
    pub fn handoff_peer(
        &self,
        config: &Value,
        iface: &str,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>, u32)> {
        self.marked_routing_peer_inner(config, iface, Duration::from_secs(1), true, true)
    }
    pub(crate) fn routing_peer_with_budget(
        &self,
        config: &Value,
        iface: &str,
        budget: Duration,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>)> {
        self.marked_routing_peer(config, iface, budget)
            .map(|(ep, allowed, _)| (ep, allowed))
    }
    fn marked_routing_peer(
        &self,
        config: &Value,
        iface: &str,
        budget: Duration,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>, u32)> {
        self.marked_routing_peer_inner(config, iface, budget, true, false)
    }

    fn marked_routing_peer_inner(
        &self,
        config: &Value,
        iface: &str,
        budget: Duration,
        require_ipv6_address: bool,
        go_handoff: bool,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>, u32)> {
        #[cfg(target_os = "linux")]
        {
            if !super::client::valid_managed_iface(iface) {
                return Err(io::Error::other("неверный интерфейс AWG"));
            }
            // A device owned by the router firmware, or by a kernel
            // `kmod-amneziawg`, has no UAPI socket and no tun_flags node. Its
            // live peer is read from `<tool> show dump` (wg for nwg, awg for
            // awg). A userspace `awg*` without its socket is simply not running.
            let socket = self
                .root
                .join("var/run/amneziawg")
                .join(format!("{iface}.sock"));
            if iface.starts_with("nwg") {
                return self.firmware_peer(config, iface, require_ipv6_address, budget);
            }
            if !socket.exists() {
                if crate::kernel::mode(&self.root) == crate::kernel::Mode::Kernel {
                    return self.firmware_peer(config, iface, require_ipv6_address, budget);
                }
                return Err(io::Error::other(format!(
                    "интерфейс {iface} не запущен (нет UAPI-сокета)"
                )));
            }
            let flags = std::fs::read_to_string(
                self.root
                    .join("sys/class/net")
                    .join(iface)
                    .join("tun_flags"),
            )?;
            if !u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                .is_ok_and(|f| f & 3 == 1)
            {
                return Err(io::Error::other("интерфейс не является TUN"));
            }
            let buf = query(&socket, budget)?;
            let now = super::now();
            let mut mark = 0;
            let (endpoint, mut allowed) = routing_peer(&buf, config, now, |v| {
                mark = v["socket_mark"].as_u64().unwrap_or_default() as u32;
                if !go_handoff {
                    self.supplement_activity(iface, v, now, &buf);
                }
            })?;
            if require_ipv6_address
                && allowed.iter().any(|net| net.contains(':'))
                && !self.has_usable_ipv6(iface)
            {
                allowed.retain(|net| !net.contains(':'));
            }
            Ok((endpoint, allowed, mark))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config, iface, budget, require_ipv6_address, go_handoff);
            Err(io::Error::other(
                "применение маршрутов доступно на Linux-роутере",
            ))
        }
    }

    /// Read the live peer of a device without UAPI socket — firmware-owned
    /// `nwg*` or a kernel-mode `awg*`. The panel installs no socket mark and
    /// only needs the endpoint and granted prefixes for its routing rules.
    #[cfg(target_os = "linux")]
    fn firmware_peer(
        &self,
        config: &Value,
        iface: &str,
        require_ipv6_address: bool,
        budget: Duration,
    ) -> io::Result<(std::net::SocketAddr, Vec<String>, u32)> {
        let kernel_mode = crate::kernel::mode(&self.root) == crate::kernel::Mode::Kernel;
        let (endpoint, mut allowed) = dump_peer(&*self.runner, config, iface, budget, kernel_mode)?;
        if require_ipv6_address
            && allowed.iter().any(|net| net.contains(':'))
            && !self.has_usable_ipv6(iface)
        {
            allowed.retain(|net| !net.contains(':'));
        }
        if allowed.is_empty() {
            return Err(io::Error::other(
                "firmware-интерфейс не подтвердил параметры маршрутизации",
            ));
        }
        Ok((endpoint, allowed, 0))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn has_usable_ipv6(&self, iface: &str) -> bool {
        File::open(self.root.join("proc/net/if_inet6"))
            .is_ok_and(|file| usable_ipv6(std::io::BufReader::new(file.take(128 << 10)), iface))
    }
    pub fn engine_path(&self) -> &Path {
        &self.engine
    }
    /// Флаг модуля движка из `<data>/modules.json` (выключает userspace-движок).
    pub fn set_engine_enabled(&self, enabled: bool) {
        self.engine_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn engine_enabled(&self) -> bool {
        self.engine_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Артефакт userspace-движка для выбора, если модуль включён и файл есть.
    pub(crate) fn engine_artifact(&self) -> Option<&Path> {
        (self.engine_enabled() && self.engine.exists()).then_some(self.engine.as_path())
    }
    pub fn engine_order(&self, doc: &Value) -> Vec<String> {
        crate::engine_order_with_default(&doc["engine_order"])
    }
    pub(crate) fn probe_cached(&self, key: &str) -> Option<bool> {
        self.probe_cache.lock().unwrap().get(key).copied()
    }
    pub(crate) fn remember_probe(&self, key: String, supported: bool) {
        self.probe_cache.lock().unwrap().insert(key, supported);
    }
    pub fn engine(&self) -> Value {
        self.engine_for(&Value::Null)
    }
    pub fn engine_for(&self, doc: &Value) -> Value {
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            "mips" if cfg!(target_endian = "little") => "mipsle",
            a => a,
        };
        if !cfg!(target_os = "linux") {
            return json!({"installed":false,"arch":arch,"supported":false,"tun_ok":false,"error":"клиент AWG2 поддерживается только на роутере (Linux)","awg_version":"","awg3_supported":false,"update_available":false,"target_version":"","backend":"bundled","native":{"detected":false,"kernel":"","obfs_module":false,"usable":false,"reason":""},"engine":"none","reason":"клиент AWG2 поддерживается только на роутере (Linux)"});
        }
        let mut info = json!({"installed":false,"target_version":TARGET,"awg_version":"","awg3_supported":false,"update_available":false});
        if let Ok(meta) = self.engine.metadata() {
            let key = (meta.len(), meta.modified().ok());
            let mut cache = self.cache.lock().unwrap();
            if let Some((_, _, saved)) =
                cache.as_ref().filter(|(len, time, _)| (*len, *time) == key)
            {
                info = saved.clone();
            } else {
                info=go_build_info(&self.engine).map(|(v,m)|inspect(&v,&m)).unwrap_or_else(|_|json!({"installed":true,"target_version":TARGET,"awg_version":"bundled","awg3_supported":true,"update_available":false}));
                *cache = Some((key.0, key.1, info.clone()));
            }
        }
        info["arch"] = json!(arch);
        info["supported"] = json!(matches!(arch, "arm64" | "arm" | "mips" | "mipsle"));
        info["tun_ok"] = json!(self.root.join("dev/net/tun").exists());
        info["backend"] = json!("bundled");
        let native = self.detect_native_awg();
        let kernel = crate::kernel::mode(&self.root) == crate::kernel::Mode::Kernel;
        let enabled = self.engine_enabled();
        let artifact = self.engine_artifact();
        let order = self.engine_order(doc);
        let (engine, reason): (&str, String) =
            match select_engine_ordered(&native, kernel, artifact, &[], &order, true) {
                EngineChoice::NativeFirmware => (
                    "native-firmware",
                    "используется нативный путь прошивки; собственный движок не запущен".into(),
                ),
                EngineChoice::RustUserspace => {
                    // Rust-движок awgtun-cli поддерживает протокол AWG 3.1;
                    // без этого профиль 3.1 отвергается на запуске (client/linux.rs:2253),
                    // хотя именно на Rust-движок падает выбор при прошивке без поддержки.
                    info["awg3_supported"] = json!(true);
                    ("rust-userspace", "выбран встроенный Rust-движок".into())
                }
                EngineChoice::KernelModule => ("kernel", "загружен kmod-amneziawg".into()),
                EngineChoice::None(reason) => (
                    "none",
                    if enabled {
                        reason
                    } else {
                        "модуль отключён".to_string()
                    },
                ),
            };
        info["native"] = native;
        info["engine"] = json!(engine);
        info["reason"] = json!(reason);
        info["disabled"] = json!(!enabled);
        info["engine_order"] = json!(order);
        info
    }

    fn detect_native_awg(&self) -> Value {
        crate::kernel::native_awg(&self.root)
    }
    pub fn client(&self, cfg: &Value, iface: &str, budget: Duration) -> Value {
        self.client_observation(cfg, iface, budget).0
    }
    pub(crate) fn client_observation(
        &self,
        cfg: &Value,
        iface: &str,
        budget: Duration,
    ) -> (Value, bool) {
        let address = super::view::router_address(cfg);
        self.client_detail(
            cfg["mtu"].as_u64().unwrap_or(1420),
            address,
            super::s(cfg, "public_key"),
            iface,
            budget,
        )
    }
    pub(crate) fn client_detail(
        &self,
        mtu: u64,
        address: &str,
        public_key: &str,
        iface: &str,
        budget: Duration,
    ) -> (Value, bool) {
        if !cfg!(target_os = "linux") {
            return (Value::Null, false);
        }
        let valid = super::client::valid_managed_iface(iface);
        let mut v = json!({"iface_present":false,"running":false,"connected":false,"last_handshake":0,"rx_bytes":0,"tx_bytes":0,"endpoint":"","endpoint_index":0,
            "address":address,"mtu":mtu,"recovering":false,"retry_count":0,"retry_at":0});
        if !valid {
            v["status_unavailable"] = json!(true);
            v["error"] = json!("неверное имя интерфейса");
            return (v, false);
        }
        v["iface_present"] = json!(self.root.join("sys/class/net").join(iface).exists());
        let socket = self
            .root
            .join("var/run/amneziawg")
            .join(format!("{iface}.sock"));
        // A firmware `nwg*` and a kernel-mode `awg*` have no UAPI socket. The
        // kernel device must exist before its dump is readable.
        if iface.starts_with("nwg") {
            return (self.firmware_detail(iface, public_key, v, budget), false);
        }
        if !socket.exists() {
            if v["iface_present"] == true
                && crate::kernel::mode(&self.root) == crate::kernel::Mode::Kernel
            {
                return (self.firmware_detail(iface, public_key, v, budget), false);
            }
            return (v, false);
        }
        #[cfg(unix)]
        let endpoint_verified = {
            let r = query(&socket, budget).and_then(|buf| {
                let now = super::now();
                uapi(&buf, now, &mut v)?;
                Ok(self.supplement_activity(iface, &mut v, now, &buf))
            });
            match r {
                Ok(verified) => verified,
                Err(e) => {
                    v["status_unavailable"] = json!(true);
                    v["error"] = json!(e.to_string());
                    false
                }
            }
        };
        #[cfg(not(unix))]
        let endpoint_verified = {
            let _ = budget;
            false
        };
        (v, endpoint_verified)
    }

    /// Fill the dashboard counters of a firmware-owned device from `wg show`.
    /// Reuses cached dump from `live_interfaces` if available (single pass).
    #[cfg(target_os = "linux")]
    fn firmware_detail(&self, iface: &str, public_key: &str, v: Value, budget: Duration) -> Value {
        let kernel_mode = crate::kernel::mode(&self.root) == crate::kernel::Mode::Kernel;
        let dump = super::firmware::get_dump_from_cache(&self.root, iface)
            .map(Ok)
            .unwrap_or_else(|| {
                super::firmware::show_dump_mode(&*self.runner, iface, budget, kernel_mode)
            });
        firmware_detail_from(dump, public_key, v, super::now())
    }
}

/// The configured peer's endpoint and grants from a `<tool> show dump`.
/// Distinct errors for a missing tool, a missing peer and a stale handshake.
fn dump_peer_parts(
    run: &dyn nfqws2_router_command::Runner,
    config: &Value,
    iface: &str,
    budget: Duration,
    fresh: bool,
    kernel_mode: bool,
) -> io::Result<(std::net::SocketAddr, Vec<String>, u64)> {
    let dump = super::firmware::show_dump_mode(run, iface, budget, kernel_mode)?;
    let want = super::conf::key(super::s(config, "public_key"), false)?;
    let (endpoint, peer) = if fresh {
        super::firmware::matching_peer(&dump, &want, super::now())?
    } else {
        super::firmware::configured_peer(&dump, &want)?
    };
    Ok((
        endpoint,
        peer.allowed
            .split(',')
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect(),
        peer.handshake,
    ))
}

pub(crate) fn dump_peer(
    run: &dyn nfqws2_router_command::Runner,
    config: &Value,
    iface: &str,
    budget: Duration,
    kernel_mode: bool,
) -> io::Result<(std::net::SocketAddr, Vec<String>)> {
    let (endpoint, allowed, _) = dump_peer_parts(run, config, iface, budget, true, kernel_mode)?;
    Ok((endpoint, allowed))
}

/// Configured peer without the fresh-handshake requirement (cold failover).
pub(crate) fn cold_dump_peer(
    run: &dyn nfqws2_router_command::Runner,
    config: &Value,
    iface: &str,
    budget: Duration,
    kernel_mode: bool,
) -> io::Result<(std::net::SocketAddr, Vec<String>, u64)> {
    dump_peer_parts(run, config, iface, budget, false, kernel_mode)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn firmware_detail_from(
    dump: io::Result<String>,
    public_key: &str,
    mut v: Value,
    now: u64,
) -> Value {
    let dump = match dump {
        Ok(dump) => dump,
        Err(err) => {
            v["status_unavailable"] = json!(true);
            v["error"] = json!(err.to_string());
            return v;
        }
    };
    // Only the configured peer may supply the endpoint; on a multi-peer `nwg`
    // another peer's fresh handshake must not be reported as this profile's.
    let Ok(want) = super::conf::key(public_key, false) else {
        return v;
    };
    let mut best: Option<super::firmware::DumpPeer> = None;
    for peer in super::firmware::dump_peers(&dump) {
        if super::conf::key(peer.public_key, false).is_ok_and(|key| key == want)
            && best.is_none_or(|current| peer.handshake > current.handshake)
        {
            best = Some(peer);
        }
    }
    let Some(peer) = best else {
        return v;
    };
    let handshake = peer.handshake;
    v["running"] = json!(true);
    v["connected"] = json!(
        handshake > 0
            && now
                .checked_sub(handshake)
                .is_some_and(|age| age < super::firmware::HANDSHAKE_FRESH)
    );
    v["last_handshake"] = json!(handshake);
    v["rx_bytes"] = json!(peer.rx);
    v["tx_bytes"] = json!(peer.tx);
    if peer.endpoint.parse::<std::net::SocketAddr>().is_ok() {
        v["endpoint"] = json!(peer.endpoint);
    }
    v
}
#[cfg(any(target_os = "linux", test))]
fn usable_ipv6(mut input: impl std::io::BufRead, iface: &str) -> bool {
    let mut line = String::new();
    loop {
        line.clear();
        if !matches!(input.read_line(&mut line), Ok(n) if n > 0) {
            return false;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(address) = parts.next() else {
            continue;
        };
        let scope = parts.nth(2);
        let flags = parts.next().and_then(|f| u32::from_str_radix(f, 16).ok());
        // if_inet6 scope 00 includes GUA and ULA. Tentative and failed-DAD
        // addresses cannot supply the IPv6 source for tunnel masquerading.
        if parts.next() == Some(iface)
            && scope == Some("00")
            && flags.is_some_and(|f| f & (0x40 | 0x08) == 0)
            && address.len() == 32
            && u128::from_str_radix(address, 16).is_ok_and(|n| n > 1)
        {
            return true;
        }
    }
}
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn routing_peer(
    buf: &[u8],
    config: &Value,
    now: u64,
    activity: impl FnOnce(&mut Value),
) -> io::Result<(std::net::SocketAddr, Vec<String>)> {
    routing_peer_sample(buf, config, now, true, activity)
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn routing_peer_sample(
    buf: &[u8],
    config: &Value,
    now: u64,
    require_handshake: bool,
    activity: impl FnOnce(&mut Value),
) -> io::Result<(std::net::SocketAddr, Vec<String>)> {
    use std::fmt::Write;
    let mut status = json!({});
    uapi(buf, now, &mut status)?;
    activity(&mut status);
    if config["client"]["double_tunnel_mode"] == "permanent" && status["nested_transport"] != true {
        return Err(io::Error::other(
            "постоянный двойной туннель ещё не подтверждён",
        ));
    }
    if require_handshake && status["connected"] != true {
        return Err(io::Error::other("у пира нет свежего рукопожатия"));
    }
    let mut key = String::with_capacity(64);
    for b in super::conf::key(super::s(config, "public_key"), false)? {
        write!(key, "{b:02x}").unwrap();
    }
    let mut found = false;
    let mut allowed = Vec::new();
    for line in std::str::from_utf8(buf).map_err(io::Error::other)?.lines() {
        if let Some(value) = line.strip_prefix("public_key=") {
            if !value.eq_ignore_ascii_case(&key) {
                return Err(io::Error::other(
                    "публичный ключ UAPI отличается от профиля",
                ));
            }
            found = true;
        }
        if let Some(value) = line.strip_prefix("allowed_ip=") {
            if !found || allowed.len() == 1024 {
                return Err(io::Error::other("неверный список AllowedIPs"));
            }
            allowed.push(value.to_owned());
        }
    }
    let endpoint = super::s(&status, "endpoint")
        .parse::<std::net::SocketAddr>()
        .map_err(|_| io::Error::other("неверный адрес пира UAPI"))?;
    if !found || endpoint.port() == 0 || allowed.is_empty() {
        return Err(io::Error::other(
            "UAPI не подтвердил параметры маршрутизации",
        ));
    }
    Ok((endpoint, allowed))
}
#[cfg(unix)]
fn query(path: &Path, budget: Duration) -> io::Result<Vec<u8>> {
    request(path, b"get=1\n\n", budget, None)
}
#[cfg(unix)]
pub(crate) fn request(
    path: &Path,
    message: &[u8],
    budget: Duration,
    expected_pid: Option<u32>,
) -> io::Result<Vec<u8>> {
    use std::io::Write;
    if budget.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let sock = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    let start = std::time::Instant::now();
    sock.connect_timeout(&socket2::SockAddr::unix(path)?, budget)?;
    #[cfg(target_os = "linux")]
    if let Some(pid) = expected_pid {
        use std::os::fd::AsRawFd;
        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                cred.as_mut_ptr().cast(),
                &mut n,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if n as usize != std::mem::size_of::<libc::ucred>()
            || unsafe { cred.assume_init() }.pid as u32 != pid
        {
            return Err(io::Error::other("сокет UAPI принадлежит другому процессу"));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = expected_pid;
    let mut stream = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(sock));
    stream.set_write_timeout(Some(budget))?;
    stream.write_all(message)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut buf = Vec::new();
    let mut part = [0; 2048];
    while buf.len() <= 65536 {
        let left = budget
            .checked_sub(start.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut part)?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&part[..n]);
        if buf.len() > 65536 {
            break;
        }
        if buf.ends_with(b"\n\n") {
            return Ok(buf);
        }
    }
    Err(io::Error::other("слишком большой ответ UAPI"))
}
#[cfg(any(unix, test))]
pub(crate) fn uapi(buf: &[u8], now: u64, v: &mut Value) -> io::Result<()> {
    let mut parsed = v.clone();
    let mut peer = false;
    let mut complete = false;
    for line in buf.split(|b| *b == b'\n') {
        let Some((key, val)) = std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.split_once('='))
        else {
            continue;
        };
        match key {
            "fwmark" => {
                let mark = val
                    .parse::<u32>()
                    .or_else(|_| u32::from_str_radix(val.trim_start_matches("0x"), 16))
                    .map_err(|_| io::Error::other("неверная метка транспорта UAPI"))?;
                parsed["nested_transport"] = json!(mark >> 28 == 0xa);
                parsed["socket_mark"] = json!(mark);
            }
            "public_key" if !peer => peer = true,
            "public_key" => {
                return Err(io::Error::other("несколько пиров на клиентском интерфейсе"))
            }
            "errno" => {
                if val != "0" {
                    return Err(io::Error::other("ошибка запроса UAPI"));
                }
                complete = true;
            }
            "last_handshake_time_sec" => {
                parsed["last_handshake"] = json!(val
                    .parse::<u64>()
                    .map_err(|_| io::Error::other("неверное время UAPI"))?)
            }
            "rx_bytes" | "tx_bytes" => {
                parsed[key] = json!(val
                    .parse::<u64>()
                    .map_err(|_| io::Error::other("неверный счётчик UAPI"))?)
            }
            "endpoint" if val.parse::<std::net::SocketAddr>().is_ok() => {
                parsed["endpoint"] = json!(val)
            }
            _ => (),
        }
    }
    if !peer || !complete {
        return Err(io::Error::other("неполный ответ UAPI"));
    }
    *v = parsed;
    v["running"] = json!(!super::s(v, "endpoint").is_empty());
    let hs = v["last_handshake"].as_u64().unwrap_or(0);
    v["connected"] = json!(hs > 0 && now.checked_sub(hs).is_some_and(|age| age < 180));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_order::engine_order_with_default;
    use nfqws2_router_command::Diagnostic;
    use std::collections::VecDeque;
    struct Dump(std::sync::Mutex<std::vec::IntoIter<io::Result<String>>>);

    struct Probe {
        run: VecDeque<(String, String)>,
        input: VecDeque<Diagnostic>,
    }

    impl nfqws2_router_command::Runner for Probe {
        fn run(&self, program: &str, _: &[&str], _: std::time::Instant) -> io::Result<String> {
            let (expected, reply) = self.run.front().unwrap();
            assert_eq!(program, expected.as_str());
            Ok(reply.clone())
        }

        fn run_input_diagnostic(
            &self,
            program: &str,
            _: &[&str],
            _: &[u8],
            _: std::time::Instant,
        ) -> io::Result<Diagnostic> {
            assert_eq!(program, "awg");
            Ok(self.input.front().unwrap().clone())
        }
    }

    impl Dump {
        fn new(replies: Vec<io::Result<String>>) -> Self {
            Self(std::sync::Mutex::new(replies.into_iter()))
        }
    }

    impl nfqws2_router_command::Runner for Dump {
        fn run(&self, program: &str, _: &[&str], _: std::time::Instant) -> io::Result<String> {
            assert_eq!(program, "awg", "kernel awg must be read with awg, not wg");
            self.0.lock().unwrap().next().unwrap()
        }
    }

    /// A kernel-mode `awg*` has no UAPI socket; its peer comes from
    /// `awg show <iface> dump`. Every rejection reason stays distinct.
    #[test]
    fn kernel_awg_peer_reads_dump_without_socket() {
        const OWN: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        const OTHER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        let cfg = json!({"public_key": OWN});
        let now = crate::now();
        let dump = |public_key: &str, handshake: u64, allowed: &str| {
            Ok(format!(
                "private\theader\n{public_key}\tpsk=\t192.0.2.10:443\t{allowed}\t{handshake}\t7\t8\toff\n"
            ))
        };
        let peer = |reply: io::Result<String>| {
            dump_peer(
                &Dump::new(vec![reply]),
                &cfg,
                "awg3",
                Duration::from_secs(1),
                false,
            )
        };

        let missing = peer(dump(OTHER, now, "0.0.0.0/0")).unwrap_err().to_string();
        assert!(missing.contains("не найден"), "{missing}");
        assert!(peer(dump(OWN, 0, "0.0.0.0/0"))
            .unwrap_err()
            .to_string()
            .contains("рукопожатия"));
        assert!(peer(dump(OWN, now - 180, "0.0.0.0/0"))
            .unwrap_err()
            .to_string()
            .contains("рукопожатия"));
        assert!(peer(dump(OWN, now - 10, ""))
            .unwrap_err()
            .to_string()
            .contains("параметры маршрутизации"));
        let (endpoint, allowed) = peer(dump(OWN, now - 10, "10.9.0.0/24,::/0")).unwrap();
        assert_eq!(endpoint.to_string(), "192.0.2.10:443");
        assert_eq!(allowed, ["10.9.0.0/24", "::/0"]);

        let no_tool = peer(Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No such file or directory",
        )))
        .unwrap_err()
        .to_string();
        assert!(no_tool.contains("инструмент awg не найден (пакет amneziawg-tools)"));
    }

    /// Dashboard detail for a kernel `awg*` without a socket reads the dump and
    /// surfaces a missing tool as an explicit unavailable status.
    #[test]
    fn client_detail_kernel_awg_reports_missing_tool_without_socket() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/awg3")).unwrap();
        std::fs::create_dir_all(root.path().join("sys/module/amneziawg")).unwrap();
        let mut rt = Runtime::new(root.path(), root.path().join("engine"));
        rt.runner = Box::new(Dump::new(vec![Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No such file or directory",
        ))]));
        let (v, verified) =
            rt.client_detail(1420, "10.0.0.2/24", "", "awg3", Duration::from_secs(1));
        assert!(!verified);
        assert_eq!(v["iface_present"], true);
        assert_eq!(v["status_unavailable"], true);
        let error = v["error"].as_str().unwrap();
        assert!(error.contains("инструмент awg не найден"), "{error}");
    }

    /// `marked_routing_peer_inner` takes the no-socket dump branch for `awg*`.
    #[test]
    fn marked_routing_peer_kernel_awg_reads_dump_without_socket() {
        const OWN: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/module/amneziawg")).unwrap();
        let now = crate::now();
        let dump = format!(
            "private\theader\n{OWN}\tpsk=\t192.0.2.10:443\t10.9.0.0/24\t{}\t7\t8\toff\n",
            now - 5
        );
        let mut rt = Runtime::new(root.path(), root.path().join("engine"));
        rt.runner = Box::new(Dump::new(vec![Ok(dump)]));
        let cfg = json!({"public_key": OWN});
        let (endpoint, allowed, mark) = rt
            .marked_routing_peer_inner(&cfg, "awg3", Duration::from_secs(1), true, false)
            .unwrap();
        assert_eq!(endpoint.to_string(), "192.0.2.10:443");
        assert_eq!(allowed, ["10.9.0.0/24"]);
        assert_eq!(mark, 0);
    }

    struct NoRun;

    impl nfqws2_router_command::Runner for NoRun {
        fn run(&self, program: &str, _: &[&str], _: std::time::Instant) -> io::Result<String> {
            panic!("dump must not run for a stopped userspace {program} interface");
        }
    }

    /// A userspace `awg*` without a UAPI socket is not running; no `awg`
    /// binary is invoked and dashboard detail stays not running.
    #[test]
    fn userspace_awg_without_socket_reports_not_running_without_dump() {
        const OWN: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/awg3")).unwrap();
        let mut rt = Runtime::new(root.path(), root.path().join("engine"));
        rt.runner = Box::new(NoRun);
        let err = rt
            .marked_routing_peer_inner(
                &json!({"public_key": OWN}),
                "awg3",
                Duration::from_secs(1),
                true,
                false,
            )
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("awg3") && err.contains("не запущен") && err.contains("UAPI"),
            "{err}"
        );
        let (v, verified) =
            rt.client_detail(1420, "10.0.0.2/24", OWN, "awg3", Duration::from_secs(1));
        assert!(!verified);
        assert_eq!(v["iface_present"], true);
        assert_eq!(v["running"], false);
        assert!(v.get("error").is_none());
    }

    struct WgDump(std::sync::Mutex<std::vec::IntoIter<io::Result<String>>>);

    impl nfqws2_router_command::Runner for WgDump {
        fn run(&self, program: &str, args: &[&str], _: std::time::Instant) -> io::Result<String> {
            assert_eq!(program, "wg", "firmware nwg must be read with wg");
            assert_eq!(args, ["show", "nwg9", "dump"]);
            self.0.lock().unwrap().next().unwrap()
        }
    }

    /// `nwg*` routing takes the dump branch even when a UAPI socket exists at
    /// `var/run/amneziawg/<iface>.sock` and a missing `wg` is a named error,
    /// not an empty success.
    #[test]
    fn marked_routing_peer_nwg_reads_wg_dump_and_reports_missing_wireguard_tools() {
        const OWN: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let root = tempfile::tempdir().unwrap();
        let sock_dir = root.path().join("var/run/amneziawg");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let _uapi = std::os::unix::net::UnixListener::bind(sock_dir.join("nwg9.sock")).unwrap();
        let now = crate::now();
        let cfg = json!({"public_key": OWN});
        let dump = format!(
            "private	header
{OWN}	psk=	192.0.2.10:443	10.9.0.0/24	{}	7	8	off
",
            now - 5
        );
        let mut rt = Runtime::new(root.path(), root.path().join("engine"));
        rt.runner = Box::new(WgDump(std::sync::Mutex::new(vec![Ok(dump)].into_iter())));
        let (endpoint, allowed, mark) = rt
            .marked_routing_peer_inner(&cfg, "nwg9", Duration::from_secs(1), true, false)
            .unwrap();
        assert_eq!(endpoint.to_string(), "192.0.2.10:443");
        assert_eq!(allowed, ["10.9.0.0/24"]);
        assert_eq!(mark, 0);

        let mut rt = Runtime::new(root.path(), root.path().join("engine"));
        rt.runner = Box::new(WgDump(std::sync::Mutex::new(
            vec![Err(io::Error::new(
                io::ErrorKind::NotFound,
                "No such file or directory",
            ))]
            .into_iter(),
        )));
        let error = rt
            .marked_routing_peer_inner(&cfg, "nwg9", Duration::from_secs(1), true, false)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("инструмент wg не найден (пакет wireguard-tools)"),
            "{error}"
        );
        assert!(!error.contains("No such file"), "{error}");
    }

    #[test]
    fn firmware_detail_reports_dump_error_instead_of_a_silent_state() {
        let v = json!({"running":false,"connected":false});
        let v = firmware_detail_from(
            Err(io::Error::other(
                "wg show не выполнен (нет кэша и инструмент недоступен)",
            )),
            "",
            v,
            10,
        );
        assert_eq!(v["status_unavailable"], true);
        assert_eq!(
            v["error"],
            "wg show не выполнен (нет кэша и инструмент недоступен)"
        );
        assert_eq!(v["running"], false);
    }
    #[test]
    fn firmware_detail_ignores_foreign_peer_with_fresher_handshake() {
        let own = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let foreign = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        let dump = format!(
            "priv\tdevpub\t0\n\
             {own}\tpsk=\t192.0.2.10:443\t0.0.0.0/0\t400\t5\t6\toff\n\
             {foreign}\tpsk=\t192.0.2.20:443\t0.0.0.0/0\t500\t7\t8\toff\n"
        );
        let v = json!({"running":false,"connected":false,"last_handshake":0,"rx_bytes":0,"tx_bytes":0,"endpoint":""});
        let v = firmware_detail_from(Ok(dump), own, v, 501);
        assert_eq!(v["running"], true);
        assert_eq!(v["connected"], true);
        assert_eq!(v["last_handshake"], 400);
        assert_eq!(v["endpoint"], "192.0.2.10:443");
        assert_eq!(
            (v["rx_bytes"].as_u64(), v["tx_bytes"].as_u64()),
            (Some(5), Some(6))
        );

        let only_foreign = format!(
            "priv\tdevpub\t0\n\
             {foreign}\tpsk=\t192.0.2.20:443\t0.0.0.0/0\t500\t7\t8\toff\n"
        );
        let v = json!({"running":false,"connected":false,"last_handshake":0,"rx_bytes":0,"tx_bytes":0,"endpoint":""});
        let v = firmware_detail_from(Ok(only_foreign), own, v, 501);
        assert_eq!(v["running"], false);
        assert_eq!(v["connected"], false);
        assert_eq!(v["endpoint"], "");
    }
    #[test]
    fn ipv6_tunnel_requires_a_usable_global_scope_address_on_its_own_interface() {
        let address = "fd123456000000000000000000000001";
        let check = |rows: &str| usable_ipv6(rows.as_bytes(), "awg0");
        assert!(check(&format!("{address} 04 40 00 80 awg0\n")));
        for (scope, flags, device) in [
            ("20", "80", "awg0"),
            ("00", "48", "awg0"),
            ("00", "08", "awg0"),
            ("00", "80", "awg1"),
        ] {
            assert!(!check(&format!(
                "{address} 04 40 {scope} {flags} {device}\n"
            )));
        }
    }
    #[test]
    fn routing_accepts_only_matching_fresh_uapi_peer_and_allowed_networks() {
        let cfg = json!({"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="});
        let data=format!("private_key=unused\npublic_key={}\nendpoint=192.0.2.20:443\nlast_handshake_time_sec=10\nallowed_ip=203.0.113.0/24\nerrno=0\n\n","01".repeat(32));
        let (ep, nets) = routing_peer(data.as_bytes(), &cfg, 11, |_| {}).unwrap();
        assert_eq!(ep.to_string(), "192.0.2.20:443");
        assert_eq!(nets, ["203.0.113.0/24"]);
        let mut permanent = cfg.clone();
        permanent["client"] = json!({"double_tunnel_mode":"permanent"});
        assert!(routing_peer(data.as_bytes(), &permanent, 11, |_| {}).is_err());
        let marked = format!("fwmark=2684354561\n{data}");
        assert!(routing_peer(marked.as_bytes(), &permanent, 11, |_| {}).is_ok());
        assert!(routing_peer(data.as_bytes(), &cfg, 190, |_| {}).is_err());
        assert!(routing_peer(
            data.replace(&"01".repeat(32), &"02".repeat(32)).as_bytes(),
            &cfg,
            11,
            |_| {}
        )
        .is_err());
        assert!(routing_peer(
            data.replace("allowed_ip=", "unused=").as_bytes(),
            &cfg,
            11,
            |_| {}
        )
        .is_err());
    }
    #[test]
    fn native_owner_can_inspect_stale_uapi_without_relaxing_default_routing() {
        let cfg = json!({"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="});
        let response = format!(
            "fwmark=0\npublic_key={}\nendpoint=192.0.2.20:443\nlast_handshake_time_sec=10\nallowed_ip=0.0.0.0/0\nerrno=0\n\n",
            "01".repeat(32),
        );
        assert!(routing_peer(response.as_bytes(), &cfg, 190, |_| {}).is_err());
        let mut state = None;
        let (endpoint, grants) =
            routing_peer_sample(response.as_bytes(), &cfg, 190, false, |live| {
                state = live["connected"].as_bool();
            })
            .unwrap();
        assert_eq!(state, Some(false));
        assert_eq!(endpoint.to_string(), "192.0.2.20:443");
        assert_eq!(grants, ["0.0.0.0/0"]);
        assert!(routing_peer_sample(
            response
                .replace(&"01".repeat(32), &"02".repeat(32))
                .as_bytes(),
            &cfg,
            190,
            false,
            |_| {}
        )
        .is_err());
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn local_unix_fixture_checks_peer_identity_and_exact_requests() {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixListener,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.sock");
        let socket = UnixListener::bind(&path).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 0..2 {
                    let (mut peer, _) = socket.accept().unwrap();
                    let mut bytes = Vec::new();
                    peer.read_to_end(&mut bytes).unwrap();
                    if i == 0 {
                        assert!(bytes.is_empty());
                    } else {
                        assert_eq!(bytes, b"get=1\n\n");
                        peer.write_all(b"errno=0\n\n").unwrap();
                    }
                }
            });
            assert!(request(&path, b"get=1\n\n", Duration::from_secs(1), Some(0)).is_err());
            assert_eq!(
                request(
                    &path,
                    b"get=1\n\n",
                    Duration::from_secs(1),
                    Some(std::process::id())
                )
                .unwrap(),
                b"errno=0\n\n"
            );
        });
    }
    #[test]
    fn uapi_counts_and_handshake_without_secrets_or_partial_results() {
        let mut v = json!({});
        let good=b"private_key=sensitive-fixture\npublic_key=peer\npreshared_key=private-fixture\nendpoint=[2001:db8::1]:42\nlast_handshake_time_sec=97\nrx_bytes=1234567890123\ntx_bytes=72\nerrno=0\n\n";
        uapi(good, 100, &mut v).unwrap();
        assert_eq!(v["rx_bytes"], 1234567890123u64);
        assert_eq!(v["connected"], true);
        assert!(!v.to_string().contains("fixture"));
        uapi(good, 277, &mut v).unwrap();
        assert_eq!(v["connected"], false);
        for partial in [
            b"rx_bytes=999\nerrno=1\n".as_slice(),
            b"public_key=a\nendpoint=192.0.2.1:80\n",
            b"public_key=a\nrx_bytes=-1\nerrno=0\n",
        ] {
            let before = v.clone();
            assert!(uapi(partial, 100, &mut v).is_err());
            assert_eq!(v, before);
        }
    }
    #[test]
    fn go_inline_buildinfo_across_chunks_with_dependency_replacement() {
        fn string(out: &mut Vec<u8>, bytes: &[u8]) {
            let mut n = bytes.len();
            while n >= 128 {
                out.push((n as u8) | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
            out.extend(bytes);
        }
        let mut fixture = vec![0; 32768 - 16];
        let mut h = [0u8; 32];
        h[..14].copy_from_slice(MAGIC);
        h[14] = 8;
        h[15] = 2;
        fixture.extend(h);
        string(&mut fixture, b"go1.26.11");
        let deps=format!("mod\tgithub.com/amnezia-vpn/amneziawg-go/v3\t(devel)\nbuild\tvcs.revision={REV}\nbuild\t-tags=n2s_router_memory_v1\ndep\tgolang.org/x/crypto\tv0.57.0\ndep\tgolang.org/x/net\tv0.59.0\ndep\tgolang.org/x/sys\tv0.48.0\n");
        let mut m = vec![0; 16];
        m.extend(deps.as_bytes());
        m.extend([0; 16]);
        string(&mut fixture, &m);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine");
        std::fs::write(&path, fixture).unwrap();
        let (v, m) = go_build_info(&path).unwrap();
        let info = inspect(&v, &m);
        assert_eq!(info["awg3_supported"], true);
        assert_eq!(info["update_available"], false);
        assert_eq!(
            inspect(&v, &format!("{m}=>\tlocal.invalid/replacement\tv100.0.0"))["update_available"],
            true
        );
    }

    #[test]
    fn native_awg_detected_when_ndm_kernel_and_xt_wgobfs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc")).unwrap();
        std::fs::write(
            dir.path().join("proc/version"),
            "Linux version 4.9.223 (ndm@builder) #1 SMP",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("proc/modules"),
            "wireguard 1 0 - Live 0x0\nxt_WGOBFS 12345 0 - Live 0x00000000\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("sys/module/amneziawg")).unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["detected"], true);
        assert!(native["kernel"].as_str().unwrap().contains("ndm"));
        assert_eq!(native["obfs_module"], true);
        assert_eq!(native["usable"], true);
        let reason = native["reason"].as_str().unwrap();
        assert!(reason.contains("доступен"), "{reason}");
    }

    fn native_root(version: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel")).unwrap();
        std::fs::write(dir.path().join("proc/version"), version).unwrap();
        std::fs::write(
            dir.path().join("proc/modules"),
            "wireguard 123 0 - Live 0\nxt_WGOBFS 12345 0 - Live 0x0\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("proc/sys/kernel/osrelease"), "4.9-ndm-6\n").unwrap();
        dir
    }

    #[test]
    fn native_awg_usable_with_matching_module_vermagic() {
        let dir = native_root("Linux version 4.9.223 (ndm@builder) #1 SMP");
        let ko = dir.path().join("opt/lib/modules/amneziawg.ko");
        std::fs::create_dir_all(ko.parent().unwrap()).unwrap();
        std::fs::write(&ko, b"\x7fELF\0\x004.9-ndm-6 SMP mod_unload modversions\0").unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["usable"], true);
        assert_eq!(native["amneziawg_loaded"], false);
        assert_eq!(native["module_vermagic"], "4.9-ndm-6");
        assert!(native["reason"].as_str().unwrap().contains("доступен"));
    }

    #[test]
    fn native_awg_rejects_module_with_foreign_vermagic() {
        let dir = native_root("Linux version 4.9.223 (ndm@builder) #1 SMP");
        let ko = dir.path().join("opt/etc/awg-manager/modules/amneziawg.ko");
        std::fs::create_dir_all(ko.parent().unwrap()).unwrap();
        std::fs::write(&ko, b"\x7fELF\0vermagic=4.9-ndm-5 SMP mod_unload\0").unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["usable"], false);
        assert_eq!(native["module_vermagic"], "4.9-ndm-5");
        let reason = native["reason"].as_str().unwrap();
        assert!(
            reason.contains("4.9-ndm-5") && reason.contains("4.9-ndm-6"),
            "{reason}"
        );
        let choice = select_engine(
            &native,
            false,
            Some(std::path::Path::new("/fake/engine")),
            &[],
        );
        assert_eq!(choice, EngineChoice::RustUserspace);
    }

    #[test]
    fn native_awg_usable_when_module_loaded() {
        let dir = native_root("Linux version 4.9.223 (ndm@builder) #1 SMP");
        std::fs::create_dir_all(dir.path().join("sys/module/amneziawg")).unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["amneziawg_loaded"], true);
        assert_eq!(native["usable"], true);
        assert!(native["reason"].as_str().unwrap().contains("загружен"));
    }

    #[test]
    fn native_awg_not_detected_on_non_ndm_kernel() {
        let dir = native_root("Linux version 6.6.144 (openwrt@builder) #1 SMP");
        std::fs::create_dir_all(dir.path().join("sys/module/amneziawg")).unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["detected"], false);
        assert_eq!(native["usable"], false);
        assert!(native["reason"].as_str().unwrap().contains("не обнаружен"));
    }

    #[test]
    fn native_awg_partial_detected_when_ndm_but_no_obfs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc")).unwrap();
        std::fs::write(
            dir.path().join("proc/version"),
            "Linux version 4.9.223 (ndm@builder) #1 SMP",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("proc/modules"),
            "xt_other 12345 0 - Live 0x00000000\n",
        )
        .unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["detected"], true);
        assert_eq!(native["obfs_module"], false);
        assert_eq!(native["usable"], false);
        assert!(native["reason"]
            .as_str()
            .unwrap()
            .contains("xt_WGOBFS не загружен"));
    }

    #[test]
    fn native_awg_not_detected_on_empty_root() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("engine"));
        let native = rt.detect_native_awg();
        assert_eq!(native["detected"], false);
        assert_eq!(native["usable"], false);
        assert!(native["reason"].as_str().unwrap().contains("не обнаружен"));
    }

    /// ndm+xt_WGOBFS → NativeFirmware, движок не спавнится.
    #[test]
    fn native_path_blocks_rust_engine() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": true,
            "reason": "нативный AmneziaWG доступен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let choice = select_engine(&native, false, artifact, &[]);
        assert_eq!(choice, EngineChoice::NativeFirmware);
    }

    /// Конфликт имени с nwg*/kernel — ошибка выбора, а не тихий fallback на KernelModule.
    #[test]
    fn nwg_interface_conflict_reports_engine_selection_error() {
        let native = json!({
            "detected": true,
            "obfs_module": false,
            "usable": false,
            "reason": "xt_WGOBFS не загружен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let occupied = vec!["nwg9".to_string()];
        let choice = select_engine(&native, true, artifact, &occupied);
        assert!(
            matches!(
                choice,
                EngineChoice::None(ref reason) if reason.contains("конфликт")
            ),
            "{choice:?}"
        );
    }

    /// nwg* без kernel — нет конфликта, порядок движков работает как раньше.
    #[test]
    fn nwg_occupied_without_kernel_falls_through() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": true,
            "reason": "нативный AmneziaWG доступен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let occupied = vec!["nwg9".to_string()];
        let choice = select_engine(&native, false, artifact, &occupied);
        assert_eq!(choice, EngineChoice::NativeFirmware);
    }

    /// kernel без nwg* — тихий fallback на KernelModule сохранён.
    #[test]
    fn kernel_without_nwg_picks_kernel_module() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": false,
            "reason": "wireguard не загружен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let choice = select_engine(&native, true, artifact, &[]);
        assert_eq!(choice, EngineChoice::KernelModule);
    }

    /// detected=true, obfs_module=false → не выбирает NativeFirmware.
    #[test]
    fn native_detected_without_obfs_does_not_pick_native() {
        let native = json!({
            "detected": true,
            "obfs_module": false,
            "usable": false,
            "reason": "xt_WGOBFS не загружен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let choice = select_engine(&native, false, artifact, &[]);
        assert_eq!(choice, EngineChoice::RustUserspace);
    }

    /// OpenWrt (detected=false), kernel=false, artifact=Some → RustUserspace.
    #[test]
    fn openwrt_without_kernel_picks_rust_engine() {
        let native = json!({
            "detected": false,
            "obfs_module": false,
            "usable": false,
            "reason": "нативный AmneziaWG не обнаружен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let choice = select_engine(&native, false, artifact, &[]);
        assert_eq!(choice, EngineChoice::RustUserspace);
    }

    /// Нет артефакта, нет kernel → None с причиной.
    #[test]
    fn no_artifact_and_no_kernel_reports_none() {
        // detected=false → None с причиной "нативный AmneziaWG не обнаружен" (приоритет 1)
        let native = json!({
            "detected": false,
            "obfs_module": false,
            "usable": false,
            "reason": "нативный AmneziaWG не обнаружен"
        });
        let choice = select_engine(&native, false, None, &[]);
        eprintln!("choice: {:?}", choice);
        assert!(matches!(choice, EngineChoice::None(reason) if reason.contains("не обнаружен")));
    }

    #[test]
    fn engine_status_reports_native_firmware_without_own_engine() {
        let dir = native_root("Linux version 4.9.223 (ndm@builder) #1 SMP");
        std::fs::create_dir_all(dir.path().join("sys/module/amneziawg")).unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("missing-engine"));
        let status = rt.engine();
        assert_eq!(status["engine"], "native-firmware");
        assert_eq!(status["native"]["detected"], true);
        assert_eq!(status["native"]["obfs_module"], true);
        assert!(status["reason"].as_str().unwrap().contains("не запущен"));
    }

    #[test]
    fn engine_status_reports_none_with_reason_when_nothing_available() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("missing-engine"));
        let status = rt.engine();
        assert_eq!(status["engine"], "none");
        assert!(status["reason"].as_str().unwrap().contains("не обнаружен"));
    }

    /// `native_firmware_eligible` agrees with `select_engine == NativeFirmware`.
    #[test]
    fn native_usable_matches_engine_choice() {
        use crate::kernel::native_firmware_eligible;
        let cases = [
            (false, EngineChoice::RustUserspace),
            (true, EngineChoice::NativeFirmware),
        ];
        for (usable, expected) in cases {
            let native = json!({"detected": usable, "obfs_module": usable, "usable": usable});
            assert_eq!(native_firmware_eligible(&native), usable);
            let choice = select_engine(
                &native,
                false,
                Some(std::path::Path::new("/fake/engine")),
                &[],
            );
            assert_eq!(choice, expected, "usable={usable}: choice={choice:?}");
        }
    }

    #[test]
    fn unsupported_firmware_probe_selects_next_engine() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": true,
            "reason": "нативный AmneziaWG доступен"
        });
        let order = vec!["firmware".to_string(), "awgtun".to_string()];
        let choice = select_engine_ordered(
            &native,
            false,
            Some(std::path::Path::new("/fake/engine")),
            &[],
            &order,
            false,
        );
        assert_eq!(choice, EngineChoice::RustUserspace);
    }

    #[test]
    fn engine_order_can_put_userspace_before_firmware() {
        let native = json!({"detected": true, "obfs_module": true, "usable": true});
        let order = vec!["awgtun".to_string(), "firmware".to_string()];
        let choice = select_engine_ordered(
            &native,
            false,
            Some(std::path::Path::new("/fake/engine")),
            &[],
            &order,
            true,
        );
        assert_eq!(choice, EngineChoice::RustUserspace);
    }

    #[test]
    fn engine_for_reports_saved_engine_order() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("missing-engine"));
        let status = rt.engine_for(&json!({"engine_order": ["awgtun", "firmware"]}));
        assert_eq!(status["engine_order"], json!(["awgtun", "firmware"]));
    }

    /// 4.2.1: OpenWrt без kmod-amneziawg и с артефакта → RustUserspace.
    #[test]
    fn engine_for_openwrt_without_kernel_picks_rust_userspace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc")).unwrap();
        std::fs::write(
            dir.path().join("proc/version"),
            "Linux version 6.6.144 (openwrt@builder) #1 SMP",
        )
        .unwrap();
        std::fs::write(dir.path().join("proc/modules"), "").unwrap();
        std::fs::File::create(dir.path().join(ENGINE_BIN)).unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join(ENGINE_BIN));
        let status = rt.engine();
        assert_eq!(status["engine"], "rust-userspace");
        assert_eq!(status["awg3_supported"], true);
        assert_eq!(status["awg_version"], "bundled");
        assert_eq!(status["update_available"], false);
        assert!(status["reason"].as_str().unwrap().contains("Rust-движок"));
        assert_eq!(status["native"]["detected"], false);
    }

    /// 4.2.1: OpenWrt без ядра и без артефакта → None с причиной.
    #[test]
    fn engine_for_reports_module_disabled_without_alternative() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc")).unwrap();
        std::fs::write(
            dir.path().join("proc/version"),
            "Linux version 6.6.144 (openwrt@builder) #1 SMP",
        )
        .unwrap();
        std::fs::write(dir.path().join("proc/modules"), "").unwrap();
        std::fs::File::create(dir.path().join(ENGINE_BIN)).unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join(ENGINE_BIN));
        rt.set_engine_enabled(false);
        let status = rt.engine();
        assert_eq!(status["engine"], "none");
        assert_eq!(status["disabled"], true);
        assert!(status["reason"]
            .as_str()
            .unwrap()
            .contains("модуль отключён"));
    }

    #[test]
    fn engine_for_openwrt_without_kernel_and_artifact_reports_none() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc")).unwrap();
        std::fs::write(
            dir.path().join("proc/version"),
            "Linux version 6.6.144 (openwrt@builder) #1 SMP",
        )
        .unwrap();
        std::fs::write(dir.path().join("proc/modules"), "").unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join("missing-engine"));
        let status = rt.engine();
        assert_eq!(status["engine"], "none");
        assert!(status["reason"].as_str().unwrap().contains("не обнаружен"));
    }

    #[test]
    fn default_order_has_only_rust_engines() {
        let order = default_order();
        assert_eq!(
            order,
            vec![String::from("firmware"), String::from("awgtun")]
        );
        assert!(order.iter().any(|n| n == "awgtun"));
    }

    /// engine_path() берёт имя из ресурсов сборки (n2s-awg-engine).
    #[test]
    fn engine_path_uses_build_resource_binary_name() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::new(dir.path(), dir.path().join(ENGINE_BIN));
        assert_eq!(rt.engine_path(), dir.path().join(ENGINE_BIN).as_path());
    }

    #[test]
    fn invalid_engine_order_falls_back_to_default() {
        // Пустой документ → порядок по умолчанию.
        assert_eq!(
            engine_order_with_default(&json!({})),
            vec!["firmware", "awgtun"]
        );
        // Неизвестное имя невалидно в engine_order — возвращается default.
        let doc = json!({"engine_order": ["firmware", "awgtun", "unknown"]});
        assert_eq!(engine_order_with_default(&doc), vec!["firmware", "awgtun"]);
    }

    /// 3.2.1: kmod-amneziawg — модуль есть и профиль поддерживается (`awg set` rc=0)
    /// → `KernelModule` без userspace.
    #[test]
    fn kernel_module_when_awg_set_succeeds() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": false,
            "reason": "wireguard не загружен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let run = Probe {
            run: VecDeque::from([("awg".to_owned(), String::new())]),
            input: VecDeque::from([Diagnostic {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            }]),
        };
        let choice = select_engine_probed(
            &run,
            &native,
            true,
            artifact,
            &[],
            &default_order(),
            true,
            "awg3",
            "[Interface]\nJc = 5\n",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(choice, EngineChoice::KernelModule);
    }

    /// 3.2.2 краевой случай: EINVAL → `RustUserspace` если артефакт есть.
    #[test]
    fn kernel_unsupported_profile_falls_to_userspace() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": false,
            "reason": "wireguard не загружен"
        });
        let artifact = Some(std::path::Path::new("/fake/engine"));
        let run = Probe {
            run: VecDeque::new(),
            input: VecDeque::from([Diagnostic {
                stdout: String::new(),
                stderr: "Invalid argument".into(),
                success: false,
            }]),
        };
        let choice = select_engine_probed(
            &run,
            &native,
            true,
            artifact,
            &[],
            &default_order(),
            true,
            "awg3",
            "[Interface]\nJc = 5\n",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(choice, EngineChoice::RustUserspace);
    }

    /// EINVAL без артефакта → `None` с причиной.
    #[test]
    fn kernel_unsupported_profile_without_artifact_reports_none() {
        let native = json!({
            "detected": true,
            "obfs_module": true,
            "usable": false,
            "reason": "wireguard не загружен"
        });
        let run = Probe {
            run: VecDeque::new(),
            input: VecDeque::from([Diagnostic {
                stdout: String::new(),
                stderr: "Invalid argument".into(),
                success: false,
            }]),
        };
        let choice = select_engine_probed(
            &run,
            &native,
            true,
            None,
            &[],
            &default_order(),
            true,
            "awg3",
            "[Interface]\nJc = 5\n",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            choice,
            EngineChoice::None(ref reason) if reason.contains("артефакт")
        ));
    }
}
