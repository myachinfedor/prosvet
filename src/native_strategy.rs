//! Разбор стратегий Flowseal (`runtime\strategies\general*.bat`, уже
//! распарсенных в `Vec<String>` через `strategies::load_one`) в дескриптор
//! native-движка: профили (`--name=Domain TLS`, `IP TLS`, `Youtube`,
//! `Googlevideo`, `Domain Quic`, `IP Quic`, `Discord Voice`, …) и цепочки
//! `--lua-desync=...` действий (fake / multisplit / multidisorder /
//! hostfakesplit / fakedsplit). Чистый парсер, покрыт тестами.
//!
//! Поддерживаемый набор действий покрывает все 24 стратегии Flowseal из
//! `general*.bat`; неиспользуемые нативные lua-функции (quic_upgrade, udplen,
//! syndata, wssize_*) игнорируются (их действие не является desync-сущностью
//! либо не поддерживается ядром WinDivert).

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    Tls,
    Http,
    Quic,
    Stun,
    All,
    Unknown,
}

impl PayloadKind {
    pub fn parse_one(s: &str) -> PayloadKind {
        match s.trim().to_ascii_lowercase().as_str() {
            "tls_client_hello" => PayloadKind::Tls,
            "http_req" => PayloadKind::Http,
            "quic_initial" => PayloadKind::Quic,
            "stun" | "discord_ip_discovery" => PayloadKind::Stun,
            "all" => PayloadKind::All,
            _ => PayloadKind::Unknown,
        }
    }
}

/// Параметры fooling для конкретного действия (`tcp_ts`, `tcp_seq`, `tcp_ack`,
/// `ip_id=zero`, `ip_ttl`). TTL по умолчанию берётся из `PlanOpts.fake_ttl`
/// (autottl), если тут не задан явно.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoolingSpec {
    pub ttl: Option<u8>,
    pub tcp_ts: Option<i32>,
    pub tcp_seq: i32,
    pub tcp_ack: i32,
    pub ip_id_zero: bool,
    pub ts_up: bool,
    pub md5: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LuaAction {
    /// `fake:blob=...:repeats=N[:tls_mod=rnd,dupsid,sni=...][:tcp_seq/tcp_ack/tcp_ts/ip_id]`
    Fake {
        blob: String,
        repeats: usize,
        tls_mod_sni: Option<String>,
        tls_mod_rnd: bool,
        fooling: FoolingSpec,
        payload_all: bool,
    },
    /// `multisplit` / `multidisorder`: разрезы по позициям (sld+2, midsld-1, endhost-3, 1…).
    Split {
        pos: Vec<String>,
        seqovl: usize,
        pattern: Option<String>,
        fooling: FoolingSpec,
        disorder: bool,
        payload_all: bool,
    },
    /// `hostfakesplit:host=www.google.com[:midhost=midsld-1]:repeats=N:...`
    HostFakeSplit {
        host: String,
        midhost: Option<String>,
        repeats: usize,
        fooling: FoolingSpec,
    },
    /// `fakedsplit` (реализация как в zapret): fake-вставки до/после реальных
    /// половин + seqovl у первой реальной части. Поддерживает nofake1..4 и pattern.
    FakeDSplit {
        pos: Vec<String>,
        seqovl: usize,
        seqovl_pattern: Option<String>,
        pattern: Option<String>,
        repeats: usize,
        nofake1: bool,
        nofake2: bool,
        nofake3: bool,
        nofake4: bool,
        fooling: FoolingSpec,
        payload_all: bool,
    },
    /// `udplen:increment=N:min=..:max=..` — удлинить/укоротить UDP payload.
    UdpLen {
        increment: i32,
        min: Option<usize>,
        max: Option<usize>,
    },
    /// `quic_upgrade` — дополнительный QUIC v2-подобный пакет (1200 Б).
    QuicUpgrade,
    /// Действие не влияет на desync (syndata/send/wssize…).
    Ignore,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionGroup {
    pub kind: PayloadKind,
    pub actions: Vec<LuaAction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeProfile {
    pub name: String,
    pub groups: Vec<ActionGroup>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeStrategy {
    pub profiles: Vec<NativeProfile>,
}

fn parse_kv(tok: &str) -> (&str, Option<&str>) {
    match tok.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (tok, None),
    }
}

fn parse_fooling(pairs: &[(String, Option<String>)]) -> FoolingSpec {
    let mut f = FoolingSpec::default();
    for (k, v) in pairs {
        match k.as_str() {
            "tcp_ts" => {
                if let Some(n) = v.as_deref().and_then(|s| s.parse::<i32>().ok()) {
                    f.tcp_ts = Some(n);
                }
            }
            "tcp_seq" => {
                if let Some(n) = v.as_deref().and_then(|s| s.parse::<i32>().ok()) {
                    f.tcp_seq = n;
                }
            }
            "tcp_ack" => {
                if let Some(n) = v.as_deref().and_then(|s| s.parse::<i32>().ok()) {
                    f.tcp_ack = n;
                }
            }
            "ip_id" => {
                if v.as_deref().map(|s| s.eq_ignore_ascii_case("zero")).unwrap_or(false) {
                    f.ip_id_zero = true;
                }
            }
            "ip_ttl" => {
                if let Some(n) = v.as_deref().and_then(|s| s.parse::<u8>().ok()) {
                    if (1..=64).contains(&n) {
                        f.ttl = Some(n);
                    }
                }
            }
            "tcp_ts_up" => f.ts_up = true,
            "tcp_md5" => f.md5 = true,
            _ => {}
        }
    }
    f
}

/// Разобрать один `--lua-desync=...` в `LuaAction`.
pub fn parse_lua_action(spec: &str) -> LuaAction {
    let mut parts = spec.split(':');
    let name = parts.next().unwrap_or("").trim();
    let mut pairs: Vec<(String, Option<String>)> = Vec::new();
    for p in parts {
        if p.trim().is_empty() {
            continue;
        }
        let (k, v) = parse_kv(p.trim());
        pairs.push((k.to_string(), v.map(|s| s.to_string())));
    }
    let get = |key: &str| -> Option<&str> {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.as_deref())
    };
    let get_list = |key: &str| -> Vec<String> {
        get(key)
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let has = |key: &str| pairs.iter().any(|(k, _)| k == key);
    let num = |key: &str, def: usize| -> usize {
        get(key)
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(def)
    };
    let payload_all = get("payload") == Some("all");
    let fooling = parse_fooling(&pairs);

    match name {
        "fake" => {
            let blob = get("blob").unwrap_or("").to_string();
            let repeats = num("repeats", 1).clamp(1, 20);
            let tls_mod = get("tls_mod").unwrap_or("");
            let tls_mod_rnd = tls_mod.split(',').any(|s| s.trim() == "rnd");
            let tls_mod_sni = tls_mod.split(',').find_map(|s| {
                s.trim()
                    .strip_prefix("sni=")
                    .map(|x| x.trim().to_string())
            });
            if blob.is_empty() {
                LuaAction::Ignore
            } else {
                LuaAction::Fake {
                    blob,
                    repeats,
                    tls_mod_sni,
                    tls_mod_rnd,
                    fooling,
                    payload_all,
                }
            }
        }
        "multisplit" | "multidisorder" => {
            let pos = get_list("pos");
            let seqovl = num("seqovl", 0);
            let pattern = get("seqovl_pattern").map(|s| s.to_string());
            let mut f = fooling;
            if has("ip_id") && !f.ip_id_zero {
                if get("ip_id") == Some("zero") {
                    f.ip_id_zero = true;
                }
            }
            LuaAction::Split {
                pos,
                seqovl,
                pattern,
                fooling: f,
                disorder: name == "multidisorder",
                payload_all,
            }
        }
        "hostfakesplit" => {
            let host = get("host").unwrap_or("").to_string();
            if host.is_empty() {
                LuaAction::Ignore
            } else {
                LuaAction::HostFakeSplit {
                    host,
                    midhost: get("midhost").map(|s| s.to_string()),
                    repeats: num("repeats", 1).clamp(1, 20),
                    fooling,
                }
            }
        }
        "fakedsplit" => {
            let pos = get_list("pos");
            LuaAction::FakeDSplit {
                pos,
                seqovl: num("seqovl", 0),
                seqovl_pattern: get("seqovl_pattern").map(|s| s.to_string()),
                pattern: get("pattern").map(|s| s.to_string()),
                repeats: num("repeats", 1).clamp(1, 20),
                nofake1: has("nofake1"),
                nofake2: has("nofake2"),
                nofake3: has("nofake3"),
                nofake4: has("nofake4"),
                fooling,
                payload_all,
            }
        }
        "udplen" => {
            let increment = get("increment")
                .and_then(|s| s.trim().parse::<i32>().ok())
                .unwrap_or(2);
            let min = get("min").and_then(|s| s.trim().parse::<usize>().ok());
            let max = get("max").and_then(|s| s.trim().parse::<usize>().ok());
            LuaAction::UdpLen { increment, min, max }
        }
        "quic_upgrade" => LuaAction::QuicUpgrade,
        "send" => {
            // send:repeats=1 — просто повтор исходного пакета; отдельного
            // desync-эффекта нет (для QUIC-стратегий уже есть fake до него).
            LuaAction::Ignore
        }
        _ => LuaAction::Ignore,
    }
}

impl NativeStrategy {
    /// Разобрать аргументы winws2 (как из `strategies::load_one`) в native-стратегию.
    pub fn parse(args: &[String]) -> NativeStrategy {
        // split_new по --new
        let mut chunks: Vec<Vec<&str>> = Vec::new();
        let mut cur: Vec<&str> = Vec::new();
        for a in args {
            if a == "--new" {
                chunks.push(std::mem::take(&mut cur));
            } else {
                cur.push(a.as_str());
            }
        }
        chunks.push(cur);

        let mut profiles = Vec::new();
        for chunk in chunks {
            // имя профиля
            let name = chunk
                .iter()
                .find_map(|a| a.strip_prefix("--name="))
                .map(|s| s.trim_matches('"').trim().to_string());
            let Some(name) = name else { continue };
            // сегменты по --payload= внутри чанка
            let mut groups: Vec<ActionGroup> = Vec::new();
            let mut cur_kinds: Vec<PayloadKind> = Vec::new();
            let add_action = |groups: &mut Vec<ActionGroup>,
                                  cur_kinds: &[PayloadKind],
                                  act: LuaAction| {
                if matches!(act, LuaAction::Ignore) {
                    return;
                }
                let kinds: Vec<PayloadKind> = if cur_kinds.is_empty() {
                    vec![PayloadKind::All]
                } else {
                    cur_kinds.to_vec()
                };
                // Действие из --payload=tls_client_hello,http_req попадает во
                // все перечисленные группы, а не только в первую.
                for kind in kinds {
                    if let Some(g) = groups.iter_mut().find(|g| g.kind == kind) {
                        g.actions.push(act.clone());
                    } else {
                        groups.push(ActionGroup {
                            kind,
                            actions: vec![act.clone()],
                        });
                    }
                }
            };
            for a in &chunk {
                if let Some(rest) = a.strip_prefix("--payload=") {
                    // В одном --payload может быть список (tls_client_hello,http_req, ...).
                    let mut chosen: Vec<PayloadKind> = Vec::new();
                    for p in rest.split(',') {
                        let k = PayloadKind::parse_one(p);
                        if k != PayloadKind::Unknown && !chosen.contains(&k) {
                            chosen.push(k);
                        }
                    }
                    if chosen.is_empty() {
                        chosen.push(PayloadKind::Unknown);
                    }
                    cur_kinds = chosen;
                } else if let Some(spec) = a.strip_prefix("--lua-desync=") {
                    let act = parse_lua_action(spec);
                    add_action(&mut groups, &cur_kinds, act);
                }
            }
            if !groups.is_empty() {
                profiles.push(NativeProfile { name, groups });
            }
        }
        NativeStrategy { profiles }
    }

    /// Действия профиля `role` для типа payload `kind`.
    /// Если для точного kind группы нет — ищем All/Unknown-группу.
    pub fn actions(&self, role: &str, kind: PayloadKind) -> Option<&[LuaAction]> {
        let prof = self.profiles.iter().find(|p| p.name == role)?;
        if let Some(g) = prof.groups.iter().find(|g| g.kind == kind) {
            if !g.actions.is_empty() {
                return Some(&g.actions);
            }
        }
        // Иногда профиль не указывает --payload (действует на любой payload).
        for g in &prof.groups {
            if matches!(g.kind, PayloadKind::All | PayloadKind::Unknown) && !g.actions.is_empty() {
                return Some(&g.actions);
            }
        }
        None
    }

    pub fn has_profile(&self, role: &str) -> bool {
        self.profiles.iter().any(|p| p.name == role)
    }

    /// Есть ли в стратегии хоть один поддерживаемый desync (не только Ignore).
    pub fn has_any_desync(&self) -> bool {
        self.profiles.iter().any(|p| {
            p.groups
                .iter()
                .any(|g| g.actions.iter().any(|a| !matches!(a, LuaAction::Ignore)))
        })
    }

    pub fn profile_names(&self) -> Vec<String> {
        self.profiles.iter().map(|p| p.name.clone()).collect()
    }
}

/// Имя файла blob'а в `runtime\bin` (включая псевдонимы из Flowseal blobs.lua и
/// `fake_default_tls`). None — неизвестный blob.
pub fn blob_file(name: &str) -> Option<&'static str> {
    Some(match name {
        "ACTIVE_DISCORD" => "ACTIVE_DISCORD_UDP.bin",
        "ACTIVE_GAME" => "ACTIVE_GAME_UDP.bin",
        "quic_4pda" => "quic_initial_4pda_to.bin",
        "quic_5ka" => "quic_initial_5ka_ru.bin",
        "quic_lemana" => "quic_initial_lemana_pro.bin",
        "quic_rutube" => "quic_initial_rutube_ru.bin",
        "quic_steam_chat" => "quic_initial_steam_chat_com.bin",
        "quic_steamcomm" => "quic_initial_steamcommunity_com.bin",
        "quic_steamstatic" => "quic_initial_steamstatic_com.bin",
        "quic_tencent" => "quic_initial_tencent_com.bin",
        "quic_google" => "quic_initial_www_google_com.bin",
        "quic_google2" => "quic_initial_www_google_com_2.bin",
        "quic_google3" => "quic_initial_www_google_com_3.bin",
        "stun" => "stun.bin",
        "stun2" => "stun2.bin",
        "tls_4pda" => "tls_clienthello_4pda_to.bin",
        "tls_5ka" => "tls_clienthello_5ka_ru.bin",
        "tls_awswaf" => "tls_clienthello_awswaf_com.bin",
        "tls_onetrust" => "tls_clienthello_max_ru.bin",
        "tls_sochi_park" => "tls_clienthello_sochi_park.bin",
        "tls_steam_chat" => "tls_clienthello_steam_chat_com.bin",
        "tls_steamstatic" => "tls_clienthello_steamstatic_com.bin",
        "tls_teamspeak" => "tls_clienthello_teamspeak_com.bin",
        "tls_google" | "fake_default_tls" => "tls_clienthello_www_google_com.bin",
        "tls_google2" => "tls_clienthello_www_google_com_2.bin",
        "tls_google3" => "tls_clienthello_www_google_com_3.bin",
        "tls_sferum" => "tls_clienthello_www_sferum_ru.bin",
        _ => return None,
    })
}

/// Предзагрузить все известные blob'ы стратегий из `runtime\bin`.
pub fn load_extra_blobs(runtime: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let bin = runtime.join("bin");
    let names = [
        "ACTIVE_DISCORD",
        "ACTIVE_GAME",
        "quic_4pda",
        "quic_5ka",
        "quic_lemana",
        "quic_rutube",
        "quic_steam_chat",
        "quic_steamcomm",
        "quic_steamstatic",
        "quic_tencent",
        "quic_google",
        "quic_google2",
        "quic_google3",
        "stun",
        "stun2",
        "tls_4pda",
        "tls_5ka",
        "tls_awswaf",
        "tls_onetrust",
        "tls_sochi_park",
        "tls_steam_chat",
        "tls_steamstatic",
        "tls_teamspeak",
        "tls_google",
        "tls_google2",
        "tls_google3",
        "tls_sferum",
        "fake_default_tls",
    ];
    for n in names {
        if let Some(file) = blob_file(n) {
            if let Ok(bytes) = std::fs::read(bin.join(file)) {
                if !bytes.is_empty() {
                    map.insert(n.to_string(), bytes);
                }
            }
        }
    }
    map.insert("zero4".to_string(), vec![0u8; 4]);
    map.insert("zero256".to_string(), vec![0u8; 256]);
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fake_and_hostfakesplit_from_alt13() {
        let s = parse_lua_action(
            "fake:blob=tls_sochi_park:tcp_ts=-600000:repeats=5",
        );
        match s {
            LuaAction::Fake { blob, repeats, fooling, .. } => {
                assert_eq!(blob, "tls_sochi_park");
                assert_eq!(repeats, 5);
                assert_eq!(fooling.tcp_ts, Some(-600000));
                assert!(!fooling.ip_id_zero);
            }
            other => panic!("{:?}", other),
        }
        let h = parse_lua_action(
            "hostfakesplit:host=www.google.com:midhost=midsld-1:tcp_ts=-600000:ip_id=zero:repeats=4",
        );
        match h {
            LuaAction::HostFakeSplit {
                host,
                midhost,
                repeats,
                fooling,
            } => {
                assert_eq!(host, "www.google.com");
                assert_eq!(midhost.as_deref(), Some("midsld-1"));
                assert_eq!(repeats, 4);
                assert_eq!(fooling.tcp_ts, Some(-600000));
                assert!(fooling.ip_id_zero);
            }
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn parses_fake_tls_mod_and_fakedsplit() {
        let f = parse_lua_action(
            "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=11",
        );
        match f {
            LuaAction::Fake {
                blob,
                repeats,
                tls_mod_sni,
                tls_mod_rnd,
                fooling,
                ..
            } => {
                assert_eq!(blob, "fake_default_tls");
                assert_eq!(repeats, 11);
                assert_eq!(tls_mod_sni.as_deref(), Some("www.google.com"));
                assert!(tls_mod_rnd);
                assert_eq!(fooling.tcp_seq, -10000);
                assert_eq!(fooling.tcp_ack, -66000);
                assert!(fooling.ip_id_zero);
            }
            other => panic!("{:?}", other),
        }
        let fd = parse_lua_action(
            "fakedsplit:pos=1,sld+1,midsld+1:tcp_ts=-600000:seqovl=620:nofake4:ip_id=zero:repeats=5",
        );
        match fd {
            LuaAction::FakeDSplit {
                pos,
                seqovl,
                repeats,
                fooling,
                ..
            } => {
                assert_eq!(pos, vec!["1", "sld+1", "midsld+1"]);
                assert_eq!(seqovl, 620);
                assert_eq!(repeats, 5);
                assert_eq!(fooling.tcp_ts, Some(-600000));
                assert!(fooling.ip_id_zero);
            }
            other => panic!("{:?}", other),
        }
        assert_eq!(
            parse_lua_action("multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google"),
            LuaAction::Split {
                pos: vec!["1".into()],
                seqovl: 681,
                pattern: Some("tls_google".into()),
                fooling: FoolingSpec::default(),
                disorder: false,
                payload_all: false,
            }
        );
        match parse_lua_action("udplen:increment=32:min=1200:max=1300") {
            LuaAction::UdpLen { increment, min, max } => {
                assert_eq!(increment, 32);
                assert_eq!(min, Some(1200));
                assert_eq!(max, Some(1300));
            }
            other => panic!("{:?}", other),
        }
        assert_eq!(parse_lua_action("quic_upgrade"), LuaAction::QuicUpgrade);
        // nofake-флаги и pattern у fakedsplit
        match parse_lua_action("fakedsplit:pos=sld+1:pattern=zero256:nofake1:nofake4:repeats=3") {
            LuaAction::FakeDSplit { pattern, nofake1, nofake2, nofake4, .. } => {
                assert_eq!(pattern.as_deref(), Some("zero256"));
                assert!(nofake1);
                assert!(nofake4);
                assert!(!nofake2);
            }
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn parses_all_bundled_strategies_into_native_descriptors() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let paths = crate::config::Paths {
            exe_dir: rt.clone(),
            runtime: rt.clone(),
            data_dir: std::env::temp_dir().join("prosvet-test-data"),
        };
        let (lib, errs) = crate::strategies::load_library(&paths, false);
        assert!(errs.is_empty(), "{:?}", errs);
        assert!(lib.len() >= 20, "library {}", lib.len());
        let extra = load_extra_blobs(&rt);
        let mut with_domain_tls = 0;
        let mut with_ip_tls = 0;
        let mut with_quic = 0;
        for st in &lib {
            let ns = NativeStrategy::parse(&st.args);
            assert!(
                ns.has_any_desync(),
                "strategy {} parsed to no desync actions",
                st.name
            );
            assert!(
                ns.actions("Domain TLS", PayloadKind::Tls).is_some(),
                "strategy {} has no Domain TLS actions",
                st.name
            );
            if ns.actions("IP TLS", PayloadKind::Tls).is_some() {
                with_ip_tls += 1;
            }
            if ns.actions("Domain Quic", PayloadKind::Quic).is_some()
                || ns.actions("IP Quic", PayloadKind::Quic).is_some()
            {
                with_quic += 1;
            }
            with_domain_tls += 1;
            // все blob'ы, на которые ссылается стратегия, должны быть известны
            for p in &ns.profiles {
                for g in &p.groups {
                    for a in &g.actions {
                        let blobs: Vec<&str> = match a {
                            LuaAction::Fake { blob, .. } => vec![blob.as_str()],
                            LuaAction::Split { pattern, .. } => {
                                pattern.iter().map(|s| s.as_str()).collect()
                            }
                            LuaAction::FakeDSplit {
                                pattern,
                                seqovl_pattern,
                                ..
                            } => pattern
                                .iter()
                                .chain(seqovl_pattern.iter())
                                .map(|s| s.as_str())
                                .collect(),
                            _ => Vec::new(),
                        };
                        for b in blobs {
                            assert!(
                                extra.contains_key(b),
                                "strategy {} references unknown blob {}",
                                st.name,
                                b
                            );
                        }
                    }
                }
            }
        }
        assert_eq!(with_domain_tls, lib.len());
        // у части стратегий (например ALT5) нет отдельного профиля IP TLS —
        // для них работает встроенный fallback
        assert!(with_ip_tls >= lib.len() - 2, "ip_tls {} of {}", with_ip_tls, lib.len());
        assert!(with_quic >= lib.len() - 1);
    }
}
