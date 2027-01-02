//! Планировщик действий native-движка: связывает flow-таблицу, разбор SNI/Host,
//! матчеры доменов/IP и desync-примитивы. Профили соответствуют ALT13 из
//! Flowseal: Domain TLS (в т.ч. HTTP), Googlevideo, Youtube, IP Quic, Discord
//! Voice. Desync применяется только к первому пакету потока и только если
//! поток положительно опознан (SNI/Host или IP из ipset). Чистая логика,
//! покрыта тестами; WinDivert-цикл — в `native_engine::run_intercept`.

use crate::desync::{
    fake_from_blob, fake_udp_from_blob, hostfakesplit_packets, ipv4_tcp_multisplit, ipv4_tcp_split,
    tcp_multidisorder, tcp_segment_with_seq, udp_with_payload, with_ip_id_zero, with_tcp_md5,
    with_tcp_seq_ack, with_tcp_ts_up, with_ttl, FoolingOpts,
};
use crate::native_strategy::{FoolingSpec, LuaAction, NativeStrategy, PayloadKind};
use crate::flow::{Action, FlowKey, FlowTable, Profile};
use crate::native::{
    find_http_host_range, is_quic_initial, parse_http_host, parse_tls_client_hello,
    parse_tls_client_hello_layout, tls_mod_client_hello, DomainMatcher, IpMatcher, Rng,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Официальные IP-диапазоны дата-центров Telegram (IPv4). Нужны для распознавания
/// MTProto-потоков (у них нет SNI/Host) и применения профиля Telegram.
pub const TELEGRAM_CIDRS: &str = "\
149.154.160.0/20
91.108.4.0/22
91.108.8.0/22
91.108.12.0/22
91.108.16.0/22
91.108.20.0/22
91.108.56.0/22
185.76.151.0/24
2001:67c:4e8::/48
2001:b28:f23d::/48
2001:b28:f23f::/48
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Отправить оригинальный пакет без изменений.
    Pass,
    /// Отправить фейки (в порядке списка), затем оригинальный пакет.
    FakesThenPass(Vec<Vec<u8>>),
    /// Отправить ровно эти пакеты (фейки + фрагменты, покрывающие payload).
    Send(Vec<Vec<u8>>),
}

/// Вариант обработки Domain TLS (используется native-автопилотом для подбора
/// профиля под конкретную сеть/ТСПУ).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsProfile {
    /// ALT13: fake tls_sochi_park ×5 + fake stun2 ×5, затем оригинал.
    Alt13,
    /// Только fake tls_sochi_park ×5, затем оригинал.
    Sochi,
    /// Без фейков: split ClientHello пополам внутри SNI (или payload для MTProto/без SNI).
    Split,
    /// Fake sochi ×3 + split ClientHello.
    FakeSplit,
}

impl TlsProfile {
    pub fn parse(s: &str) -> TlsProfile {
        match s.trim().to_ascii_lowercase().as_str() {
            "sochi" => TlsProfile::Sochi,
            "split" => TlsProfile::Split,
            "fake_split" | "fake-split" | "fakesplit" => TlsProfile::FakeSplit,
            _ => TlsProfile::Alt13,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            TlsProfile::Alt13 => "alt13",
            TlsProfile::Sochi => "sochi",
            TlsProfile::Split => "split",
            TlsProfile::FakeSplit => "fake_split",
        }
    }
}

/// Пресет native-движка: TLS-профиль + параметры TTL/autottl. Список
/// перебирает native-автопилот; выбранный id хранится в `config.native_preset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativePreset {
    pub id: &'static str,
    pub label: &'static str,
    pub tls_profile: &'static str,
    /// Переопределение PROSVET_AUTOTTOL (None — дефолт -1,4-8; Some("0") — выкл).
    pub autottl: Option<&'static str>,
    /// Переопределение PROSVET_FAKE_TTL (None — дефолт 5).
    pub fake_ttl: Option<u8>,
}

pub const NATIVE_PRESETS: &[NativePreset] = &[
    NativePreset {
        id: "alt13",
        label: "ALT13 · fake TLS (sochi+stun)",
        tls_profile: "alt13",
        autottl: None,
        fake_ttl: None,
    },
    NativePreset {
        id: "alt13-ttl5",
        label: "ALT13 · TTL 5 (фикс.)",
        tls_profile: "alt13",
        autottl: Some("0"),
        fake_ttl: Some(5),
    },
    NativePreset {
        id: "alt13-auto2",
        label: "ALT13 · autottl -3,2-8",
        tls_profile: "alt13",
        autottl: Some("-3,2-8"),
        fake_ttl: None,
    },
    NativePreset {
        id: "sochi",
        label: "Fake TLS (sochi×5)",
        tls_profile: "sochi",
        autottl: None,
        fake_ttl: None,
    },
    NativePreset {
        id: "split",
        label: "Split TLS (середина SNI)",
        tls_profile: "split",
        autottl: None,
        fake_ttl: None,
    },
    NativePreset {
        id: "fake-split",
        label: "Fake + Split TLS",
        tls_profile: "fake_split",
        autottl: None,
        fake_ttl: None,
    },
];

/// Найти пресет по id; неизвестный/пустой id → ALT13 (первый).
pub fn find_native_preset(id: &str) -> &'static NativePreset {
    NATIVE_PRESETS
        .iter()
        .find(|p| p.id == id.trim())
        .unwrap_or(&NATIVE_PRESETS[0])
}

/// Группы сервисов native-матрицы (per-service overrides в `config.native_service_presets`).
pub const NATIVE_GROUPS: &[&str] = &["general", "google", "discord", "telegram", "dot"];

/// TLS-профили по группам сервисов (переопределяют глобальный `PlanOpts.tls_profile`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupProfiles {
    pub general: Option<TlsProfile>,
    pub google: Option<TlsProfile>,
    pub discord: Option<TlsProfile>,
    pub telegram: Option<TlsProfile>,
    pub dot: Option<TlsProfile>,
}

impl GroupProfiles {
    pub fn get(&self, group: &str) -> Option<TlsProfile> {
        match group {
            "general" => self.general,
            "google" => self.google,
            "discord" => self.discord,
            "telegram" => self.telegram,
            "dot" => self.dot,
            _ => None,
        }
    }
    pub fn set(&mut self, group: &str, p: Option<TlsProfile>) {
        match group {
            "general" => self.general = p,
            "google" => self.google = p,
            "discord" => self.discord = p,
            "telegram" => self.telegram = p,
            "dot" => self.dot = p,
            _ => {}
        }
    }
    /// Разобрать спеку из env `PROSVET_GROUP_PROFILES`: "general=split,google=alt13".
    pub fn parse(spec: &str) -> GroupProfiles {
        let mut gp = GroupProfiles::default();
        for pair in spec.split(',') {
            let Some((g, p)) = pair.split_once('=') else { continue };
            let g = g.trim();
            let p = p.trim();
            if g.is_empty() || p.is_empty() {
                continue;
            }
            if NATIVE_GROUPS.contains(&g) {
                gp.set(g, Some(TlsProfile::parse(p)));
            }
        }
        gp
    }
    pub fn is_empty(&self) -> bool {
        self.general.is_none()
            && self.google.is_none()
            && self.discord.is_none()
            && self.telegram.is_none()
            && self.dot.is_none()
    }
}

/// Предупреждения валидатора native-матрицы (неизвестные группы/пресеты).
pub fn native_override_warnings(
    overrides: &BTreeMap<String, String>,
    main_preset: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let main = find_native_preset(main_preset);
    for (g, pid) in overrides {
        if pid.trim().is_empty() {
            continue;
        }
        if !NATIVE_GROUPS.contains(&g.as_str()) {
            out.push(format!("Группа {}: неизвестная группа native-профиля", g));
            continue;
        }
        if !NATIVE_PRESETS.iter().any(|p| p.id == pid.trim()) {
            out.push(format!(
                "Группа {}: пресет «{}» не найден — используется основной ({})",
                g, pid, main.label
            ));
        }
    }
    out
}

/// Определить группу native-матрицы по SNI (для выбора TLS-профиля).
pub fn sni_group(sni: &str) -> &'static str {
    if is_discord_sni(sni) {
        "discord"
    } else if is_telegram_sni(sni) {
        "telegram"
    } else {
        "general"
    }
}

pub fn is_discord_sni(sni: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "discord.com",
        "discordapp.com",
        "discord.gg",
        "discord.media",
        "discordapp.net",
        "discordcdn.com",
        "discord.co",
        "discord.gift",
        "discord.gifts",
        "discord.new",
        "discordstatus.com",
        "discordpartygames.com",
    ];
    let s = sni.trim_end_matches('.').to_ascii_lowercase();
    SUFFIXES.iter().any(|x| s == *x || s.ends_with(&format!(".{}", x)))
}

/// `--hostlist-domains=discord.media` из правила Discord Media.
pub fn is_discord_media_sni(sni: &str) -> bool {
    let s = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    s == "discord.media" || s.ends_with(".discord.media")
}

pub fn is_telegram_sni(sni: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "telegram.org",
        "telegram.me",
        "telegram.dog",
        "t.me",
        "telegra.ph",
        "telesco.pe",
        "tdesktop.com",
        "telegram-cdn.org",
        "cdn-telegram.org",
    ];
    let s = sni.trim_end_matches('.').to_ascii_lowercase();
    SUFFIXES.iter().any(|x| s == *x || s.ends_with(&format!(".{}", x)))
}

/// Параметры планировщика (TTL/PAWS fooling, сид ГПСЧ, включение UDP-профилей).
#[derive(Clone, Debug)]
pub struct PlanOpts {
    pub fake_ttl: u8,
    pub tcp_ts: i32,
    pub seed: u64,
    pub udp_quic: bool,
    pub discord_voice: bool,
    /// autottl: (delta, min, max) — подбор TTL фейков по TTL входящих пакетов;
    /// None — всегда fake_ttl.
    pub autottl: Option<(i16, u8, u8)>,
    /// Вариант Domain TLS (alt13 / sochi / split / fake_split), env PROSVET_TLS_PROFILE.
    pub tls_profile: TlsProfile,
    /// Переопределения TLS-профиля по группам сервисов (native-матрица), env PROSVET_GROUP_PROFILES.
    pub group_profiles: GroupProfiles,
    /// Стратегия Flowseal в native-виде (env PROSVET_NATIVE_STRATEGY): действия
    /// fake/split/hostfakesplit/fakedsplit из выбранного general*.bat.
    pub strategy: Option<NativeStrategy>,
    /// Стратегии по группам сервисов (переопределения из config.service_strategies).
    pub group_strategies: BTreeMap<String, NativeStrategy>,
    /// Domain TLS для HTTP: слать fake tls_sochi_park ×5
    pub http_sochi: bool,
    /// Domain TLS для HTTP: делать hostfakesplit host=mail.ru (эксперимент;
    /// по умолчанию выкл. — live-тест показал, что ТСПУ режет такой HTTP)
    pub http_split: bool,
    /// Сколько повторов fake-части в hostfakesplit для HTTP (по умолчанию 5)
    pub http_repeats: usize,
}

impl Default for PlanOpts {
    fn default() -> Self {
        PlanOpts {
            fake_ttl: 5,
            tcp_ts: -600_000,
            seed: 0x5052_4F53_5645_5431,
            udp_quic: true,
            discord_voice: true,
            autottl: None,
            tls_profile: TlsProfile::Alt13,
            group_profiles: GroupProfiles::default(),
            strategy: None,
            group_strategies: BTreeMap::new(),
            http_sochi: true,
            // Live-тест: hostfakesplit на HTTP (дубли Host в одном seq) ТСПУ режет;
            // надёжно работает fake tls_sochi_park×5 + оригинал (как Domain TLS).
            http_split: false,
            http_repeats: 5,
        }
    }
}

impl PlanOpts {
    /// Опции из окружения: `PROSVET_FAKE_TTL` (1..=64, по умолчанию 5),
    /// `PROSVET_QUIC=0` / `PROSVET_DISCORD_VOICE=0` отключают UDP-профили,
    /// `PROSVET_HTTP_SPLIT=1` включает экспериментальный hostfakesplit для HTTP,
    /// `PROSVET_HTTP_SOCHI=0` убирает fake-приманки для HTTP.
    pub fn from_env() -> PlanOpts {
        let mut o = PlanOpts::default();
        if let Ok(v) = std::env::var("PROSVET_FAKE_TTL") {
            if let Ok(t) = v.parse::<u8>() {
                if (1..=64).contains(&t) {
                    o.fake_ttl = t;
                }
            }
        }
        if std::env::var("PROSVET_QUIC").map(|v| v == "0").unwrap_or(false) {
            o.udp_quic = false;
        }
        if std::env::var("PROSVET_DISCORD_VOICE").map(|v| v == "0").unwrap_or(false) {
            o.discord_voice = false;
        }
        if std::env::var("PROSVET_HTTP_SOCHI").map(|v| v == "0").unwrap_or(false) {
            o.http_sochi = false;
        }
        if let Ok(v) = std::env::var("PROSVET_HTTP_SPLIT") {
            o.http_split = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("PROSVET_HTTP_REPEATS") {
            if let Ok(n) = v.parse::<usize>() {
                o.http_repeats = n.min(20);
            }
        }
        // autottl по умолчанию: delta=-1, fake TTL = clamp(hops-1, 4..8) —
        // live-тест: на этом провайдере hops≈4-5 → TTL 4-5, все сервисы OK.
        // PROSVET_AUTOTTOL=0 выключает, PROSVET_AUTOTTOL="delta,min-max" задаёт свои.
        o.autottl = Some((-1, 4, 8));
        if let Ok(v) = std::env::var("PROSVET_AUTOTTOL") {
            let v = v.trim();
            if v == "0" || v.eq_ignore_ascii_case("off") {
                o.autottl = None;
            } else if let Some(p) = crate::native::parse_autottl(v) {
                o.autottl = Some(p);
            }
        }
        o.tls_profile = TlsProfile::parse(&std::env::var("PROSVET_TLS_PROFILE").unwrap_or_default());
        o.group_profiles =
            GroupProfiles::parse(&std::env::var("PROSVET_GROUP_PROFILES").unwrap_or_default());
        o.seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(o.seed);
        o
    }

    /// Эффективный TLS-профиль для группы сервисов: override из native-матрицы
    /// или глобальный `tls_profile`.
    pub fn profile_for(&self, group: &str) -> TlsProfile {
        self.group_profiles.get(group).unwrap_or(self.tls_profile)
    }
}

/// Blob'ы ALT13 из runtime/bin (см. `desync::blob_file`).
#[derive(Clone, Debug, Default)]
pub struct Alt13Blobs {
    pub zero4: Vec<u8>,
    pub sochi: Vec<u8>,
    pub stun2: Vec<u8>,
    pub tls_google2: Vec<u8>,
    pub quic_google: Vec<u8>,
    pub active_discord: Vec<u8>,
    /// Все blob'ы из runtime\bin по именам Flowseal (blobs.lua + zero256/fake_default_tls).
    pub extra: BTreeMap<String, Vec<u8>>,
}

impl Alt13Blobs {
    pub fn load(runtime: &Path) -> Alt13Blobs {
        let load = |name: &str| crate::desync::load_blob(runtime, name).unwrap_or_default();
        let mut extra = crate::native_strategy::load_extra_blobs(runtime);
        let zero4 = vec![0, 0, 0, 0];
        let sochi = load("tls_sochi_park");
        let stun2 = load("stun2");
        let tls_google2 = load("tls_google2");
        let quic_google = load("quic_google");
        let active_discord = load("ACTIVE_DISCORD");
        // дублируем legacy-поля в extra, чтобы стратегии могли ссылаться по имени
        extra.entry("tls_sochi_park".into()).or_insert_with(|| sochi.clone());
        extra.entry("stun2".into()).or_insert_with(|| stun2.clone());
        extra.entry("tls_google2".into()).or_insert_with(|| tls_google2.clone());
        extra.entry("quic_google".into()).or_insert_with(|| quic_google.clone());
        extra.entry("ACTIVE_DISCORD".into()).or_insert_with(|| active_discord.clone());
        extra.insert("zero4".into(), zero4.clone());
        Alt13Blobs {
            zero4,
            sochi,
            stun2,
            tls_google2,
            quic_google,
            active_discord,
            extra,
        }
    }

    /// Blob по имени Flowseal (для native-стратегий, разобранных из general*.bat).
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        if let Some(v) = self.extra.get(name) {
            if !v.is_empty() {
                return Some(v.as_slice());
            }
        }
        let v = match name {
            "zero4" => &self.zero4,
            "tls_sochi_park" | "sochi" => &self.sochi,
            "stun2" => &self.stun2,
            "tls_google2" => &self.tls_google2,
            "quic_google" => &self.quic_google,
            "ACTIVE_DISCORD" => &self.active_discord,
            _ => return None,
        };
        if v.is_empty() {
            None
        } else {
            Some(v.as_slice())
        }
    }
}

/// Матчеры списков для маршрутизации native-профилей.
#[derive(Clone, Debug, Default)]
pub struct NativeRouting {
    /// list-general + list-general-user + list-extra (Domain TLS / HTTP)
    pub general: DomainMatcher,
    /// list-google (Youtube)
    pub google: DomainMatcher,
    /// hostlist-domains=googlevideo.com (Googlevideo)
    pub googlevideo: DomainMatcher,
    /// list-exclude + list-exclude-user
    pub exclude: DomainMatcher,
    /// ipset-all (IP Quic и IP TLS fallback для ECH/TLS без SNI)
    pub ipset: IpMatcher,
    /// ipset-exclude + ipset-exclude-user
    pub ipset_exclude: IpMatcher,
    /// IP-диапазоны Telegram (для MTProto-профиля)
    pub telegram: IpMatcher,
}

impl NativeRouting {
    pub fn load(runtime: &Path) -> NativeRouting {
        let lists = runtime.join("lists");
        let read = |name: &str| std::fs::read_to_string(lists.join(name)).unwrap_or_default();
        let mut general = DomainMatcher::from_lines(&read("list-general.txt"));
        general.load_lines(&read("list-general-user.txt"));
        general.load_lines(&read("list-extra.txt"));
        // Встроенные домены (SoundCloud и др.) — всегда, независимо от файлов
        let mut builtin = String::new();
        for d in crate::lists::BUILTIN_EXTRA_DOMAINS {
            builtin.push_str(d);
            builtin.push('\n');
        }
        general.load_lines(&builtin);
        let mut google = DomainMatcher::from_lines(&read("list-google.txt"));
        google.load_lines(&read("list-google-user.txt"));
        let googlevideo = DomainMatcher::from_lines("googlevideo.com\n");
        let mut exclude = DomainMatcher::from_lines(&read("list-exclude.txt"));
        exclude.load_lines(&read("list-exclude-user.txt"));
        let mut ipset = IpMatcher::default();
        ipset.load_lines(&read("ipset-all.txt"));
        let mut ipset_exclude = IpMatcher::default();
        ipset_exclude.load_lines(&read("ipset-exclude.txt"));
        ipset_exclude.load_lines(&read("ipset-exclude-user.txt"));
        let mut telegram = IpMatcher::default();
        telegram.load_lines(TELEGRAM_CIDRS);
        NativeRouting {
            general,
            google,
            googlevideo,
            exclude,
            ipset,
            ipset_exclude,
            telegram,
        }
    }
}

/// Контекст одного пакета: маршрутизация, блобы, опции и имя процесса-
/// отправителя (для Discord Voice; если неизвестно — не трогаем STUN).
pub struct PacketCtx<'a> {
    pub routing: &'a NativeRouting,
    pub blobs: &'a Alt13Blobs,
    pub opts: &'a PlanOpts,
    pub src_exe: Option<&'a str>,
    /// Процесс-отправитель под щитом совместимости → пакет не изменяется.
    pub protected: bool,
}

/// 5-tuple пакета (TCP или UDP), IPv4 или IPv6. None для прочих/битых пакетов.
pub fn flow_key_of(pkt: &[u8]) -> Option<FlowKey> {
    let info = crate::desync::ip_info(pkt)?;
    if info.proto != 6 && info.proto != 17 {
        return None;
    }
    let l4 = &pkt[info.l4..info.total];
    if l4.len() < 4 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    let (src, dst) = if info.v6 {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&pkt[8..24]);
        d.copy_from_slice(&pkt[24..40]);
        (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
    } else {
        (
            IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
            IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        )
    };
    Some(FlowKey {
        proto: info.proto,
        src,
        dst,
        sport,
        dport,
    })
}

/// TCP payload пакета (IPv4 или IPv6).
pub fn tcp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let info = crate::desync::ip_info(pkt)?;
    if info.proto != 6 || info.total < info.l4 + 20 {
        return None;
    }
    let doff = ((pkt[info.l4 + 12] >> 4) as usize) * 4;
    if doff < 20 || info.l4 + doff > info.total {
        return None;
    }
    Some(&pkt[info.l4 + doff..info.total])
}

/// UDP payload пакета (IPv4 или IPv6).
pub fn udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let info = crate::desync::ip_info(pkt)?;
    if info.proto != 17 || info.total < info.l4 + 8 {
        return None;
    }
    Some(&pkt[info.l4 + 8..info.total])
}

/// Попадает ли dst-адрес в диапазон (IPv4 или IPv6), не входя в exclude.
fn dst_hit(key: &FlowKey, matcher: &IpMatcher, exclude: &IpMatcher) -> bool {
    match key.dst {
        IpAddr::V4(v4) => matcher.matches(v4) && !exclude.matches(v4),
        IpAddr::V6(v6) => matcher.matches_v6(v6) && !exclude.matches_v6(v6),
    }
}

/// Похож ли payload на Telegram MTProto (obfuscated2 / intermediate / abridged).
/// Используется только вместе с проверкой dst по диапазонам Telegram.
pub fn looks_like_mtproto(payload: &[u8]) -> bool {
    if payload.len() >= 64 {
        let tag = &payload[56..60];
        // obfuscated2 nonce: intermediate (0xEE), abridged (0xEF), padded intermediate (0xDD)
        if tag == [0xEE, 0xEE, 0xEE, 0xEE]
            || tag == [0xEF, 0xEF, 0xEF, 0xEF]
            || tag == [0xDD, 0xDD, 0xDD, 0xDD]
        {
            return true;
        }
    }
    if payload.len() >= 4 && payload[0..4] == [0xEE, 0xEE, 0xEE, 0xEE] {
        return true; // intermediate transport
    }
    if payload.len() >= 4 && payload[0..4] == [0xEF, 0xEF, 0xEF, 0xEF] {
        return true; // abridged transport (4-byte marker)
    }
    payload.len() >= 16 && payload[0] == 0xEF // abridged transport
}

/// Разобрать позицию разреза из Flowseal (`1`, `sld+2`, `midsld-1`, `endhost-3`)
/// в смещение от начала payload.
fn resolve_pos_expr(expr: &str, payload: &[u8]) -> Option<usize> {
    let e = expr.trim();
    if e.is_empty() {
        return None;
    }
    let markers = sni_markers(payload);
    let mut split_at = None;
    for (i, ch) in e.char_indices() {
        if i > 0 && (ch == '+' || ch == '-') {
            split_at = Some((i, ch));
            break;
        }
    }
    let (name, sign, off) = match split_at {
        Some((i, ch)) => (
            &e[..i],
            if ch == '-' { -1i64 } else { 1i64 },
            e[i + 1..].parse::<i64>().ok()?,
        ),
        None => (e, 1, 0),
    };
    let base: i64 = if let Ok(n) = name.parse::<i64>() {
        n
    } else {
        let m = markers?;
        match name {
            "sld" => m.sld as i64,
            "midsld" => m.midsld as i64,
            "endhost" => m.endhost as i64,
            "host" => m.host as i64,
            "end" => payload.len() as i64,
            _ => return None,
        }
    };
    let v = base.checked_add(sign.checked_mul(off)?)?;
    if v <= 0 || v >= payload.len() as i64 {
        None
    } else {
        Some(v as usize)
    }
}

fn resolve_positions(exprs: &[String], payload: &[u8]) -> Vec<usize> {
    let mut out: Vec<usize> = exprs
        .iter()
        .filter_map(|e| resolve_pos_expr(e, payload))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn apply_action_fooling(mut p: Vec<u8>, f: &FoolingSpec, opts: &PlanOpts) -> Vec<u8> {
    if f.md5 {
        if let Some(x) = with_tcp_md5(&p) {
            p = x;
        }
    }
    if f.tcp_seq != 0 || f.tcp_ack != 0 {
        if let Some(x) = with_tcp_seq_ack(&p, f.tcp_seq, f.tcp_ack) {
            p = x;
        }
    }
    let fo = FoolingOpts {
        ttl: Some(f.ttl.unwrap_or(opts.fake_ttl)),
        tcp_ts_delta: f.tcp_ts,
        ip_id_zero: f.ip_id_zero,
    };
    let mut out = fo.apply(&p);
    if f.ts_up {
        if let Some(x) = with_tcp_ts_up(&out) {
            out = x;
        }
    }
    out
}

/// Стратегия для группы сервисов: override из `group_strategies` или основная.
fn strategy_for<'a>(opts: &'a PlanOpts, group: &str) -> Option<&'a NativeStrategy> {
    let direct = |g: &str| opts.group_strategies.get(g);
    match group {
        "voice" => direct("voice")
            .or_else(|| direct("discord"))
            .or(opts.strategy.as_ref()),
        "telegram" | "dot" => direct(group)
            .or_else(|| direct("general"))
            .or(opts.strategy.as_ref()),
        _ => direct(group).or(opts.strategy.as_ref()),
    }
}

/// Попытаться выполнить выбранную Flowseal-стратегию (native-дескриптор) для
/// роли (`Domain TLS`, `IP TLS`, `Youtube`, `Googlevideo`, `Domain Quic`, …).
/// None — роли/действий нет, вызывающий код использует встроенный fallback.
#[allow(clippy::too_many_arguments)]
fn strategy_plan(
    pkt: &[u8],
    payload: &[u8],
    role: &str,
    group: &str,
    kind: PayloadKind,
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
    key: &FlowKey,
    now_ms: u64,
) -> Option<Plan> {
    let strat = strategy_for(opts, group)?;
    let actions = strat.actions(role, kind)?;
    if actions.is_empty() {
        return None;
    }
    exec_actions(pkt, payload, actions, blobs, opts, key, now_ms)
}

fn exec_actions(
    pkt: &[u8],
    payload: &[u8],
    actions: &[LuaAction],
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
    key: &FlowKey,
    now_ms: u64,
) -> Option<Plan> {
    let is_udp = key.proto == 17;
    let mut prefix: Vec<Vec<u8>> = Vec::new();
    let mut current: Option<Vec<Vec<u8>>> = None;
    let seed = flow_seed(opts, key, now_ms);
    let mut rng = Rng::new(seed ^ 0xA5A5_5A5A_1234_5678);
    for (idx, act) in actions.iter().enumerate() {
        match act {
            LuaAction::Ignore => {}
            LuaAction::Fake {
                blob,
                repeats,
                tls_mod_sni,
                tls_mod_rnd,
                fooling,
                payload_all: _,
            } => {
                let Some(blobdata) = blobs.get(blob) else {
                    continue;
                };
                let mut data = blobdata.to_vec();
                if tls_mod_sni.is_some() || *tls_mod_rnd {
                    let s = seed.wrapping_add(idx as u64 * 0x9E37_79B9);
                    if let Some(m) = tls_mod_client_hello(
                        &data,
                        tls_mod_sni.as_deref(),
                        Some(s),
                        Some(payload),
                    ) {
                        data = m;
                    }
                }
                if is_udp {
                    let Some(f) = fake_udp_from_blob(pkt, &data) else {
                        continue;
                    };
                    let fo = FoolingOpts {
                        ttl: Some(fooling.ttl.unwrap_or(opts.fake_ttl)),
                        tcp_ts_delta: None,
                        ip_id_zero: fooling.ip_id_zero,
                    };
                    let f = fo.apply(&f);
                    for _ in 0..*repeats {
                        prefix.push(f.clone());
                    }
                } else {
                    let Some(f) = fake_from_blob(pkt, &data) else {
                        continue;
                    };
                    let f = apply_action_fooling(f, fooling, opts);
                    for _ in 0..*repeats {
                        prefix.push(f.clone());
                    }
                }
            }
            LuaAction::Split {
                pos,
                seqovl,
                pattern,
                fooling,
                disorder,
                payload_all: _,
            } => {
                if is_udp {
                    continue;
                }
                let cuts = resolve_positions(pos, payload);
                let pat: &[u8] = pattern
                    .as_deref()
                    .and_then(|n| blobs.get(n))
                    .unwrap_or(&[]);
                let mut frags = if cuts.is_empty() {
                    Vec::new()
                } else if *disorder {
                    tcp_multidisorder(pkt, &cuts, *seqovl, pat)
                } else {
                    ipv4_tcp_multisplit(pkt, &cuts, *seqovl, pat)
                };
                let _ = &mut frags;
                if !frags.is_empty() {
                    if fooling.ip_id_zero {
                        for f in &mut frags {
                            if let Some(z) = with_ip_id_zero(f) {
                                *f = z;
                            }
                        }
                    }
                    current = Some(frags);
                }
            }
            LuaAction::FakeDSplit {
                pos,
                seqovl,
                seqovl_pattern,
                pattern,
                repeats,
                nofake1,
                nofake2,
                nofake3,
                nofake4,
                fooling,
                payload_all: _,
            } => {
                if is_udp {
                    continue;
                }
                let mut ps = pos.clone();
                if ps.is_empty() {
                    ps.push("2".to_string());
                }
                let cuts0 = resolve_positions(&ps, payload);
                let cut = cuts0
                    .iter()
                    .copied()
                    .find(|c| *c >= 2)
                    .or_else(|| cuts0.first().copied());
                let Some(cut) = cut else { continue };
                if cut >= payload.len() {
                    continue;
                }
                let fake_pat: &[u8] = pattern
                    .as_deref()
                    .and_then(|n| blobs.get(n))
                    .filter(|b| !b.is_empty())
                    .unwrap_or(&[0u8]);
                let seq_pat: &[u8] = seqovl_pattern
                    .as_deref()
                    .and_then(|n| blobs.get(n))
                    .filter(|b| !b.is_empty())
                    .unwrap_or(&[0u8]);
                let fake1: Vec<u8> = (0..cut).map(|i| fake_pat[i % fake_pat.len()]).collect();
                let tail_len = payload.len() - cut;
                let fake2: Vec<u8> = (0..tail_len)
                    .map(|i| fake_pat[i % fake_pat.len()])
                    .collect();
                let mut real1: Vec<u8> = Vec::new();
                let mut seqovl_used = 0usize;
                if *seqovl > 0 && *seqovl <= cut {
                    seqovl_used = *seqovl;
                    for i in 0..*seqovl {
                        real1.push(seq_pat[i % seq_pat.len()]);
                    }
                }
                real1.extend_from_slice(&payload[..cut]);
                let real2_delta = cut as i64;
                let mut out: Vec<Vec<u8>> = Vec::new();
                let push_fake = |out: &mut Vec<Vec<u8>>, data: &[u8], delta: i64| {
                    if let Some(seg) = tcp_segment_with_seq(pkt, data, delta, true) {
                        let f = apply_action_fooling(seg, fooling, opts);
                        for _ in 0..*repeats {
                            out.push(f.clone());
                        }
                    }
                };
                if !*nofake1 {
                    push_fake(&mut out, &fake1, 0);
                }
                if let Some(mut seg) =
                    tcp_segment_with_seq(pkt, &real1, -(seqovl_used as i64), true)
                {
                    if fooling.ip_id_zero {
                        if let Some(z) = with_ip_id_zero(&seg) {
                            seg = z;
                        }
                    }
                    out.push(seg);
                }
                if !*nofake2 {
                    push_fake(&mut out, &fake1, 0);
                }
                if !*nofake3 {
                    push_fake(&mut out, &fake2, real2_delta);
                }
                if let Some(mut seg) =
                    tcp_segment_with_seq(pkt, &payload[cut..], real2_delta, true)
                {
                    if fooling.ip_id_zero {
                        if let Some(z) = with_ip_id_zero(&seg) {
                            seg = z;
                        }
                    }
                    out.push(seg);
                }
                if !*nofake4 {
                    push_fake(&mut out, &fake2, real2_delta);
                }
                if !out.is_empty() {
                    current = Some(out);
                }
            }
            LuaAction::UdpLen { increment, min, max } => {
                if !is_udp {
                    continue;
                }
                let len = payload.len();
                if let Some(mn) = min {
                    if len < *mn {
                        continue;
                    }
                }
                if let Some(mx) = max {
                    if len > *mx {
                        continue;
                    }
                }
                let inc = (*increment).clamp(-64, 2048) as i64;
                let new_len = (len as i64 + inc).clamp(1, 60000) as usize;
                let mut new_payload = payload.to_vec();
                if new_len > len {
                    new_payload.extend(std::iter::repeat(0u8).take(new_len - len));
                } else {
                    new_payload.truncate(new_len);
                }
                if let Some(p) = udp_with_payload(pkt, &new_payload) {
                    current = Some(vec![p]);
                }
            }
            LuaAction::QuicUpgrade => {
                if !is_udp || payload.len() < 7 || payload[1..5] != [0, 0, 0, 1] {
                    continue;
                }
                let dcid = payload[5] as usize;
                if !(8..=20).contains(&dcid) {
                    continue;
                }
                let scid_pos = 6 + dcid;
                if scid_pos >= payload.len() {
                    continue;
                }
                let scid = payload[scid_pos] as usize;
                if scid > 20 {
                    continue;
                }
                let header_end = scid_pos + 1 + scid;
                if payload.len() < header_end {
                    continue;
                }
                let mut qv2 = vec![0xd0, 0x6b, 0x33, 0x43, 0xcf];
                qv2.extend_from_slice(&payload[5..header_end]);
                // token length = 0 (varint), затем length (2-байтный varint):
                // длина оставшейся части пакета включая padding.
                qv2.push(0);
                let remaining = 1200usize.saturating_sub(qv2.len() + 2);
                let rem = (remaining.min(16383)) as u16;
                qv2.push(0x40 | ((rem >> 8) as u8 & 0x3f));
                qv2.push((rem & 0xff) as u8);
                if qv2.len() < 1200 {
                    qv2.resize(1200, 0);
                }
                if let Some(f) = fake_udp_from_blob(pkt, &qv2) {
                    prefix.push(f);
                }
            }
            LuaAction::HostFakeSplit {
                host,
                midhost,
                repeats,
                fooling,
            } => {
                if is_udp {
                    continue;
                }
                let host_range = sni_markers(payload)
                    .map(|m| (m.host, m.endhost))
                    .or_else(|| find_http_host_range(payload));
                let Some((h_start, h_end)) = host_range else {
                    continue;
                };
                let mid = midhost
                    .as_deref()
                    .and_then(|e| resolve_pos_expr(e, payload));
                let fo = FoolingOpts {
                    ttl: Some(fooling.ttl.unwrap_or(opts.fake_ttl)),
                    tcp_ts_delta: fooling.tcp_ts,
                    ip_id_zero: fooling.ip_id_zero,
                };
                let mut hf = hostfakesplit_packets(
                    pkt,
                    (h_start, h_end),
                    host,
                    mid,
                    *repeats,
                    &fo,
                    fooling.md5,
                    fooling.tcp_seq,
                    fooling.tcp_ack,
                    &mut rng,
                );
                if fooling.ts_up {
                    hf = hf
                        .into_iter()
                        .filter_map(|p| with_tcp_ts_up(&p))
                        .collect();
                }
                if !hf.is_empty() {
                    current = Some(hf);
                }
            }
        }
    }
    if let Some(mut cur) = current {
        if prefix.is_empty() {
            Some(Plan::Send(std::mem::take(&mut cur)))
        } else {
            let mut v = prefix;
            v.append(&mut cur);
            Some(Plan::Send(v))
        }
    } else if !prefix.is_empty() {
        Some(Plan::FakesThenPass(prefix))
    } else {
        None
    }
}

/// Позиции маркеров SNI в payload (0-based): host, endhost (исключительно),
/// sld (начало домена 2-го уровня), midsld (середина SLD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SniMarkers {
    pub host: usize,
    pub endhost: usize,
    pub sld: usize,
    pub midsld: usize,
}

pub fn sni_markers(payload: &[u8]) -> Option<SniMarkers> {
    let layout = parse_tls_client_hello_layout(payload)?;
    let (host, endhost) = layout.sni_host?;
    let raw = std::str::from_utf8(&payload[host..endhost]).ok()?;
    let labels: Vec<&str> = raw.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let before: usize = labels[..labels.len() - 2].iter().map(|l| l.len() + 1).sum();
    let sld_len = labels[labels.len() - 2].len();
    if sld_len == 0 {
        return None;
    }
    let sld = host + before;
    let midsld = sld + sld_len / 2;
    Some(SniMarkers {
        host,
        endhost,
        sld,
        midsld,
    })
}

fn looks_like_stun(payload: &[u8]) -> bool {
    // Критерии zapret2 IsStunMessage: старшие 2 бита типа 0, длина кратна 4,
    // magic cookie и длина сообщения не больше фактического остатка.
    payload.len() >= 20
        && (payload[0] & 0xC0) == 0
        && (payload[3] & 3) == 0
        && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
        && u16::from_be_bytes([payload[2], payload[3]]) as usize <= payload.len() - 20
}

/// Discord IP Discovery request (аналог zapret2 `discord_ip_discovery`):
/// 74 байта, type=0x0001, length=70, SSRC (4 байта), 64 нулевых байта адреса,
/// 2 байта порта. Именно этот пакет Discord шлёт перед голосовым соединением;
/// без fake-обхода DPI режет голос Discord.
fn looks_like_discord_ip_discovery(payload: &[u8]) -> bool {
    payload.len() == 74
        && payload[0] == 0
        && payload[1] == 1
        && payload[2] == 0
        && payload[3] == 70
        && payload[8..72].iter().all(|b| *b == 0)
}

/// Решение по пакету. `table` обновляется: desync выполняется ровно один раз
/// на поток. Второй элемент — выбранный профиль ALT13 (для логов/статистики).
pub fn plan_packet(
    pkt: &[u8],
    table: &mut FlowTable,
    ctx: &PacketCtx,
    now_ms: u64,
) -> (Plan, Profile) {
    let Some(key) = flow_key_of(pkt) else {
        return (Plan::Pass, Profile::None);
    };
    if ctx.protected {
        let _ = table.on_packet(key, now_ms);
        return (Plan::Pass, Profile::None);
    }
    // Новый SYN на том же 5-tuple (переиспользован локальный порт) — новое
    // соединение; сбрасываем desync_done, иначе первый пакет уйдёт без обхода.
    if key.proto == 6 && pkt.len() >= 20 {
        let l4 = ((pkt[0] & 0x0f) as usize) * 4;
        if let Some(flags) = pkt.get(l4 + 13) {
            if flags & 0x02 != 0 && flags & 0x10 == 0 {
                table.reset_flow(&key);
            }
        }
    }
    let entry = table.on_packet(key, now_ms).clone();
    if entry.desync_done {
        return (Plan::Pass, Profile::None);
    }
    let res = match key.proto {
        6 => plan_tcp(pkt, &key, ctx, now_ms),
        17 => plan_udp(pkt, &key, ctx, now_ms),
        _ => (Plan::Pass, Profile::None),
    };
    if matches!(res.0, Plan::Pass) {
        return res;
    }
    table.set_action(&key, Action::Alt13(res.1));
    table.mark_desync_done(&key);
    res
}

fn plan_tcp(
    pkt: &[u8],
    key: &FlowKey,
    ctx: &PacketCtx,
    now_ms: u64,
) -> (Plan, Profile) {
    if !matches!(key.dport, 80 | 443 | 5222 | 8443 | 853 | 2053 | 2083 | 2087 | 2096) {
        return (Plan::Pass, Profile::None);
    }
    let Some(payload) = tcp_payload(pkt) else {
        return (Plan::Pass, Profile::None);
    };
    if payload.is_empty() {
        return (Plan::Pass, Profile::None);
    }
    let routing = ctx.routing;
    let blobs = ctx.blobs;
    let opts = ctx.opts;
    let ip_fallback = dst_hit(key, &routing.ipset, &routing.ipset_exclude);

    // Telegram MTProto (obfuscated2/abridged) на IP-диапазоны Telegram: у MTProto
    // нет SNI/Host, поэтому целимся по IP + сигнатуре первых байт. Профиль — из
    // группы native-матрицы "telegram" (override) или глобальный.
    if matches!(key.dport, 80 | 443 | 5222)
        && dst_hit(key, &routing.telegram, &routing.ipset_exclude)
        && looks_like_mtproto(payload)
    {
        if let Some(plan) = strategy_plan(
            pkt,
            payload,
            "Domain TLS",
            "telegram",
            PayloadKind::Tls,
            blobs,
            opts,
            key,
            now_ms,
        ) {
            return (plan, Profile::Telegram);
        }
        let plan = build_domain_tls(pkt, payload, blobs, opts, opts.profile_for("telegram"));
        if !matches!(plan, Plan::Pass) {
            return (plan, Profile::Telegram);
        }
    }

    // DNS-over-TLS (TCP/853): порт 853 — фактически только TLS. Доменные списки
    // для резолверов (dns.google, cloudflare-dns.com, doh.sb, …) не ведём —
    // применяем Domain-TLS desync к любому ClientHello, кроме protected/exclude.
    if key.dport == 853 {
        if let Some(info) = parse_tls_client_hello(payload) {
            if let Some(sni) = info.sni.as_deref() {
                if crate::lists::is_protected_domain(sni) || routing.exclude.matches(sni) {
                    return (Plan::Pass, Profile::None);
                }
            }
            if let Some(plan) = strategy_plan(
                pkt,
                payload,
                "Domain TLS",
                "dot",
                PayloadKind::Tls,
                blobs,
                opts,
                key,
                now_ms,
            ) {
                return (plan, Profile::Dot);
            }
            let plan = build_domain_tls(pkt, payload, blobs, opts, opts.profile_for("dot"));
            if matches!(plan, Plan::Pass) {
                return (Plan::Pass, Profile::None);
            }
            return (plan, Profile::Dot);
        }
        return (Plan::Pass, Profile::None);
    }

    if !matches!(key.dport, 80 | 443 | 8443 | 2053 | 2083 | 2087 | 2096) {
        return (Plan::Pass, Profile::None);
    }

    if let Some(info) = parse_tls_client_hello(payload) {
        let Some(sni) = info.sni.as_deref() else {
            // ECH / TLS без SNI: домен неизвестен, но dst в ipset-all — тот же
            // принцип, что у IP Quic: fake TLS + оригинал (профиль IP TLS).
            if ip_fallback {
                if let Some(plan) = strategy_plan(
                    pkt,
                    payload,
                    "IP TLS",
                    "general",
                    PayloadKind::Tls,
                    blobs,
                    opts,
                    key,
                    now_ms,
                ) {
                    return (plan, Profile::IpTls);
                }
                let plan = build_domain_tls(pkt, payload, blobs, opts, opts.profile_for("general"));
                if !matches!(plan, Plan::Pass) {
                    return (plan, Profile::IpTls);
                }
            }
            return (Plan::Pass, Profile::None);
        };
        // Щит: защищённые приложения и exclude-списки не трогаем никогда.
        if crate::lists::is_protected_domain(sni) || routing.exclude.matches(sni) {
            return (Plan::Pass, Profile::None);
        }
        // Discord Media (демонстрация экрана / стрим / видео): отдельные порты
        // 2053,2083,2087,2096,8443 и hostlist-domains=discord.media. В ALT13 —
        // fake tls_google ×7 + multisplit pos=1 seqovl=681 pattern=tls_google.
        // Без этого правила демонстрация экрана в Discord не загружается.
        let media_port = matches!(key.dport, 2053 | 2083 | 2087 | 2096 | 8443);
        if media_port && is_discord_media_sni(sni) {
            if let Some(plan) = strategy_plan(
                pkt,
                payload,
                "Discord Media",
                "discord",
                PayloadKind::Tls,
                blobs,
                opts,
                key,
                now_ms,
            ) {
                return (plan, Profile::DomainTls);
            }
            if let Some(plan) = build_discord_media(pkt, payload, blobs, opts) {
                return (plan, Profile::DomainTls);
            }
        }
        if !matches!(key.dport, 80 | 443 | 8443) {
            return (Plan::Pass, Profile::None);
        }
        let on443 = key.dport == 443;
        let is_googlevideo = on443 && routing.googlevideo.matches(sni);
        let is_youtube = on443 && !is_googlevideo && routing.google.matches(sni);
        let is_general = routing.general.matches(sni);
        let is_discord = is_discord_sni(sni);
        let is_telegram = is_telegram_sni(sni);
        let is_meta = crate::doh::is_meta_host(sni);
        if !(is_googlevideo || is_youtube || is_general || is_discord || is_telegram || is_meta || ip_fallback) {
            return (Plan::Pass, Profile::None);
        }
        // Группа native-матрицы → эффективный TLS-профиль (override или глобальный).
        let group = if is_googlevideo || is_youtube {
            "google"
        } else if is_discord {
            "discord"
        } else if is_telegram {
            "telegram"
        } else {
            "general"
        };
        let prof = opts.profile_for(group);

        // Meta (Instagram/Facebook/WhatsApp/Threads): всегда полный профиль
        // Flowseal ALT13 — fake tls_sochi_park ×5 + stun2 ×5 + hostfakesplit
        // host=mail.ru ×5. Flowseal-стратегии без fake-TLS (например ALT9:
        // hostfakesplit ozon с tcp_md5) и урезанный fake без hostfakesplit на
        // части провайдеров не пробивают TLS Meta, из-за чего
        // Instagram/Facebook/WhatsApp не открываются после автопилота.
        if is_meta {
            let plan = build_meta_tls(pkt, payload, blobs, opts, key, now_ms);
            if !matches!(plan, Plan::Pass) {
                return (plan, Profile::DomainTls);
            }
            let plan = build_domain_tls(pkt, payload, blobs, opts, opts.profile_for("general"));
            if !matches!(plan, Plan::Pass) {
                return (plan, Profile::DomainTls);
            }
        }

        // 1) Выбранная Flowseal-стратегия в native-виде (действия из general*.bat).
        if is_googlevideo {
            if let Some(plan) = strategy_plan(
                pkt,
                payload,
                "Googlevideo",
                "google",
                PayloadKind::Tls,
                blobs,
                opts,
                key,
                now_ms,
            ) {
                return (plan, Profile::Googlevideo);
            }
        }
        if is_youtube {
            if let Some(plan) = strategy_plan(
                pkt,
                payload,
                "Youtube",
                "google",
                PayloadKind::Tls,
                blobs,
                opts,
                key,
                now_ms,
            ) {
                return (plan, Profile::Youtube);
            }
        }
        if !is_googlevideo && !is_youtube {
            let role = if is_general || is_discord || is_telegram {
                "Domain TLS"
            } else {
                "IP TLS"
            };
            if let Some(plan) = strategy_plan(
                pkt,
                payload,
                role,
                group,
                PayloadKind::Tls,
                blobs,
                opts,
                key,
                now_ms,
            ) {
                let profile = if is_general || is_discord || is_telegram {
                    Profile::DomainTls
                } else {
                    Profile::IpTls
                };
                return (plan, profile);
            }
        }

        // 2) Встроенный fallback (legacy ALT13 / пресеты TLS-профиля).
        // Тюнингованные Youtube/Googlevideo — пока для группы google выбран ALT13;
        // override на sochi/split/fake_split уводит их в общий билдер.
        if prof == TlsProfile::Alt13 {
            if is_googlevideo {
                if let Some(plan) = build_googlevideo(pkt, payload, blobs, opts, key, now_ms) {
                    return (plan, Profile::Googlevideo);
                }
            }
            if is_youtube {
                if let Some(plan) = build_youtube(pkt, payload, opts, key, now_ms) {
                    return (plan, Profile::Youtube);
                }
            }
        }
        let plan = build_domain_tls(pkt, payload, blobs, opts, prof);
        if matches!(plan, Plan::Pass) {
            return (Plan::Pass, Profile::None);
        }
        let profile = if is_googlevideo {
            Profile::Googlevideo
        } else if is_youtube {
            Profile::Youtube
        } else if is_general || is_discord || is_telegram {
            Profile::DomainTls
        } else {
            Profile::IpTls
        };
        return (plan, profile);
    }

    if !matches!(key.dport, 80 | 443 | 8443) {
        return (Plan::Pass, Profile::None);
    }
    if let Some(host) = parse_http_host(payload) {
        if crate::lists::is_protected_domain(&host) || routing.exclude.matches(&host) {
            return (Plan::Pass, Profile::None);
        }
        let in_general = routing.general.matches(&host);
        if !in_general && !ip_fallback {
            return (Plan::Pass, Profile::None);
        }
        let role = if in_general { "Domain TLS" } else { "IP TLS" };
        if let Some(plan) = strategy_plan(
            pkt,
            payload,
            role,
            "general",
            PayloadKind::Http,
            blobs,
            opts,
            key,
            now_ms,
        ) {
            let prof = if in_general { Profile::DomainTls } else { Profile::IpTls };
            return (plan, prof);
        }
        if let Some(plan) = build_domain_tls_http(pkt, payload, blobs, opts, key, now_ms) {
            let prof = if in_general { Profile::DomainTls } else { Profile::IpTls };
            return (plan, prof);
        }
    }
    (Plan::Pass, Profile::None)
}

/// Domain TLS для TLS ClientHello: по умолчанию ALT13 — fake tls_sochi_park ×5
/// + fake stun2 ×5, затем оригинальный пакет (проверено live-тестом).
/// `opts.tls_profile` выбирает альтернативу для native-автопилота:
/// Sochi (только sochi), Split (фрагментация ClientHello) и FakeSplit.
/// Набор TLS-профилей для доменов Meta, которые перебираются при поиске
/// рабочего edge и затем применяются ко всем соединениям Meta.
/// 0 — Flowseal ALT13 (sochi+stun2+hostfakesplit mail.ru);
/// 1 — Flowseal ALT (stun2+tls_google2+fakedsplit);
/// 2 — ALT10 (stun+tls_4pda);
/// 3 — ALT11 (stun2+tls_sferum+multisplit);
/// 4 — ALT14 (stun2+sochi с tcp_seq/ack + multidisorder).
pub const META_TLS_PROFILES: usize = 5;

fn meta_profile_index() -> usize {
    static CACHE: OnceLock<Mutex<(usize, Instant)>> = OnceLock::new();
    let m = CACHE.get_or_init(|| Mutex::new((usize::MAX, Instant::now() - Duration::from_secs(1))));
    if let Ok(g) = m.lock() {
        if g.0 != usize::MAX && g.1.elapsed() < Duration::from_millis(300) {
            return g.0;
        }
    }
    let path: Option<PathBuf> = std::env::var_os("PROSVET_META_PROFILE_FILE")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("Prosvet").join("meta_profile.txt"))
        });
    let idx = path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|i| i % META_TLS_PROFILES)
        .unwrap_or(0);
    if let Ok(mut g) = m.lock() {
        *g = (idx, Instant::now());
    }
    idx
}

fn meta_actions(idx: usize) -> Vec<LuaAction> {
    let fo = |ts: Option<i32>| FoolingSpec {
        tcp_ts: ts,
        ..Default::default()
    };
    let fake = |blob: &str, repeats: usize, ts: Option<i32>| LuaAction::Fake {
        blob: blob.to_string(),
        repeats,
        tls_mod_sni: None,
        tls_mod_rnd: false,
        fooling: fo(ts),
        payload_all: false,
    };
    match idx % META_TLS_PROFILES {
        1 => vec![
            fake("stun2", 6, Some(-600_000)),
            fake("tls_google2", 6, Some(-600_000)),
            LuaAction::FakeDSplit {
                pos: vec!["2".into()],
                seqovl: 0,
                seqovl_pattern: None,
                pattern: None,
                repeats: 6,
                nofake1: false,
                nofake2: false,
                nofake3: false,
                nofake4: false,
                fooling: fo(Some(-600_000)),
                payload_all: false,
            },
        ],
        2 => vec![
            fake("stun", 6, Some(-600_000)),
            fake("tls_4pda", 6, Some(-600_000)),
        ],
        3 => vec![
            fake("stun2", 8, Some(-600_000)),
            fake("tls_sferum", 8, Some(-600_000)),
            LuaAction::Split {
                pos: vec!["1".into()],
                seqovl: 661,
                pattern: Some("tls_sferum".into()),
                fooling: fo(Some(-600_000)),
                disorder: false,
                payload_all: false,
            },
        ],
        4 => vec![
            FakeActionExt::seq_ack_fake("stun2", 3, -10_000, -66_000),
            FakeActionExt::seq_ack_fake("tls_sochi_park", 6, -10_000, -66_000),
            LuaAction::Split {
                pos: vec!["1".into(), "midsld".into()],
                seqovl: 0,
                pattern: None,
                fooling: FoolingSpec::default(),
                disorder: true,
                payload_all: false,
            },
        ],
        _ => vec![
            fake("tls_sochi_park", 5, Some(-600_000)),
            fake("stun2", 5, Some(-600_000)),
            LuaAction::HostFakeSplit {
                host: "mail.ru".into(),
                midhost: None,
                repeats: 5,
                fooling: fo(Some(-600_000)),
            },
        ],
    }
}

struct FakeActionExt;
impl FakeActionExt {
    fn seq_ack_fake(blob: &str, repeats: usize, seq: i32, ack: i32) -> LuaAction {
        LuaAction::Fake {
            blob: blob.to_string(),
            repeats,
            tls_mod_sni: None,
            tls_mod_rnd: false,
            fooling: FoolingSpec {
                tcp_seq: seq,
                tcp_ack: ack,
                ..Default::default()
            },
            payload_all: false,
        }
    }
}

fn build_meta_tls(
    pkt: &[u8],
    payload: &[u8],
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
    key: &FlowKey,
    now_ms: u64,
) -> Plan {
    let idx = meta_profile_index();
    let actions = meta_actions(idx);
    exec_actions(pkt, payload, &actions, blobs, opts, key, now_ms).unwrap_or(Plan::Pass)
}

/// Встроенный fallback Discord Media (ALT13): fake tls_google ×7 (tcp_ts=-600000)
/// + multisplit pos=1 seqovl=681 seqovl_pattern=tls_google. Используется, если
/// в выбранной Flowseal-стратегии нет профиля `Discord Media`.
fn build_discord_media(
    pkt: &[u8],
    payload: &[u8],
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
) -> Option<Plan> {
    let pattern = blobs.get("tls_google")?;
    let fo = FoolingOpts {
        ttl: Some(opts.fake_ttl),
        tcp_ts_delta: Some(opts.tcp_ts),
        ip_id_zero: false,
    };
    let mut out: Vec<Vec<u8>> = Vec::new();
    if let Some(f) = fake_from_blob(pkt, pattern) {
        let f = fo.apply(&f);
        for _ in 0..7 {
            out.push(f.clone());
        }
    }
    let frags = ipv4_tcp_multisplit(pkt, &[1], 681, pattern);
    if frags.is_empty() {
        if out.is_empty() {
            return None;
        }
        return Some(Plan::FakesThenPass(out));
    }
    out.extend(frags);
    let _ = payload;
    Some(Plan::Send(out))
}

fn push_blob_fakes(
    out: &mut Vec<Vec<u8>>,
    pkt: &[u8],
    blob: &[u8],
    count: usize,
    fo: &FoolingOpts,
) {
    if blob.is_empty() || count == 0 {
        return;
    }
    if let Some(f) = fake_from_blob(pkt, blob) {
        let f = fo.apply(&f);
        for _ in 0..count {
            out.push(f.clone());
        }
    }
}

/// Позиция разреза ClientHello: середина SNI-хоста; если SNI нет (ECH, MTProto,
/// DoQ Initial и т.п.) — середина payload. Гарантирует 1 <= cut < len.
fn tls_split_cut(payload: &[u8]) -> Option<usize> {
    if payload.len() < 2 {
        return None;
    }
    let cut = match sni_markers(payload) {
        Some(m) if m.endhost > m.host => {
            let len = m.endhost - m.host;
            if len >= 2 {
                m.host + len / 2
            } else {
                m.host + 1
            }
        }
        _ => payload.len() / 2,
    };
    if cut == 0 || cut >= payload.len() {
        return None;
    }
    Some(cut)
}

fn build_domain_tls(
    pkt: &[u8],
    payload: &[u8],
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
    profile: TlsProfile,
) -> Plan {
    let fo = FoolingOpts {
        ttl: Some(opts.fake_ttl),
        tcp_ts_delta: Some(opts.tcp_ts),
        ip_id_zero: false,
    };

    // Split: без фейков, только фрагментация ClientHello (или payload) на 2 части.
    if profile == TlsProfile::Split {
        if let Some(cut) = tls_split_cut(payload) {
            let frags = ipv4_tcp_split(pkt, &[cut]);
            if !frags.is_empty() {
                return Plan::Send(frags);
            }
        }
    }

    // FakeSplit: fake sochi ×3 + фрагменты ClientHello.
    if profile == TlsProfile::FakeSplit {
        let mut out: Vec<Vec<u8>> = Vec::new();
        push_blob_fakes(&mut out, pkt, &blobs.sochi, 3, &fo);
        if out.is_empty() {
            push_blob_fakes(&mut out, pkt, &blobs.stun2, 3, &fo);
        }
        if !out.is_empty() {
            if let Some(cut) = tls_split_cut(payload) {
                let frags = ipv4_tcp_split(pkt, &[cut]);
                if !frags.is_empty() {
                    out.extend(frags);
                    return Plan::Send(out);
                }
            }
            // нет валидного разреза — хотя бы фейки, оригинал пропустим
            let mut fakes = Vec::new();
            push_blob_fakes(&mut fakes, pkt, &blobs.sochi, 3, &fo);
            if fakes.is_empty() {
                push_blob_fakes(&mut fakes, pkt, &blobs.stun2, 3, &fo);
            }
            if !fakes.is_empty() {
                return Plan::FakesThenPass(fakes);
            }
        }
    }

    // Alt13 (по умолчанию) или Sochi (только sochi) или fallback для Split/FakeSplit.
    let mut fakes: Vec<Vec<u8>> = Vec::new();
    if profile == TlsProfile::Sochi {
        push_blob_fakes(&mut fakes, pkt, &blobs.sochi, 5, &fo);
        if fakes.is_empty() {
            push_blob_fakes(&mut fakes, pkt, &blobs.stun2, 5, &fo);
        }
    } else {
        push_blob_fakes(&mut fakes, pkt, &blobs.sochi, 5, &fo);
        push_blob_fakes(&mut fakes, pkt, &blobs.stun2, 5, &fo);
    }
    if fakes.is_empty() {
        // Резерв, если blob'ы не загрузились: копия ClientHello с малым TTL.
        if let Some(f) = with_ttl(pkt, opts.fake_ttl) {
            fakes.push(f);
        }
    }
    if fakes.is_empty() {
        Plan::Pass
    } else {
        Plan::FakesThenPass(fakes)
    }
}

fn flow_seed(opts: &PlanOpts, key: &FlowKey, now_ms: u64) -> u64 {
    let dst_hash: u64 = match key.dst {
        IpAddr::V4(v) => u32::from(v) as u64,
        IpAddr::V6(v) => v
            .segments()
            .iter()
            .fold(0u64, |acc, seg| (acc.rotate_left(13)) ^ (*seg as u64)),
    };
    opts.seed ^ now_ms.rotate_left(17) ^ ((key.sport as u64) << 32) ^ dst_hash
}

/// Googlevideo (TCP/443): fake zero4 ×11, fake tls_sochi_park (tls_mod=
/// rnd,dupsid,sni=www.google.com) ×4, затем multisplit
/// pos=sld+2,midsld+2,endhost-3 с seqovl=717 и pattern=tls_google2.
fn build_googlevideo(
    pkt: &[u8],
    payload: &[u8],
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
    key: &FlowKey,
    now_ms: u64,
) -> Option<Plan> {
    let m = sni_markers(payload)?;
    let fo = FoolingOpts {
        ttl: Some(opts.fake_ttl),
        tcp_ts_delta: Some(opts.tcp_ts),
        ip_id_zero: true,
    };
    let mut out: Vec<Vec<u8>> = Vec::new();
    if !blobs.zero4.is_empty() {
        if let Some(f) = fake_from_blob(pkt, &blobs.zero4) {
            let f = fo.apply(&f);
            for _ in 0..11 {
                out.push(f.clone());
            }
        }
    }
    if !blobs.sochi.is_empty() {
        let seed = flow_seed(opts, key, now_ms);
        let modded = tls_mod_client_hello(
            &blobs.sochi,
            Some("www.google.com"),
            Some(seed),
            Some(payload),
        )
        .unwrap_or_else(|| blobs.sochi.clone());
        if let Some(f) = fake_from_blob(pkt, &modded) {
            let f = fo.apply(&f);
            for _ in 0..4 {
                out.push(f.clone());
            }
        }
    }
    let cuts = [
        m.sld + 2,
        m.midsld + 2,
        m.endhost.saturating_sub(3),
    ];
    let mut frags = ipv4_tcp_multisplit(pkt, &cuts, 717, &blobs.tls_google2);
    if frags.is_empty() {
        return None;
    }
    for f in &mut frags {
        if let Some(z) = with_ip_id_zero(f) {
            *f = z;
        }
    }
    out.extend(frags);
    Some(Plan::Send(out))
}

/// Youtube (TCP/443, list-google): hostfakesplit host=www.google.com,
/// midhost=midsld-1, repeats=4, tcp_ts=-600000, ip_id=zero.
fn build_youtube(
    pkt: &[u8],
    payload: &[u8],
    opts: &PlanOpts,
    key: &FlowKey,
    now_ms: u64,
) -> Option<Plan> {
    let m = sni_markers(payload)?;
    let mut rng = Rng::new(flow_seed(opts, key, now_ms));
    let fo = FoolingOpts {
        ttl: Some(opts.fake_ttl),
        tcp_ts_delta: Some(opts.tcp_ts),
        ip_id_zero: true,
    };
    let midhost = m.midsld.checked_sub(1).filter(|mid| *mid > m.host && *mid < m.endhost);
    let pkts = hostfakesplit_packets(
        pkt,
        (m.host, m.endhost),
        "www.google.com",
        midhost,
        4,
        &fo,
        false,
        0,
        0,
        &mut rng,
    );
    if pkts.len() < 2 {
        return None;
    }
    Some(Plan::Send(pkts))
}

/// Domain TLS для HTTP-запроса (порт 80): fake tls_sochi_park ×5, затем
/// hostfakesplit host=mail.ru repeats=5.
fn build_domain_tls_http(
    pkt: &[u8],
    payload: &[u8],
    blobs: &Alt13Blobs,
    opts: &PlanOpts,
    key: &FlowKey,
    now_ms: u64,
) -> Option<Plan> {
    let (a, b) = find_http_host_range(payload)?;
    if b <= a {
        return None;
    }
    let fo = FoolingOpts {
        ttl: Some(opts.fake_ttl),
        tcp_ts_delta: Some(opts.tcp_ts),
        ip_id_zero: false,
    };
    let mut out: Vec<Vec<u8>> = Vec::new();
    if opts.http_sochi && !blobs.sochi.is_empty() {
        if let Some(f) = fake_from_blob(pkt, &blobs.sochi) {
            let f = fo.apply(&f);
            for _ in 0..5 {
                out.push(f.clone());
            }
        }
    }
    if !opts.http_split {
        return if out.is_empty() {
            None
        } else {
            Some(Plan::FakesThenPass(out))
        };
    }
    let mut rng = Rng::new(flow_seed(opts, key, now_ms));
    let hf = hostfakesplit_packets(
        pkt,
        (a, b),
        "mail.ru",
        None,
        opts.http_repeats,
        &fo,
        false,
        0,
        0,
        &mut rng,
    );
    if hf.is_empty() {
        return if out.is_empty() {
            None
        } else {
            Some(Plan::FakesThenPass(out))
        };
    }
    out.extend(hf);
    Some(Plan::Send(out))
}

fn plan_udp(pkt: &[u8], key: &FlowKey, ctx: &PacketCtx, now_ms: u64) -> (Plan, Profile) {
    let opts = ctx.opts;
    let blobs = ctx.blobs;
    let routing = ctx.routing;
    let Some(payload) = udp_payload(pkt) else {
        return (Plan::Pass, Profile::None);
    };
    if payload.is_empty() {
        return (Plan::Pass, Profile::None);
    }
    // SNI из QUIC Initial: защищённые/исключённые домены не трогаем ни в одной
    // из UDP-веток (включая IP Quic и DoQ).
    let quic_sni = if key.dport == 443 && is_quic_initial(payload) {
        crate::native::parse_quic_initial_sni(payload)
    } else {
        None
    };
    if let Some(sni) = quic_sni.as_deref() {
        if crate::lists::is_protected_domain(sni) || routing.exclude.matches(sni) {
            return (Plan::Pass, Profile::None);
        }
    }
    // Domain Quic: UDP/443, QUIC Initial, SNI из расшифрованного Initial в
    // general-списке (list-general + user + extra), fake quic_google ×5.
    if key.dport == 443 && opts.udp_quic && is_quic_initial(payload) && !blobs.quic_google.is_empty() {
        if let Some(sni) = quic_sni.as_deref() {
            if routing.general.matches(sni) {
                if let Some(plan) = strategy_plan(
                    pkt,
                    payload,
                    "Domain Quic",
                    "general",
                    PayloadKind::Quic,
                    blobs,
                    opts,
                    key,
                    now_ms,
                ) {
                    return (plan, Profile::DomainQuic);
                }
                if let Some(f) = fake_udp_from_blob(pkt, &blobs.quic_google) {
                    let fo = FoolingOpts {
                        ttl: Some(opts.fake_ttl),
                        tcp_ts_delta: None,
                        ip_id_zero: false,
                    };
                    let f = fo.apply(&f);
                    let fakes = (0..5).map(|_| f.clone()).collect();
                    return (Plan::FakesThenPass(fakes), Profile::DomainQuic);
                }
            }
        }
    }
    // DNS-over-QUIC (UDP/853): QUIC Initial к DoQ-резолверу — fake quic_google ×5.
    if key.dport == 853 && opts.udp_quic && is_quic_initial(payload) && !blobs.quic_google.is_empty() {
        if let Some(plan) = strategy_plan(
            pkt,
            payload,
            "Domain Quic",
            "general",
            PayloadKind::Quic,
            blobs,
            opts,
            key,
            now_ms,
        ) {
            return (plan, Profile::Dot);
        }
        if let Some(f) = fake_udp_from_blob(pkt, &blobs.quic_google) {
            let fo = FoolingOpts {
                ttl: Some(opts.fake_ttl),
                tcp_ts_delta: None,
                ip_id_zero: false,
            };
            let f = fo.apply(&f);
            let fakes = (0..5).map(|_| f.clone()).collect();
            return (Plan::FakesThenPass(fakes), Profile::Dot);
        }
    }
    // IP Quic: UDP/443, QUIC Initial, IP в ipset-all, но не в exclude.
    if key.dport == 443
        && opts.udp_quic
        && is_quic_initial(payload)
        && quic_sni.is_none()
        && dst_hit(key, &routing.ipset, &routing.ipset_exclude)
        && !blobs.quic_google.is_empty()
    {
        if let Some(plan) = strategy_plan(
            pkt,
            payload,
            "IP Quic",
            "general",
            PayloadKind::Quic,
            blobs,
            opts,
            key,
            now_ms,
        ) {
            return (plan, Profile::IpQuic);
        }
        if let Some(f) = fake_udp_from_blob(pkt, &blobs.quic_google) {
            let fo = FoolingOpts {
                ttl: Some(opts.fake_ttl),
                tcp_ts_delta: None,
                ip_id_zero: false,
            };
            let f = fo.apply(&f);
            let fakes = (0..11).map(|_| f.clone()).collect();
            return (Plan::FakesThenPass(fakes), Profile::IpQuic);
        }
    }
    // Discord Voice: STUN/Discord IP discovery на портах Discord Voice, но
    // только для процесса Discord (иначе игры/прочие STUN не трогаем).
    let voice_port = (19294..=19344).contains(&key.dport) || (50000..=50100).contains(&key.dport);
    let is_discord = ctx
        .src_exe
        .map(|e| e.to_ascii_lowercase().contains("discord"))
        .unwrap_or(false);
    let is_voice_payload = looks_like_stun(payload) || looks_like_discord_ip_discovery(payload);
    if opts.discord_voice && voice_port && is_discord && is_voice_payload && !blobs.active_discord.is_empty() {
        if let Some(plan) = strategy_plan(
            pkt,
            payload,
            "Discord Voice",
            "voice",
            PayloadKind::Stun,
            blobs,
            opts,
            key,
            now_ms,
        ) {
            return (plan, Profile::DiscordVoice);
        }
        if let Some(f) = fake_udp_from_blob(pkt, &blobs.active_discord) {
            let fo = FoolingOpts {
                ttl: Some(opts.fake_ttl),
                tcp_ts_delta: None,
                ip_id_zero: false,
            };
            let f = fo.apply(&f);
            let fakes = (0..5).map(|_| f.clone()).collect();
            return (Plan::FakesThenPass(fakes), Profile::DiscordVoice);
        }
    }
    let _ = routing;
    (Plan::Pass, Profile::None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desync::checksums_valid;
    use crate::native::build_client_hello;

    fn build_tcp_packet(payload: &[u8]) -> Vec<u8> {
        build_tcp_packet_on(50000, 443, payload, false)
    }

    fn build_tcp_packet_on(sport: u16, dport: u16, payload: &[u8], with_ts: bool) -> Vec<u8> {
        let doff = if with_ts { 32 } else { 20 };
        let total = 20 + doff + payload.len();
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut tcp = vec![0u8; doff];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&2000u32.to_be_bytes());
        tcp[12] = ((doff / 4) as u8) << 4;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        if with_ts {
            // NOP, NOP, TS(kind=8,len=10,TSval=0x00001000,TSecr=0x00002000)
            tcp[20] = 1;
            tcp[21] = 1;
            tcp[22] = 8;
            tcp[23] = 10;
            tcp[24..28].copy_from_slice(&0x0000_1000u32.to_be_bytes());
            tcp[28..32].copy_from_slice(&0x0000_2000u32.to_be_bytes());
        }
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        crate::desync::recompute_checksums(&mut p).unwrap();
        p
    }

    fn routing_with(general: &str, google: &str) -> NativeRouting {
        let mut r = NativeRouting::default();
        r.general = DomainMatcher::from_lines(general);
        r.google = DomainMatcher::from_lines(google);
        r.googlevideo = DomainMatcher::from_lines("googlevideo.com\n");
        r
    }

    fn blobs_for_tests() -> Alt13Blobs {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("tls_google".to_string(), (0..120u8).collect());
        extra.insert("stun".to_string(), vec![0x33; 20]);
        extra.insert("tls_4pda".to_string(), (0..90u8).collect());
        extra.insert("tls_sferum".to_string(), (0..110u8).collect());
        Alt13Blobs {
            zero4: vec![0, 0, 0, 0],
            sochi: vec![0x16, 0x03, 0x01, 0x00, 0x03, 0x01, 0x02, 0x00],
            stun2: vec![0xAA; 20],
            tls_google2: (0..64u8).collect(),
            quic_google: vec![0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00],
            active_discord: vec![0x42; 32],
            extra,
        }
    }

    fn ctx<'a>(
        routing: &'a NativeRouting,
        blobs: &'a Alt13Blobs,
        opts: &'a PlanOpts,
    ) -> PacketCtx<'a> {
        PacketCtx {
            routing,
            blobs,
            opts,
            src_exe: None,
            protected: false,
        }
    }

    #[test]
    fn domain_tls_sends_fakes_then_passes_original_once() {
        let routing = routing_with("youtube.com\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("www.youtube.com", "h2");
        let pkt = build_tcp_packet(&hello);
        let key = flow_key_of(&pkt).unwrap();
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::DomainTls) => {
                assert_eq!(fakes.len(), 10);
                for f in &fakes[..5] {
                    assert_eq!(&f[40..], &blobs.sochi[..]);
                    assert_eq!(f[8], opts.fake_ttl);
                    assert!(checksums_valid(f));
                }
                for f in &fakes[5..] {
                    assert_eq!(&f[40..], &blobs.stun2[..]);
                    assert_eq!(f[8], opts.fake_ttl);
                    assert!(checksums_valid(f));
                }
            }
            other => panic!("expected FakesThenPass(DomainTls), got {:?}", other),
        }
        let e = table.get(&key).unwrap();
        assert!(e.desync_done);
        assert_eq!(e.action, Action::Alt13(Profile::DomainTls));
        // второй пакет того же потока уже не трогаем
        assert_eq!(plan_packet(&pkt, &mut table, &c, 1100).0, Plan::Pass);
    }

    #[test]
    fn domain_tls_applies_tcp_ts_to_fakes() {
        let routing = routing_with("discord.com\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("discord.com", "h2");
        let pkt = build_tcp_packet_on(50010, 443, &hello, true);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000).0 {
            Plan::FakesThenPass(fakes) => {
                // TSval в фейке = 0x1000 + tcp_ts (wrapping)
                let expect = 0x1000u32.wrapping_add(opts.tcp_ts as u32);
                for f in &fakes {
                    // TSval в TCP-опции: IPv4(20) + TCP-опции offset 24
                    let ts = u32::from_be_bytes([f[44], f[45], f[46], f[47]]);
                    assert_eq!(ts, expect);
                    assert!(checksums_valid(f));
                }
            }
            other => panic!("expected FakesThenPass, got {:?}", other),
        }
    }

    #[test]
    fn passes_unknown_domain_and_non_targets() {
        let routing = routing_with("youtube.com\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        let hello = build_client_hello("example.org", "h2");
        let pkt = build_tcp_packet(&hello);
        assert_eq!(plan_packet(&pkt, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        assert!(!table.get(&flow_key_of(&pkt).unwrap()).unwrap().desync_done);
        // защищённый домен не трогаем даже если он есть в списке
        let routing2 = routing_with("steampowered.com\n", "");
        let c2 = ctx(&routing2, &blobs, &opts);
        let hello2 = build_client_hello("store.steampowered.com", "h2");
        let pkt2 = build_tcp_packet_on(50002, 443, &hello2, false);
        assert_eq!(plan_packet(&pkt2, &mut table, &c2, 1000), (Plan::Pass, Profile::None));
        // мусор/не TLS/не целевой порт
        let junk = build_tcp_packet(b"not a client hello at all, just text....");
        assert_eq!(plan_packet(&junk, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        let mut other = build_tcp_packet_on(50003, 22, &build_client_hello("www.youtube.com", "h2"), false);
        other[23] = 22;
        crate::desync::recompute_checksums(&mut other).unwrap();
        assert_eq!(plan_packet(&other, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        assert_eq!(plan_packet(&[0u8; 5], &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // exclude-лист тоже не трогаем
        let mut r_ex = routing_with("youtube.com\n", "");
        r_ex.exclude = DomainMatcher::from_lines("www.youtube.com\n");
        let c_ex = ctx(&r_ex, &blobs, &opts);
        let pkt_ex = build_tcp_packet_on(50004, 443, &build_client_hello("www.youtube.com", "h2"), false);
        assert_eq!(plan_packet(&pkt_ex, &mut table, &c_ex, 1000), (Plan::Pass, Profile::None));
        // процесс под щитом → Pass до любых правил (даже для целевого домена)
        let c_prot = PacketCtx {
            routing: &routing,
            blobs: &blobs,
            opts: &opts,
            src_exe: Some("steam.exe"),
            protected: true,
        };
        let pkt_prot = build_tcp_packet_on(50005, 443, &build_client_hello("www.youtube.com", "h2"), false);
        assert_eq!(plan_packet(&pkt_prot, &mut table, &c_prot, 1000), (Plan::Pass, Profile::None));
    }

    #[test]
    fn youtube_profile_uses_hostfakesplit() {
        let routing = routing_with("", "youtube.com\n");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("www.youtube.com", "h2");
        let pkt = build_tcp_packet(&hello);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::Youtube) => {
                // before_host + fake×4 + host parts(2) + fake×4 + after_host = 12
                assert_eq!(pkts.len(), 12, "len={}", pkts.len());
                for p in &pkts {
                    assert!(checksums_valid(p));
                }
                // все настоящие части в сумме дают исходный payload в правильном порядке
                // (индексы: 0 before, 5..7 host parts, 11 after)
                let mut joined = Vec::new();
                for idx in [0usize, 5, 6, 11] {
                    let doff = ((pkts[idx][32] >> 4) as usize) * 4;
                    joined.extend_from_slice(&pkts[idx][20 + doff..]);
                }
                assert_eq!(joined, hello);
                // фейковые пакеты несут подставной хост длины исходного
                let fk = &pkts[1];
                let doff = ((fk[32] >> 4) as usize) * 4;
                let fake_host = &fk[20 + doff..];
                assert_eq!(fake_host.len(), "www.youtube.com".len());
                assert_ne!(fake_host, b"www.youtube.com");
                // ip_id=zero у всех
                for p in &pkts {
                    assert_eq!(&p[4..6], &[0, 0]);
                }
            }
            other => panic!("expected Send(Youtube), got {:?}", other),
        }
    }

    #[test]
    fn googlevideo_profile_uses_fakes_and_seqovl_multisplit() {
        let routing = routing_with("", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("rr3---sn.googlevideo.com", "h2");
        let pkt = build_tcp_packet(&hello);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::Googlevideo) => {
                // 11 zero4 + 4 sochi + 3..4 фрагмента multisplit
                assert!(pkts.len() >= 11 + 4 + 2, "len={}", pkts.len());
                let zero = &pkts[0];
                let doff = ((zero[32] >> 4) as usize) * 4;
                assert_eq!(&zero[20 + doff..], &[0u8; 4]);
                assert_eq!(zero[8], opts.fake_ttl);
                assert_eq!(&zero[4..6], &[0, 0]);
                // первый фрагмент multisplit (после 11 zero4 + 4 sochi):
                // seq уменьшен на 717, payload начинается с pattern
                let frag = &pkts[15];
                let fseq = u32::from_be_bytes([frag[24], frag[25], frag[26], frag[27]]);
                assert_eq!(fseq, 1000u32.wrapping_sub(717));
                let fdoff = ((frag[32] >> 4) as usize) * 4;
                let fpay = &frag[20 + fdoff..];
                assert!(fpay.len() >= 717);
                assert_eq!(&fpay[..4], &[0u8, 1, 2, 3]);
                // фрагменты в сумме покрывают оригинальный payload
                let mut joined = Vec::new();
                for p in &pkts[15..] {
                    let d = ((p[32] >> 4) as usize) * 4;
                    joined.extend_from_slice(&p[20 + d..]);
                }
                assert_eq!(&joined[717..], &hello[..]);
                for p in &pkts {
                    assert!(checksums_valid(p));
                }
            }
            other => panic!("expected Send(Googlevideo), got {:?}", other),
        }
    }

    #[test]
    fn http80_domain_tls_uses_sochi_fakes_then_pass() {
        let routing = routing_with("example.com\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let req = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: x\r\n\r\n";
        let pkt = build_tcp_packet_on(50020, 80, req, false);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::DomainTls) => {
                assert_eq!(fakes.len(), 5);
                for f in &fakes {
                    assert_eq!(&f[40..], &blobs.sochi[..]);
                    assert_eq!(f[8], opts.fake_ttl);
                    assert!(checksums_valid(f));
                }
            }
            other => panic!("expected FakesThenPass(DomainTls http), got {:?}", other),
        }
    }

    #[test]
    fn http80_hostfakesplit_is_optional() {
        let routing = routing_with("example.com\n", "");
        let blobs = blobs_for_tests();
        let mut opts = PlanOpts::default();
        opts.http_split = true;
        let req = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: x\r\n\r\n";
        let pkt = build_tcp_packet_on(50021, 80, req, false);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::DomainTls) => {
                // 5 sochi + hostfakesplit(before, fake×5, host, fake×5, after)
                assert!(pkts.len() >= 5 + 2 + 5 + 5, "len={}", pkts.len());
                for p in &pkts {
                    assert!(checksums_valid(p));
                }
                let mut has_mail = false;
                for p in &pkts {
                    let doff = ((p[32] >> 4) as usize) * 4;
                    let pay = &p[20 + doff..];
                    if pay.windows(7).any(|w| w == b"mail.ru") {
                        has_mail = true;
                        assert_eq!(p[8], opts.fake_ttl, "fake host packet TTL");
                    }
                }
                assert!(has_mail, "fake part must contain mail.ru");
                let host_pkt = pkts
                    .iter()
                    .find(|p| {
                        let doff = ((p[32] >> 4) as usize) * 4;
                        p[20 + doff..] == *b"www.example.com"
                    })
                    .expect("real host part");
                assert_eq!(host_pkt[8], 64);
            }
            other => panic!("expected Send(DomainTls http split), got {:?}", other),
        }
    }

    fn udp_packet(sport: u16, dport: u16, dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&dst);
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&udp);
        p.extend_from_slice(payload);
        let mut dummy = p.clone();
        crate::desync::fix_ipv4_checksum(&mut dummy).unwrap();
        let csum = crate::native::udp_checksum(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]),
            &dummy[20..],
        );
        p[26..28].copy_from_slice(&csum.to_be_bytes());
        p
    }

    #[test]
    fn ip_quic_fakes_initial_from_ipset_but_not_excluded() {
        let mut routing = NativeRouting::default();
        routing.ipset.load_lines("142.250.0.0/16\n");
        routing.ipset_exclude.load_lines("142.250.1.0/24\n");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let quic = [0xc3u8, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
        let pkt = udp_packet(55000, 443, [142, 250, 2, 2], &quic);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::IpQuic) => {
                assert_eq!(fakes.len(), 11);
                for f in &fakes {
                    let fdoff = 28;
                    assert_eq!(&f[fdoff..], &blobs.quic_google[..]);
                    assert_eq!(f[8], opts.fake_ttl);
                }
            }
            other => panic!("expected FakesThenPass(IpQuic), got {:?}", other),
        }
        // исключённый IP — не трогаем
        let pkt_ex = udp_packet(55001, 443, [142, 250, 1, 5], &quic);
        assert_eq!(plan_packet(&pkt_ex, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // не-Initial — не трогаем
        let pkt_not = udp_packet(55002, 443, [142, 250, 2, 2], b"short");
        assert_eq!(plan_packet(&pkt_not, &mut table, &c, 1000), (Plan::Pass, Profile::None));
    }

    #[test]
    fn discord_voice_requires_discord_process() {
        let routing = NativeRouting::default();
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let mut stun = vec![0u8; 40];
        stun[0..2].copy_from_slice(&[0x00, 0x01]);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        let pkt = udp_packet(50001, 50002, [162, 159, 1, 1], &stun);
        let mut table = FlowTable::new(100, 60_000);
        // без процесса — pass (игры/чужой STUN не трогаем)
        let c_none = ctx(&routing, &blobs, &opts);
        assert_eq!(plan_packet(&pkt, &mut table, &c_none, 1000), (Plan::Pass, Profile::None));
        // discord.exe — fake ACTIVE_DISCORD ×5
        let c_disc = PacketCtx {
            routing: &routing,
            blobs: &blobs,
            opts: &opts,
            src_exe: Some("Discord.exe"),
            protected: false,
        };
        let pkt2 = udp_packet(50003, 50002, [162, 159, 1, 1], &stun);
        match plan_packet(&pkt2, &mut table, &c_disc, 1000) {
            (Plan::FakesThenPass(fakes), Profile::DiscordVoice) => {
                assert_eq!(fakes.len(), 5);
                for f in &fakes {
                    assert_eq!(&f[28..], &blobs.active_discord[..]);
                }
            }
            other => panic!("expected FakesThenPass(DiscordVoice), got {:?}", other),
        }
    }

    #[test]
    fn discord_ip_discovery_request_is_detected() {
        let routing = NativeRouting::default();
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        // Реальный Discord IP Discovery request: 74 байта, type=1, len=70,
        // SSRC в 4..8, адрес (8..72) нулевой.
        let mut disc = vec![0u8; 74];
        disc[0] = 0;
        disc[1] = 1;
        disc[2] = 0;
        disc[3] = 70;
        disc[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        let pkt = udp_packet(50001, 50002, [162, 159, 1, 1], &disc);
        let mut table = FlowTable::new(100, 60_000);
        let c_none = ctx(&routing, &blobs, &opts);
        assert_eq!(plan_packet(&pkt, &mut table, &c_none, 1000), (Plan::Pass, Profile::None));
        let c_disc = PacketCtx {
            routing: &routing,
            blobs: &blobs,
            opts: &opts,
            src_exe: Some("Discord.exe"),
            protected: false,
        };
        let pkt2 = udp_packet(50003, 50002, [162, 159, 1, 1], &disc);
        match plan_packet(&pkt2, &mut table, &c_disc, 1000) {
            (Plan::FakesThenPass(fakes), Profile::DiscordVoice) => {
                assert_eq!(fakes.len(), 5);
                for f in &fakes {
                    assert_eq!(&f[28..], &blobs.active_discord[..]);
                }
            }
            other => panic!("expected FakesThenPass(DiscordVoice), got {:?}", other),
        }
        // не-запрос (нулевой адрес не тот / длина не 74) не считается voice
        let mut bad = disc.clone();
        bad[10] = 1;
        let pkt3 = udp_packet(50004, 50002, [162, 159, 1, 1], &bad);
        assert_eq!(plan_packet(&pkt3, &mut table, &c_disc, 1000), (Plan::Pass, Profile::None));
    }

    #[test]
    fn domain_quic_uses_sni_from_initial() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let blobs = Alt13Blobs::load(&rt);
        let quic = std::fs::read(rt.join("bin/quic_initial_www_google_com.bin")).expect("quic blob");
        let mut routing = NativeRouting::default();
        routing.general = DomainMatcher::from_lines("google.com\n");
        let opts = PlanOpts::default();
        let pkt = udp_packet(55100, 443, [203, 0, 113, 10], &quic);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::DomainQuic) => {
                assert_eq!(fakes.len(), 5);
                for f in &fakes {
                    assert_eq!(&f[28..], &blobs.quic_google[..]);
                }
            }
            other => panic!("expected FakesThenPass(DomainQuic), got {:?}", other),
        }
        // домен вне списка (и IP не в ipset) → Pass
        routing.general = DomainMatcher::from_lines("example.org\n");
        let pkt2 = udp_packet(55101, 443, [203, 0, 113, 10], &quic);
        let c2 = ctx(&routing, &blobs, &opts);
        assert_eq!(plan_packet(&pkt2, &mut table, &c2, 1000), (Plan::Pass, Profile::None));
        // exclude-лист сильнее
        routing.general = DomainMatcher::from_lines("google.com\n");
        routing.exclude = DomainMatcher::from_lines("www.google.com\n");
        let pkt3 = udp_packet(55102, 443, [203, 0, 113, 10], &quic);
        let c3 = ctx(&routing, &blobs, &opts);
        assert_eq!(plan_packet(&pkt3, &mut table, &c3, 1000), (Plan::Pass, Profile::None));
    }

    #[test]
    fn loads_real_alt13_blobs_and_routing() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let blobs = Alt13Blobs::load(&rt);
        assert_eq!(blobs.sochi.len(), 244);
        assert_eq!(blobs.stun2.len(), 120);
        assert!(!blobs.tls_google2.is_empty());
        assert!(!blobs.quic_google.is_empty());
        assert!(!blobs.active_discord.is_empty());
        let routing = NativeRouting::load(&rt);
        assert!(routing.general.len() > 1000, "general={}", routing.general.len());
        assert!(routing.google.matches("www.youtube.com"));
        assert!(routing.google.matches("youtube.com"));
        assert!(routing.googlevideo.matches("rr1---sn.googlevideo.com"));
        // SoundCloud (встроенные домены: основные, CDN, короткие ссылки)
        for h in ["soundcloud.com", "api-v2.soundcloud.com", "i1.sndcdn.com", "snd.sc"] {
            assert!(routing.general.matches(h), "soundcloud domain {}", h);
        }
        assert!(!routing.ipset.is_empty());
        assert!(routing.ipset_exclude.len() >= 1);
        assert!(routing.telegram.matches(Ipv4Addr::new(149, 154, 167, 50)));
        assert!(routing.telegram.matches(Ipv4Addr::new(91, 108, 4, 10)));
        assert!(!routing.telegram.matches(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(routing
            .telegram
            .matches_v6("2001:67c:4e8::1234".parse().unwrap()));
        assert!(routing
            .telegram
            .matches_v6("2001:b28:f23d::1".parse().unwrap()));
        assert!(!routing
            .telegram
            .matches_v6("2001:4860:4860::8888".parse().unwrap()));
        // IPv6 CIDR-матчер (ipset): загрузка и поиск
        let mut m = crate::native::IpMatcher::default();
        assert_eq!(m.load_lines("2a00:1450:4000::/48\n10.0.0.0/8\n"), 2);
        assert!(m.matches_v6("2a00:1450:4000::abcd".parse().unwrap()));
        assert!(!m.matches_v6("2a00:1450:8000::1".parse().unwrap()));
        assert!(m.matches(Ipv4Addr::new(10, 1, 2, 3)));
    }

    #[test]
    fn flow_expiry_and_desync_done_stickiness() {
        let routing = routing_with("youtube.com\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("www.youtube.com", "h2");
        let pkt = build_tcp_packet(&hello);
        let mut table = FlowTable::new(100, 5000);
        let c = ctx(&routing, &blobs, &opts);
        // youtube profile (list-google пуст → Domain TLS)
        let (first, _) = plan_packet(&pkt, &mut table, &c, 1000);
        assert!(!matches!(first, Plan::Pass));
        assert_eq!(plan_packet(&pkt, &mut table, &c, 1200).0, Plan::Pass);
        // после истечения TTL поток снова новый и снова обрабатывается
        let (again, prof) = plan_packet(&pkt, &mut table, &c, 7000);
        assert!(matches!(again, Plan::FakesThenPass(_)));
        assert_eq!(prof, Profile::DomainTls);
    }

    // ------------------------------------------------ IPv6 / ECH / DoT / Telegram

    fn build_tcp_packet_dst(sport: u16, dport: u16, dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&dst);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&2000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        crate::desync::recompute_checksums(&mut p).unwrap();
        p
    }

    fn build_tcp_packet_v6(dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 40 + 20 + payload.len();
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&2000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        crate::desync::recompute_checksums(&mut p).unwrap();
        p
    }

    /// Минимальный TLS ClientHello без SNI (как при ECH / TLS без server_name).
    fn hello_without_sni() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&[0x00, 0x00]); // extensions len = 0
        let mut hs = vec![0x01];
        hs.push((body.len() >> 16) as u8);
        hs.push((body.len() >> 8) as u8);
        hs.push(body.len() as u8);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn routing_with_ipset(general: &str, ipset: &str, ipset_exclude: &str) -> NativeRouting {
        let mut r = routing_with(general, "");
        r.ipset.load_lines(ipset);
        r.ipset_exclude.load_lines(ipset_exclude);
        r
    }

    #[test]
    fn ipv6_domain_tls_is_bypassed_and_rechecksummed() {
        let routing = routing_with("discord.com\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("discord.com", "h2");
        let pkt = build_tcp_packet_v6(443, &hello);
        // flow_key_of разбирает IPv6
        let key = flow_key_of(&pkt).unwrap();
        assert!(matches!(key.dst, IpAddr::V6(_)));
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::DomainTls) => {
                assert_eq!(fakes.len(), 10, "sochi×5 + stun2×5");
                for f in &fakes {
                    assert_eq!(f[0] >> 4, 6, "fake keeps IPv6");
                    assert_eq!(f[7], opts.fake_ttl, "Hop Limit фейка");
                    assert!(checksums_valid(f), "IPv6 TCP checksum of fake");
                    assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize + 40, f.len());
                }
            }
            other => panic!("expected FakesThenPass(DomainTls) for IPv6, got {:?}", other),
        }
        // оригинал IPv6-пакета остаётся валидным и не трогается повторно
        assert!(checksums_valid(&pkt));
        assert_eq!(plan_packet(&pkt, &mut table, &c, 1200), (Plan::Pass, Profile::None));
    }

    #[test]
    fn ipset_fallback_handles_ech_and_no_sni_tcp() {
        // домен не в списках, но IP в ipset-all
        let routing = routing_with_ipset("example.com\n", "142.250.0.0/16\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        // ECH: outer SNI — публичное имя Cloudflare, которого нет в списках
        let hello = build_client_hello("cloudflare-ech.com", "h2");
        let pkt = build_tcp_packet_dst(51000, 443, [142, 250, 10, 20], &hello);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::IpTls) => {
                assert_eq!(fakes.len(), 10);
                for f in &fakes {
                    assert!(checksums_valid(f));
                }
            }
            other => panic!("expected FakesThenPass(IpTls) for ECH, got {:?}", other),
        }
        // TLS ClientHello без SNI (parse ok, sni=None) → тоже IP TLS
        let no_sni = hello_without_sni();
        assert!(parse_tls_client_hello(&no_sni).is_some());
        assert!(parse_tls_client_hello(&no_sni).unwrap().sni.is_none());
        let pkt2 = build_tcp_packet_dst(51001, 443, [142, 250, 10, 21], &no_sni);
        match plan_packet(&pkt2, &mut table, &c, 1000) {
            (Plan::FakesThenPass(_), Profile::IpTls) => {}
            other => panic!("expected FakesThenPass(IpTls) for no-SNI, got {:?}", other),
        }
        // IP не в ipset → Pass
        let pkt3 = build_tcp_packet_dst(51002, 443, [1, 2, 3, 4], &hello);
        assert_eq!(plan_packet(&pkt3, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // ipset-exclude сильнее
        let routing_ex = routing_with_ipset("example.com\n", "142.250.0.0/16\n", "142.250.10.0/24\n");
        let c_ex = ctx(&routing_ex, &blobs, &opts);
        let pkt4 = build_tcp_packet_dst(51003, 443, [142, 250, 10, 22], &hello);
        assert_eq!(plan_packet(&pkt4, &mut table, &c_ex, 1000), (Plan::Pass, Profile::None));
        // protected-домен не трогаем даже при попадании IP в ipset
        let routing_p = routing_with_ipset("example.com\n", "149.154.160.0/20\n", "");
        let c_p = ctx(&routing_p, &blobs, &opts);
        let prot_hello = build_client_hello("steampowered.com", "h2");
        assert!(crate::lists::is_protected_domain("steampowered.com"));
        let pkt5 = build_tcp_packet_dst(51004, 443, [149, 154, 170, 10], &prot_hello);
        assert_eq!(plan_packet(&pkt5, &mut table, &c_p, 1000), (Plan::Pass, Profile::None));
    }

    #[test]
    fn dot_tcp_853_and_doq_udp_853_are_bypassed() {
        let routing = NativeRouting::default(); // пустые доменные списки
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        let hello = build_client_hello("dns.adguard-dns.com", "dot");
        let pkt = build_tcp_packet_on(52000, 853, &hello, false);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::Dot) => assert_eq!(fakes.len(), 10),
            other => panic!("expected FakesThenPass(Dot) on TCP/853, got {:?}", other),
        }
        // protected SNI на 853 не трогаем
        let prot = build_client_hello("steampowered.com", "h2");
        let pktp = build_tcp_packet_on(52001, 853, &prot, false);
        assert_eq!(plan_packet(&pktp, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // не TLS на 853 — Pass
        let junk = build_tcp_packet_on(52002, 853, b"not tls at all", false);
        assert_eq!(plan_packet(&junk, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // DoQ: QUIC Initial на UDP/853
        let quic = [0xc3u8, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
        let pktq = udp_packet(52003, 853, [94, 140, 14, 14], &quic);
        match plan_packet(&pktq, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::Dot) => assert_eq!(fakes.len(), 5),
            other => panic!("expected FakesThenPass(Dot) on UDP/853, got {:?}", other),
        }
    }

    #[test]
    fn telegram_mtproto_profile_detected_by_ip_and_signature() {
        let mut routing = NativeRouting::default();
        routing.telegram.load_lines(TELEGRAM_CIDRS);
        routing.ipset_exclude = IpMatcher::default();
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        // obfuscated2: 64-байтный nonce, bytes 56..60 == 0xEEEEEEEE
        let mut mt = vec![0x42u8; 64];
        mt[56..60].copy_from_slice(&[0xEE; 4]);
        assert!(looks_like_mtproto(&mt));
        let dst = [149, 154, 167, 50];
        let pkt = build_tcp_packet_dst(53000, 443, dst, &mt);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(fakes), Profile::Telegram) => {
                assert_eq!(fakes.len(), 10);
                for f in &fakes {
                    assert!(checksums_valid(f));
                }
            }
            other => panic!("expected FakesThenPass(Telegram), got {:?}", other),
        }
        // порт 5222 тоже поддерживается
        let pkt5222 = build_tcp_packet_dst(53001, 5222, dst, &mt);
        match plan_packet(&pkt5222, &mut table, &c, 1000) {
            (Plan::FakesThenPass(_), Profile::Telegram) => {}
            other => panic!("expected Telegram on 5222, got {:?}", other),
        }
        // non-Telegram IP с той же сигнатурой — Pass
        let pkt_other = build_tcp_packet_dst(53002, 443, [1, 2, 3, 4], &mt);
        assert_eq!(plan_packet(&pkt_other, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // Telegram IP, но не MTProto (обычный TLS) — домен не в списках → Pass
        let hello = build_client_hello("example.org", "h2");
        let pkt_tls = build_tcp_packet_dst(53003, 443, dst, &hello);
        assert_eq!(plan_packet(&pkt_tls, &mut table, &c, 1000), (Plan::Pass, Profile::None));
        // ipset-exclude сильнее Telegram-диапазона
        routing.ipset_exclude.load_lines("149.154.167.0/24\n");
        let c_ex = ctx(&routing, &blobs, &opts);
        let pkt_ex = build_tcp_packet_dst(53004, 443, dst, &mt);
        assert_eq!(plan_packet(&pkt_ex, &mut table, &c_ex, 1000), (Plan::Pass, Profile::None));
        // сигнатуры MTProto
        assert!(looks_like_mtproto(&[0xEE, 0xEE, 0xEE, 0xEE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        let mut abridged = vec![0u8; 16];
        abridged[0] = 0xEF;
        assert!(looks_like_mtproto(&abridged));
        assert!(!looks_like_mtproto(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(!looks_like_mtproto(&[0u8; 64]));
    }

    #[test]
    fn tls_profiles_alt13_sochi_split_fake_split() {
        let routing = routing_with("discord.com\n", "");
        let blobs = blobs_for_tests();
        let hello = build_client_hello("discord.com", "h2");
        let pkt = build_tcp_packet_dst(54000, 443, [1, 2, 3, 4], &hello);
        let m = sni_markers(&hello).unwrap();
        let cut = m.host + (m.endhost - m.host) / 2;

        // Alt13: 10 фейков (sochi×5 + stun2×5), затем оригинал (через FakesThenPass)
        let mut opts = PlanOpts::default();
        opts.tls_profile = TlsProfile::Alt13;
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(f), Profile::DomainTls) => assert_eq!(f.len(), 10),
            other => panic!("expected Alt13 FakesThenPass, got {:?}", other),
        }

        // Sochi: только 5 фейков sochi
        opts.tls_profile = TlsProfile::Sochi;
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::FakesThenPass(f), Profile::DomainTls) => {
                assert_eq!(f.len(), 5);
                for x in &f {
                    assert_eq!(&x[40..], &blobs.sochi[..]);
                    assert_eq!(x[8], opts.fake_ttl);
                    assert!(checksums_valid(x));
                }
            }
            other => panic!("expected Sochi FakesThenPass, got {:?}", other),
        }

        // Split: 2 фрагмента по середине SNI, payload собирается обратно
        opts.tls_profile = TlsProfile::Split;
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(frags), Profile::DomainTls) => {
                assert_eq!(frags.len(), 2);
                let mut joined = Vec::new();
                for f in &frags {
                    assert!(checksums_valid(f));
                    joined.extend_from_slice(&f[40..]);
                }
                assert_eq!(joined, hello);
                assert_eq!(frags[0].len(), 40 + cut);
                let s0 = u32::from_be_bytes([frags[0][24], frags[0][25], frags[0][26], frags[0][27]]);
                let s1 = u32::from_be_bytes([frags[1][24], frags[1][25], frags[1][26], frags[1][27]]);
                assert_eq!(s0, 1000);
                assert_eq!(s1, 1000 + cut as u32);
                assert_eq!(frags[0][33] & 0x08, 0, "no PSH on first fragment");
                assert_eq!(frags[1][33] & 0x08, 0x08, "PSH on last fragment");
            }
            other => panic!("expected Split Send, got {:?}", other),
        }

        // FakeSplit: 3 фейка sochi + 2 фрагмента ClientHello
        opts.tls_profile = TlsProfile::FakeSplit;
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::DomainTls) => {
                assert_eq!(pkts.len(), 5);
                for x in &pkts[..3] {
                    assert_eq!(&x[40..], &blobs.sochi[..]);
                    assert_eq!(x[8], opts.fake_ttl);
                    assert!(checksums_valid(x));
                }
                let mut joined = Vec::new();
                for f in &pkts[3..] {
                    assert!(checksums_valid(f));
                    joined.extend_from_slice(&f[40..]);
                }
                assert_eq!(joined, hello);
            }
            other => panic!("expected FakeSplit Send, got {:?}", other),
        }

        // Split без SNI (ECH): целимся по ipset → IP TLS + разрез payload пополам
        let no_sni = hello_without_sni();
        let pkt_no = build_tcp_packet_dst(54001, 443, [1, 2, 3, 4], &no_sni);
        let routing_ip = routing_with_ipset("discord.com\n", "1.2.3.4/32\n", "");
        opts.tls_profile = TlsProfile::Split;
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing_ip, &blobs, &opts);
        match plan_packet(&pkt_no, &mut table, &c, 1000) {
            (Plan::Send(frags), Profile::IpTls) => {
                assert_eq!(frags.len(), 2);
                let half = no_sni.len() / 2;
                let mut joined = Vec::new();
                for f in &frags {
                    assert!(checksums_valid(f));
                    joined.extend_from_slice(&f[40..]);
                }
                assert_eq!(joined, no_sni);
                assert_eq!(frags[0].len(), 40 + half);
            }
            other => panic!("expected no-SNI Split Send (IpTls), got {:?}", other),
        }
    }

    #[test]
    fn native_group_profiles_parse_and_validate() {
        let gp = GroupProfiles::parse(
            "general=split, google=sochi ,discord=fake_split,telegram=alt13,dot=split,unknown=split,",
        );
        assert_eq!(gp.general, Some(TlsProfile::Split));
        assert_eq!(gp.google, Some(TlsProfile::Sochi));
        assert_eq!(gp.discord, Some(TlsProfile::FakeSplit));
        assert_eq!(gp.telegram, Some(TlsProfile::Alt13));
        assert_eq!(gp.dot, Some(TlsProfile::Split));
        assert!(!gp.is_empty());
        assert!(GroupProfiles::parse("").is_empty());
        let mut opts = PlanOpts::default();
        opts.tls_profile = TlsProfile::Alt13;
        opts.group_profiles = gp;
        assert_eq!(opts.profile_for("general"), TlsProfile::Split);
        assert_eq!(opts.profile_for("google"), TlsProfile::Sochi);
        assert_eq!(opts.profile_for("dot"), TlsProfile::Split);
        assert_eq!(opts.profile_for("unknown"), TlsProfile::Alt13);

        let mut ov = BTreeMap::new();
        ov.insert("google".to_string(), "split".to_string());
        ov.insert("general".to_string(), "nope".to_string());
        ov.insert("badgroup".to_string(), "alt13".to_string());
        let w = native_override_warnings(&ov, "alt13");
        assert_eq!(w.len(), 2, "{:?}", w);
        assert!(w.iter().any(|x| x.contains("general")));
        assert!(w.iter().any(|x| x.contains("badgroup")));
        ov.remove("badgroup");
        ov.remove("general");
        assert!(native_override_warnings(&ov, "alt13").is_empty());
    }

    #[test]
    fn native_groups_are_applied_per_service() {
        // general=split, discord=sochi, telegram=alt13
        let routing = routing_with("discord.com\ntelegram.org\nx.com\n", "");
        let blobs = blobs_for_tests();
        let mut opts = PlanOpts::default();
        opts.tls_profile = TlsProfile::Alt13;
        opts.group_profiles = GroupProfiles::parse("general=split,discord=sochi,telegram=alt13");
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);

        // discord.com → группа discord → sochi (5 фейков), не split
        let hello_d = build_client_hello("discord.com", "h2");
        let pkt_d = build_tcp_packet_dst(55000, 443, [1, 2, 3, 4], &hello_d);
        match plan_packet(&pkt_d, &mut table, &c, 1000) {
            (Plan::FakesThenPass(f), Profile::DomainTls) => {
                assert_eq!(f.len(), 5);
                assert_eq!(&f[0][40..], &blobs.sochi[..]);
            }
            other => panic!("discord expected Sochi fakes, got {:?}", other),
        }
        // x.com → general → split (2 фрагмента)
        let hello_x = build_client_hello("x.com", "h2");
        let pkt_x = build_tcp_packet_dst(55001, 443, [1, 2, 3, 4], &hello_x);
        match plan_packet(&pkt_x, &mut table, &c, 1000) {
            (Plan::Send(frags), Profile::DomainTls) => assert_eq!(frags.len(), 2),
            other => panic!("x.com expected Split, got {:?}", other),
        }
        // telegram.org (TLS) → группа telegram → alt13 (10 фейков)
        let hello_t = build_client_hello("telegram.org", "h2");
        let pkt_t = build_tcp_packet_dst(55002, 443, [1, 2, 3, 4], &hello_t);
        match plan_packet(&pkt_t, &mut table, &c, 1000) {
            (Plan::FakesThenPass(f), Profile::DomainTls) => assert_eq!(f.len(), 10),
            other => panic!("telegram.org expected Alt13 fakes, got {:?}", other),
        }

        // YouTube (google group): override sochi меняет tuned-профиль на 5 sochi-фейков
        let mut r2 = routing_with("x.com\n", "youtube.com\n");
        r2.googlevideo = DomainMatcher::from_lines("googlevideo.com\n");
        opts.group_profiles = GroupProfiles::parse("google=sochi");
        let c2 = ctx(&r2, &blobs, &opts);
        let hello_y = build_client_hello("www.youtube.com", "h2");
        let pkt_y = build_tcp_packet_dst(55003, 443, [1, 2, 3, 4], &hello_y);
        match plan_packet(&pkt_y, &mut table, &c2, 1000) {
            (Plan::FakesThenPass(f), Profile::Youtube) => {
                assert_eq!(f.len(), 5);
                assert_eq!(&f[0][40..], &blobs.sochi[..]);
            }
            other => panic!("youtube google=sochi expected 5 sochi fakes, got {:?}", other),
        }
        // без override google → тюнингованный Youtube (hostfakesplit Plan::Send)
        opts.group_profiles = GroupProfiles::default();
        let c3 = ctx(&r2, &blobs, &opts);
        let pkt_y2 = build_tcp_packet_dst(55004, 443, [1, 2, 3, 4], &hello_y);
        match plan_packet(&pkt_y2, &mut table, &c3, 1000) {
            (Plan::Send(_), Profile::Youtube) => {}
            other => panic!("youtube default expected tuned Plan::Send, got {:?}", other),
        }

        // Telegram MTProto с override telegram=split → Plan::Send 2 фрагмента
        let mut r3 = NativeRouting::default();
        r3.telegram.load_lines(TELEGRAM_CIDRS);
        opts.group_profiles = GroupProfiles::parse("telegram=split");
        let c4 = ctx(&r3, &blobs, &opts);
        let mut mt = vec![0x42u8; 64];
        mt[56..60].copy_from_slice(&[0xEE; 4]);
        let pkt_mt = build_tcp_packet_dst(55005, 443, [149, 154, 167, 50], &mt);
        match plan_packet(&pkt_mt, &mut table, &c4, 1000) {
            (Plan::Send(frags), Profile::Telegram) => assert_eq!(frags.len(), 2),
            other => panic!("telegram MTProto split expected Send, got {:?}", other),
        }

        // классификация групп по SNI
        assert_eq!(sni_group("discord.com"), "discord");
        assert_eq!(sni_group("cdn.discordapp.com"), "discord");
        assert_eq!(sni_group("telegram.org"), "telegram");
        assert_eq!(sni_group("t.me"), "telegram");
        assert_eq!(sni_group("example.com"), "general");
    }

    #[test]
    fn native_strategy_executes_flowseal_actions() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let paths = crate::config::Paths {
            exe_dir: rt.clone(),
            runtime: rt.clone(),
            data_dir: std::env::temp_dir().join("prosvet-test-data"),
        };
        let (lib, _) = crate::strategies::load_library(&paths, false);
        let blobs = Alt13Blobs::load(&rt);
        let routing = routing_with("discord.com\nx.com\n", "youtube.com\n");
        let hello = build_client_hello("discord.com", "h2");

        // Default (general): Domain TLS = multisplit pos=1 seqovl=568 pattern=tls_4pda
        let st = lib.iter().find(|s| s.name == "Default (general)").expect("default");
        let mut opts = PlanOpts::default();
        opts.strategy = Some(crate::native_strategy::NativeStrategy::parse(&st.args));
        let mut table = FlowTable::new(100, 60_000);
        let pkt = build_tcp_packet_dst(56000, 443, [1, 2, 3, 4], &hello);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::DomainTls) => {
                assert!(!pkts.is_empty());
                for p in &pkts {
                    assert!(checksums_valid(p), "default strategy fragment checksum");
                }
            }
            other => panic!("default strategy expected Send, got {:?}", other),
        }

        // ALT13: Domain TLS = fake sochi×5 + stun2×5 + hostfakesplit mail.ru×5
        let st13 = lib.iter().find(|s| s.name == "ALT13").expect("ALT13");
        opts.strategy = Some(crate::native_strategy::NativeStrategy::parse(&st13.args));
        let pkt2 = build_tcp_packet_dst(56001, 443, [1, 2, 3, 4], &hello);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt2, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::DomainTls) => {
                assert!(pkts.len() >= 2);
                for p in &pkts {
                    assert!(checksums_valid(p), "ALT13 strategy packet checksum");
                }
            }
            other => panic!("ALT13 strategy expected Send, got {:?}", other),
        }

        // SIMPLE FAKE: Domain TLS = только fake (tls_google×6 + tls_sferum×6)
        let stf = lib.iter().find(|s| s.name == "SIMPLE FAKE").expect("SIMPLE FAKE");
        opts.strategy = Some(crate::native_strategy::NativeStrategy::parse(&stf.args));
        let pkt3 = build_tcp_packet_dst(56002, 443, [1, 2, 3, 4], &hello);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt3, &mut table, &c, 1000) {
            (Plan::FakesThenPass(f), Profile::DomainTls) => {
                assert!(!f.is_empty());
                for x in &f {
                    assert!(checksums_valid(x), "SIMPLE FAKE fake checksum");
                }
            }
            other => panic!("SIMPLE FAKE expected FakesThenPass, got {:?}", other),
        }
    }

    #[test]
    fn discord_media_uses_media_profile_on_alt_ports() {
        let routing = routing_with("discord.media\n", "");
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("discord.media", "h2");
        let pkt = build_tcp_packet_on(50000, 2053, &hello, false);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::DomainTls) => {
                // 7 fake tls_google + минимум 2 фрагмента multisplit
                assert!(pkts.len() >= 9, "got {} packets", pkts.len());
                for p in &pkts {
                    assert!(checksums_valid(p), "Discord Media packet checksum");
                }
            }
            other => panic!("Discord Media expected Send, got {:?}", other),
        }
        // не-discord.media SNI на порту 2053 не трогаем
        let hello2 = build_client_hello("example.org", "h2");
        let pkt2 = build_tcp_packet_on(50001, 2053, &hello2, false);
        let mut table2 = FlowTable::new(100, 60_000);
        let c2 = ctx(&routing, &blobs, &opts);
        assert_eq!(plan_packet(&pkt2, &mut table2, &c2, 1000), (Plan::Pass, Profile::None));
    }

    #[test]
    fn all_meta_profiles_build_valid_packets() {
        let blobs = blobs_for_tests();
        let opts = PlanOpts::default();
        let hello = build_client_hello("www.instagram.com", "h2");
        let pkt = build_tcp_packet_on(50100, 443, &hello, false);
        let key = flow_key_of(&pkt).unwrap();
        for idx in 0..META_TLS_PROFILES {
            let plan = exec_actions(&pkt, &hello, &meta_actions(idx), &blobs, &opts, &key, 1000);
            match plan {
                Some(Plan::Send(pkts)) => {
                    assert!(!pkts.is_empty(), "profile {} empty", idx);
                    for p in &pkts {
                        assert!(checksums_valid(p), "profile {} bad checksum", idx);
                    }
                }
                Some(Plan::FakesThenPass(pkts)) => {
                    assert!(!pkts.is_empty(), "profile {} empty", idx);
                    for p in &pkts {
                        assert!(checksums_valid(p), "profile {} bad checksum", idx);
                    }
                }
                other => panic!("profile {} expected Send/FakesThenPass, got {:?}", idx, other),
            }
        }
    }

    #[test]
    fn meta_uses_builtin_fake_tls_instead_of_hostfakesplit_strategy() {
        let routing = routing_with("instagram.com\n", "");
        let blobs = blobs_for_tests();
        let mut opts = PlanOpts::default();
        let args: Vec<String> = [
            "--name=Domain TLS",
            "--filter-tcp=80,443",
            "--payload=tls_client_hello",
            "--lua-desync=hostfakesplit:host=ozon.ru:tcp_ts=-600000:tcp_md5:repeats=4",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        opts.strategy = Some(crate::native_strategy::NativeStrategy::parse(&args));
        let hello = build_client_hello("www.instagram.com", "h2");
        let pkt = build_tcp_packet_on(50002, 443, &hello, false);
        let mut table = FlowTable::new(100, 60_000);
        let c = ctx(&routing, &blobs, &opts);
        // Профиль Meta читается из meta_profile.txt (на живой машине может быть
        // любой из META_TLS_PROFILES), поэтому принимаем Send или FakesThenPass.
        let pkts = match plan_packet(&pkt, &mut table, &c, 1000) {
            (Plan::Send(pkts), Profile::DomainTls) => pkts,
            (Plan::FakesThenPass(pkts), Profile::DomainTls) => pkts,
            other => panic!("Meta expected full built-in fake TLS, got {:?}", other),
        };
        assert!(!pkts.is_empty(), "Meta TLS packets empty");
        for p in &pkts {
            assert!(checksums_valid(p), "Meta TLS packet checksum");
        }
    }
}
