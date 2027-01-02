//! Flow-таблица native-движка: учёт потоков по 5-tuple и однократное применение
//! desync только к первым пакетам потока (ClientHello / QUIC Initial).
//! Чистая логика, покрыта тестами; подключается к WinDivert-циклу на следующем шаге.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowKey {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}

/// Профиль ALT13, которым обработан поток (для статистики и отладки).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Profile {
    #[default]
    None,
    DomainTls,
    Googlevideo,
    Youtube,
    DomainQuic,
    IpQuic,
    DiscordVoice,
    /// TCP без доменного матчинга, но IP в ipset-all (ECH / TLS без SNI / неизвестный SNI).
    IpTls,
    /// Telegram MTProto (obfuscated2 / abridged) на IP-диапазоны Telegram.
    Telegram,
    /// DNS-over-TLS (TCP/853) и DNS-over-QUIC (UDP/853).
    Dot,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Profile::None => "нет",
            Profile::DomainTls => "Domain TLS",
            Profile::Googlevideo => "Googlevideo",
            Profile::Youtube => "Youtube",
            Profile::DomainQuic => "Domain Quic",
            Profile::IpQuic => "IP Quic",
            Profile::DiscordVoice => "Discord Voice",
            Profile::IpTls => "IP TLS",
            Profile::Telegram => "Telegram",
            Profile::Dot => "DoT/DoQ",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Untouched,
    Split,
    FakeTtl(u8),
    Alt13(Profile),
}

#[derive(Clone, Debug)]
pub struct FlowEntry {
    pub action: Action,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub packets: u32,
    /// desync уже применён к первому пакету потока
    pub desync_done: bool,
}

pub struct FlowTable {
    map: HashMap<FlowKey, FlowEntry>,
    max_entries: usize,
    ttl_ms: u64,
    last_evict_ms: u64,
}

impl FlowTable {
    pub fn new(max_entries: usize, ttl_ms: u64) -> FlowTable {
        FlowTable {
            map: HashMap::new(),
            max_entries: max_entries.max(16),
            ttl_ms: ttl_ms.max(1000),
            last_evict_ms: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Зарегистрировать пакет потока. Если поток новый — создаётся запись с
    /// `desync_done = false` (desync применяется к первому пакету).
    pub fn on_packet(&mut self, key: FlowKey, now_ms: u64) -> &FlowEntry {
        self.evict_if_needed(now_ms);
        let entry = self.map.entry(key).or_insert(FlowEntry {
            action: Action::Untouched,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            packets: 0,
            desync_done: false,
        });
        entry.last_seen_ms = now_ms;
        entry.packets = entry.packets.saturating_add(1);
        entry
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowEntry> {
        self.map.get(key)
    }

    /// Продлить жизнь активного потока в быстром пути (desync уже выполнен):
    /// без чистки таблицы, только обновление last_seen/packets.
    pub fn touch(&mut self, key: &FlowKey, now_ms: u64) {
        if let Some(e) = self.map.get_mut(key) {
            e.last_seen_ms = now_ms;
            e.packets = e.packets.saturating_add(1);
        }
    }

    /// Назначить действие (например, по SNI: Split или FakeTtl(3)).
    pub fn set_action(&mut self, key: &FlowKey, action: Action) {
        if let Some(e) = self.map.get_mut(key) {
            e.action = action;
        }
    }

    /// Сбросить состояние потока (новый SYN на том же 5-tuple — новое соединение).
    pub fn reset_flow(&mut self, key: &FlowKey) {
        self.map.remove(key);
    }

    /// Отметить, что desync для потока уже выполнен (повторно не трогаем).
    pub fn mark_desync_done(&mut self, key: &FlowKey) {
        if let Some(e) = self.map.get_mut(key) {
            e.desync_done = true;
        }
    }

    /// Удалить истёкшие потоки; возвращает число удалённых.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let ttl = self.ttl_ms;
        let before = self.map.len();
        self.map
            .retain(|_, e| now_ms.saturating_sub(e.last_seen_ms) < ttl);
        before - self.map.len()
    }

    fn evict_if_needed(&mut self, now_ms: u64) {
        // Полный проход по таблице (retain) — не чаще раза в секунду и при
        // переполнении, а не на каждом пакете.
        if self.map.len() >= self.max_entries
            || now_ms.saturating_sub(self.last_evict_ms) >= 1000
        {
            self.last_evict_ms = now_ms;
            self.evict_expired(now_ms);
        }
        if self.map.len() < self.max_entries {
            return;
        }
        // Переполнение: удаляем пачкой самые старые по last_seen_ms, чтобы
        // не сортировать всю таблицу на каждом новом потоке.
        let batch = (self.max_entries / 8).max(1);
        let mut keys: Vec<(u64, FlowKey)> = self
            .map
            .iter()
            .map(|(k, e)| (e.last_seen_ms, *k))
            .collect();
        keys.sort_unstable_by_key(|(t, _)| *t);
        for (_, k) in keys.into_iter().take(batch) {
            self.map.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(dport: u16) -> FlowKey {
        FlowKey {
            proto: 6,
            src: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            dst: IpAddr::V4(Ipv4Addr::new(142, 250, 1, 1)),
            sport: 50000,
            dport,
        }
    }

    #[test]
    fn first_packet_then_untouched() {
        let mut t = FlowTable::new(100, 60_000);
        let k = key(443);
        let e = t.on_packet(k, 1000).clone();
        assert_eq!(e.packets, 1);
        assert!(!e.desync_done);
        assert_eq!(e.action, Action::Untouched);
        t.set_action(&k, Action::FakeTtl(3));
        t.mark_desync_done(&k);
        let e = t.on_packet(k, 1200).clone();
        assert_eq!(e.packets, 2);
        assert!(e.desync_done);
        assert_eq!(e.action, Action::FakeTtl(3));
        assert_eq!(e.first_seen_ms, 1000);
        assert_eq!(e.last_seen_ms, 1200);
        // разные потоки независимы
        let k2 = key(8443);
        assert_eq!(t.on_packet(k2, 1300).packets, 1);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn expires_idle_flows() {
        let mut t = FlowTable::new(100, 10_000);
        let k = key(443);
        t.on_packet(k, 1000);
        assert_eq!(t.evict_expired(5_000), 0);
        assert_eq!(t.evict_expired(12_000), 1);
        assert!(t.is_empty());
    }

    #[test]
    fn bounded_by_max_entries() {
        let mut t = FlowTable::new(20, 600_000);
        for i in 0..200u16 {
            t.on_packet(key(4000 + i), 1000 + i as u64);
        }
        assert!(t.len() <= 20, "len={}", t.len());
        // самые свежие потоки остались
        assert!(t.get(&key(4199)).is_some());
        assert!(t.get(&key(4000)).is_none());
    }

    #[test]
    fn touch_extends_active_flow() {
        let mut t = FlowTable::new(100, 10_000);
        let k = key(443);
        t.on_packet(k, 1000);
        t.mark_desync_done(&k);
        t.touch(&k, 11_500);
        assert_eq!(t.evict_expired(20_000), 0);
        assert_eq!(t.get(&k).unwrap().last_seen_ms, 11_500);
    }
}
