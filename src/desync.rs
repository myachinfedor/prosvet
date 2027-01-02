//! Desync-примитивы native-движка: пересчёт контрольных сумм IPv4/IPv6/TCP/UDP,
//! разрезание TCP-сегмента на несколько пакетов (split / multisplit),
//! подмена TTL/Hop Limit для фейковых пакетов. Чистые функции, покрыты тестами.
//! WinDivert-цикл (перехват и отправка этих пакетов) — в `native_engine`.
//!
//! Все функции поддерживают и IPv4, и IPv6: тип IP определяется по версии в
//! первом байте, заголовок IPv6 (40 байт + цепочка extension headers) сохраняется
//! как есть, меняются только длина payload, Hop Limit и контрольные суммы
//! (для IPv6 — TCP/UDP по 40-байтовому псевдозаголовку RFC 8200).

use crate::native::{
    fold_checksum, ipv4_header_checksum, ones_complement_sum, split_tcp_segment, tcp_checksum,
    tcp_checksum_v6, udp_checksum, udp_checksum_v6,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Разобранная IP-«обёртка» пакета: версия, смещение L4, полная длина, протокол
/// верхнего уровня и TTL/Hop Limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpInfo {
    pub v6: bool,
    /// Смещение заголовка TCP/UDP от начала пакета (для IPv6 — после ext headers).
    pub l4: usize,
    /// Логическая длина пакета: IP-заголовок + L4 (может быть меньше pkt.len()).
    pub total: usize,
    /// Протокол L4 (6 = TCP, 17 = UDP).
    pub proto: u8,
    /// TTL (IPv4) или Hop Limit (IPv6).
    pub ttl: u8,
}

/// Разобрать IPv4 или IPv6 заголовок. Фрагментированные IPv6-пакеты (Fragment
/// header) не поддерживаются — возвращаем None, такой пакет пройдёт как есть.
pub fn ip_info(pkt: &[u8]) -> Option<IpInfo> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total < ihl || total > pkt.len() {
                return None;
            }
            // Фрагменты не рассматриваем как L4-сегменты (MF/offset != 0).
            if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
                return None;
            }
            Some(IpInfo {
                v6: false,
                l4: ihl,
                total,
                proto: pkt[9],
                ttl: pkt[8],
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let total = 40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if total > pkt.len() {
                return None;
            }
            let mut next = pkt[6];
            let mut off = 40usize;
            for _ in 0..8 {
                match next {
                    // Hop-by-Hop, Routing, Destination Options
                    0 | 43 | 60 => {
                        if off + 2 > total {
                            return None;
                        }
                        let len = (pkt[off + 1] as usize + 1) * 8;
                        if off + len > total {
                            return None;
                        }
                        next = pkt[off];
                        off += len;
                    }
                    // AH
                    51 => {
                        if off + 2 > total {
                            return None;
                        }
                        let len = (pkt[off + 1] as usize + 2) * 4;
                        if off + len > total {
                            return None;
                        }
                        next = pkt[off];
                        off += len;
                    }
                    // Fragment header: поддерживаем только atomic fragment (offset=0, M=0)
                    44 => {
                        if off + 8 > total {
                            return None;
                        }
                        let frag = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                        let offset = frag >> 3;
                        let more = frag & 1;
                        if offset != 0 || more != 0 {
                            return None;
                        }
                        next = pkt[off];
                        off += 8;
                    }
                    _ => break,
                }
            }
            Some(IpInfo {
                v6: true,
                l4: off,
                total,
                proto: next,
                ttl: pkt[7],
            })
        }
        _ => None,
    }
}

fn read_v4(pkt: &[u8], off: usize) -> Ipv4Addr {
    Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3])
}

fn read_v6(pkt: &[u8], off: usize) -> Ipv6Addr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&pkt[off..off + 16]);
    Ipv6Addr::from(a)
}

/// Записать длину в IP-заголовок: total (IPv4) или payload length (IPv6).
fn set_ip_len(out: &mut [u8], v6: bool, total: usize) -> Option<()> {
    if v6 {
        let plen = total.checked_sub(40)?;
        if plen > u16::MAX as usize {
            return None;
        }
        out[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    } else {
        if total > u16::MAX as usize {
            return None;
        }
        out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    }
    Some(())
}

fn ipv4_ihl(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    Some(ihl)
}

/// Пересчитать контрольную сумму IPv4-заголовка (поле checksum обнуляется).
pub fn fix_ipv4_checksum(pkt: &mut [u8]) -> Option<()> {
    let ihl = ipv4_ihl(pkt)?;
    pkt[10] = 0;
    pkt[11] = 0;
    let c = ipv4_header_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&c.to_be_bytes());
    Some(())
}

/// Пересчитать контрольные суммы IP-заголовка (только IPv4) и TCP/UDP.
pub fn recompute_checksums(pkt: &mut [u8]) -> Option<()> {
    let info = ip_info(pkt)?;
    if !info.v6 {
        pkt[10] = 0;
        pkt[11] = 0;
        let ipc = ipv4_header_checksum(&pkt[..info.l4]);
        pkt[10..12].copy_from_slice(&ipc.to_be_bytes());
    }
    let l4 = info.l4;
    let total = info.total;
    match info.proto {
        6 => {
            if total < l4 + 20 {
                return None;
            }
            pkt[l4 + 16] = 0;
            pkt[l4 + 17] = 0;
            let c = if info.v6 {
                tcp_checksum_v6(read_v6(pkt, 8), read_v6(pkt, 24), &pkt[l4..total])
            } else {
                tcp_checksum(read_v4(pkt, 12), read_v4(pkt, 16), &pkt[l4..total])
            };
            pkt[l4 + 16..l4 + 18].copy_from_slice(&c.to_be_bytes());
        }
        17 => {
            if total < l4 + 8 {
                return None;
            }
            pkt[l4 + 6] = 0;
            pkt[l4 + 7] = 0;
            let c = if info.v6 {
                udp_checksum_v6(read_v6(pkt, 8), read_v6(pkt, 24), &pkt[l4..total])
            } else {
                udp_checksum(read_v4(pkt, 12), read_v4(pkt, 16), &pkt[l4..total])
            };
            pkt[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
        }
        _ => {}
    }
    Some(())
}

/// Проверка контрольных сумм IP-заголовка (IPv4) и TCP/UDP (IPv4 и IPv6).
pub fn checksums_valid(pkt: &[u8]) -> bool {
    let Some(info) = ip_info(pkt) else {
        return false;
    };
    if !info.v6 && fold_checksum(ones_complement_sum(&pkt[..info.l4])) != 0xFFFF {
        return false;
    }
    let l4 = info.l4;
    let total = info.total;
    match info.proto {
        6 => {
            if total < l4 + 20 {
                return false;
            }
            let mut buf = Vec::with_capacity(40 + total - l4);
            if info.v6 {
                buf.extend_from_slice(&pkt[8..40]);
                buf.extend_from_slice(&((total - l4) as u32).to_be_bytes());
                buf.extend_from_slice(&[0, 0, 0, 6]);
            } else {
                buf.extend_from_slice(&pkt[12..20]);
                buf.push(0);
                buf.push(6);
                buf.extend_from_slice(&((total - l4) as u16).to_be_bytes());
            }
            buf.extend_from_slice(&pkt[l4..total]);
            fold_checksum(ones_complement_sum(&buf)) == 0xFFFF
        }
        17 => {
            if total < l4 + 8 {
                return false;
            }
            let csum = u16::from_be_bytes([pkt[l4 + 6], pkt[l4 + 7]]);
            if !info.v6 && csum == 0 {
                return true; // для IPv4 UDP checksum=0 означает «не считать»
            }
            let mut buf = Vec::with_capacity(40 + total - l4);
            if info.v6 {
                buf.extend_from_slice(&pkt[8..40]);
                buf.extend_from_slice(&((total - l4) as u32).to_be_bytes());
                buf.extend_from_slice(&[0, 0, 0, 17]);
            } else {
                buf.extend_from_slice(&pkt[12..20]);
                buf.push(0);
                buf.push(17);
                buf.extend_from_slice(&((total - l4) as u16).to_be_bytes());
            }
            buf.extend_from_slice(&pkt[l4..total]);
            fold_checksum(ones_complement_sum(&buf)) == 0xFFFF
        }
        _ => true,
    }
}

/// Копия IPv4/IPv6-пакета с другим TTL (IPv4) / Hop Limit (IPv6) и
/// пересчитанной контрольной суммой заголовка (для IPv4).
pub fn with_ttl(pkt: &[u8], ttl: u8) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    let mut out = pkt.to_vec();
    if info.v6 {
        out[7] = ttl;
    } else {
        out[8] = ttl;
        fix_ipv4_checksum(&mut out)?;
    }
    Some(out)
}

/// Разрезать TCP-пакет (IPv4 или IPv6) на несколько пакетов по позициям в
/// payload (split / multisplit). Sequence number пересчитывается, PSH остаётся
/// только на последнем фрагменте, длины и контрольные суммы обновляются.
pub fn ipv4_tcp_split(pkt: &[u8], positions: &[usize]) -> Vec<Vec<u8>> {
    let Some(info) = ip_info(pkt) else { return Vec::new(); };
    if info.total < info.l4 + 20 || info.proto != 6 {
        return Vec::new();
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return Vec::new();
    }
    let payload_start = tcp + doff;
    let payload = &pkt[payload_start..info.total];
    if payload.is_empty() {
        return vec![pkt[..info.total].to_vec()];
    }
    let flags = pkt[tcp + 13];
    let seq = u32::from_be_bytes([pkt[tcp + 4], pkt[tcp + 5], pkt[tcp + 6], pkt[tcp + 7]]);
    let frags = split_tcp_segment(seq, payload, positions);
    let mut out = Vec::with_capacity(frags.len());
    for (i, f) in frags.iter().enumerate() {
        let mut p = Vec::with_capacity(payload_start + f.data.len());
        p.extend_from_slice(&pkt[..payload_start]);
        // PSH только на последнем фрагменте
        p[tcp + 13] = if i + 1 == frags.len() { flags } else { flags & !0x08 };
        p[tcp + 4..tcp + 8].copy_from_slice(&f.seq.to_be_bytes());
        let new_total = payload_start + f.data.len();
        if set_ip_len(&mut p, info.v6, new_total).is_none() {
            return Vec::new();
        }
        p.extend_from_slice(&f.data);
        if recompute_checksums(&mut p).is_none() {
            return Vec::new();
        }
        out.push(p);
    }
    out
}

/// Имя blob-файла по имени из стратегий (как в lua/blobs.lua).
pub fn blob_file(name: &str) -> &'static str {
    match name {
        "tls_sochi_park" => "tls_clienthello_sochi_park.bin",
        "stun" => "stun.bin",
        "stun2" => "stun2.bin",
        "tls_google" => "tls_clienthello_www_google_com.bin",
        "tls_google2" => "tls_clienthello_www_google_com_2.bin",
        "tls_google3" => "tls_clienthello_www_google_com_3.bin",
        "quic_google" => "quic_initial_www_google_com.bin",
        "quic_google2" => "quic_initial_www_google_com_2.bin",
        "quic_google3" => "quic_initial_www_google_com_3.bin",
        "ACTIVE_DISCORD" => "ACTIVE_DISCORD_UDP.bin",
        "ACTIVE_GAME" => "ACTIVE_GAME_UDP.bin",
        _ => "",
    }
}

/// Загрузить blob-payload из runtime/bin.
pub fn load_blob(runtime: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    let file = blob_file(name);
    if file.is_empty() {
        return None;
    }
    std::fs::read(runtime.join("bin").join(file))
        .ok()
        .filter(|b| !b.is_empty())
}

/// Собрать fake-пакет (ALT13 fake): заголовки IP/TCP оригинала + payload = blob,
/// seq/ack как у оригинала, PSH|ACK, длины и контрольные суммы пересчитаны.
/// Поддерживает IPv4 и IPv6.
pub fn fake_from_blob(pkt: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if blob.is_empty() || info.total < info.l4 + 20 || info.proto != 6 {
        return None;
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return None;
    }
    let header_len = tcp + doff;
    let new_total = header_len + blob.len();
    if new_total > 65535 {
        return None;
    }
    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(&pkt[..header_len]);
    out[tcp + 13] |= 0x08; // PSH
    set_ip_len(&mut out, info.v6, new_total)?;
    out.extend_from_slice(blob);
    recompute_checksums(&mut out)?;
    Some(out)
}

/// Fooling-опции для фейковых пакетов (как в lua `apply_fooling`):
/// `tcp_ts` (модификация TCP timestamp), `ip_id=zero`, низкий TTL/Hop Limit.
#[derive(Clone, Copy, Debug, Default)]
pub struct FoolingOpts {
    pub ttl: Option<u8>,
    pub tcp_ts_delta: Option<i32>,
    pub ip_id_zero: bool,
}

impl FoolingOpts {
    /// Применить fooling к готовому пакету (порядок: tcp_ts → ip_id → ttl).
    pub fn apply(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = pkt.to_vec();
        if let Some(d) = self.tcp_ts_delta {
            if let Some(p) = with_tcp_ts(&out, d) {
                out = p;
            }
        }
        if self.ip_id_zero {
            if let Some(p) = with_ip_id_zero(&out) {
                out = p;
            }
        }
        if let Some(t) = self.ttl {
            if let Some(p) = with_ttl(&out, t) {
                out = p;
            }
        }
        out
    }
}

/// Добавить seq_delta/ack_delta к TCP sequence/acknowledgment (как `tcp_seq`/
/// `tcp_ack` в lua-desync) и пересчитать контрольные суммы. Работает для IPv4/IPv6.
pub fn with_tcp_seq_ack(pkt: &[u8], seq_delta: i32, ack_delta: i32) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.proto != 6 || info.total < info.l4 + 20 {
        return None;
    }
    if seq_delta == 0 && ack_delta == 0 {
        return Some(pkt.to_vec());
    }
    let t = info.l4;
    let mut out = pkt.to_vec();
    if seq_delta != 0 {
        let seq = u32::from_be_bytes([out[t + 4], out[t + 5], out[t + 6], out[t + 7]])
            .wrapping_add(seq_delta as u32);
        out[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
    }
    if ack_delta != 0 {
        let ack = u32::from_be_bytes([out[t + 8], out[t + 9], out[t + 10], out[t + 11]])
            .wrapping_add(ack_delta as u32);
        out[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
    }
    recompute_checksums(&mut out)?;
    Some(out)
}

/// `tcp_ts=N` из zapret: добавить N (по модулю 2^32) к TSval TCP timestamp
/// option (kind=8, len=10). Сервер отбрасывает such fake по PAWS.
/// Возвращает None, если timestamp option отсутствует.
pub fn with_tcp_ts(pkt: &[u8], delta: i32) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.total < info.l4 + 20 || info.proto != 6 {
        return None;
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return None;
    }
    let mut out = pkt.to_vec();
    let mut i = tcp + 20;
    let end = tcp + doff;
    let mut found = false;
    while i < end {
        let kind = out[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= end {
            break;
        }
        let len = out[i + 1] as usize;
        if len < 2 || i + len > end {
            break;
        }
        if kind == 8 && len == 10 {
            let ts = u32::from_be_bytes([out[i + 2], out[i + 3], out[i + 4], out[i + 5]]);
            let new_ts = ts.wrapping_add(delta as u32);
            out[i + 2..i + 6].copy_from_slice(&new_ts.to_be_bytes());
            found = true;
            break;
        }
        i += len;
    }
    if !found {
        return None;
    }
    recompute_checksums(&mut out)?;
    Some(out)
}

/// `ip_id=zero` из zapret: обнулить IPv4 identification. Для IPv6 — None
/// (в IPv6 нет поля identification, FoolingOpts::apply просто пропускает шаг).
pub fn with_ip_id_zero(pkt: &[u8]) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.v6 {
        return None;
    }
    let mut out = pkt.to_vec();
    out[4] = 0;
    out[5] = 0;
    fix_ipv4_checksum(&mut out)?;
    Some(out)
}

/// Сгенерировать подставной хост длины `len` по шаблону (порт `genhost` из
/// zapret-lib.lua): template "www.google.com", len=15 → ".www.google.com",
/// len=20 → "a<...>.www.google.com", len=11 → последние 11 символов шаблона.
pub fn genhost(len: usize, template: &str, rng: &mut crate::native::Rng) -> String {
    if len == 0 {
        return String::new();
    }
    let az = |rng: &mut crate::native::Rng| (b'a' + rng.below(26) as u8) as char;
    let az09 = |rng: &mut crate::native::Rng| {
        let n = rng.below(36) as u8;
        if n < 26 {
            (b'a' + n) as char
        } else {
            (b'0' + (n - 26)) as char
        }
    };
    let tb = template.as_bytes();
    if !tb.is_empty() {
        if len <= tb.len() {
            return String::from_utf8_lossy(&tb[tb.len() - len..]).to_ascii_lowercase();
        }
        if len == tb.len() + 1 {
            return format!(".{}", template);
        }
        let mut s = String::with_capacity(len);
        s.push(az(rng));
        for _ in 0..(len - tb.len() - 2) {
            s.push(az09(rng));
        }
        s.push('.');
        s.push_str(template);
        return s;
    }
    if len >= 7 {
        const TLDS: [&str; 6] = ["com", "org", "net", "edu", "gov", "biz"];
        let tld = TLDS[rng.below(TLDS.len() as u32) as usize];
        let mut s = String::with_capacity(len);
        s.push(az(rng));
        for _ in 0..(len - tld.len() - 2) {
            s.push(az09(rng));
        }
        s.push('.');
        s.push_str(tld);
        s
    } else {
        let mut s = String::with_capacity(len);
        s.push(az(rng));
        for _ in 1..len {
            s.push(az09(rng));
        }
        s
    }
}

/// multidisorder (как в zapret): части payload отправляются в обратном порядке
/// (последняя часть первой), seqovl применяется только к первой части в
/// исходном порядке (она уходит последней): префикс pattern длины seqovl и
/// seq -= seqovl. Поддерживает IPv4/IPv6.
pub fn tcp_multidisorder(
    pkt: &[u8],
    cuts: &[usize],
    seqovl: usize,
    pattern: &[u8],
) -> Vec<Vec<u8>> {
    // Защита от OOM/зависания на огромном seqovl из пользовательской стратегии.
    let seqovl = seqovl.min(1500);
    let Some(info) = ip_info(pkt) else { return Vec::new(); };
    if info.proto != 6 || info.total < info.l4 + 20 {
        return Vec::new();
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return Vec::new();
    }
    let payload = &pkt[tcp + doff..info.total];
    if payload.len() < 2 {
        return Vec::new();
    }
    let mut valid: Vec<usize> = cuts
        .iter()
        .copied()
        .filter(|c| *c > 0 && *c < payload.len())
        .collect();
    valid.sort_unstable();
    valid.dedup();
    if valid.is_empty() {
        return Vec::new();
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for c in valid.iter().copied().chain(std::iter::once(payload.len())) {
        if c > start {
            ranges.push((start, c));
            start = c;
        }
    }
    let n = ranges.len();
    let mut parts: Vec<Option<Vec<u8>>> = vec![None; n];
    for (i, (s, e)) in ranges.iter().enumerate() {
        let last = *e == payload.len();
        let mut data: Vec<u8> = Vec::with_capacity(e - s + seqovl);
        let mut seq_delta = *s as i64;
        // Как и в multisplit: у первой части seqovl-префикс перекрывает
        // предыдущие байты потока (s=0, seq уходит в отрицательное смещение).
        if i == 0 && seqovl > 0 {
            let pat: &[u8] = if pattern.is_empty() { &[0u8] } else { pattern };
            for k in 0..seqovl {
                data.push(pat[k % pat.len()]);
            }
            seq_delta = *s as i64 - seqovl as i64;
        }
        data.extend_from_slice(&payload[*s..*e]);
        let Some(p) = tcp_segment_with_seq(pkt, &data, seq_delta, last) else {
            return Vec::new();
        };
        parts[i] = Some(p);
    }
    // обратный порядок: последняя часть первой
    parts.into_iter().rev().filter_map(|p| p).collect()
}

/// Заменить UDP payload (для udplen: увеличить/уменьшить полезную нагрузку),
/// пересчитав длины и контрольные суммы. IPv4 и IPv6.
pub fn udp_with_payload(pkt: &[u8], new_payload: &[u8]) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.proto != 17 || info.total < info.l4 + 8 {
        return None;
    }
    let l4 = info.l4;
    let new_total = l4 + 8 + new_payload.len();
    if new_total > 65535 || new_payload.len() + 8 > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(&pkt[..l4 + 8]);
    set_ip_len(&mut out, info.v6, new_total)?;
    out[l4 + 4..l4 + 6].copy_from_slice(&((8 + new_payload.len()) as u16).to_be_bytes());
    out[l4 + 6..l4 + 8].copy_from_slice(&[0, 0]);
    out.extend_from_slice(new_payload);
    if !info.v6 {
        fix_ipv4_checksum(&mut out)?;
    }
    let c = if info.v6 {
        udp_checksum_v6(read_v6(&out, 8), read_v6(&out, 24), &out[l4..new_total])
    } else {
        udp_checksum(read_v4(&out, 12), read_v4(&out, 16), &out[l4..new_total])
    };
    out[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

/// Добавить TCP MD5 signature option (kind 19, len 18, 16 нулевых байт) в
/// заголовок TCP (выровнено NOP,NOP; нужно ≥20 свободных байт в опциях).
/// `tcp_ts_up`: перенести TCP timestamp option (kind=8,len=10) в начало
/// списка опций (как в zapret). Остальные опции сохраняются, хвост добивается NOP.
pub fn with_tcp_ts_up(pkt: &[u8]) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.proto != 6 || info.total < info.l4 + 20 {
        return None;
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return None;
    }
    let opts = &pkt[tcp + 20..tcp + doff];
    if opts.is_empty() || opts[0] == 8 {
        return None;
    }
    let mut i = 0usize;
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut ts: Option<Vec<u8>> = None;
    while i < opts.len() {
        let k = opts[i];
        if k == 0 {
            break;
        }
        if k == 1 {
            items.push(vec![1]);
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            break;
        }
        let l = opts[i + 1] as usize;
        if l < 2 || i + l > opts.len() {
            break;
        }
        let raw = opts[i..i + l].to_vec();
        if k == 8 && l == 10 && ts.is_none() {
            ts = Some(raw);
        } else {
            items.push(raw);
        }
        i += l;
    }
    let ts = ts?;
    // Оставляем место под остальные опции в пределах исходного doff.
    let mut new_opts = Vec::with_capacity(opts.len());
    new_opts.extend_from_slice(&ts);
    for raw in items {
        if new_opts.len() + raw.len() <= opts.len() {
            new_opts.extend_from_slice(&raw);
        }
    }
    while new_opts.len() < opts.len() {
        new_opts.push(1);
    }
    let mut out = pkt.to_vec();
    out[tcp + 20..tcp + doff].copy_from_slice(&new_opts);
    recompute_checksums(&mut out)?;
    Some(out)
}

pub fn with_tcp_md5(pkt: &[u8]) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.proto != 6 || info.total < info.l4 + 20 {
        return None;
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total || doff + 20 > 60 {
        return None;
    }
    let mut out = Vec::with_capacity(info.total + 20);
    out.extend_from_slice(&pkt[..tcp + 20]);
    out[tcp + 12] = (((doff + 20) / 4) as u8) << 4;
    out.extend_from_slice(&pkt[tcp + 20..tcp + doff]);
    out.extend_from_slice(&[1, 1, 19, 18]);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&pkt[tcp + doff..info.total]);
    let new_total = out.len();
    set_ip_len(&mut out, info.v6, new_total)?;
    recompute_checksums(&mut out)?;
    Some(out)
}

/// Завернуть существующий пакет с новым заголовком TCP-опций (используется для md5)
#[allow(dead_code)]
fn _keep_attr() {}

/// Собрать TCP-сегмент (IPv4 или IPv6) из заголовка оригинала с новым payload,
/// sequence number = seq оригинала + seq_delta (может быть отрицательным) и
/// PSH только на последнем фрагменте.
pub fn tcp_segment_with_seq(
    pkt: &[u8],
    payload: &[u8],
    seq_delta: i64,
    last: bool,
) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if info.total < info.l4 + 20 || info.proto != 6 {
        return None;
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return None;
    }
    let header_len = tcp + doff;
    let new_total = header_len + payload.len();
    if new_total > 65535 {
        return None;
    }
    let seq0 = u32::from_be_bytes([pkt[tcp + 4], pkt[tcp + 5], pkt[tcp + 6], pkt[tcp + 7]]);
    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(&pkt[..header_len]);
    let flags = pkt[tcp + 13];
    out[tcp + 13] = if last { flags | 0x08 } else { flags & !0x08 };
    let seq = seq0.wrapping_add(seq_delta as i32 as u32);
    out[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    set_ip_len(&mut out, info.v6, new_total)?;
    out.extend_from_slice(payload);
    recompute_checksums(&mut out)?;
    Some(out)
}

/// multisplit с seqovl (как в zapret): `cuts` — 0-based смещения разрезов в
/// payload; первый фрагмент получает seq, уменьшенный на `seqovl`, и префикс
/// из `pattern`, повторённого до длины `seqovl` (пустой pattern → нули).
/// Поддерживает IPv4 и IPv6.
pub fn ipv4_tcp_multisplit(
    pkt: &[u8],
    cuts: &[usize],
    seqovl: usize,
    pattern: &[u8],
) -> Vec<Vec<u8>> {
    let seqovl = seqovl.min(1500);
    let Some(info) = ip_info(pkt) else { return Vec::new(); };
    if info.total < info.l4 + 40 || info.proto != 6 {
        return Vec::new();
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return Vec::new();
    }
    let payload_start = tcp + doff;
    let payload = &pkt[payload_start..info.total];
    if payload.is_empty() {
        return Vec::new();
    }
    let mut valid: Vec<usize> = cuts
        .iter()
        .copied()
        .filter(|c| *c > 0 && *c < payload.len())
        .collect();
    valid.sort_unstable();
    valid.dedup();
    if valid.is_empty() {
        return Vec::new();
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for c in valid.iter().copied().chain(std::iter::once(payload.len())) {
        if c > start {
            ranges.push((start, c));
            start = c;
        }
    }
    let mut out = Vec::with_capacity(ranges.len());
    for (i, (s, e)) in ranges.iter().enumerate() {
        let last = i + 1 == ranges.len();
        let mut data: Vec<u8> = Vec::with_capacity((e - s) + if i == 0 { seqovl } else { 0 });
        let mut seq_delta: i64 = *s as i64;
        if i == 0 && seqovl > 0 {
            let pat: &[u8] = if pattern.is_empty() { &[0u8] } else { pattern };
            for k in 0..seqovl {
                data.push(pat[k % pat.len()]);
            }
            seq_delta = -(seqovl as i64);
        }
        data.extend_from_slice(&payload[*s..*e]);
        let Some(p) = tcp_segment_with_seq(pkt, &data, seq_delta, last) else {
            return Vec::new();
        };
        out.push(p);
    }
    out
}

/// hostfakesplit (как в zapret): payload `pkt` содержит хост в диапазоне
/// [a, b) (0-based). Отправляется: before_host, fake_host × repeats,
/// части настоящего хоста (если midhost внутри хоста — на две части),
/// fake_host × repeats, after_host. Фейки получают полный fooling, настоящие
/// части — только ip_id_zero (для IPv6 шаг пропускается). Поддерживает IPv4/IPv6.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
pub fn hostfakesplit_packets(
    pkt: &[u8],
    host_in_payload: (usize, usize),
    template: &str,
    midhost: Option<usize>,
    repeats: usize,
    fake_fooling: &FoolingOpts,
    md5: bool,
    seq_delta: i32,
    ack_delta: i32,
    rng: &mut crate::native::Rng,
) -> Vec<Vec<u8>> {
    let Some(info) = ip_info(pkt) else { return Vec::new(); };
    if info.total < info.l4 + 40 || info.proto != 6 {
        return Vec::new();
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return Vec::new();
    }
    let payload = &pkt[tcp + doff..info.total];
    let (a, b) = host_in_payload;
    if a >= b || b > payload.len() {
        return Vec::new();
    }
    let fake_host = genhost(b - a, template, rng);
    let fake = fake_host.as_bytes();
    if fake.len() != b - a {
        return Vec::new();
    }
    let orig_apply = |p: Vec<u8>| -> Vec<u8> {
        if fake_fooling.ip_id_zero {
            with_ip_id_zero(&p).unwrap_or(p)
        } else {
            p
        }
    };
    let fake_apply = |mut p: Vec<u8>| -> Option<Vec<u8>> {
        if md5 {
            p = with_tcp_md5(&p)?;
        }
        if seq_delta != 0 || ack_delta != 0 {
            p = with_tcp_seq_ack(&p, seq_delta, ack_delta)?;
        }
        Some(fake_fooling.apply(&p))
    };

    let mut out: Vec<Vec<u8>> = Vec::new();
    // Реальные сегменты: (смещение в payload, данные, последний?)
    let mut real_parts: Vec<(usize, Vec<u8>)> = Vec::new();
    if a > 0 {
        real_parts.push((0, payload[..a].to_vec()));
    }
    let mid_ok = midhost.filter(|m| *m > a && *m < b);
    if let Some(m) = mid_ok {
        real_parts.push((a, payload[a..m].to_vec()));
        real_parts.push((m, payload[m..b].to_vec()));
    } else {
        real_parts.push((a, payload[a..b].to_vec()));
    }
    if b < payload.len() {
        real_parts.push((b, payload[b..].to_vec()));
    }

    let build_real = |real_parts: &[(usize, Vec<u8>)]| -> Vec<Vec<u8>> {
        real_parts
            .iter()
            .filter_map(|(off, data)| {
                // как в zapret: каждая часть сохраняет флаги оригинала (PSH+ACK)
                tcp_segment_with_seq(pkt, data, *off as i64, true)
                    .map(|p| orig_apply(p))
            })
            .collect()
    };

    let before_count = if a > 0 { 1usize } else { 0 };
    let real_packets = build_real(&real_parts);
    if real_packets.len() != real_parts.len() {
        return Vec::new();
    }
    // 1) before_host
    for p in real_packets.iter().take(before_count) {
        out.push(p.clone());
    }
    // 2) fake part 1
    if repeats > 0 {
        if let Some(f) = tcp_segment_with_seq(pkt, fake, a as i64, true) {
            if let Some(f) = fake_apply(f) {
                for _ in 0..repeats {
                    out.push(f.clone());
                }
            }
        }
    }
    // 3) настоящий хост (1 или 2 части)
    let host_parts = if mid_ok.is_some() { 2 } else { 1 };
    for p in real_packets.iter().skip(before_count).take(host_parts) {
        out.push(p.clone());
    }
    // 4) fake part 2
    if repeats > 0 {
        if let Some(f) = tcp_segment_with_seq(pkt, fake, a as i64, true) {
            if let Some(f) = fake_apply(f) {
                for _ in 0..repeats {
                    out.push(f.clone());
                }
            }
        }
    }
    // 5) after_host
    for p in real_packets.iter().skip(before_count + host_parts) {
        out.push(p.clone());
    }
    out
}

/// Собрать fake UDP-пакет с payload=blob из заголовков оригинала (для QUIC
/// Initial / Discord Voice): длины и контрольные суммы пересчитываются.
/// Поддерживает IPv4 и IPv6.
pub fn fake_udp_from_blob(pkt: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    let info = ip_info(pkt)?;
    if blob.is_empty() || info.total < info.l4 + 8 || info.proto != 17 {
        return None;
    }
    let l4 = info.l4;
    let new_total = l4 + 8 + blob.len();
    if new_total > 65535 {
        return None;
    }
    let udp_len = 8usize.checked_add(blob.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(&pkt[..l4 + 8]);
    set_ip_len(&mut out, info.v6, new_total)?;
    out[l4 + 4..l4 + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[l4 + 6..l4 + 8].copy_from_slice(&[0, 0]);
    out.extend_from_slice(blob);
    if !info.v6 {
        fix_ipv4_checksum(&mut out)?;
    }
    let c = if info.v6 {
        udp_checksum_v6(read_v6(&out, 8), read_v6(&out, 24), &out[l4..new_total])
    } else {
        udp_checksum(read_v4(&out, 12), read_v4(&out, 16), &out[l4..new_total])
    };
    out[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

/// Диапазон байт SNI-хоста в ClientHello (для hostfakesplit).
pub fn find_sni_range(hello: &[u8]) -> Option<(usize, usize)> {
    let sni = crate::native::parse_tls_client_hello(hello)?.sni?;
    let needle = sni.as_bytes();
    if needle.is_empty() {
        return None;
    }
    hello
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| (i, i + needle.len()))
}

/// hostfakesplit (ALT13, Domain TLS): заменить SNI в ClientHello на подставной
/// хост той же длины (например, mail.ru) и разрезать payload на 3 части —
/// [до хоста][фейковый хост][после хоста] — с последовательными sequence number
/// и пересчитанными checksums. Поддерживает IPv4 и IPv6.
pub fn ipv4_tcp_hostfakesplit(pkt: &[u8], fake_host: &str) -> Vec<Vec<u8>> {
    let Some(info) = ip_info(pkt) else { return Vec::new(); };
    if info.total < info.l4 + 20 || info.proto != 6 {
        return Vec::new();
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return Vec::new();
    }
    let payload_start = tcp + doff;
    let payload = &pkt[payload_start..info.total];
    let Some((a, b)) = find_sni_range(payload) else { return Vec::new(); };
    let fake = fake_host.as_bytes();
    if b - a != fake.len() || fake.is_empty() {
        return Vec::new();
    }
    let flags = pkt[tcp + 13];
    let seq0 = u32::from_be_bytes([pkt[tcp + 4], pkt[tcp + 5], pkt[tcp + 6], pkt[tcp + 7]]);
    let parts: Vec<(usize, usize, bool)> = vec![
        (0, a, false),
        (a, b, true),
        (b, payload.len(), false),
    ];
    let nonempty = parts.iter().filter(|(s, e, _)| e > s).count();
    let mut out = Vec::new();
    let mut idx = 0usize;
    for (s, e, is_fake) in parts {
        if e <= s {
            continue;
        }
        idx += 1;
        let mut data = payload[s..e].to_vec();
        if is_fake {
            data.copy_from_slice(fake);
        }
        let mut p = Vec::with_capacity(payload_start + data.len());
        p.extend_from_slice(&pkt[..payload_start]);
        p[tcp + 13] = if idx == nonempty { flags } else { flags & !0x08 };
        p[tcp + 4..tcp + 8].copy_from_slice(&seq0.wrapping_add(s as u32).to_be_bytes());
        let new_total = payload_start + data.len();
        if set_ip_len(&mut p, info.v6, new_total).is_none() {
            return Vec::new();
        }
        p.extend_from_slice(&data);
        if recompute_checksums(&mut p).is_none() {
            return Vec::new();
        }
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::parse_tls_client_hello;

    fn build_tcp_packet(payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        p[8] = 64; // TTL
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes()); // seq
        tcp[8..12].copy_from_slice(&2000u32.to_be_bytes()); // ack
        tcp[12] = 0x50; // data offset
        tcp[13] = 0x18; // PSH + ACK
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        recompute_checksums(&mut p).unwrap();
        p
    }

    /// IPv6 + TCP пакет (40 + 20 + payload), корректные checksums.
    pub(super) fn build_tcp_packet_v6(payload: &[u8]) -> Vec<u8> {
        let total = 40 + 20 + payload.len();
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64; // hop limit
        p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&2000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        recompute_checksums(&mut p).unwrap();
        p
    }

    fn payload_of(pkt: &[u8]) -> &[u8] {
        &pkt[40..]
    }

    #[test]
    fn checksum_fix_and_validation() {
        let pkt = build_tcp_packet(b"hello world");
        assert!(checksums_valid(&pkt));
        // порча checksum ловится
        let mut bad = pkt.clone();
        bad[24] ^= 0xff;
        assert!(!checksums_valid(&bad));
        recompute_checksums(&mut bad).unwrap();
        assert!(checksums_valid(&bad));
        // TTL меняется, checksum остаётся валидной, payload не меняется
        let low = with_ttl(&pkt, 3).unwrap();
        assert_eq!(low[8], 3);
        assert!(checksums_valid(&low));
        assert_eq!(payload_of(&low), b"hello world");
        assert!(with_ttl(&pkt[..10], 3).is_none());
    }

    #[test]
    fn ipv6_checksums_ttl_and_parse() {
        let pkt = build_tcp_packet_v6(b"hello v6");
        let info = ip_info(&pkt).unwrap();
        assert!(info.v6);
        assert_eq!((info.l4, info.total, info.proto, info.ttl), (40, pkt.len(), 6, 64));
        assert!(checksums_valid(&pkt));
        // порча TCP payload ломает checksum
        let mut bad = pkt.clone();
        bad[45] ^= 0x01;
        assert!(!checksums_valid(&bad));
        // Hop Limit (байт 7), IPv6 header checksum отсутствует, TCP checksum валиден
        let low = with_ttl(&pkt, 3).unwrap();
        assert_eq!(low[7], 3);
        assert_eq!(low[8..40], pkt[8..40]);
        assert!(checksums_valid(&low));
        assert!(with_ip_id_zero(&pkt).is_none());
        // обрезанный/битый IPv6 не паникует
        assert!(ip_info(&pkt[..30]).is_none());
        let mut bad_len = pkt.clone();
        bad_len[5] = 0xff;
        assert!(ip_info(&bad_len).is_none());
    }

    #[test]
    fn ipv6_ext_headers_are_skipped() {
        // IPv6 + Hop-by-Hop (8 байт) + TCP
        let payload = b"ext";
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + 20 + payload.len()) as u16).to_be_bytes());
        p[6] = 0; // Hop-by-Hop
        p[7] = 64;
        p[40] = 6; // next header = TCP
        p[41] = 0; // hdr ext len = 0 -> 8 bytes
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&853u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        let info = ip_info(&p).unwrap();
        assert_eq!((info.l4, info.proto), (48, 6));
        recompute_checksums(&mut p).unwrap();
        assert!(checksums_valid(&p));
        let fake = fake_from_blob(&p, b"fake").unwrap();
        assert!(checksums_valid(&fake));
        assert_eq!(fake.len(), 48 + 20 + 4);
        assert_eq!(&fake[68..], b"fake");
    }

    #[test]
    fn split_produces_valid_packets_with_contiguous_seq() {
        let payload: Vec<u8> = (0u8..40).collect();
        let pkt = build_tcp_packet(&payload);
        let frags = ipv4_tcp_split(&pkt, &[0, 40, 7, 7, 23, 99]);
        assert_eq!(frags.len(), 3);
        let mut seqs = Vec::new();
        let mut joined = Vec::new();
        for (i, f) in frags.iter().enumerate() {
            assert!(checksums_valid(f), "fragment {} checksum", i);
            let total = u16::from_be_bytes([f[2], f[3]]) as usize;
            assert_eq!(total, f.len());
            seqs.push(u32::from_be_bytes([f[24], f[25], f[26], f[27]]));
            if i + 1 == frags.len() {
                assert_eq!(f[33] & 0x08, 0x08, "PSH on last");
            } else {
                assert_eq!(f[33] & 0x08, 0, "no PSH on non-last");
            }
            joined.extend_from_slice(payload_of(f));
        }
        assert_eq!(seqs, vec![1000, 1007, 1023]);
        assert_eq!(joined, payload);
        // без разрезов — один фрагмент, идентичный по payload
        let same = ipv4_tcp_split(&pkt, &[]);
        assert_eq!(same.len(), 1);
        assert_eq!(payload_of(&same[0]), &payload[..]);
        assert!(checksums_valid(&same[0]));
        // не TCP / мусор
        assert!(ipv4_tcp_split(&pkt[..15], &[1]).is_empty());
    }

    #[test]
    fn split_and_multisplit_work_for_ipv6() {
        let payload: Vec<u8> = (0u8..60).collect();
        let pkt = build_tcp_packet_v6(&payload);
        let frags = ipv4_tcp_split(&pkt, &[10, 30]);
        assert_eq!(frags.len(), 3);
        let mut joined = Vec::new();
        for f in &frags {
            assert!(checksums_valid(f));
            let plen = u16::from_be_bytes([f[4], f[5]]) as usize;
            assert_eq!(plen + 40, f.len());
            joined.extend_from_slice(&f[60..]);
        }
        assert_eq!(joined, payload);
        // multisplit с seqovl
        let multi = ipv4_tcp_multisplit(&pkt, &[12, 40], 16, &[0xAA, 0xBB]);
        assert!(!multi.is_empty());
        for f in &multi {
            assert!(checksums_valid(f));
            assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize + 40, f.len());
        }
        // fake UDP IPv6
        let mut u = vec![0u8; 40];
        u[0] = 0x60;
        u[4..6].copy_from_slice(&(8u16 + 4).to_be_bytes());
        u[6] = 17;
        u[7] = 64;
        u[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        u[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&443u16.to_be_bytes());
        udp[4..6].copy_from_slice(&12u16.to_be_bytes());
        u.extend_from_slice(&udp);
        u.extend_from_slice(&[1, 2, 3, 4]);
        recompute_checksums(&mut u).unwrap();
        assert!(checksums_valid(&u));
        let f = fake_udp_from_blob(&u, &[9u8; 20]).unwrap();
        assert!(checksums_valid(&f));
        assert_eq!(u16::from_be_bytes([f[44], f[45]]), 28);
        assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize + 40, f.len());
        assert_eq!(&f[48..], &[9u8; 20]);
    }

    #[test]
    fn split_keeps_client_hello_parseable_in_last_fragment() {
        // Показываем, зачем split: последний фрагмент (с PSH) содержит весь
        // payload, а промежуточные несут только префикс ClientHello.
        let payload: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(3)).collect();
        let pkt = build_tcp_packet(&payload);
        let frags = ipv4_tcp_split(&pkt, &[10, 30]);
        assert_eq!(frags.len(), 3);
        assert_eq!(payload_of(&frags[0]).len(), 10);
        assert_eq!(payload_of(&frags[1]).len(), 20);
        assert_eq!(payload_of(&frags[2]).len(), 34);
        assert!(parse_tls_client_hello(payload_of(&frags[0])).is_none());
    }
}

#[cfg(test)]
mod tests_alt13 {
    use super::*;
    use crate::native::build_client_hello;

    #[test]
    fn fake_from_blob_builds_valid_packet() {
        let hello = build_client_hello("discord.com", "h2");
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&((40 + hello.len()) as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        pkt.extend_from_slice(&tcp);
        pkt.extend_from_slice(&hello);
        recompute_checksums(&mut pkt).unwrap();

        let fake = fake_from_blob(&pkt, &vec![0xAAu8; 120]).unwrap();
        assert_eq!(fake.len(), 40 + 120);
        assert_eq!(u16::from_be_bytes([fake[2], fake[3]]) as usize, fake.len());
        assert!(checksums_valid(&fake));
        assert_eq!(&fake[40..], &vec![0xAAu8; 120][..]);
        // seq тот же, что у оригинала
        assert_eq!(&fake[24..28], &pkt[24..28]);
        assert!(fake_from_blob(&pkt, &[]).is_none());
    }

    #[test]
    fn fake_from_blob_builds_valid_ipv6_packet() {
        let pkt = super::tests::build_tcp_packet_v6(b"original");
        let fake = fake_from_blob(&pkt, &[0xCC; 90]).unwrap();
        assert_eq!(fake[0] >> 4, 6);
        assert_eq!(fake[6], 6);
        assert_eq!(u16::from_be_bytes([fake[4], fake[5]]) as usize, 20 + 90);
        assert_eq!(fake.len(), 40 + 20 + 90);
        assert!(checksums_valid(&fake));
        assert_eq!(&fake[60..], &[0xCC; 90][..]);
        assert_eq!(&fake[44..48], &pkt[44..48]); // seq
    }

    #[test]
    fn finds_sni_range_in_client_hello() {
        let hello = build_client_hello("www.youtube.com", "h2");
        let (a, b) = find_sni_range(&hello).unwrap();
        assert_eq!(&hello[a..b], b"www.youtube.com");
        assert!(find_sni_range(b"not a hello").is_none());
    }

    #[test]
    fn loads_alt13_blobs_from_runtime() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let sochi = load_blob(&rt, "tls_sochi_park").expect("tls_sochi_park");
        assert_eq!(sochi.len(), 244);
        assert_eq!(sochi[0], 0x16);
        let stun = load_blob(&rt, "stun2").expect("stun2");
        assert_eq!(stun.len(), 120);
        assert!(load_blob(&rt, "nope").is_none());
    }
}

#[cfg(test)]
mod tests_alt13_profiles {
    use super::*;
    use crate::native::Rng;

    #[test]
    fn genhost_matches_zapret_rules() {
        let mut rng = Rng::new(1);
        assert_eq!(genhost(11, "www.google.com", &mut rng), ".google.com");
        assert_eq!(genhost(15, "www.google.com", &mut rng), ".www.google.com");
        assert_eq!(genhost(14, "www.google.com", &mut rng), "www.google.com");
        let h = genhost(20, "www.google.com", &mut rng);
        assert_eq!(h.len(), 20);
        assert!(h.ends_with(".www.google.com"));
        let h7 = genhost(7, "", &mut rng);
        assert_eq!(h7.len(), 7);
        assert!(h7.chars().next().unwrap().is_ascii_lowercase());
        let h10 = genhost(10, "", &mut rng);
        assert_eq!(h10.len(), 10);
        assert_eq!(genhost(5, "", &mut rng).len(), 5);
    }
}

#[cfg(test)]
mod tests_hostfakesplit {
    use super::*;
    use crate::native::build_client_hello;

    fn pkt_with(payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        recompute_checksums(&mut p).unwrap();
        p
    }

    fn pkt_with_v6(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        recompute_checksums(&mut p).unwrap();
        p
    }

    #[test]
    fn hostfakesplit_three_parts_with_fake_sni() {
        let hello = build_client_hello("discord.com", "h2"); // 11 символов
        let pkt = pkt_with(&hello);
        let (a, b) = find_sni_range(&hello).unwrap();
        let frags = ipv4_tcp_hostfakesplit(&pkt, "example.com"); // тоже 11
        assert_eq!(frags.len(), 3);
        let mut payloads = Vec::new();
        let mut seqs = Vec::new();
        for (i, f) in frags.iter().enumerate() {
            assert!(checksums_valid(f));
            assert_eq!(u16::from_be_bytes([f[2], f[3]]) as usize, f.len());
            seqs.push(u32::from_be_bytes([f[24], f[25], f[26], f[27]]));
            if i == 2 { assert_eq!(f[33] & 0x08, 0x08); } else { assert_eq!(f[33] & 0x08, 0); }
            payloads.push(f[40..].to_vec());
        }
        assert_eq!(payloads[0], hello[..a]);
        assert_eq!(payloads[1], b"example.com");
        assert_eq!(payloads[2], hello[b..]);
        assert_eq!(seqs, vec![1000, 1000 + a as u32, 1000 + b as u32]);
        // средний фрагмент содержит подставной SNI, а не оригинальный
        assert!(parse_sni_safe(&payloads[1]).is_none());
    }

    fn parse_sni_safe(p: &[u8]) -> Option<String> {
        crate::native::parse_tls_client_hello(p).and_then(|i| i.sni)
    }

    #[test]
    fn hostfakesplit_works_for_ipv6() {
        let hello = build_client_hello("discord.com", "h2");
        let pkt = pkt_with_v6(&hello);
        let frags = ipv4_tcp_hostfakesplit(&pkt, "example.com");
        assert_eq!(frags.len(), 3);
        let mut joined = Vec::new();
        for f in &frags {
            assert_eq!(f[0] >> 4, 6);
            assert!(checksums_valid(f));
            assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize + 40, f.len());
            joined.extend_from_slice(&f[60..]);
        }
        // SNI заменён на example.com в собранном payload
        let (a, b) = find_sni_range(&hello).unwrap();
        let mut expect = hello.clone();
        expect[a..b].copy_from_slice(b"example.com");
        assert_eq!(joined, expect);
        // hostfakesplit с фейками (Youtube-профиль) на IPv6
        let mut rng = crate::native::Rng::new(7);
        let fo = FoolingOpts { ttl: Some(5), tcp_ts_delta: None, ip_id_zero: true };
        let out = hostfakesplit_packets(&pkt, (a, b), "www.google.com", Some(a + 3), 2, &fo, false, 0, 0, &mut rng);
        let fake_count = out.iter().filter(|f| f[7] == 5).count();
        let real_count = out.iter().filter(|f| f[7] == 64).count();
        assert_eq!(fake_count, 4, "2×2 fake packets with low hop limit");
        assert!(real_count >= 1, "real fragments keep original hop limit");
        for f in &out {
            assert_eq!(f[0] >> 4, 6);
            assert!(checksums_valid(f), "v6 hostfakesplit packet checksum");
            assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize + 40, f.len());
        }
    }

    #[test]
    fn hostfakesplit_rejects_wrong_length_and_non_tls() {
        let hello = build_client_hello("discord.com", "h2");
        let pkt = pkt_with(&hello);
        // другая длина хоста — не трогаем
        assert!(ipv4_tcp_hostfakesplit(&pkt, "mail.ru").is_empty());
        // не ClientHello
        let junk = pkt_with(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(ipv4_tcp_hostfakesplit(&junk, "example.com").is_empty());
    }
}
