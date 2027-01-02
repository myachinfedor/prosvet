//! Нативный движок (Rust + WinDivert): чистые строительные блоки, покрытые тестами.
//!
//! Здесь реализована независимая от ОС часть будущего движка:
//!  * контрольные суммы IPv4/TCP/UDP (RFC 1071) — нужны для пересборки сегментов
//!    при split/multisplit/seqovl;
//!  * разбор TLS ClientHello (SNI, ALPN), HTTP Host, определение QUIC Initial —
//!    положительная идентификация цели обхода;
//!  * матчеры доменов (суффиксное дерево по меткам) и IPv4-подсетей (CIDR);
//!  * сборка тестового ClientHello для самопроверки.
//!
//! Следующий шаг M2: WinDivert-цикл (recv/send, flow-таблица, PID по локальному
//! порту) и desync-действия (fake TTL, split, seqovl, oob) поверх этих функций.
//! Модуль пока не включается в рабочий режим: движок по-прежнему compat (winws2).

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Небольшой детерминированный ГПСЧ (SplitMix64) для генерации фейковых хостов
/// и рандомизации TLS-блобов. Без внешних зависимостей; сид задаёт вызывающий код.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Случайное число в диапазоне 0..n (n>0).
    pub fn below(&mut self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as u32
        }
    }
    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }
}

// ---------------------------------------------------------------- checksums

pub fn ones_complement_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    sum
}

pub fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Internet checksum: контрольная сумма буфера с уже обнулённым полем checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    !fold_checksum(ones_complement_sum(data))
}

fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, length: u16) -> [u8; 12] {
    let s = src.octets();
    let d = dst.octets();
    let l = length.to_be_bytes();
    [s[0], s[1], s[2], s[3], d[0], d[1], d[2], d[3], 0, protocol, l[0], l[1]]
}

/// TCP checksum over IPv4. `segment` must have its checksum field set to zero.
pub fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + segment.len());
    buf.extend_from_slice(&pseudo_header(src, dst, 6, segment.len() as u16));
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

/// UDP checksum over IPv4. `datagram` must have its checksum field set to zero.
/// Returns 0xFFFF instead of 0 as required by RFC 768.
pub fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, datagram: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + datagram.len());
    buf.extend_from_slice(&pseudo_header(src, dst, 17, datagram.len() as u16));
    buf.extend_from_slice(datagram);
    match internet_checksum(&buf) {
        0 => 0xFFFF,
        v => v,
    }
}

/// IPv6 pseudo-header (RFC 8200 §8.1): 16+16 байт адресов, 32-битная длина
/// верхнего уровня, 3 нулевых байта и Next Header.
fn pseudo_header_v6(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, length: u32) -> [u8; 40] {
    let mut h = [0u8; 40];
    h[0..16].copy_from_slice(&src.octets());
    h[16..32].copy_from_slice(&dst.octets());
    h[32..36].copy_from_slice(&length.to_be_bytes());
    h[39] = next_header;
    h
}

/// TCP checksum over IPv6. `segment` must have its checksum field set to zero.
pub fn tcp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, segment: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + segment.len());
    buf.extend_from_slice(&pseudo_header_v6(src, dst, 6, segment.len() as u32));
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

/// UDP checksum over IPv6 (обязателен по RFC 8200). `datagram` must have its
/// checksum field set to zero. Returns 0xFFFF instead of 0.
pub fn udp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, datagram: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + datagram.len());
    buf.extend_from_slice(&pseudo_header_v6(src, dst, 17, datagram.len() as u32));
    buf.extend_from_slice(datagram);
    match internet_checksum(&buf) {
        0 => 0xFFFF,
        v => v,
    }
}

/// IPv4 header checksum (header with checksum field zeroed).
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    internet_checksum(header)
}

// ---------------------------------------------------------------- TLS / HTTP / QUIC

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
}

/// Разбор TLS ClientHello из payload TCP-сегмента. Возвращает None, если это не
/// ClientHello или пакет обрезан.
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<ClientHelloInfo> {
    if payload.len() < 9 || payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = (5 + rec_len).min(payload.len());
    let rec = &payload[5..rec_end];
    if rec.len() < 4 || rec[0] != 0x01 {
        return None;
    }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | rec[3] as usize;
    let hs_end = (4 + hs_len).min(rec.len());
    let hs = &rec[4..hs_end];
    if hs.len() < 38 {
        return None;
    }
    let mut pos = 34usize; // legacy version + random
    let sid_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    let cm_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1 + cm_len)?;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());
    let mut out = ClientHelloInfo::default();
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        let eend = (pos + elen).min(ext_end);
        let ext = &hs[pos..eend];
        if etype == 0x0000 && out.sni.is_none() && ext.len() >= 5 {
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let qend = (2 + list_len).min(ext.len());
            let mut q = 2usize;
            while q + 3 <= qend {
                let ntype = ext[q];
                let nlen = u16::from_be_bytes([ext[q + 1], ext[q + 2]]) as usize;
                q += 3;
                if q + nlen > qend {
                    break;
                }
                if ntype == 0 {
                    if let Ok(name) = std::str::from_utf8(&ext[q..q + nlen]) {
                        out.sni = Some(name.trim_end_matches('.').to_ascii_lowercase());
                    }
                    break;
                }
                q += nlen;
            }
        } else if etype == 0x0010 && ext.len() >= 2 {
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let qend = (2 + list_len).min(ext.len());
            let mut q = 2usize;
            while q < qend {
                let l = ext[q] as usize;
                q += 1;
                if q + l > qend {
                    break;
                }
                if let Ok(p) = std::str::from_utf8(&ext[q..q + l]) {
                    out.alpn.push(p.to_string());
                }
                q += l;
            }
        }
        pos = eend;
    }
    Some(out)
}

/// Смещения полей TLS ClientHello в payload TCP-сегмента (абсолютные, от начала
/// payload). Нужны для tls_mod (подмена SNI, rnd, dupsid) и hostfakesplit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloLayout {
    /// 32 байта ClientHello.random
    pub random_offset: usize,
    /// session_id (первые байты после random)
    pub sid_offset: usize,
    pub sid_len: usize,
    /// Абсолютный диапазон [start, end) имени SNI
    pub sni_host: Option<(usize, usize)>,
    /// Поля длин, которые надо поправить при изменении длины SNI
    pub sni_name_len_offset: Option<usize>,
    pub sni_list_len_offset: Option<usize>,
    pub sni_ext_len_offset: Option<usize>,
    /// Общая длина секции extensions (2 байта) в ClientHello.
    pub extensions_len_offset: Option<usize>,
}

/// Разбор структуры ClientHello со смещениями (см. `parse_tls_client_hello`).
pub fn parse_tls_client_hello_layout(payload: &[u8]) -> Option<ClientHelloLayout> {
    if payload.len() < 9 || payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = (5 + rec_len).min(payload.len());
    let hs_start = 5usize;
    if rec_end < hs_start + 4 || payload[hs_start] != 0x01 {
        return None;
    }
    let hs_len = ((payload[hs_start + 1] as usize) << 16)
        | ((payload[hs_start + 2] as usize) << 8)
        | payload[hs_start + 3] as usize;
    let hs_end = (hs_start + 4 + hs_len).min(rec_end);
    let hs_abs = hs_start + 4;
    let hs = &payload[hs_abs..hs_end];
    if hs.len() < 38 {
        return None;
    }
    let random_offset = hs_abs + 2;
    let mut pos = 34usize;
    let sid_len = *hs.get(pos)? as usize;
    pos += 1;
    if pos + sid_len > hs.len() {
        return None;
    }
    let sid_offset = hs_abs + pos;
    pos += sid_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    if pos + 1 > hs.len() {
        return None;
    }
    let cm_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1 + cm_len)?;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    let extensions_len_offset = Some(hs_abs + pos);
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());
    let mut out = ClientHelloLayout {
        random_offset,
        sid_offset,
        sid_len,
        sni_host: None,
        sni_name_len_offset: None,
        sni_list_len_offset: None,
        sni_ext_len_offset: None,
        extensions_len_offset,
    };
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        let e_abs = hs_abs + pos;
        pos += 4;
        let eend = (pos + elen).min(ext_end);
        if etype == 0x0000 && out.sni_host.is_none() && eend >= pos + 5 {
            let ext = &hs[pos..eend];
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let ntype = ext[2];
            let nlen = u16::from_be_bytes([ext[3], ext[4]]) as usize;
            if ntype == 0 && nlen > 0 && 2 + list_len <= ext.len() && 5 + nlen <= ext.len() {
                let name_abs = hs_abs + pos + 5;
                out.sni_host = Some((name_abs, name_abs + nlen));
                out.sni_name_len_offset = Some(hs_abs + pos + 3);
                out.sni_list_len_offset = Some(hs_abs + pos);
                out.sni_ext_len_offset = Some(e_abs + 2);
            }
        }
        pos = eend;
    }
    Some(out)
}

fn adjust_u16(buf: &mut [u8], off: usize, delta: i64) -> Option<()> {
    if off + 2 > buf.len() {
        return None;
    }
    let v = u16::from_be_bytes([buf[off], buf[off + 1]]) as i64 + delta;
    if !(0..=u16::MAX as i64).contains(&v) {
        return None;
    }
    buf[off..off + 2].copy_from_slice(&(v as u16).to_be_bytes());
    Some(())
}

/// Аналог `tls_mod` из zapret для fake-блобов ClientHello:
///  * `rnd_seed = Some(..)` — рандомизировать ClientHello.random и session_id (`rnd`);
///  * `dupsid_from = Some(original)` — скопировать session_id из оригинала (`dupsid`);
///  * `new_sni = Some(host)` — заменить SNI с пересчётом всех длин (`sni=host`).
/// Порядок применения: rnd → dupsid → sni (как в `tls_mod=rnd,dupsid,sni=...`).
/// Возвращает None, если блоб не ClientHello или запрошенная подмена невозможна.
pub fn tls_mod_client_hello(
    blob: &[u8],
    new_sni: Option<&str>,
    rnd_seed: Option<u64>,
    dupsid_from: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let layout = parse_tls_client_hello_layout(blob)?;
    let mut out = blob.to_vec();
    if let Some(seed) = rnd_seed {
        let mut rng = Rng::new(seed);
        for i in 0..32 {
            if let Some(b) = out.get_mut(layout.random_offset + i) {
                *b = rng.next_u8();
            }
        }
        for i in 0..layout.sid_len {
            if let Some(b) = out.get_mut(layout.sid_offset + i) {
                *b = rng.next_u8();
            }
        }
    }
    if let Some(orig) = dupsid_from {
        if let Some(ol) = parse_tls_client_hello_layout(orig) {
            if layout.sid_len > 0
                && layout.sid_len == ol.sid_len
                && layout.sid_offset + layout.sid_len <= out.len()
                && ol.sid_offset + ol.sid_len <= orig.len()
            {
                let sid = orig[ol.sid_offset..ol.sid_offset + ol.sid_len].to_vec();
                out[layout.sid_offset..layout.sid_offset + layout.sid_len].copy_from_slice(&sid);
            }
        }
    }
    if let Some(name) = new_sni {
        let (a, b) = layout.sni_host?;
        let name_b = name.as_bytes();
        if name_b.is_empty() || a > out.len() || b > out.len() {
            return None;
        }
        let delta = name_b.len() as i64 - (b - a) as i64;
        let mut rebuilt = Vec::with_capacity(out.len() + name_b.len());
        rebuilt.extend_from_slice(&out[..a]);
        rebuilt.extend_from_slice(name_b);
        rebuilt.extend_from_slice(&out[b..]);
        adjust_u16(&mut rebuilt, layout.sni_name_len_offset?, delta)?;
        adjust_u16(&mut rebuilt, layout.sni_list_len_offset?, delta)?;
        adjust_u16(&mut rebuilt, layout.sni_ext_len_offset?, delta)?;
        adjust_u16(&mut rebuilt, layout.extensions_len_offset?, delta)?;
        // handshake length (u24) в [6..9], record length (u16) в [3..5]
        if rebuilt.len() < 9 {
            return None;
        }
        let hs_len = ((rebuilt[6] as i64) << 16 | ((rebuilt[7] as i64) << 8) | rebuilt[8] as i64) + delta;
        if !(0..=0xFF_FFFF).contains(&hs_len) {
            return None;
        }
        rebuilt[6] = ((hs_len >> 16) & 0xff) as u8;
        rebuilt[7] = ((hs_len >> 8) & 0xff) as u8;
        rebuilt[8] = (hs_len & 0xff) as u8;
        adjust_u16(&mut rebuilt, 3, delta)?;
        out = rebuilt;
    }
    Some(out)
}

/// Host из HTTP/1.x запроса.
pub fn parse_http_host(payload: &[u8]) -> Option<String> {
    let head = payload.get(..payload.len().min(8192))?;
    // Берём только заголовки (до пустой строки): бинарное тело POST в том же
    // сегменте не должно ломать разбор.
    let hdr_end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| head.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(head.len());
    let headers = &head[..hdr_end];
    let text = String::from_utf8_lossy(headers);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let first = lines.next()?;
    let ok_method = ["GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "CONNECT ", "PATCH ", "DELETE "]
        .iter()
        .any(|m| first.starts_with(m));
    if !ok_method || !(first.ends_with(" HTTP/1.1") || first.ends_with(" HTTP/1.0")) {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v
                    .trim()
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !host.is_empty() {
                    return Some(host);
                }
            }
        }
    }
    None
}

/// Байтовый диапазон [start, end) значения заголовка Host в HTTP/1.x запросе
/// (без порта и пробелов) — для hostfakesplit на порту 80.
pub fn find_http_host_range(payload: &[u8]) -> Option<(usize, usize)> {
    let head = &payload[..payload.len().min(8192)];
    let mut e = 0usize;
    while e < head.len() && head[e] != b'\n' {
        e += 1;
    }
    if e >= head.len() {
        return None;
    }
    let first = if e > 0 && head[e - 1] == b'\r' { &head[..e - 1] } else { &head[..e] };
    let ok_method = first.starts_with(b"GET ")
        || first.starts_with(b"POST ")
        || first.starts_with(b"HEAD ")
        || first.starts_with(b"PUT ")
        || first.starts_with(b"OPTIONS ")
        || first.starts_with(b"CONNECT ")
        || first.starts_with(b"PATCH ")
        || first.starts_with(b"DELETE ");
    if !ok_method || !(first.ends_with(b"HTTP/1.1") || first.ends_with(b"HTTP/1.0")) {
        return None;
    }
    let mut p = e + 1;
    while p < head.len() {
        let mut e = p;
        while e < head.len() && head[e] != b'\n' {
            e += 1;
        }
        let mut end = e;
        if end > p && head[end - 1] == b'\r' {
            end -= 1;
        }
        if end == p {
            break;
        }
        let line = &head[p..end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            if line[..colon].eq_ignore_ascii_case(b"host") {
                let mut vs = colon + 1;
                while vs < line.len() && (line[vs] == b' ' || line[vs] == b'\t') {
                    vs += 1;
                }
                let mut ve = line.len();
                while ve > vs && (line[ve - 1] == b' ' || line[ve - 1] == b'\t') {
                    ve -= 1;
                }
                if let Some(c) = line[vs..ve].iter().position(|&b| b == b':') {
                    ve = vs + c;
                }
                if ve > vs {
                    return Some((p + vs, p + ve));
                }
                return None;
            }
        }
        p = e + 1;
    }
    None
}

// ---------------------------------------------------------------- autottl

/// Оценка числа хопов до сервера по TTL входящего пакета (порт `autottl`
/// из zapret-lib.lua): исходный TTL 255 (CDN), 128 (Windows) или 64 (Linux).
pub fn guess_hops(incoming_ttl: u8) -> Option<u8> {
    let orig = if incoming_ttl > 223 {
        255u16
    } else if incoming_ttl <= 128 && incoming_ttl > 96 {
        128u16
    } else if incoming_ttl <= 64 && incoming_ttl > 32 {
        64u16
    } else {
        return None;
    };
    Some((orig - incoming_ttl as u16) as u8)
}

/// Разбор `autottl` в формате zapret: "delta,min-max" (например "-3,2-8").
pub fn parse_autottl(s: &str) -> Option<(i16, u8, u8)> {
    let s = s.trim();
    let (d, rng) = s.split_once(',')?;
    let delta: i16 = d.trim().parse().ok()?;
    if !(-1000..=1000).contains(&delta) {
        return None;
    }
    let (mn, mx) = rng.trim().split_once('-')?;
    let min: u8 = mn.trim().parse().ok()?;
    let max: u8 = mx.trim().parse().ok()?;
    if min == 0 || max == 0 || min > max {
        return None;
    }
    Some((delta, min, max))
}

/// Подобрать TTL фейка: hops + delta, зажатый в min..max; для delta<0 фейк
/// обязан умереть ДО сервера (fake < hops), для delta>=0 — наоборот дойти
/// минимум до hops. None — autottl неприменим (остаётся обычный fake_ttl).
pub fn autottl_value(incoming_ttl: u8, delta: i16, min: u8, max: u8) -> Option<u8> {
    let hops = guess_hops(incoming_ttl)?;
    if min == 0 || max == 0 || min > max {
        return None;
    }
    let d = hops as i32 + delta as i32;
    let mut fake = d.clamp(min as i32, max as i32);
    if delta < 0 {
        // Фейк должен умереть, не доходя до сервера: TTL == hops истекает на
        // последнем маршрутизаторе, поэтому допустимо fake <= hops.
        if hops == 0 {
            return None;
        }
        if fake >= hops as i32 {
            fake = hops as i32 - 1;
        }
        if fake < 1 {
            return None;
        }
    } else if fake < hops as i32 {
        return None;
    }
    Some(fake as u8)
}

/// Похож ли UDP-payload на QUIC Initial (long header, тип Initial, версия v1/v2).
pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 7 {
        return false;
    }
    let b0 = payload[0];
    if b0 & 0x80 == 0 || b0 & 0x40 == 0 {
        return false;
    }
    let ver = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let ty = b0 & 0x30;
    match ver {
        0x0000_0001 => ty == 0x00,              // v1: Initial = 0b00
        0x6b33_43cf => ty == 0x10,              // v2 (RFC 9369): Initial = 0b01
        _ => false,
    }
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if *pos + len > buf.len() {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | buf[*pos + i] as u64;
    }
    *pos += len;
    Some(v)
}

struct HkdfLen(usize);
impl ring::hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &ring::hkdf::Prk, label: &str, out: &mut [u8]) -> Option<()> {
    let full = format!("tls13 {}", label);
    let mut info = Vec::with_capacity(3 + full.len() + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0u8); // context length = 0
    let info_parts: [&[u8]; 1] = [info.as_slice()];
    let okm = prk.expand(&info_parts, HkdfLen(out.len())).ok()?;
    okm.fill(out).ok()
}

/// Расшифровать QUIC Initial (v1/v2) и вернуть SNI из ClientHello внутри
/// CRYPTO-фрейма. Ключи Initial публичны (RFC 9001/9369): HKDF-SHA256 по
/// DCID → client_initial_secret → key/iv/hp; снятие header protection,
/// AES-128-GCM open, разбор фреймов (PADDING/PING/ACK/CRYPTO). None — если
/// пакет не Initial, повреждён или SNI отсутствует.
pub fn parse_quic_initial_sni(payload: &[u8]) -> Option<String> {
    use ring::aead::quic::{HeaderProtectionKey, AES_128 as HP_AES_128};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
    use ring::hkdf::{Prk, Salt, HKDF_SHA256};
    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const SALT_V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    if payload.len() < 7 || !is_quic_initial(payload) {
        return None;
    }
    let b0 = payload[0];
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let (salt, key_label, iv_label, hp_label): (&[u8], &str, &str, &str) = match version {
        0x0000_0001 => (&SALT_V1, "quic key", "quic iv", "quic hp"),
        0x6b33_43cf => (&SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp"),
        _ => return None,
    };
    let _ = b0;
    let mut pos = 5usize;
    let dcid_len = *payload.get(pos)? as usize;
    pos += 1;
    let dcid = payload.get(pos..pos + dcid_len)?;
    pos += dcid_len;
    let scid_len = *payload.get(pos)? as usize;
    pos += 1;
    if pos + scid_len > payload.len() {
        return None;
    }
    pos += scid_len;
    let token_len = read_quic_varint(payload, &mut pos)? as usize;
    pos = pos.checked_add(token_len)?;
    if pos > payload.len() {
        return None;
    }
    let length = read_quic_varint(payload, &mut pos)? as usize;
    let packet_end = pos.checked_add(length)?;
    if packet_end > payload.len() || length < 17 {
        return None;
    }
    let pn_offset = pos;
    let sample_start = pn_offset.checked_add(4)?;
    if sample_start + 16 > packet_end {
        return None;
    }
    // Ключи из DCID
    let initial_prk = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, "client in", &mut client_secret)?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret);
    let mut key = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key)?;
    let mut iv = [0u8; 12];
    hkdf_expand_label(&client_prk, iv_label, &mut iv)?;
    let mut hp_key = [0u8; 16];
    hkdf_expand_label(&client_prk, hp_label, &mut hp_key)?;
    // Снять header protection
    let mut buf = payload[..packet_end].to_vec();
    let sample: [u8; 16] = buf[sample_start..sample_start + 16].try_into().ok()?;
    let hp = HeaderProtectionKey::new(&HP_AES_128, &hp_key).ok()?;
    let mask = hp.new_mask(&sample).ok()?;
    let first = buf[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first & 0x03) + 1) as usize;
    buf[0] = first;
    if pn_offset + pn_len > packet_end {
        return None;
    }
    for i in 0..pn_len {
        buf[pn_offset + i] ^= mask[1 + i];
    }
    let mut pn_full = [0u8; 8];
    pn_full[8 - pn_len..].copy_from_slice(&buf[pn_offset..pn_offset + pn_len]);
    let pn = u64::from_be_bytes(pn_full);
    let mut nonce = iv;
    for i in 0..8 {
        nonce[11 - i] ^= ((pn >> (8 * i)) & 0xff) as u8;
    }
    let hdr_end = pn_offset + pn_len;
    if hdr_end + 16 > packet_end {
        return None;
    }
    let aad = buf[..hdr_end].to_vec();
    let mut ct = buf[hdr_end..packet_end].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
    let aead = LessSafeKey::new(unbound);
    let plain = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_slice()),
            &mut ct,
        )
        .ok()?;
    // Разбор фреймов Initial: PADDING(0x00), PING(0x01), ACK(0x02/0x03), CRYPTO(0x06)
    let mut p = 0usize;
    let mut crypto: Vec<u8> = Vec::new();
    while p < plain.len() {
        let ftype = plain[p];
        match ftype {
            0x00 => {
                p += 1;
            }
            0x01 => {
                p += 1;
            }
            0x02 | 0x03 => {
                p += 1;
                let _largest = read_quic_varint(plain, &mut p)?;
                let _delay = read_quic_varint(plain, &mut p)?;
                let range_count = read_quic_varint(plain, &mut p)?;
                let _first_range = read_quic_varint(plain, &mut p)?;
                for _ in 0..range_count {
                    let _gap = read_quic_varint(plain, &mut p)?;
                    let _range = read_quic_varint(plain, &mut p)?;
                }
                if ftype == 0x03 {
                    let _e1 = read_quic_varint(plain, &mut p)?;
                    let _e2 = read_quic_varint(plain, &mut p)?;
                    let _e3 = read_quic_varint(plain, &mut p)?;
                }
            }
            0x06 => {
                // CRYPTO-фрейм: offset/len приходят из расшифрованного
                // (публичными initial-ключами) пакета — ограничиваем буфер,
                // иначе один пакет с offset ~1 GiB даёт OOM/abort движка.
                const MAX_CRYPTO: u64 = 16 * 1024;
                p += 1;
                let offset_u = read_quic_varint(plain, &mut p)?;
                let len_u = read_quic_varint(plain, &mut p)?;
                if offset_u > MAX_CRYPTO || len_u > MAX_CRYPTO {
                    return None;
                }
                let offset = offset_u as usize;
                let len = len_u as usize;
                if p + len > plain.len() {
                    return None;
                }
                let end = offset.checked_add(len)?;
                if end > MAX_CRYPTO as usize {
                    return None;
                }
                if crypto.len() < end {
                    crypto.resize(end, 0);
                }
                crypto[offset..end].copy_from_slice(&plain[p..p + len]);
                p += len;
            }
            _ => break,
        }
    }
    if crypto.len() < 9 {
        return None;
    }
    // CRYPTO несёт TLS handshake без record-слоя — оборачиваем в фиктивный record
    let l = crypto.len().min(0xffff);
    let mut rec = Vec::with_capacity(5 + l);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(l as u16).to_be_bytes());
    rec.extend_from_slice(&crypto[..l]);
    parse_tls_client_hello(&rec).and_then(|i| i.sni)
}

// ---------------------------------------------------------------- matchers

/// Доменный матчер: точное совпадение или совпадение по суффиксу меток.
/// Понимает формат hostlist Flowseal: комментарии `#`, префиксы `^` и `*.`.
#[derive(Debug, Default, Clone)]
pub struct DomainMatcher {
    set: HashSet<String>,
}

impl DomainMatcher {
    pub fn load_lines(&mut self, text: &str) -> usize {
        let mut added = 0usize;
        for line in text.lines() {
            let mut s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            // в hostlist Flowseal встречаются строки вида "domain" и "^domain"
            s = s.trim_start_matches('^').trim_start_matches("*.").trim_start_matches('.');
            let s = s.trim_end_matches('.').to_ascii_lowercase();
            if s.is_empty() || s.contains('/') || s.contains(' ') || s.contains(':') {
                continue;
            }
            if self.set.insert(s) {
                added += 1;
            }
        }
        added
    }

    pub fn from_lines(text: &str) -> DomainMatcher {
        let mut m = DomainMatcher::default();
        m.load_lines(text);
        m
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// host совпадает с записью или является её поддоменом.
    pub fn matches(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        if self.set.contains(&h) {
            return true;
        }
        let bytes = h.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'.' && self.set.contains(&h[i + 1..]) {
                return true;
            }
        }
        false
    }
}

/// IPv4 CIDR-матчер (для IPv6 добавим u128-диапазоны на следующем шаге).
/// После загрузки диапазоны объединяются в отсортированные интервалы — поиск
/// O(log n) бинарный (важно: ipset-all ~62 тыс. подсетей на каждый пакет).
#[derive(Debug, Default, Clone)]
pub struct IpMatcher {
    v4: Vec<(u32, u32)>,       // (network, mask) — исходные IPv4-записи
    ranges: Vec<(u32, u32)>,   // объединённые IPv4 [lo, hi] включительно
    v6: Vec<(u128, u128)>,     // (network, mask) — исходные IPv6-записи
    ranges6: Vec<(u128, u128)>, // объединённые IPv6 [lo, hi]
}

pub fn parse_cidr_v6(raw: &str) -> Option<(u128, u8)> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') || !s.contains(':') {
        return None;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: std::net::Ipv6Addr = addr.parse().ok()?;
    let p = match prefix {
        Some(p) => {
            let n: u8 = p.parse().ok()?;
            if n > 128 {
                return None;
            }
            n
        }
        None => 128,
    };
    Some((u128::from(ip), p))
}

pub fn parse_cidr_v4(raw: &str) -> Option<(u32, u8)> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut ip = 0u32;
    for part in parts {
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        let v: u32 = part.parse().ok()?;
        if v > 255 {
            return None;
        }
        ip = (ip << 8) | v;
    }
    let p = match prefix {
        Some(p) => {
            let n: u8 = p.parse().ok()?;
            if n > 32 {
                return None;
            }
            n
        }
        None => 32,
    };
    Some((ip, p))
}

impl IpMatcher {
    pub fn load_lines(&mut self, text: &str) -> usize {
        let mut added = 0usize;
        let mut added6 = 0usize;
        for line in text.lines() {
            if let Some((ip, p)) = parse_cidr_v4(line) {
                let mask = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
                self.v4.push((ip & mask, mask));
                added += 1;
            } else if let Some((ip, p)) = parse_cidr_v6(line) {
                let mask = if p == 0 { 0 } else { u128::MAX << (128 - p as u32) };
                self.v6.push((ip & mask, mask));
                added6 += 1;
            }
        }
        if added > 0 {
            self.rebuild_ranges();
        }
        if added6 > 0 {
            self.rebuild_ranges6();
        }
        added + added6
    }

    fn rebuild_ranges6(&mut self) {
        let mut rs: Vec<(u128, u128)> = self
            .v6
            .iter()
            .map(|(net, mask)| (*net, *net | !*mask))
            .collect();
        rs.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(rs.len());
        for (lo, hi) in rs {
            if let Some(last) = merged.last_mut() {
                if lo <= last.1.saturating_add(1) {
                    if hi > last.1 {
                        last.1 = hi;
                    }
                    continue;
                }
            }
            merged.push((lo, hi));
        }
        self.ranges6 = merged;
    }

    fn rebuild_ranges(&mut self) {
        let mut rs: Vec<(u32, u32)> = self
            .v4
            .iter()
            .map(|(net, mask)| (*net, *net | !*mask))
            .collect();
        rs.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(rs.len());
        for (lo, hi) in rs {
            if let Some(last) = merged.last_mut() {
                if lo <= last.1.saturating_add(1) {
                    if hi > last.1 {
                        last.1 = hi;
                    }
                    continue;
                }
            }
            merged.push((lo, hi));
        }
        self.ranges = merged;
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    /// Число интервалов после объединения (для диагностики/тестов).
    pub fn range_count(&self) -> usize {
        self.ranges.len() + self.ranges6.len()
    }

    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        let x = u32::from(ip);
        let i = self.ranges.partition_point(|&(lo, _)| lo <= x);
        if i == 0 {
            return false;
        }
        self.ranges[i - 1].1 >= x
    }

    pub fn matches_v6(&self, ip: std::net::Ipv6Addr) -> bool {
        let x = u128::from(ip);
        let i = self.ranges6.partition_point(|&(lo, _)| lo <= x);
        if i == 0 {
            return false;
        }
        self.ranges6[i - 1].1 >= x
    }
}

// ---------------------------------------------------------------- TCP split

/// Фрагмент TCP-сегмента после разрезания (для split / multisplit в native-движке).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFragment {
    pub seq: u32,
    pub data: Vec<u8>,
}

/// Разрезать payload TCP-сегмента по позициям `positions` (в байтах от начала
/// payload). Некорректные/дублирующиеся позиции игнорируются. Sequence number
/// каждого следующего фрагмента продолжает предыдущий (с учётом wrap-around).
/// Это ядро действий split/multisplit: DPI видит ClientHello разорванным.
pub fn split_tcp_segment(seq: u32, payload: &[u8], positions: &[usize]) -> Vec<TcpFragment> {
    if payload.is_empty() {
        return Vec::new();
    }
    let mut cuts: Vec<usize> = positions
        .iter()
        .copied()
        .filter(|p| *p > 0 && *p < payload.len())
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut out = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0usize;
    for cut in cuts.into_iter().chain(std::iter::once(payload.len())) {
        if cut <= start {
            continue;
        }
        out.push(TcpFragment {
            seq: seq.wrapping_add(start as u32),
            data: payload[start..cut].to_vec(),
        });
        start = cut;
    }
    out
}

// ---------------------------------------------------------------- test helpers

/// Собрать минимальный TLS ClientHello с SNI и ALPN (для тестов и самопроверки).
pub fn build_client_hello(sni: &str, alpn: &str) -> Vec<u8> {
    let sni_b = sni.as_bytes();
    let mut name_entry = vec![0u8]; // host_name
    name_entry.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    name_entry.extend_from_slice(sni_b);
    let mut sni_data = Vec::new();
    sni_data.extend_from_slice(&(name_entry.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(&name_entry);
    let mut sni_ext = vec![0x00, 0x00];
    sni_ext.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni_data);

    let alpn_b = alpn.as_bytes();
    let mut proto = vec![alpn_b.len() as u8];
    proto.extend_from_slice(alpn_b);
    let mut alpn_data = Vec::new();
    alpn_data.extend_from_slice(&(proto.len() as u16).to_be_bytes());
    alpn_data.extend_from_slice(&proto);
    let mut alpn_ext = vec![0x00, 0x10];
    alpn_ext.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
    alpn_ext.extend_from_slice(&alpn_data);

    let mut exts = Vec::new();
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&alpn_ext);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_roundtrip_tcp() {
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let mut seg = vec![
            0x1f, 0x90, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x18,
            0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00,
        ];
        seg.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let csum = tcp_checksum(src, dst, &seg);
        assert_ne!(csum, 0);
        let at = 16;
        seg[at] = (csum >> 8) as u8;
        seg[at + 1] = (csum & 0xff) as u8;
        // сумма по сегменту с вписанной контрольной суммой + псевдозаголовок == 0xFFFF
        let mut full = Vec::new();
        full.extend_from_slice(&pseudo_header(src, dst, 6, seg.len() as u16));
        full.extend_from_slice(&seg);
        assert_eq!(fold_checksum(ones_complement_sum(&full)), 0xFFFF);
    }

    #[test]
    fn checksum_roundtrip_ipv4_header() {
        let mut hdr = vec![0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 192, 168, 1, 1, 192, 168, 1, 2];
        let c = ipv4_header_checksum(&hdr);
        hdr[10] = (c >> 8) as u8;
        hdr[11] = (c & 0xff) as u8;
        assert_eq!(fold_checksum(ones_complement_sum(&hdr)), 0xFFFF);
    }

    #[test]
    fn checksum_odd_length() {
        // нечётная длина: последний байт как младший? по RFC — старший байт слова
        assert_eq!(internet_checksum(&[0x01, 0x02, 0x03]), internet_checksum(&[0x01, 0x02, 0x03]));
        let one = internet_checksum(&[0xff]);
        assert_eq!(one, !fold_checksum(0xff00));
    }

    #[test]
    fn parses_tls_client_hello_sni_alpn() {
        let hello = build_client_hello("www.YouTube.com", "h2");
        let info = parse_tls_client_hello(&hello).expect("client hello");
        assert_eq!(info.sni.as_deref(), Some("www.youtube.com"));
        assert_eq!(info.alpn, vec!["h2".to_string()]);
    }

    #[test]
    fn rejects_non_client_hello() {
        let mut hello = build_client_hello("discord.com", "h2");
        hello[0] = 0x17; // application data
        assert!(parse_tls_client_hello(&hello).is_none());
        assert!(parse_tls_client_hello(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        assert!(parse_tls_client_hello(&[]).is_none());
        // обрезанный пакет не должен паниковать
        let full = build_client_hello("discord.com", "h2");
        for cut in 0..full.len() {
            let _ = parse_tls_client_hello(&full[..cut]);
        }
    }

    #[test]
    fn parses_http_host() {
        let req = b"GET /watch?v=1 HTTP/1.1\r\nHost: WWW.YouTube.com:443\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("www.youtube.com"));
        assert!(parse_http_host(b"HELLO WORLD\r\n\r\n").is_none());
    }

    #[test]
    fn detects_quic_initial() {
        let init = [0xc3u8, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00];
        assert!(is_quic_initial(&init));
        // v2 (RFC 9369): Initial = тип 0b01 → 0xD0
        let v2 = [0xd0u8, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00];
        assert!(is_quic_initial(&v2));
        assert!(!is_quic_initial(&[0xc0u8, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00]));
        let mut handshake = init;
        handshake[0] = 0xe0; // Handshake, not Initial
        assert!(!is_quic_initial(&handshake));
        assert!(!is_quic_initial(b"short"));
    }

    #[test]
    fn decrypts_real_quic_initial_sni() {
        // Реальный снятый QUIC Initial с SNI www.google.com из runtime Flowseal
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let blob = std::fs::read(rt.join("bin/quic_initial_www_google_com.bin")).expect("quic blob");
        assert!(is_quic_initial(&blob));
        let sni = parse_quic_initial_sni(&blob);
        assert_eq!(sni.as_deref(), Some("www.google.com"));
        // мусор и обрезанный пакет не паникуют
        assert!(parse_quic_initial_sni(&blob[..40]).is_none());
        assert!(parse_quic_initial_sni(b"not quic at all").is_none());
    }

    #[test]
    fn decrypts_all_runtime_quic_blobs() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime/bin");
        let mut checked = 0usize;
        for ent in std::fs::read_dir(&rt).expect("runtime/bin") {
            let p = ent.expect("dir entry").path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if !name.starts_with("quic_initial_") || !name.ends_with(".bin") {
                continue;
            }
            let blob = std::fs::read(&p).expect("read blob");
            let sni = parse_quic_initial_sni(&blob);
            println!("QUIC blob {} -> {:?} head={:02x?}", name, sni, &blob[..blob.len().min(8)]);
            if sni.is_some() {
                checked += 1;
            }
        }
        // v1/v2 Initial (все, кроме устаревшего tencent-черновика) расшифровываются
        assert!(checked >= 7, "checked={}", checked);
    }

    #[test]
    fn domain_matcher_suffix() {
        let m = DomainMatcher::from_lines("# comment\n^dns.google\nexample.com\n*.foo.org\nbad line\n");
        assert_eq!(m.len(), 3);
        assert!(m.matches("dns.google"));
        assert!(m.matches("example.com"));
        assert!(m.matches("www.youtube.com") == false);
        assert!(m.matches("sub.example.com"));
        assert!(m.matches("a.b.foo.org"));
        assert!(!m.matches("notexample.com"));
        assert!(!m.matches("example.com.evil.net"));
    }

    #[test]
    fn split_tcp_segment_keeps_stream() {
        let payload: Vec<u8> = (0u8..32).collect();
        // позиции: 0 и len игнорируются, дубликаты и мусор — тоже
        let frags = split_tcp_segment(1000, &payload, &[0, 32, 5, 5, 17, 99]);
        assert_eq!(frags.len(), 3);
        assert_eq!(frags[0], TcpFragment { seq: 1000, data: payload[0..5].to_vec() });
        assert_eq!(frags[1], TcpFragment { seq: 1005, data: payload[5..17].to_vec() });
        assert_eq!(frags[2], TcpFragment { seq: 1017, data: payload[17..32].to_vec() });
        // склейка фрагментов даёт исходный поток
        let joined: Vec<u8> = frags.iter().flat_map(|f| f.data.iter().copied()).collect();
        assert_eq!(joined, payload);
        // wrap-around sequence number
        let f = split_tcp_segment(u32::MAX - 3, &[1, 2, 3, 4, 5, 6], &[4]);
        assert_eq!(f[0].seq, u32::MAX - 3);
        assert_eq!(f[1].seq, 0);
        // без разрезов — один фрагмент; пустой payload — ничего
        assert_eq!(split_tcp_segment(7, b"abc", &[]).len(), 1);
        assert!(split_tcp_segment(7, &[], &[1]).is_empty());
    }

    #[test]
    fn ip_matcher_cidr() {
        let mut m = IpMatcher::default();
        let n = m.load_lines("173.194.0.0/16\n1.1.1.1\nnot-an-ip\n");
        assert_eq!(n, 2);
        assert!(m.matches(Ipv4Addr::new(173, 194, 73, 10)));
        assert!(!m.matches(Ipv4Addr::new(173, 195, 0, 1)));
        assert!(m.matches(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!m.matches(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(parse_cidr_v4("192.168.1.0/24"), Some((0xC0A80100, 24)));
        assert!(parse_cidr_v4("300.1.1.1").is_none());
        assert!(parse_cidr_v4("1.2.3.4/33").is_none());
        // объединение соседних/перекрывающихся диапазонов и бинарный поиск
        let mut m2 = IpMatcher::default();
        m2.load_lines("10.0.0.0/24\n10.0.1.0/24\n10.0.0.128/25\n192.168.0.0/16\n");
        assert_eq!(m2.range_count(), 2);
        assert!(m2.matches(Ipv4Addr::new(10, 0, 1, 255)));
        assert!(m2.matches(Ipv4Addr::new(10, 0, 0, 0)));
        assert!(!m2.matches(Ipv4Addr::new(10, 0, 2, 0)));
        assert!(m2.matches(Ipv4Addr::new(192, 168, 255, 255)));
        assert!(!m2.matches(Ipv4Addr::new(192, 169, 0, 0)));
    }

    #[test]
    fn layout_and_tls_mod_on_built_hello() {
        let hello = build_client_hello("example.com", "h2");
        let lay = parse_tls_client_hello_layout(&hello).expect("layout");
        let (a, b) = lay.sni_host.expect("sni host");
        assert_eq!(&hello[a..b], b"example.com");
        // замена на хост другой длины пересчитывает все длины
        let out = tls_mod_client_hello(&hello, Some("www.google.com"), Some(7), None).unwrap();
        let info = parse_tls_client_hello(&out).expect("modified parses");
        assert_eq!(info.sni.as_deref(), Some("www.google.com"));
        assert_eq!(out.len(), hello.len() + "www.google.com".len() - "example.com".len());
        // rnd меняет random, но не ломает структуру
        let out2 = tls_mod_client_hello(&hello, None, Some(7), None).unwrap();
        assert_eq!(out2.len(), hello.len());
        let r0 = lay.random_offset;
        assert_ne!(&out2[r0..r0 + 32], &hello[r0..r0 + 32]);
        assert_eq!(parse_tls_client_hello(&out2).unwrap().sni.as_deref(), Some("example.com"));
        // не ClientHello — None
        assert!(tls_mod_client_hello(b"not a hello at all", Some("x.com"), None, None).is_none());
    }

    #[test]
    fn tls_mod_works_on_real_sochi_park_blob() {
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let blob = std::fs::read(rt.join("bin/tls_clienthello_sochi_park.bin")).expect("blob");
        let orig = parse_tls_client_hello(&blob).expect("sochi blob parses").sni.expect("sni");
        let out = tls_mod_client_hello(&blob, Some("www.google.com"), Some(42), None).expect("mod");
        let info = parse_tls_client_hello(&out).expect("modified parses");
        assert_eq!(info.sni.as_deref(), Some("www.google.com"));
        assert_eq!(out.len(), blob.len() + "www.google.com".len() - orig.len());
        assert_eq!(out.len(), out.len());
    }

    #[test]
    fn http_host_range_finds_value() {
        let req = b"GET / HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: x\r\n\r\n";
        let (a, b) = find_http_host_range(req).expect("host range");
        assert_eq!(&req[a..b], b"Example.COM");
        assert!(find_http_host_range(b"HELLO\r\nHost: x\r\n\r\n").is_none());
    }

    #[test]
    fn autottl_matches_zapret_rules() {
        assert_eq!(guess_hops(124), Some(4)); // исходный 128
        assert_eq!(guess_hops(54), Some(10)); // исходный 64
        assert_eq!(guess_hops(250), Some(5)); // исходный 255
        assert_eq!(guess_hops(96), None);
        assert_eq!(guess_hops(30), None);
        assert_eq!(parse_autottl("-3,2-8"), Some((-3, 2, 8)));
        assert_eq!(parse_autottl("3,2-8"), Some((3, 2, 8)));
        assert!(parse_autottl("bad").is_none());
        assert!(parse_autottl("-3,8-2").is_none());
        // hops=10, delta=-3 → 7 (умирает до сервера)
        assert_eq!(autottl_value(54, -3, 2, 8), Some(7));
        // hops=4, delta=-3 → clamp(1,2,8)=2 (<4)
        assert_eq!(autottl_value(124, -3, 2, 8), Some(2));
        // hops=2: clamp(-1,2,8)=2 >= hops → уменьшаем до hops-1 = 1 (умирает до сервера)
        assert_eq!(autottl_value(126, -3, 2, 8), Some(1));
        // положительная дельта: fake должен быть >= hops
        assert_eq!(autottl_value(54, 2, 2, 8), None); // 8 < 10
        assert_eq!(autottl_value(124, 2, 2, 8), Some(6));
    }
}
