//! WARP через MASQUE (CONNECT-IP поверх HTTP/2 + TLS, TCP 443).
//!
//! Нужен там, где провайдер/DPI блокирует WireGuard-данные (handshake проходит,
//! а трафик в туннеле не идёт), но пропускает обычный HTTPS/HTTP2 к Cloudflare.
//! Протокол совместим с usque / официальным WARP-клиентом в режиме MASQUE:
//! регистрация устройства через API (v0a4471), загрузка ECDSA P-256 ключа
//! (PATCH), самоподписанный клиентский сертификат, TLS-пиннинг сервера по
//! публичному ключу из конфига, HTTP/2 CONNECT к cloudflareaccess.com с
//! заголовком `cf-connect-proto: cf-connect-ip`, пакеты — капсулами типа 0.

use base64::Engine as _;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc as tmpsc;

const API_BASE: &str = "https://api.cloudflareclient.com";
const API_VERSION: &str = "v0a4471";
const API_UA: &str = "WARP for Android";
const API_CLIENT_VERSION: &str = "a-6.35-4471";
const MASQUE_SNI: &str = "consumer-masque.cloudflareclient.com";
const MASQUE_CONNECT_URI: &str = "https://cloudflareaccess.com";
const DEFAULT_ENDPOINT_V4: &str = "162.159.198.2";
const CONFIG_FILE: &str = "warp_masque.json";

static MASQUE_CFG_LOCK: Mutex<()> = Mutex::new(());

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MasqueConfig {
    /// PKCS#8 DER ECDSA P-256 приватного ключа (base64).
    pub private_key: String,
    /// Самоподписанный клиентский сертификат (DER, base64).
    pub cert: String,
    /// SPKI сертификата endpoint'а (DER, base64) — пиннинг TLS.
    pub server_pub_key: String,
    /// IP:порт endpoint'а MASQUE (TCP).
    pub endpoint: String,
    pub address_v4: String,
    pub device_id: String,
    pub access_token: String,
    pub created: u64,
    /// Сколько подряд preflight-попыток не удалось с этой идентичностью
    /// (для ротации WARP-идентичностей).
    #[serde(default)]
    pub fail_count: u32,
    /// Unix-время последней ротации идентичности (антишторм регистраций).
    #[serde(default)]
    pub last_rotate: u64,
}

fn b64_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE)
}

pub fn load_config(data_dir: &Path) -> Option<MasqueConfig> {
    let text = std::fs::read_to_string(config_path(data_dir)).ok()?;
    let c: MasqueConfig = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    if c.private_key.is_empty()
        || c.cert.is_empty()
        || c.server_pub_key.is_empty()
        || c.endpoint.is_empty()
        || c.address_v4.is_empty()
        || b64_decode(&c.private_key).is_none()
        || b64_decode(&c.cert).is_none()
        || b64_decode(&c.server_pub_key).is_none()
    {
        return None;
    }
    Some(c)
}

pub fn save_config(data_dir: &Path, cfg: &MasqueConfig) -> Result<(), String> {
    save_config_atomic(data_dir, cfg)
}

/// Ротация WARP-идентичности MASQUE: сохранить текущий конфиг как backup и
/// зарегистрировать новое устройство (новый ключ/сертификат/токен).
pub fn rotate_identity(data_dir: &Path) -> Result<MasqueConfig, String> {
    let _g = MASQUE_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = crate::util::now_unix();
    if let Some(cur) = load_config(data_dir) {
        if cur.last_rotate != 0 && now.saturating_sub(cur.last_rotate) < 900 {
            return Err(format!(
                "ротация отложена (антишторм: прошло {} с из 900)",
                now.saturating_sub(cur.last_rotate)
            ));
        }
        let _ = save_named(data_dir, "warp_masque.backup.json", &cur);
    }
    let mut cfg = register(data_dir)?;
    cfg.last_rotate = now;
    save_config_atomic(data_dir, &cfg)?;
    Ok(cfg)
}

fn save_named(data_dir: &Path, name: &str, cfg: &MasqueConfig) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let path = data_dir.join(name);
    let tmp = data_dir.join(format!("{}.tmp.{}", name, std::process::id()));
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn save_config_atomic(data_dir: &Path, cfg: &MasqueConfig) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let tmp = data_dir.join(format!("{}.tmp.{}", CONFIG_FILE, std::process::id()));
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, config_path(data_dir)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn api_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .user_agent(API_UA)
        .build()
}

fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    use ring::rand::{SecureRandom, SystemRandom};
    let _ = SystemRandom::new().fill(&mut b);
    let mut s = String::with_capacity(bytes * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn pem_public_key_to_spki_b64(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.contains("BEGIN PUBLIC KEY") {
        let mut b64 = String::new();
        for line in s.lines() {
            let l = line.trim();
            if l.starts_with("-----") {
                continue;
            }
            b64.push_str(l);
        }
        let der = b64_decode(&b64).ok_or("некорректный PEM публичного ключа")?;
        Ok(b64_encode(&der))
    } else {
        let der = b64_decode(s).ok_or("некорректный публичный ключ")?;
        Ok(b64_encode(&der))
    }
}

/// Зарегистрировать MASQUE-устройство WARP: POST /reg, генерация ECDSA
/// P-256 ключа + самоподписанного сертификата, PATCH /reg/{id} для enroll.
pub fn register(data_dir: &Path) -> Result<MasqueConfig, String> {
    let wg_pub = random_hex(32);
    let tos = chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string();
    let body = serde_json::json!({
        "key": wg_pub,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "serial_number": random_hex(8),
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    });
    let agent = api_agent();
    let reg_url = format!("{}/{}/reg", API_BASE, API_VERSION);
    let resp = agent
        .post(&reg_url)
        .set("CF-Client-Version", API_CLIENT_VERSION)
        .set("Content-Type", "application/json; charset=UTF-8")
        .send_string(&body.to_string())
        .map_err(|e| format!("MASQUE API reg: {}", e))?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("MASQUE API JSON: {}", e))?;
    let id = v["id"].as_str().unwrap_or("").to_string();
    let token = v["token"].as_str().unwrap_or("").to_string();
    if id.is_empty() || token.is_empty() {
        return Err("MASQUE API: нет id/token устройства".into());
    }

    // ECDSA P-256 + самоподписанный сертификат.
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| format!("MASQUE ключ: {}", e))?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("MASQUE cert params: {}", e))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("MASQUE сертификат: {}", e))?;
    let cert_der = cert.der().as_ref().to_vec();
    let spki = key_pair.public_key_der();
    let key_der = key_pair.serialize_der();

    let patch = serde_json::json!({
        "key": b64_encode(&spki),
        "key_type": "secp256r1",
        "tunnel_type": "masque",
        "name": "Prosvet",
    });
    let enroll_url = format!("{}/{}/reg/{}", API_BASE, API_VERSION, id);
    let resp = agent
        .request("PATCH", &enroll_url)
        .set("CF-Client-Version", API_CLIENT_VERSION)
        .set("Content-Type", "application/json; charset=UTF-8")
        .set("Authorization", &format!("Bearer {}", token))
        .send_string(&patch.to_string())
        .map_err(|e| format!("MASQUE API enroll: {}", e))?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("MASQUE API JSON: {}", e))?;
    let peer = v["config"]["peers"]
        .as_array()
        .and_then(|a| a.first())
        .ok_or("MASQUE API: нет peer в ответе enroll")?;
    let server_pem = peer["public_key"]
        .as_str()
        .ok_or("MASQUE API: нет public_key endpoint'а")?;
    let server_pub_key = pem_public_key_to_spki_b64(server_pem)?;
    let address_v4 = v["config"]["interface"]["addresses"]["v4"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("172.16.0.2")
        .to_string();
    let ep_v4 = peer["endpoint"]["v4"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches(":0")
        .to_string();
    let host = if ep_v4.is_empty() {
        DEFAULT_ENDPOINT_V4.to_string()
    } else {
        ep_v4
    };
    let endpoint = format!("{}:443", host);
    let cfg = MasqueConfig {
        private_key: b64_encode(&key_der),
        cert: b64_encode(&cert_der),
        server_pub_key,
        endpoint,
        address_v4,
        device_id: id,
        access_token: token,
        created: crate::util::now_unix(),
        fail_count: 0,
        last_rotate: 0,
    };
    save_config_atomic(data_dir, &cfg)?;
    Ok(cfg)
}

/// Загрузить `warp_masque.json` или зарегистрировать новый MASQUE-девайс.
pub fn load_or_register(data_dir: &Path) -> Result<MasqueConfig, String> {
    let _g = MASQUE_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = load_config(data_dir) {
        return Ok(c);
    }
    register(data_dir)
}

// ---------------------------------------------------------------------------
// DER / X.509 helpers
// ---------------------------------------------------------------------------

fn der_tlv(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let (len, hdr) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2usize)
    } else {
        let n = (data[1] & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | data[2 + i] as usize;
        }
        (l, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((&data[..end], &data[hdr..end]))
}

/// Извлечь SubjectPublicKeyInfo (полный TLV) из X.509-сертификата (DER).
fn cert_spki(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert_body) = der_tlv(cert_der)?;
    let (_, tbs_body) = der_tlv(cert_body)?;
    let mut rest = tbs_body;
    let mut field = 0usize;
    let mut first = true;
    while !rest.is_empty() {
        let (full, _content) = der_tlv(rest)?;
        if first && full[0] == 0xA0 {
            // [0] EXPLICIT version — пропускаем, не считая полем.
            first = false;
            rest = &rest[full.len()..];
            continue;
        }
        first = false;
        // serial(0), signature(1), issuer(2), validity(3), subject(4), spki(5)
        if field == 5 {
            return Some(full.to_vec());
        }
        field += 1;
        rest = &rest[full.len()..];
    }
    None
}

// ---------------------------------------------------------------------------
// TLS с пиннингом SPKI сервера и клиентским сертификатом
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PinnedSpki {
    spki: Vec<u8>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedSpki {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use rustls::client::danger::ServerCertVerified;
        let spki = cert_spki(end_entity.as_ref())
            .ok_or(rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if spki == self.spki {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_config_alpn(cfg: &MasqueConfig, alpn: &[u8]) -> Result<Arc<rustls::ClientConfig>, String> {
    let cert_der = b64_decode(&cfg.cert).ok_or("masque cert: base64")?;
    let key_der = b64_decode(&cfg.private_key).ok_or("masque key: base64")?;
    let pinned = b64_decode(&cfg.server_pub_key).ok_or("masque server key: base64")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tc = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("masque tls: {}", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedSpki { spki: pinned }))
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
            ),
        )
        .map_err(|e| format!("masque tls cert: {}", e))?;
    tc.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(tc))
}

fn tls_config(cfg: &MasqueConfig) -> Result<Arc<rustls::ClientConfig>, String> {
    tls_config_alpn(cfg, b"h2")
}

// ---------------------------------------------------------------------------
// QUIC varint / capsules
// ---------------------------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.push(0x40 | ((v >> 8) as u8 & 0x3f));
        out.push(v as u8);
    } else if v < 1_073_741_824 {
        out.push(0x80 | ((v >> 24) as u8 & 0x3f));
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    } else {
        out.push(0xc0 | ((v >> 56) as u8 & 0x3f));
        out.push((v >> 48) as u8);
        out.push((v >> 40) as u8);
        out.push((v >> 32) as u8);
        out.push((v >> 24) as u8);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    }
}

fn parse_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let b0 = *buf.first()?;
    let len = 1usize << (b0 >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (b0 & 0x3f) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | b as u64;
    }
    Some((v, len))
}

/// Разобрать одну капсулу из начала буфера: (тип, начало payload, конец payload, всего байт).
fn parse_capsule(buf: &[u8]) -> Option<(u64, usize, usize, usize)> {
    let (ctype, n1) = parse_varint(buf)?;
    let (len, n2) = parse_varint(buf.get(n1..)?)?;
    let header = n1 + n2;
    let len = usize::try_from(len).ok()?;
    if len > 1_048_576 {
        return None;
    }
    let total = header.checked_add(len)?;
    if buf.len() < total {
        return None;
    }
    Some((ctype, header, total, total))
}

// ---------------------------------------------------------------------------
// HTTP/2 CONNECT-IP туннель
// ---------------------------------------------------------------------------

pub struct MasqueTunnel {
    out: tmpsc::UnboundedSender<Vec<u8>>,
    inp: std::sync::mpsc::Receiver<Vec<u8>>,
    alive: Arc<AtomicBool>,
    reason: Arc<Mutex<Option<String>>>,
    endpoint: SocketAddr,
}

impl MasqueTunnel {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    pub fn send(&self, pkt: Vec<u8>) -> bool {
        self.alive.load(Ordering::Relaxed) && self.out.send(pkt).is_ok()
    }
    pub fn try_recv(&self) -> Option<Vec<u8>> {
        self.inp.try_recv().ok()
    }
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    pub fn close_reason(&self) -> Option<String> {
        self.reason.lock().ok().and_then(|g| g.clone())
    }
}

async fn send_h2_frame(stream: &mut h2::SendStream<Bytes>, frame: Bytes) -> Result<(), String> {
    let mut rest = frame;
    while !rest.is_empty() {
        if stream.capacity() == 0 {
            stream.reserve_capacity(rest.len());
            match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e.to_string()),
                None => return Err("stream closed".into()),
            }
            continue;
        }
        let n = stream.capacity().min(rest.len());
        let chunk = rest.split_to(n);
        stream.send_data(chunk, false).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
async fn open_tunnel(
    tls: Arc<rustls::ClientConfig>,
    endpoint: SocketAddr,
) -> Result<
    (
        h2::SendStream<Bytes>,
        h2::RecvStream,
        tokio::task::JoinHandle<()>,
    ),
    String,
> {
    let tcp = tokio::net::TcpStream::connect(endpoint)
        .await
        .map_err(|e| format!("masque tcp {}: {}", endpoint, e))?;
    let _ = tcp.set_nodelay(true);
    let connector = tokio_rustls::TlsConnector::from(tls);
    let name =
        rustls::pki_types::ServerName::try_from(MASQUE_SNI.to_string()).map_err(|e| e.to_string())?;
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("masque tls: {}", e))?;
    let alpn = stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string())
        .unwrap_or_default();
    if alpn != "h2" {
        return Err(format!("masque: ALPN '{}' вместо h2", alpn));
    }
    let (mut send_req, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("masque h2 handshake: {}", e))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(MASQUE_CONNECT_URI)
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .header("capsule-protocol", "?1")
        .body(())
        .map_err(|e| format!("masque request: {}", e))?;
    let (response, send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| format!("masque send_request: {}", e))?;
    let response = response
        .await
        .map_err(|e| format!("masque response: {}", e))?;
    if response.status() != http::StatusCode::OK {
        return Err(format!("masque: сервер ответил {}", response.status()));
    }
    Ok((send_stream, response.into_body(), conn_task))
}

/// Подключиться к MASQUE-серверу по HTTP/2 (TCP+TLS 443) и запустить
/// фоновый поток туннеля.
pub fn connect_h2(data_dir: &Path, cfg: &MasqueConfig) -> Result<MasqueTunnel, String> {
    let cfg = cfg.clone();
    let data_dir = data_dir.to_path_buf();
    let endpoint: SocketAddr = cfg
        .endpoint
        .parse()
        .map_err(|e| format!("masque endpoint '{}': {}", cfg.endpoint, e))?;
    let tls = tls_config(&cfg)?;
    let (res_tx, res_rx) = std::sync::mpsc::channel::<Result<MasqueTunnel, String>>();
    std::thread::Builder::new()
        .name("warp-masque".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = res_tx.send(Err(format!("masque runtime: {}", e)));
                    return;
                }
            };
            rt.block_on(async move {
                let res =
                    tokio::time::timeout(Duration::from_secs(6), open_tunnel(tls, endpoint)).await;
                let (mut send_stream, mut recv_stream, conn_task) = match res {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        let _ = res_tx.send(Err(e));
                        return;
                    }
                    Err(_) => {
                        let _ = res_tx.send(Err(
                            "masque: таймаут подключения (TCP/TLS/HTTP2)".to_string()
                        ));
                        return;
                    }
                };
                crate::warp_tunnel::append_log(
                    &data_dir,
                    &format!(
                        "masque h2 connected: endpoint={} sni={} (HTTP/2 CONNECT-IP)",
                        endpoint, MASQUE_SNI
                    ),
                );
                let alive = Arc::new(AtomicBool::new(true));
                let reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
                let (out_tx, mut out_rx) = tmpsc::unbounded_channel::<Vec<u8>>();
                let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
                let tunnel = MasqueTunnel {
                    out: out_tx,
                    inp: in_rx,
                    alive: alive.clone(),
                    reason: reason.clone(),
                    endpoint,
                };
                if res_tx.send(Ok(tunnel)).is_err() {
                    conn_task.abort();
                    return;
                }
                let mut buf: Vec<u8> = Vec::with_capacity(16384);
                loop {
                    let mut stop_reason: Option<String> = None;
                    tokio::select! {
                        msg = out_rx.recv() => {
                            match msg {
                                None => {
                                    stop_reason = Some("tunnel closed".to_string());
                                }
                                Some(pkt) => {
                                    let mut frame = Vec::with_capacity(pkt.len() + 6);
                                    frame.push(0u8);
                                    put_varint(&mut frame, pkt.len() as u64);
                                    frame.extend_from_slice(&pkt);
                                    if let Err(e) = send_h2_frame(&mut send_stream, Bytes::from(frame)).await {
                                        stop_reason = Some(format!("masque send: {}", e));
                                    }
                                }
                            }
                        }
                        data = recv_stream.data() => {
                            match data {
                                Some(Ok(chunk)) => {
                                    let clen = chunk.len();
                                    let _ = recv_stream.flow_control().release_capacity(clen);
                                    buf.extend_from_slice(&chunk);
                                    loop {
                                        match parse_capsule(&buf) {
                                            Some((ctype, start, end, consumed)) => {
                                                if ctype == 0 {
                                                    let pkt = buf[start..end].to_vec();
                                                    if in_tx.send(pkt).is_err() {
                                                        stop_reason = Some("engine stopped".to_string());
                                                        break;
                                                    }
                                                }
                                                buf.drain(..consumed);
                                            }
                                            None => break,
                                        }
                                    }
                                }
                                Some(Err(e)) => {
                                    stop_reason = Some(format!("masque recv: {}", e));
                                }
                                None => {
                                    stop_reason = Some("masque stream closed".to_string());
                                }
                            }
                        }
                    }
                    if let Some(r) = stop_reason {
                        alive.store(false, Ordering::Relaxed);
                        if let Ok(mut g) = reason.lock() {
                            if g.is_none() {
                                *g = Some(r.clone());
                            }
                        }
                        crate::warp_tunnel::append_log(&data_dir, &format!("masque closed: {}", r));
                        break;
                    }
                }
                conn_task.abort();
            });
        })
        .map_err(|e| format!("masque thread: {}", e))?;
    match res_rx.recv_timeout(Duration::from_secs(8)) {
        Ok(r) => r,
        Err(_) => Err("masque: нет ответа от потока подключения".into()),
    }
}

// ---------------------------------------------------------------------------
// MASQUE поверх HTTP/3 (QUIC, UDP 443)
// ---------------------------------------------------------------------------

struct Cid20;

impl quinn::ConnectionIdGenerator for Cid20 {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        use ring::rand::SecureRandom as _;
        let mut b = [0u8; 20];
        let _ = ring::rand::SystemRandom::new().fill(&mut b);
        quinn::ConnectionId::new(&b)
    }
    fn cid_len(&self) -> usize {
        20
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn qpack_int(out: &mut Vec<u8>, prefix_bits: u8, first: u8, value: usize) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(first | value as u8);
    } else {
        out.push(first | max as u8);
        let mut v = value - max;
        while v >= 128 {
            out.push((v % 128) as u8 | 0x80);
            v /= 128;
        }
        out.push(v as u8);
    }
}

/// QPACK: Literal Field Line With Literal Name (без Huffman и динамической таблицы).
fn qpack_literal_header(out: &mut Vec<u8>, name: &str, value: &str) {
    qpack_int(out, 3, 0x20, name.len());
    out.extend_from_slice(name.as_bytes());
    qpack_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn build_h3_request_headers() -> Vec<u8> {
    let mut b = Vec::new();
    b.push(0x00); // Required Insert Count = 0
    b.push(0x00); // Sign=0, Delta Base = 0
    for (n, v) in [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "cloudflareaccess.com"),
        (":path", "/"),
        (":protocol", "cf-connect-ip"),
        ("capsule-protocol", "?1"),
        ("user-agent", ""),
    ] {
        qpack_literal_header(&mut b, n, v);
    }
    b
}

fn h3_settings_frame() -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, val) in [(0x08u64, 1u64), (0x33, 1), (0x276, 1)] {
        put_varint(&mut payload, id);
        put_varint(&mut payload, val);
    }
    let mut frame = Vec::new();
    put_varint(&mut frame, 0x04); // SETTINGS
    put_varint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);
    frame
}

async fn h3_open_uni(
    conn: &quinn::Connection,
    stream_type: u64,
) -> Result<quinn::SendStream, String> {
    let mut s = conn
        .open_uni()
        .await
        .map_err(|e| format!("h3 open_uni: {}", e))?;
    let mut t = Vec::new();
    put_varint(&mut t, stream_type);
    s.write_all(&t)
        .await
        .map_err(|e| format!("h3 uni type: {}", e))?;
    Ok(s)
}

fn h3_client_config(cfg: &MasqueConfig) -> Result<quinn::ClientConfig, String> {
    let tls = tls_config_alpn(cfg, b"h3")?;
    let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("masque h3 tls: {}", e))?;
    let mut cc = quinn::ClientConfig::new(Arc::new(qcc));
    let mut transport = quinn::TransportConfig::default();
    let _ = transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    let _ = transport.datagram_send_buffer_size(4 * 1024 * 1024);
    let _ = transport.keep_alive_interval(Some(Duration::from_secs(20)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(45)) {
        transport.max_idle_timeout(Some(idle));
    }
    cc.transport_config(Arc::new(transport));
    Ok(cc)
}

/// Подключиться к MASQUE-серверу по HTTP/3 (QUIC, UDP 443) и запустить
/// фоновый поток туннеля.
pub fn connect_h3(data_dir: &Path, cfg: &MasqueConfig) -> Result<MasqueTunnel, String> {
    let cfg = cfg.clone();
    let data_dir = data_dir.to_path_buf();
    let endpoint: SocketAddr = cfg
        .endpoint
        .parse()
        .map_err(|e| format!("masque endpoint '{}': {}", cfg.endpoint, e))?;
    let qcc = h3_client_config(&cfg)?;
    let (res_tx, res_rx) = std::sync::mpsc::channel::<Result<MasqueTunnel, String>>();
    std::thread::Builder::new()
        .name("warp-masque-h3".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = res_tx.send(Err(format!("masque h3 runtime: {}", e)));
                    return;
                }
            };
            rt.block_on(async move {
                let setup = async {
                    let mut ep_cfg = quinn::EndpointConfig::default();
                    ep_cfg.cid_generator(|| Box::new(Cid20));
                    let sock = std::net::UdpSocket::bind("0.0.0.0:0")
                        .map_err(|e| format!("h3 udp bind: {}", e))?;
                    let ep = quinn::Endpoint::new(
                        ep_cfg,
                        None,
                        sock,
                        Arc::new(quinn::TokioRuntime),
                    )
                    .map_err(|e| format!("h3 endpoint: {}", e))?;
                    let connecting = ep
                        .connect_with(qcc, endpoint, MASQUE_SNI)
                        .map_err(|e| format!("h3 connect: {}", e))?;
                    let conn = connecting
                        .await
                        .map_err(|e| format!("masque h3 handshake: {}", e))?;
                    let (mut req_send, req_recv) = conn
                        .open_bi()
                        .await
                        .map_err(|e| format!("h3 open_bi: {}", e))?;
                    let quarter_id = req_send.id().index();
                    let mut ctrl = h3_open_uni(&conn, 0x00).await?;
                    let settings = h3_settings_frame();
                    ctrl.write_all(&settings)
                        .await
                        .map_err(|e| format!("h3 settings: {}", e))?;
                    let qenc = h3_open_uni(&conn, 0x02).await?;
                    let qdec = h3_open_uni(&conn, 0x03).await?;
                    let hdrs = build_h3_request_headers();
                    let mut frame = Vec::new();
                    put_varint(&mut frame, 0x01); // HEADERS
                    put_varint(&mut frame, hdrs.len() as u64);
                    frame.extend_from_slice(&hdrs);
                    req_send
                        .write_all(&frame)
                        .await
                        .map_err(|e| format!("h3 headers: {}", e))?;
                    Ok::<_, String>((ep, conn, quarter_id, req_send, req_recv, ctrl, qenc, qdec))
                };
                let (ep, conn, quarter_id, req_send, mut req_recv, ctrl, qenc, qdec) =
                    match tokio::time::timeout(Duration::from_secs(6), setup).await {
                        Ok(Ok(v)) => v,
                        Ok(Err(e)) => {
                            let _ = res_tx.send(Err(e));
                            return;
                        }
                        Err(_) => {
                            let _ = res_tx.send(Err(
                                "masque h3: таймаут подключения (QUIC/UDP 443)".to_string()
                            ));
                            return;
                        }
                    };
                // Критические потоки (control/QPACK) и поток запроса должны
                // оставаться открытыми на всё время жизни туннеля.
                let _keep = (ctrl, qenc, qdec, req_send);
                crate::warp_tunnel::append_log(
                    &data_dir,
                    &format!(
                        "masque h3 connected: endpoint={} sni={} quarter_id={}",
                        endpoint, MASQUE_SNI, quarter_id
                    ),
                );
                let alive = Arc::new(AtomicBool::new(true));
                let reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
                let (out_tx, mut out_rx) = tmpsc::unbounded_channel::<Vec<u8>>();
                let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
                let tunnel = MasqueTunnel {
                    out: out_tx,
                    inp: in_rx,
                    alive: alive.clone(),
                    reason: reason.clone(),
                    endpoint,
                };
                if res_tx.send(Ok(tunnel)).is_err() {
                    conn.close(0u32.into(), b"cancel");
                    return;
                }
                let (close_tx, mut close_rx) = tmpsc::unbounded_channel::<String>();
                {
                    let close_tx = close_tx.clone();
                    tokio::spawn(async move {
                        let mut b = [0u8; 2048];
                        loop {
                            match req_recv.read(&mut b).await {
                                Ok(Some(_)) => {}
                                Ok(None) => {
                                    let _ =
                                        close_tx.send("masque h3 request stream closed".into());
                                    break;
                                }
                                Err(e) => {
                                    let _ = close_tx
                                        .send(format!("masque h3 request stream: {}", e));
                                    break;
                                }
                            }
                        }
                    });
                }
                {
                    let conn2 = conn.clone();
                    tokio::spawn(async move {
                        while let Ok(mut s) = conn2.accept_uni().await {
                            tokio::spawn(async move {
                                let mut b = [0u8; 2048];
                                while let Ok(Some(_)) = s.read(&mut b).await {}
                            });
                        }
                    });
                }
                let mut stop_reason: Option<String> = None;
                loop {
                    tokio::select! {
                        msg = out_rx.recv() => {
                            match msg {
                                None => { stop_reason = Some("tunnel closed".to_string()); }
                                Some(pkt) => {
                                    let mut d = Vec::with_capacity(pkt.len() + 4);
                                    put_varint(&mut d, quarter_id);
                                    put_varint(&mut d, 0);
                                    d.extend_from_slice(&pkt);
                                    if let Err(e) = conn.send_datagram(Bytes::from(d)) {
                                        if !matches!(e, quinn::SendDatagramError::TooLarge) {
                                            stop_reason = Some(format!("masque h3 send: {}", e));
                                        }
                                    }
                                }
                            }
                        }
                        dg = conn.read_datagram() => {
                            match dg {
                                Ok(d) => {
                                    let mut slice: &[u8] = &d;
                                    if let Some((q, n)) = parse_varint(slice) {
                                        if q == quarter_id {
                                            slice = &slice[n..];
                                            if let Some((ctx, n2)) = parse_varint(slice) {
                                                if ctx == 0 {
                                                    let pkt = slice[n2..].to_vec();
                                                    if !pkt.is_empty() && in_tx.send(pkt).is_err() {
                                                        stop_reason = Some("engine stopped".to_string());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(e) => { stop_reason = Some(format!("masque h3 recv: {}", e)); }
                            }
                        }
                        r = close_rx.recv() => {
                            stop_reason = Some(r.unwrap_or_else(|| "masque h3 closed".to_string()));
                        }
                        e = conn.closed() => {
                            stop_reason = Some(format!("masque h3 closed: {}", e));
                        }
                    }
                    if let Some(r) = stop_reason {
                        alive.store(false, Ordering::Relaxed);
                        if let Ok(mut g) = reason.lock() {
                            if g.is_none() {
                                *g = Some(r.clone());
                            }
                        }
                        crate::warp_tunnel::append_log(
                            &data_dir,
                            &format!("masque h3 closed: {}", r),
                        );
                        break;
                    }
                }
                conn.close(0u32.into(), b"bye");
                drop(_keep);
                drop(ep);
            });
        })
        .map_err(|e| format!("masque h3 thread: {}", e))?;
    match res_rx.recv_timeout(Duration::from_secs(8)) {
        Ok(r) => r,
        Err(_) => Err("masque h3: нет ответа от потока подключения".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 1, 63, 64, 1000, 16383, 16384, 1_000_000] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let (p, n) = parse_varint(&b).unwrap();
            assert_eq!(p, v);
            assert_eq!(n, b.len());
        }
    }

    #[test]
    fn capsule_roundtrip() {
        let pkt = vec![0x45u8, 0, 0, 40];
        let mut frame = vec![0u8];
        put_varint(&mut frame, pkt.len() as u64);
        frame.extend_from_slice(&pkt);
        let (t, s, e, consumed) = parse_capsule(&frame).unwrap();
        assert_eq!(t, 0);
        assert_eq!(&frame[s..e], &pkt[..]);
        assert_eq!(consumed, frame.len());
        assert!(parse_capsule(&frame[..frame.len() - 1]).is_none());
    }

    #[test]
    fn cert_spki_matches_keypair() {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let spki = cert_spki(cert.der().as_ref()).unwrap();
        assert_eq!(spki, kp.public_key_der());
    }

    #[test]
    fn h3_request_headers_are_plain_qpack_literals() {
        let h = build_h3_request_headers();
        assert_eq!(&h[..2], &[0x00, 0x00]);
        let s = String::from_utf8_lossy(&h);
        assert!(s.contains(":method"));
        assert!(s.contains("CONNECT"));
        assert!(s.contains(":protocol"));
        assert!(s.contains("cf-connect-ip"));
        assert!(s.contains("capsule-protocol"));
        assert!(s.contains("?1"));
    }

    fn make_client_config(server_spki: Vec<u8>, endpoint: String) -> MasqueConfig {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        MasqueConfig {
            private_key: b64_encode(&kp.serialize_der()),
            cert: b64_encode(cert.der().as_ref()),
            server_pub_key: b64_encode(&server_spki),
            endpoint,
            address_v4: "172.16.0.2".into(),
            device_id: "test".into(),
            access_token: "test".into(),
            created: 0,
            fail_count: 0,
            last_rotate: 0,
        }
    }

    #[test]
    fn h3_datagram_roundtrip_with_local_server() {
        use std::time::Instant;
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut stls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        stls.alpn_protocols = vec![b"h3".to_vec()];
        let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(stls)).unwrap();
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        let mut tr = quinn::TransportConfig::default();
        let _ = tr.datagram_receive_buffer_size(Some(1024 * 1024));
        let _ = tr.datagram_send_buffer_size(1024 * 1024);
        sc.transport_config(Arc::new(tr));
        let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let ep = quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
                let _ = addr_tx.send(ep.local_addr().unwrap());
                if let Some(inc) = ep.accept().await {
                    if let Ok(conn) = inc.await {
                        let conn2 = conn.clone();
                        tokio::spawn(async move {
                            while let Ok(mut s) = conn2.accept_uni().await {
                                tokio::spawn(async move {
                                    let mut b = [0u8; 1024];
                                    while let Ok(Some(_)) = s.read(&mut b).await {}
                                });
                            }
                        });
                        if let Ok((rsend, mut rrecv)) = conn.accept_bi().await {
                            let mut b = [0u8; 4096];
                            let _ = rrecv.read(&mut b).await;
                            while let Ok(dg) = conn.read_datagram().await {
                                let _ = conn.send_datagram(dg);
                            }
                            drop(rsend);
                            drop(rrecv);
                        }
                    }
                }
            });
        });
        let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let cfg = make_client_config(kp.public_key_der(), addr.to_string());
        let dir =
            std::env::temp_dir().join(format!("prosvet-masque-h3-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let tun = connect_h3(&dir, &cfg).expect("connect_h3");
        let pkt = vec![0x45u8, 0x00, 0x00, 0x1c, 1, 2, 3, 4];
        assert!(tun.send(pkt.clone()));
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got = None;
        while Instant::now() < deadline {
            if let Some(p) = tun.try_recv() {
                got = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got, Some(pkt));
        drop(tun);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pem_pubkey_to_spki() {
        let kp = rcgen::KeyPair::generate().unwrap();
        let pem = kp.public_key_pem();
        let b64 = pem_public_key_to_spki_b64(&pem).unwrap();
        assert_eq!(b64_decode(&b64).unwrap(), kp.public_key_der());
    }
}
