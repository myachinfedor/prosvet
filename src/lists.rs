//! Списки доменов/IP: статистика, обновление из репозитория Flowseal,
//! пользовательские файлы.

use crate::config::Paths;
use crate::shield;
use serde::{Deserialize, Serialize};

pub fn is_protected_domain(dom: &str) -> bool {
    shield::BUILTIN.iter().any(|a| {
        a.domains
            .iter()
            .any(|d| dom == *d || dom.ends_with(&format!(".{}", d)))
    })
}
use std::time::Duration;

/// Встроенные домены, которые должны обходиться всегда (не зависят от
/// обновлений Re:filter/Flowseal): SoundCloud и его CDN/короткие ссылки.
pub const BUILTIN_EXTRA_DOMAINS: &[&str] = &[
    "soundcloud.com",
    "sndcdn.com",
    "snd.sc",
    "sndimg.com",
    "soundcloud.app.goo.gl",
];

pub const MAIN_FILES: &[(&str, &str)] = &[
    ("list-general.txt", "домены сервисов (Flowseal)"),
    ("list-google.txt", "домены Google / YouTube (Flowseal)"),
    ("list-extra.txt", "все заблокированные домены (Re:filter: РКН, OONI, сообщество)"),
    ("list-exclude.txt", "исключения (не трогать)"),
    ("ipset-all.txt", "IP-адреса сервисов (Flowseal + Re:filter)"),
    ("ipset-exclude.txt", "исключения IP"),
];

const FLOWSEAL_RAW: &str = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main";
const REFILTER_RAW: &str = "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FileStat {
    pub file: String,
    pub domains: usize,
    pub ips: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ListStats {
    pub domains: usize,
    pub ips: usize,
    pub files: usize,
    pub total_bytes: u64,
    pub updated: Option<u64>,
    pub conflicts: usize,
    pub per_file: Vec<FileStat>,
    pub general_lines: usize,
}

fn is_ip_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with('^') {
        return false;
    }
    // CIDR or bare address
    let head = t.split('/').next().unwrap_or("");
    let v4 = head.contains('.')
        && head
            .split('.')
            .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()));
    let v6 = t.contains(':') && t.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '/');
    if t.contains('/') {
        v4 || v6
    } else {
        v4 || v6
    }
}

fn read_lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|s| s.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default()
}

pub fn ensure_user_files(paths: &Paths) {
    let dir = paths.lists();
    let _ = std::fs::create_dir_all(&dir);
    let files: [(&str, &str); 4] = [
        ("ipset-exclude-user.txt", "203.0.113.113/32\n"),
        (
            "list-general-user.txt",
            "# Never leave this file empty\ndomain.example.abc\n",
        ),
        ("list-exclude-user.txt", "domain.example.abc\n"),
        ("list-extra.txt", "# extra blocked domains (Re:filter), updated automatically\n"),
    ];
    for (name, content) in files {
        let p = dir.join(name);
        if !p.exists() {
            let _ = std::fs::write(p, content);
        }
    }
    // Управляемый файл встроенных доменов (перезаписывается при каждом старте)
    let mut builtin = String::from("# built-in domains (SoundCloud etc.), managed by Prosvet\n");
    for d in BUILTIN_EXTRA_DOMAINS {
        builtin.push_str(d);
        builtin.push('\n');
    }
    let _ = std::fs::write(dir.join("list-builtin-extra.txt"), builtin);
}

pub fn compute_stats(paths: &Paths) -> ListStats {
    ensure_user_files(paths);
    let dir = paths.lists();
    let mut stats = ListStats::default();
    let mut domain_lines: Vec<String> = Vec::new();
    for (file, _) in MAIN_FILES {
        let p = dir.join(file);
        let bytes = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        let lines = read_lines(&p);
        let mut fs = FileStat {
            file: file.to_string(),
            bytes,
            ..Default::default()
        };
        for l in &lines {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if is_ip_line(t) {
                fs.ips += 1;
            } else {
                fs.domains += 1;
                if *file == "list-general.txt" || *file == "list-google.txt" || *file == "list-extra.txt" {
                    domain_lines.push(t.to_string());
                }
            }
        }
        stats.domains += fs.domains;
        stats.ips += fs.ips;
        stats.total_bytes += fs.bytes;
        stats.general_lines += lines.len();
        stats.per_file.push(fs);
        stats.files += 1;
    }
    stats.conflicts = shield::count_conflicts(&domain_lines);
    // updated marker or newest mtime
    let marker = dir.join(".updated");
    let mut updated = std::fs::read_to_string(&marker)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    if updated.is_none() {
        let mut newest = 0u64;
        for (file, _) in MAIN_FILES {
            if let Ok(meta) = std::fs::metadata(dir.join(file)) {
                if let Ok(m) = meta.modified() {
                    if let Ok(d) = m.duration_since(std::time::UNIX_EPOCH) {
                        newest = newest.max(d.as_secs());
                    }
                }
            }
        }
        if newest > 0 {
            updated = Some(newest);
        }
    }
    stats.updated = updated;
    stats
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("{}: {}", url, e))?;
    let text = resp
        .into_string()
        .map_err(|e| format!("{}: {}", url, e))?;
    if text.len() < 32 {
        return Err(format!("{}: подозрительно короткий ответ", url));
    }
    Ok(text)
}

fn is_valid_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") || s.contains('/') || s.contains(':') {
        return false;
    }
    let mut has_alpha = false;
    for c in s.chars() {
        if c.is_alphanumeric() {
            if c.is_alphabetic() {
                has_alpha = true;
            }
        } else if c != '.' && c != '-' && c != '_' && c != '*' {
            return false;
        }
    }
    has_alpha
}

fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_start_matches('^').trim_start_matches("*.").to_ascii_lowercase();
    if s.starts_with('.') {
        s = s.trim_start_matches('.').to_string();
    }
    if is_valid_domain(&s) {
        Some(s)
    } else {
        None
    }
}

/// Валидация и нормализация IPv4/IPv6 CIDR или адреса (без префикса → /32 или /128).
fn normalize_cidr(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') || s.contains(' ') || s.contains('\t') {
        return None;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    if addr.contains(':') {
        // IPv6: строгая проверка через стандартный парсер (отсекает "::::",
        // "12345::", несколько "::" и т.п.).
        addr.parse::<std::net::Ipv6Addr>().ok()?;
        if let Some(p) = prefix {
            let n: u32 = p.parse().ok()?;
            if n > 128 {
                return None;
            }
        }
        return Some(s.to_string());
    }
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for part in &parts {
        if part.is_empty() || part.len() > 3 || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if part.parse::<u16>().ok()? > 255 {
            return None;
        }
    }
    let p = match prefix {
        Some(p) => {
            let n: u32 = p.parse().ok()?;
            if n > 32 {
                return None;
            }
            n
        }
        None => 32,
    };
    Some(format!("{}/{}", addr, p))
}

fn merge_domains(set: &mut std::collections::BTreeSet<String>, text: &str) -> usize {
    let before = set.len();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(d) = normalize_domain(l) {
            set.insert(d);
        }
    }
    set.len() - before
}

fn merge_cidrs(set: &mut std::collections::BTreeSet<String>, text: &str) -> usize {
    let before = set.len();
    for line in text.lines() {
        if let Some(c) = normalize_cidr(line) {
            set.insert(c);
        }
    }
    set.len() - before
}

fn write_atomic(path: &std::path::Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Сохранить базовый ipset Flowseal отдельно от объединённого ipset-all.txt.
pub fn ensure_ipset_base(paths: &Paths) -> Result<(), String> {
    let dir = paths.lists();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let base = dir.join("ipset-base.txt");
    if !base.exists() {
        let all = dir.join("ipset-all.txt");
        if all.exists() {
            std::fs::copy(&all, &base).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// ipset-all.txt = ipset-base.txt (Flowseal) ∪ ipset-extra.txt (Re:filter).
pub fn assemble_ipset(paths: &Paths) -> Result<usize, String> {
    ensure_ipset_base(paths)?;
    let dir = paths.lists();
    let mut set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let base = dir.join("ipset-base.txt");
    if base.exists() {
        if let Ok(text) = std::fs::read_to_string(&base) {
            for line in text.lines() {
                if let Some(c) = normalize_cidr(line) {
                    set.insert(c);
                }
            }
            // сохраняем и нестандартные строки базы как есть
            for line in text.lines() {
                let l = line.trim();
                if !l.is_empty() && !l.starts_with('#') && normalize_cidr(l).is_none() {
                    set.insert(l.to_string());
                }
            }
        }
    }
    let extra = dir.join("ipset-extra.txt");
    if extra.exists() {
        if let Ok(text) = std::fs::read_to_string(&extra) {
            for line in text.lines() {
                if let Some(c) = normalize_cidr(line) {
                    set.insert(c);
                }
            }
        }
    }
    if set.is_empty() {
        return Ok(0);
    }
    let mut out = String::with_capacity(set.len() * 18);
    for c in &set {
        out.push_str(c);
        out.push('\n');
    }
    write_atomic(&dir.join("ipset-all.txt"), &out)?;
    Ok(set.len())
}

/// Download Flowseal lists + Re:filter extended lists into runtime/lists.
/// Flowseal sources are mandatory; Re:filter extras are best-effort (old extra
/// lists are kept if the extra sources are temporarily unavailable).
pub fn update_lists(paths: &Paths) -> Result<ListStats, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("Prosvet/", env!("CARGO_PKG_VERSION")))
        .build();
    let sources: [(&str, &str); 5] = [
        ("list-general.txt", "/lists/list-general.txt"),
        ("list-google.txt", "/lists/list-google.txt"),
        ("list-exclude.txt", "/lists/list-exclude.txt"),
        ("ipset-exclude.txt", "/lists/ipset-exclude.txt"),
        ("ipset-base.txt", "/.service/ipset-service.txt"),
    ];
    let mut fetched: Vec<(String, String)> = Vec::new();
    for (name, rel) in sources {
        let url = format!("{}{}", FLOWSEAL_RAW, rel);
        let text = fetch(&agent, &url)?;
        if name == "ipset-base.txt" {
            // sanity: первые значимые строки должны выглядеть как CIDR
            let significant: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .take(5)
                .collect();
            if significant.is_empty() || !significant.iter().all(|l| l.contains('/')) {
                return Err("ipset-service.txt не похож на список IP".into());
            }
        }
        fetched.push((name.to_string(), text));
    }
    let dir = paths.lists();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    ensure_ipset_base(paths)?;
    for (name, text) in fetched {
        write_atomic(&dir.join(&name), &text)?;
    }

    // --- Re:filter: все заблокированные домены и IP (РКН, OONI, сообщество) ---
    let mut domains: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut domain_ok = 0usize;
    for rel in ["/domains_all.lst", "/ooni_domains.lst", "/community.lst"] {
        let url = format!("{}{}", REFILTER_RAW, rel);
        if let Ok(text) = fetch(&agent, &url) {
            if merge_domains(&mut domains, &text) > 0 {
                domain_ok += 1;
            }
        }
    }
    // Не затираем старый список, если доступен только один (или ни один)
    // из источников — иначе при частичном сбое теряются сотни доменов.
    if domain_ok >= 2 && !domains.is_empty() {
        let mut out = String::from("# Re:filter — заблокированные домены (домены РКН, OONI, сообщество)\n");
        // домены защищённых приложений (игры, лаунчеры, банки) не добавляем:
        // щит совместимости не должен конфликтовать со списком обхода
        for d in &domains {
            if is_protected_domain(d) {
                continue;
            }
            out.push_str(d);
            out.push('\n');
        }
        write_atomic(&dir.join("list-extra.txt"), &out)?;
    }

    let mut ips: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut ip_ok = 0usize;
    for rel in ["/ipsum.lst", "/community_ips.lst", "/discord_ips.lst"] {
        let url = format!("{}{}", REFILTER_RAW, rel);
        if let Ok(text) = fetch(&agent, &url) {
            if merge_cidrs(&mut ips, &text) > 0 {
                ip_ok += 1;
            }
        }
    }
    if ip_ok >= 2 && !ips.is_empty() {
        let mut out = String::from("# Re:filter — суммированные IP-подсети заблокированных ресурсов\n");
        for ip in &ips {
            out.push_str(ip);
            out.push('\n');
        }
        write_atomic(&dir.join("ipset-extra.txt"), &out)?;
    }

    // hosts-записи Flowseal (Telegram web/API, Discord CDN) — best-effort
    if let Ok(text) = fetch(&agent, &format!("{}/.service/hosts", FLOWSEAL_RAW)) {
        if text.contains("telegram.org") || text.contains("discord.com") {
            let _ = write_atomic(&paths.runtime.join("hosts.txt"), &text);
        }
    }

    assemble_ipset(paths)?;
    let now = crate::util::now_unix();
    let _ = std::fs::write(dir.join(".updated"), now.to_string());
    ensure_user_files(paths);
    let mut stats = compute_stats(paths);
    stats.updated = Some(now);
    Ok(stats)
}

// ---------------------------------------------------------------- Windows hosts

const HOSTS_BEGIN: &str = "# >>> PROSVET HOSTS BEGIN (Telegram web / Discord) >>>";
const HOSTS_END: &str = "# <<< PROSVET HOSTS END <<<";

pub fn hosts_path() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join(r"System32\drivers\etc\hosts")
}

/// Убрать наш блок из текста hosts (чистая функция — тестируется).
pub fn strip_hosts_block(text: &str) -> String {
    // Повреждённый блок без закрывающего маркера не трогаем: лучше оставить
    // лишние строки, чем удалить пользовательские записи до конца файла.
    if text.contains(HOSTS_BEGIN) && !text.contains(HOSTS_END) {
        return text.to_string();
    }
    let mut out = String::new();
    let mut skipping = false;
    for line in text.lines() {
        let t = line.trim();
        if t == HOSTS_BEGIN {
            skipping = true;
            continue;
        }
        if skipping {
            if t == HOSTS_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

/// Вставить/заменить наш блок в hosts.
pub fn merge_hosts_block(old: &str, entries: &str) -> String {
    let mut base = strip_hosts_block(old);
    if !base.is_empty() && !base.ends_with('\n') {
        base.push('\n');
    }
    base.push_str(HOSTS_BEGIN);
    base.push('\n');
    base.push_str(entries.trim());
    base.push('\n');
    base.push_str(HOSTS_END);
    base.push('\n');
    base
}

pub fn hosts_entries(paths: &Paths) -> Result<Vec<String>, String> {
    let src = paths.runtime.join("hosts.txt");
    let content = std::fs::read_to_string(&src)
        .map_err(|e| format!("не найден {}: {}", src.display(), e))?;
    let mut lines = Vec::new();
    for l in content.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.split_whitespace();
        if parts.next().is_some() && parts.next().is_some() {
            lines.push(t.to_string());
        }
    }
    if lines.is_empty() {
        return Err("hosts.txt пуст".into());
    }
    Ok(lines)
}

/// Прочитать hosts для изменения: файл может быть в CP1251/любой кодировке,
/// поэтому читаем байты и декодируем lossy (ASCII-записи сохраняются полностью).
/// При ошибке чтения (кроме «файла нет») возвращаем Err — НЕ пустую строку,
/// иначе apply/remove затрёт пользовательские записи.
#[allow(dead_code)]
fn read_hosts_lossy(hp: &std::path::Path) -> Result<String, String> {
    let bytes = match std::fs::read(hp) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(format!("не удалось прочитать hosts: {}", e)),
    };
    match String::from_utf8(bytes) {
        Ok(s) => Ok(s),
        Err(e) => {
            // Сохраняем исходные байты в резервную копию перед перезаписью.
            let backup = hp.with_extension("prosvet-backup");
            if !backup.exists() {
                let _ = std::fs::write(&backup, e.as_bytes());
            }
            Ok(String::from_utf8_lossy(e.as_bytes()).into_owned())
        }
    }
}

/// Найти подпоследовательность байт.
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Удалить наш блок из hosts на уровне байт (не трогая кодировку остального
/// файла: CP1251-комментарии и записи сохраняются как есть).
fn strip_hosts_block_bytes(bytes: &[u8]) -> Vec<u8> {
    let begin = HOSTS_BEGIN.as_bytes();
    let end = HOSTS_END.as_bytes();
    let Some(i) = find_bytes(bytes, begin) else {
        return bytes.to_vec();
    };
    let start = bytes[..i]
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|p| p + 1)
        .unwrap_or(0);
    let epos = find_bytes(&bytes[i..], end).map(|p| i + p);
    let mut e = match epos {
        Some(p) => p + end.len(),
        None => bytes.len(),
    };
    while e < bytes.len() && bytes[e] != b'\n' {
        e += 1;
    }
    if e < bytes.len() {
        e += 1;
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..start]);
    out.extend_from_slice(&bytes[e..]);
    out
}

fn write_hosts_bytes(hp: &std::path::Path, data: &[u8], tmp_name: &str) -> Result<(), String> {
    let dir = hp.parent().unwrap_or_else(|| std::path::Path::new("."));
    let tmp = dir.join(tmp_name);
    if std::fs::write(&tmp, data).is_ok() && std::fs::rename(&tmp, hp).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(hp, data)
        .map_err(|e| format!("нет доступа к hosts (нужны права администратора): {}", e))
}

/// Применить hosts-записи Flowseal (Telegram web/API и Discord CDN) в системный hosts.
/// Требует прав администратора. Файл редактируется побайтно: не-UTF-8 (CP1251)
/// содержимое hosts не перекодируется и не теряется.
pub fn apply_hosts(paths: &Paths) -> Result<usize, String> {
    let entries = hosts_entries(paths)?;
    let hp = hosts_path();
    let old = match std::fs::read(&hp) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("не удалось прочитать hosts: {}", e)),
    };
    let mut new = strip_hosts_block_bytes(&old);
    if !new.is_empty() && !new.ends_with(b"\n") {
        new.push(b'\n');
    }
    new.extend_from_slice(HOSTS_BEGIN.as_bytes());
    new.push(b'\n');
    new.extend_from_slice(entries.join("\n").as_bytes());
    new.push(b'\n');
    new.extend_from_slice(HOSTS_END.as_bytes());
    new.push(b'\n');
    write_hosts_bytes(&hp, &new, "hosts.prosvet.tmp")?;
    Ok(entries.len())
}

/// Убрать наш блок из системного hosts.
pub fn remove_hosts() -> Result<(), String> {
    let hp = hosts_path();
    let old = match std::fs::read(&hp) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("не удалось прочитать hosts: {}", e)),
    };
    let new = strip_hosts_block_bytes(&old);
    write_hosts_bytes(&hp, &new, "hosts.prosvet.tmp")?;
    Ok(())
}

pub fn hosts_applied() -> bool {
    std::fs::read(hosts_path())
        .map(|b| find_bytes(&b, HOSTS_BEGIN.as_bytes()).is_some())
        .unwrap_or(false)
}

/// Append a user domain to list-general-user.txt.
pub fn add_user_domain(paths: &Paths, raw: &str) -> Result<(), String> {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in ["https://", "http://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
        }
    }
    if let Some(idx) = s.find('/') {
        s.truncate(idx);
    }
    if let Some(idx) = s.find(':') {
        s.truncate(idx);
    }
    if s.is_empty() {
        return Err("пустое значение".into());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control())
        || s.contains('%')
        || s.contains('"')
        || s.contains('#')
    {
        return Err("домен содержит недопустимые символы".into());
    }
    let s = normalize_domain(&s).ok_or_else(|| "укажите домен, например example.com".to_string())?;
    let file = paths.lists().join("list-general-user.txt");
    ensure_user_files(paths);
    let mut content = std::fs::read_to_string(&file).unwrap_or_default();
    if content.lines().any(|l| l.trim().eq_ignore_ascii_case(&s)) {
        return Err("уже есть в списке".into());
    }
    if !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&s);
    content.push('\n');
    std::fs::write(&file, content).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_block_merge_replace_and_strip() {
        let old = "127.0.0.1 localhost\n::1 localhost\n";
        let once = merge_hosts_block(old, "149.154.167.220 telegram.org\n149.154.167.220 t.me");
        assert!(once.starts_with("127.0.0.1 localhost\n::1 localhost\n"));
        assert_eq!(once.matches(HOSTS_BEGIN).count(), 1);
        assert!(once.contains("149.154.167.220 telegram.org"));
        // повторное применение заменяет блок, а не дублирует
        let twice = merge_hosts_block(&once, "149.154.167.220 web.telegram.org");
        assert_eq!(twice.matches(HOSTS_BEGIN).count(), 1);
        assert_eq!(twice.matches(HOSTS_END).count(), 1);
        assert!(twice.contains("web.telegram.org"));
        assert!(!twice.contains("telegram.org\n149.154.167.220 t.me"));
        // удаление возвращает исходный hosts
        let stripped = strip_hosts_block(&twice);
        assert_eq!(stripped.trim_end(), old.trim_end());
        assert!(!stripped.contains("PROSVET HOSTS"));
    }

    #[test]
    fn domain_and_cidr_normalization() {
        assert_eq!(normalize_domain(" WWW.Example.COM "), Some("www.example.com".into()));
        assert_eq!(normalize_domain("^dns.google"), Some("dns.google".into()));
        assert_eq!(normalize_domain("*.foo.org"), Some("foo.org".into()));
        assert_eq!(normalize_domain("not a domain"), None);
        assert_eq!(normalize_domain("1.2.3.4"), None);
        assert_eq!(normalize_cidr("149.154.160.0/20"), Some("149.154.160.0/20".into()));
        assert_eq!(normalize_cidr("1.1.1.1"), Some("1.1.1.1/32".into()));
        assert_eq!(normalize_cidr("300.1.1.1"), None);
        assert_eq!(normalize_cidr("2001:db8::/32"), Some("2001:db8::/32".into()));
    }

    #[test]
    fn protected_domains_are_detected() {
        assert!(is_protected_domain("store.steampowered.com"));
        assert!(is_protected_domain("cdn.epicgames.com"));
        // игры в базовом щите больше не значатся
        assert!(!is_protected_domain("fallout76.bethesda.net"));
        assert!(!is_protected_domain("instagram.com"));
    }
}
