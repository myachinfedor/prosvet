//! Автообновление приложения по JSON-манифесту:
//! `{ "version": "0.8.0", "url": "https://.../Prosvet.exe", "sha256": "...",
//!    "url_cli": "...", "sha256_cli": "...", "notes": "..." }`
//! Скачивает новые exe в `%APPDATA%\Prosvet\update`, проверяет SHA-256 и при
//! выходе запускает PowerShell-скрипт замены файлов и перезапуска.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Вшитый по умолчанию адрес манифеста автообновления (файл `latest.json` в
/// ветке `main` GitHub-репозитория). Обновляется при каждом релизе.
pub const DEFAULT_UPDATE_URL: &str =
    "https://raw.githubusercontent.com/myachinfedor/prosvet/main/latest.json";

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Manifest {
    pub version: String,
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub url_cli: String,
    #[serde(default)]
    pub sha256_cli: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Staged {
    pub version: String,
    pub exe_target: String,
    pub exe_new: String,
    pub cli_target: String,
    pub cli_new: String,
    pub cli_present: bool,
    /// SHA-256 скачанных файлов — перепроверяются при применении.
    #[serde(default)]
    pub exe_sha256: String,
    #[serde(default)]
    pub cli_sha256: String,
}

/// Числовые компоненты версии: "v0.8.1" → [0, 8, 1].
pub fn parse_version(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().unwrap_or(u64::MAX))
        .collect()
}

/// remote новее current (покомпонентное сравнение, недостающие = 0).
pub fn is_newer(remote: &str, current: &str) -> bool {
    let a = parse_version(remote);
    let b = parse_version(current);
    if a.is_empty() {
        return false;
    }
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        if x != y {
            return x > y;
        }
    }
    false
}

pub fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut s = String::with_capacity(64);
    for b in d.as_ref() {
        let _ = write!(s, "{:02x}", b);
    }
    s
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("Prosvet/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Для скачивания exe (несколько мегабайт): общий таймаут 15 с слишком мал
/// на медленном/ограниченном провайдере, поэтому отдельный агент с запасом.
fn download_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(180))
        .user_agent(concat!("Prosvet/", env!("CARGO_PKG_VERSION")))
        .build()
}

pub fn fetch_manifest(url: &str) -> Result<Manifest, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err(
            "URL манифеста обновлений не настроен (Настройки → О программе или PROSVET_UPDATE_URL)"
                .into(),
        );
    }
    let resp = agent()
        .get(url)
        .call()
        .map_err(|e| format!("манифест: {}", e))?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    let text = text.trim_start_matches('\u{feff}');
    let m: Manifest = serde_json::from_str(text).map_err(|e| format!("JSON манифеста: {}", e))?;
    if m.version.trim().is_empty() || m.url.trim().is_empty() {
        return Err("в манифесте нет version/url".into());
    }
    Ok(m)
}

const MAX_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

fn download(url: &str) -> Result<Vec<u8>, String> {
    let resp = download_agent()
        .get(url)
        .call()
        .map_err(|e| format!("скачивание {}: {}", url, e))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(format!("файл по {} слишком большой", url));
    }
    Ok(buf)
}

fn check_sha(label: &str, expected: &str, data: &[u8]) -> Result<(), String> {
    let expected = expected.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{}: в манифесте нет корректного SHA-256", label));
    }
    let got = sha256_hex(data);
    if !got.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "{}: SHA-256 не совпал (ожидался {}, получен {})",
            label, expected, got
        ));
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&data))
}

pub fn update_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("update")
}

pub fn staged_file(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join("staged.json")
}

pub fn read_staged(data_dir: &Path) -> Option<Staged> {
    let s = std::fs::read_to_string(staged_file(data_dir)).ok()?;
    serde_json::from_str(s.trim_start_matches('\u{feff}')).ok()
}

/// Убрать staged-обновление (например, если оно не прошло проверку при применении).
pub fn discard_staged(data_dir: &Path) {
    let _ = std::fs::remove_file(staged_file(data_dir));
}

/// Скачать файлы обновления, проверить SHA-256 и сохранить в data_dir/update.
/// Возвращает сообщение для UI. Замена файлов произойдёт при выходе (spawn_apply).
pub fn download_and_stage(m: &Manifest, data_dir: &Path, app_dir: &Path) -> Result<String, String> {
    let dir = update_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    // Сначала скачиваем и проверяем ВСЁ, ничего не перезаписывая: при сбое
    // остаётся прежнее (согласованное) состояние staging.
    let exe_bytes = download(&m.url)?;
    check_sha("Prosvet.exe", &m.sha256, &exe_bytes)?;
    let exe_sha = sha256_hex(&exe_bytes);
    let mut cli_present = false;
    let mut cli_bytes: Vec<u8> = Vec::new();
    let mut cli_sha = String::new();
    if !m.url_cli.trim().is_empty() {
        cli_bytes = download(&m.url_cli)?;
        check_sha("Prosvet-cli.exe", &m.sha256_cli, &cli_bytes)?;
        cli_sha = sha256_hex(&cli_bytes);
        cli_present = true;
    }
    let exe_new = dir.join("Prosvet.exe.new");
    let cli_new = dir.join("Prosvet-cli.exe.new");
    let exe_tmp = dir.join("Prosvet.exe.new.tmp");
    let cli_tmp = dir.join("Prosvet-cli.exe.new.tmp");
    std::fs::write(&exe_tmp, &exe_bytes).map_err(|e| e.to_string())?;
    if cli_present {
        if let Err(e) = std::fs::write(&cli_tmp, &cli_bytes) {
            let _ = std::fs::remove_file(&exe_tmp);
            return Err(e.to_string());
        }
    }
    // Убираем старый staged.json ДО замены файлов: при сбое посередине
    // приложение не должно применить новый exe со старой метаинформацией.
    let _ = std::fs::remove_file(staged_file(data_dir));
    if cli_present {
        if let Err(e) = std::fs::rename(&cli_tmp, &cli_new) {
            let _ = std::fs::remove_file(&exe_tmp);
            let _ = std::fs::remove_file(&cli_tmp);
            return Err(e.to_string());
        }
    }
    if let Err(e) = std::fs::rename(&exe_tmp, &exe_new) {
        let _ = std::fs::remove_file(&exe_tmp);
        return Err(e.to_string());
    }
    let staged = Staged {
        version: m.version.clone(),
        exe_target: app_dir.join("Prosvet.exe").display().to_string(),
        exe_new: exe_new.display().to_string(),
        cli_target: app_dir.join("Prosvet-cli.exe").display().to_string(),
        cli_new: cli_new.display().to_string(),
        cli_present,
        exe_sha256: exe_sha,
        cli_sha256: cli_sha,
    };
    let json = serde_json::to_string_pretty(&staged).map_err(|e| e.to_string())?;
    let tmp = dir.join("staged.json.tmp");
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, staged_file(data_dir)).map_err(|e| e.to_string())?;
    Ok(format!("Загружено обновление {}", m.version))
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Запустить отложенное применение обновления: PowerShell ждёт завершения
/// процесса pid, копирует .new поверх exe в папке приложения (с повторами,
/// если файл ещё занят), перезапускает Просвет и удаляет папку update только
/// после успешной замены. `start_bypass` — перезапустить с `--start`, если
/// обход был включён до выхода.
fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| -> String {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

pub fn spawn_apply(data_dir: &Path, pid: u32, start_bypass: bool) -> Result<(), String> {
    let Some(st) = read_staged(data_dir) else {
        return Err("нет загруженного обновления".into());
    };
    let upd_dir = update_dir(data_dir);
    let exe_new = PathBuf::from(&st.exe_new);
    let exe_target = PathBuf::from(&st.exe_target);
    let cli_target = PathBuf::from(&st.cli_target);
    let cli_new = PathBuf::from(&st.cli_new);
    let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;

    // staged.json лежит в пользовательском каталоге, поэтому при применении
    // (с повышенными правами) не доверяем произвольным путям из файла:
    // цель — только текущий exe и соседний Prosvet-cli.exe, источники — только
    // файлы .new из каталога update/.
    if !same_path(&exe_target, &cur_exe) {
        return Err("staged.json: цель обновления не совпадает с текущим exe".into());
    }
    let expected_cli = exe_target
        .parent()
        .map(|p| p.join("Prosvet-cli.exe"))
        .unwrap_or_default();
    if st.cli_present && !same_path(&cli_target, &expected_cli) {
        return Err("staged.json: неверный путь Prosvet-cli.exe".into());
    }
    let in_upd = |p: &Path, name: &str| -> bool {
        same_path(p.parent().unwrap_or_else(|| Path::new("")), &upd_dir)
            && p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case(name))
                .unwrap_or(false)
    };
    if !in_upd(&exe_new, "Prosvet.exe.new") || !exe_new.exists() {
        return Err("файл обновления не найден".into());
    }
    if st.cli_present && (!in_upd(&cli_new, "Prosvet-cli.exe.new") || !cli_new.exists()) {
        return Err("файл обновления Prosvet-cli.exe не найден".into());
    }
    // Перепроверяем SHA-256 скачанных файлов прямо перед применением.
    let valid_sha = |s: &str| s.trim().len() == 64 && s.trim().bytes().all(|b| b.is_ascii_hexdigit());
    if !valid_sha(&st.exe_sha256) {
        return Err("staged.json: нет корректного SHA-256 для Prosvet.exe".into());
    }
    if !file_sha256(&exe_new)?.eq_ignore_ascii_case(st.exe_sha256.trim()) {
        return Err("Prosvet.exe.new: SHA-256 не совпал при применении".into());
    }
    if st.cli_present {
        if !valid_sha(&st.cli_sha256) {
            return Err("staged.json: нет корректного SHA-256 для Prosvet-cli.exe".into());
        }
        if !file_sha256(&cli_new)?.eq_ignore_ascii_case(st.cli_sha256.trim()) {
            return Err("Prosvet-cli.exe.new: SHA-256 не совпал при применении".into());
        }
    }

    let log_path = data_dir.join("update_apply.log");
    let staged_path = staged_file(data_dir);
    let workdir = exe_target
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    // Сохраняем --data/--runtime, если приложение запущено с ними.
    let mut extra: Vec<String> = Vec::new();
    if start_bypass {
        extra.push("--start".into());
    }
    if let Ok(d) = std::env::var("PROSVET_DATA") {
        if !d.trim().is_empty() {
            extra.push(format!("--data \"{}\"", d.trim()));
        }
    }
    if let Ok(r) = std::env::var("PROSVET_RUNTIME") {
        if !r.trim().is_empty() {
            extra.push(format!("--runtime \"{}\"", r.trim()));
        }
    }
    let args_ps = if extra.is_empty() {
        String::new()
    } else {
        format!(" -ArgumentList '{}'", ps_escape(&extra.join(" ")))
    };

    let mut ps = String::new();
    ps.push_str("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n");
    ps.push_str("$ErrorActionPreference = 'Continue'\n");
    ps.push_str(&format!("$log = '{}'\n", ps_escape(&log_path.display().to_string())));
    ps.push_str("function Log($m) { Add-Content -LiteralPath $log -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $m) -Encoding UTF8 }\n");
    ps.push_str(&format!("Log 'apply start pid={}'\n", pid));
    ps.push_str(&format!(
        "for ($i = 0; $i -lt 240; $i++) {{ if (-not (Get-Process -Id {} -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep -Milliseconds 250 }}\n",
        pid
    ));
    ps.push_str("Start-Sleep -Milliseconds 500\n");
    ps.push_str(&format!(
        "$target = '{}'\n$workdir = '{}'\n$exeNew = '{}'\n$cliNew = '{}'\n$expectedVersion = '{}'\n$manifestUrl = '{}'\n",
        ps_escape(&exe_target.display().to_string()),
        ps_escape(&workdir),
        ps_escape(&exe_new.display().to_string()),
        ps_escape(&cli_new.display().to_string()),
        ps_escape(st.version.trim()),
        ps_escape(DEFAULT_UPDATE_URL),
    ));
    // Защита от подмены локальных файлов в %APPDATA%: перед применением
    // заново получаем манифест по HTTPS, проверяем версию/URL/хэши и, если
    // локальный .new не совпал по SHA-256, перекачиваем файл с GitHub.
    ps.push_str("[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12\n");
    ps.push_str("$verified = $false\n");
    ps.push_str("try {\n");
    ps.push_str("  $m = Invoke-RestMethod -Uri $manifestUrl -UseBasicParsing -TimeoutSec 25 -ErrorAction Stop\n");
    ps.push_str("  $urlRe = '^https://github\\.com/myachinfedor/prosvet/releases/download/'\n");
    ps.push_str("  $good = ($m.version -eq $expectedVersion) -and ($m.url -is [string]) -and ($m.url -match $urlRe) -and ($m.sha256 -is [string]) -and ($m.sha256 -match '^[0-9a-fA-F]{64}$')\n");
    ps.push_str("  $needCli = [bool]$m.url_cli\n");
    ps.push_str("  if ($needCli) { $good = $good -and ($m.url_cli -match $urlRe) -and ($m.sha256_cli -is [string]) -and ($m.sha256_cli -match '^[0-9a-fA-F]{64}$') }\n");
    ps.push_str("  if ($good) {\n");
    ps.push_str("    function Get-Verified([string]$local, [string]$url, [string]$sha) {\n");
    ps.push_str("      if ((Test-Path -LiteralPath $local) -and ((Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash.ToLower() -eq $sha.ToLower())) { return $true }\n");
    ps.push_str("      $tmp = $local + '.dl'\n");
    ps.push_str("      try {\n");
    ps.push_str("        Log ('redownloading ' + $url)\n");
    ps.push_str("        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -TimeoutSec 180 -ErrorAction Stop\n");
    ps.push_str("        if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLower() -ne $sha.ToLower()) { Log 'hash mismatch after download'; Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; return $false }\n");
    ps.push_str("        Move-Item -LiteralPath $tmp -Destination $local -Force\n");
    ps.push_str("        return $true\n");
    ps.push_str("      } catch { Log ('download failed: ' + $_.Exception.Message); Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; return $false }\n");
    ps.push_str("    }\n");
    ps.push_str("    $eok2 = Get-Verified $exeNew $m.url $m.sha256\n");
    ps.push_str("    $cok2 = $true\n");
    ps.push_str("    if ($needCli) { $cok2 = Get-Verified $cliNew $m.url_cli $m.sha256_cli }\n");
    ps.push_str("    $verified = $eok2 -and $cok2\n");
    ps.push_str("    Log ('manifest verified=' + $verified + ' version=' + $m.version)\n");
    ps.push_str("  } else { Log 'manifest rejected (version/url/hash mismatch)' }\n");
    ps.push_str("} catch { Log ('manifest fetch failed: ' + $_.Exception.Message) }\n");
    if st.cli_present {
        ps.push_str(&format!(
            "$cliTarget = '{}'\n$cliBak = $cliTarget + '.bak'\n",
            ps_escape(&cli_target.display().to_string()),
        ));
    }
    ps.push_str("$clok = $false\n$ok = $false\n");
    ps.push_str("if ($verified) {\n");
    if st.cli_present {
        ps.push_str("  if (Test-Path -LiteralPath $cliTarget) { Copy-Item -LiteralPath $cliTarget -Destination $cliBak -Force -ErrorAction SilentlyContinue }\n");
        ps.push_str("  for ($i = 0; $i -lt 30 -and -not $clok; $i++) { try { Copy-Item -LiteralPath $cliNew -Destination $cliTarget -Force -ErrorAction Stop; $clok = $true } catch { Start-Sleep -Milliseconds 300 } }\n");
        ps.push_str("  Log ('cli copied=' + $clok)\n");
    } else {
        ps.push_str("  $clok = $true\n");
    }
    ps.push_str("  if ($clok) {\n");
    ps.push_str("    for ($i = 0; $i -lt 30 -and -not $ok; $i++) { try { Copy-Item -LiteralPath $exeNew -Destination $target -Force -ErrorAction Stop; $ok = $true } catch { Start-Sleep -Milliseconds 300 } }\n");
    ps.push_str("  }\n");
    if st.cli_present {
        ps.push_str("  if (-not $ok -and $clok -and (Test-Path -LiteralPath $cliBak)) { Copy-Item -LiteralPath $cliBak -Destination $cliTarget -Force -ErrorAction SilentlyContinue; Log 'cli restored' }\n");
    }
    ps.push_str("}\n");
    ps.push_str("Log ('exe copied=' + $ok)\n");
    // Перезапускаем приложение в любом случае: при успехе — новую версию,
    // при ошибке — существующую (чтобы Просвет не «исчез»).
    ps.push_str(&format!(
        "Start-Process -FilePath $target -WorkingDirectory $workdir{}\n",
        args_ps
    ));
    ps.push_str("if ($ok) {\n");
    ps.push_str("  Log 'restarted new version'\n");
    ps.push_str("  Start-Sleep -Milliseconds 700\n");
    ps.push_str(&format!(
        "  Remove-Item -LiteralPath '{}' -Recurse -Force -ErrorAction SilentlyContinue\n",
        ps_escape(&upd_dir.display().to_string())
    ));
    ps.push_str("} else {\n");
    ps.push_str(&format!(
        "  Move-Item -LiteralPath '{}' -Destination '{}' -Force -ErrorAction SilentlyContinue\n",
        ps_escape(&staged_path.display().to_string()),
        ps_escape(&staged_path.with_extension("failed.json").display().to_string())
    ));
    ps.push_str("  Log 'update failed; restarted existing version'\n");
    ps.push_str("}\n");

    // Передаём скрипт через -EncodedCommand (UTF-16LE base64): не создаём
    // исполняемый .ps1 в пользовательском %APPDATA% (TOCTOU/подмена файла).
    use base64::Engine as _;
    let mut utf16 = Vec::with_capacity(ps.len() * 2);
    for u in ps.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16);
    let ps_exe = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let ps_exe = if ps_exe.exists() {
        ps_exe
    } else {
        PathBuf::from("powershell")
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new(ps_exe)
            .args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ])
            .creation_flags(crate::util::CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(windows))]
    let _ = &ps_exe;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_newer() {
        assert_eq!(parse_version("v0.8.1"), vec![0, 8, 1]);
        assert!(is_newer("0.8.0", "0.7.0"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0", "0.99.99"));
        assert!(!is_newer("0.7.0", "0.7.0"));
        assert!(!is_newer("0.6.9", "0.7.0"));
        assert!(!is_newer("", "0.7.0"));
    }

    #[test]
    fn default_update_url_is_embedded_github_manifest() {
        assert_eq!(
            DEFAULT_UPDATE_URL,
            "https://raw.githubusercontent.com/myachinfedor/prosvet/main/latest.json"
        );
    }

    #[test]
    fn sha256_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn staged_json_with_bom_is_read() {
        let dir = std::env::temp_dir().join(format!("prosvet_staged_bom_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(update_dir(&dir)).unwrap();
        let json = "{\"version\":\"1.2.3\",\"exe_target\":\"a\",\"exe_new\":\"b\",\"cli_target\":\"c\",\"cli_new\":\"d\",\"cli_present\":false}";
        let mut data = vec![0xEF, 0xBB, 0xBF];
        data.extend_from_slice(json.as_bytes());
        std::fs::write(staged_file(&dir), data).unwrap();
        let st = read_staged(&dir).expect("staged with BOM");
        assert_eq!(st.version, "1.2.3");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_or_wrong_sha_is_rejected() {
        assert!(check_sha("Prosvet.exe", "", b"data").is_err());
        assert!(check_sha("Prosvet.exe", "nothex", b"data").is_err());
        let good = sha256_hex(b"data");
        assert!(check_sha("Prosvet.exe", &good, b"data").is_ok());
        assert!(check_sha("Prosvet.exe", &good, b"other").is_err());
    }

    #[test]
    fn huge_version_component_does_not_wrap_low() {
        let v = parse_version("1.999999999999999999999999999");
        assert_eq!(v[0], 1);
        assert_eq!(v[1], u64::MAX);
        assert!(is_newer("1.999999999999999999999999999", "1.0.12"));
    }
}
