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
}

/// Числовые компоненты версии: "v0.8.1" → [0, 8, 1].
pub fn parse_version(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u64>().ok())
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
    let m: Manifest = serde_json::from_str(&text).map_err(|e| format!("JSON манифеста: {}", e))?;
    if m.version.trim().is_empty() || m.url.trim().is_empty() {
        return Err("в манифесте нет version/url".into());
    }
    Ok(m)
}

fn download(url: &str) -> Result<Vec<u8>, String> {
    let resp = download_agent()
        .get(url)
        .call()
        .map_err(|e| format!("скачивание {}: {}", url, e))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(buf)
}

fn check_sha(label: &str, expected: &str, data: &[u8]) -> Result<(), String> {
    if expected.trim().is_empty() {
        return Ok(());
    }
    let got = sha256_hex(data);
    if !got.eq_ignore_ascii_case(expected.trim()) {
        return Err(format!(
            "{}: SHA-256 не совпал (ожидался {}, получен {})",
            label,
            expected.trim(),
            got
        ));
    }
    Ok(())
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

/// Скачать файлы обновления, проверить SHA-256 и сохранить в data_dir/update.
/// Возвращает сообщение для UI. Замена файлов произойдёт при выходе (spawn_apply).
pub fn download_and_stage(m: &Manifest, data_dir: &Path, app_dir: &Path) -> Result<String, String> {
    let dir = update_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let exe_bytes = download(&m.url)?;
    check_sha("Prosvet.exe", &m.sha256, &exe_bytes)?;
    let exe_new = dir.join("Prosvet.exe.new");
    std::fs::write(&exe_new, &exe_bytes).map_err(|e| e.to_string())?;
    let mut cli_present = false;
    if !m.url_cli.trim().is_empty() {
        let cli_bytes = download(&m.url_cli)?;
        check_sha("Prosvet-cli.exe", &m.sha256_cli, &cli_bytes)?;
        std::fs::write(dir.join("Prosvet-cli.exe.new"), &cli_bytes).map_err(|e| e.to_string())?;
        cli_present = true;
    }
    let staged = Staged {
        version: m.version.clone(),
        exe_target: app_dir.join("Prosvet.exe").display().to_string(),
        exe_new: exe_new.display().to_string(),
        cli_target: app_dir.join("Prosvet-cli.exe").display().to_string(),
        cli_new: dir.join("Prosvet-cli.exe.new").display().to_string(),
        cli_present,
    };
    let json = serde_json::to_string_pretty(&staged).map_err(|e| e.to_string())?;
    std::fs::write(staged_file(data_dir), json).map_err(|e| e.to_string())?;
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
pub fn spawn_apply(data_dir: &Path, pid: u32, start_bypass: bool) -> Result<(), String> {
    let Some(st) = read_staged(data_dir) else {
        return Err("нет загруженного обновления".into());
    };
    if !Path::new(&st.exe_new).exists() {
        return Err("файл обновления не найден".into());
    }
    let dir = update_dir(data_dir);
    let script_path = dir.join("apply_update.ps1");
    let log_path = data_dir.join("update_apply.log");
    let workdir = Path::new(&st.exe_target)
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let mut ps = String::new();
    ps.push_str("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n");
    ps.push_str("$ErrorActionPreference = 'Continue'\n");
    ps.push_str(&format!(
        "$log = '{}'\n",
        ps_escape(&log_path.display().to_string())
    ));
    ps.push_str("function Log($m) { Add-Content -LiteralPath $log -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $m) -Encoding UTF8 }\n");
    ps.push_str(&format!("Log 'apply start pid={}'\n", pid));
    // Ждём завершения основного процесса (не дольше 60 с) без Wait-Process:
    // он есть не во всех PowerShell 5.1 и исключение прерывало бы скрипт.
    ps.push_str(&format!(
        "for ($i = 0; $i -lt 240; $i++) {{ if (-not (Get-Process -Id {} -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep -Milliseconds 250 }}\n",
        pid
    ));
    ps.push_str("Start-Sleep -Milliseconds 500\n");
    // Замена exe с повторами: файл может ещё удерживаться антивирусом/системой.
    ps.push_str("$ok = $false\n");
    ps.push_str(&format!(
        "for ($i = 0; $i -lt 30 -and -not $ok; $i++) {{ try {{ Copy-Item -LiteralPath '{}' -Destination '{}' -Force -ErrorAction Stop; $ok = $true }} catch {{ Start-Sleep -Milliseconds 300 }} }}\n",
        ps_escape(&st.exe_new),
        ps_escape(&st.exe_target)
    ));
    ps.push_str("Log ('exe copied=' + $ok)\n");
    if st.cli_present {
        ps.push_str("$clok = $false\n");
        ps.push_str(&format!(
            "for ($i = 0; $i -lt 30 -and -not $clok; $i++) {{ try {{ Copy-Item -LiteralPath '{}' -Destination '{}' -Force -ErrorAction Stop; $clok = $true }} catch {{ Start-Sleep -Milliseconds 300 }} }}\n",
            ps_escape(&st.cli_new),
            ps_escape(&st.cli_target)
        ));
        ps.push_str("Log ('cli copied=' + $clok)\n");
    }
    ps.push_str("if ($ok) {\n");
    let args = if start_bypass { " -ArgumentList '--start'" } else { "" };
    ps.push_str(&format!(
        "  Start-Process -FilePath '{}' -WorkingDirectory '{}'{}\n",
        ps_escape(&st.exe_target),
        ps_escape(&workdir),
        args
    ));
    ps.push_str("  Log 'restarted'\n");
    ps.push_str("  Start-Sleep -Milliseconds 700\n");
    ps.push_str(&format!(
        "  Remove-Item -LiteralPath '{}' -Recurse -Force -ErrorAction SilentlyContinue\n",
        ps_escape(&dir.display().to_string())
    ));
    ps.push_str("} else { Log 'exe copy failed; update left staged' }\n");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(ps.as_bytes());
    std::fs::write(&script_path, bytes).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script_path)
            .creation_flags(crate::util::CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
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
}
