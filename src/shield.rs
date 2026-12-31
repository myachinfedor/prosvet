//! Щит совместимости: база игр/лаунчеров, определение защищённых процессов,
//! проверка конфликтов списков.
//!
//! `pause = false` — фоновые лаунчеры/сервисы: их не нужно исключать автопаузой
//! (иначе Steam в трее навсегда выключал бы обход), в native-режиме они
//! исключаются по процессу.
//! `pause = true` — игры и приложения, на время работы которых compat-движок
//! приостанавливается, чтобы не мешать им.

use crate::config::Config;
use crate::procs::ProcInfo;

pub struct BuiltinApp {
    pub exes: &'static [&'static str],
    pub title: &'static str,
    pub kind: &'static str,
    pub pause: bool,
    pub domains: &'static [&'static str],
}

pub static BUILTIN: &[BuiltinApp] = &[
    BuiltinApp {
        exes: &["steam.exe", "steamwebhelper.exe", "steamservice.exe", "gameoverlayui.exe"],
        title: "Steam",
        kind: "Лаунчер",
        pause: false,
        domains: &["steampowered.com", "steamstatic.com", "steamcommunity.com", "steamcontent.com"],
    },
    BuiltinApp {
        exes: &["epicgameslauncher.exe", "epicwebhelper.exe"],
        title: "Epic Games Launcher",
        kind: "Лаунчер",
        pause: false,
        domains: &["epicgames.com", "epicgames.dev", "unrealengine.com"],
    },
    BuiltinApp {
        exes: &["battle.net.exe", "agent.exe"],
        title: "Battle.net",
        kind: "Лаунчер",
        pause: false,
        domains: &["battle.net", "blizzard.com"],
    },
    BuiltinApp {
        exes: &["eadesktop.exe", "eaapp.exe", "origin.exe", "eabackgroundservice.exe"],
        title: "EA App",
        kind: "Лаунчер",
        pause: false,
        domains: &["ea.com", "origin.com"],
    },
    BuiltinApp {
        exes: &["upc.exe", "ubisoftconnect.exe", "ubisoftgamelauncher.exe"],
        title: "Ubisoft Connect",
        kind: "Лаунчер",
        pause: false,
        domains: &["ubisoft.com", "ubi.com"],
    },
    BuiltinApp {
        exes: &["galaxyclient.exe", "galaxyclienthelper.exe", "gog.exe"],
        title: "GOG Galaxy",
        kind: "Лаунчер",
        pause: false,
        domains: &["gog.com", "gogalaxy.com"],
    },
    BuiltinApp {
        exes: &["rockstargameslauncher.exe", "rockstarlauncher.exe"],
        title: "Rockstar Launcher",
        kind: "Лаунчер",
        pause: false,
        domains: &["rockstargames.com"],
    },
    BuiltinApp {
        exes: &["riotclientservices.exe", "riotclient.exe"],
        title: "Riot Client",
        kind: "Лаунчер",
        pause: false,
        domains: &["riotgames.com", "riotclient.com"],
    },
    BuiltinApp {
        exes: &["xboxapp.exe", "xboxpcapp.exe"],
        title: "Xbox",
        kind: "Лаунчер",
        pause: false,
        domains: &["xboxlive.com", "xbox.com"],
    },
    // Игры в базовый щит не входят: пользователь добавляет нужные игры/приложения
    // вручную на экране «Совместимость» (по процессу или имени exe).
];

#[derive(Clone, Debug)]
pub struct ProtectedHit {
    pub pid: u32,
    pub exe: String,
    pub title: String,
    pub kind: String,
    /// true → на время работы приложения compat-обход приостанавливается
    pub pause: bool,
}

/// Match a single process against the builtin launchers + user list.
/// Игры по папке установки больше не определяются автоматически — только
/// встроенные лаунчеры и явно добавленные пользователем exe.
pub fn match_process(p: &ProcInfo, cfg: &Config) -> Option<(String, String, bool)> {
    let exe = p.exe_lower();
    if exe.is_empty() || exe == "prosvet.exe" || exe == "prosvet-cli.exe" {
        return None;
    }
    if cfg.protected_apps.iter().any(|u| u.eq_ignore_ascii_case(&exe)) {
        return Some((exe, "Добавлено вручную".to_string(), true));
    }
    for app in BUILTIN {
        if app.exes.iter().any(|e| e.eq_ignore_ascii_case(&exe)) {
            return Some((exe, app.kind.to_string(), app.pause));
        }
    }
    None
}

/// Быстрая проверка «процесс под щитом» по имени exe (для native-движка,
/// где поток исключается до любых правил desync). Учитывает встроенные
/// лаунчеры и пользовательские protected_apps.
pub fn is_protected_exe(exe_lower: &str, cfg: &Config) -> bool {
    match_process(
        &ProcInfo {
            pid: 0,
            name: exe_lower.to_string(),
            path: None,
        },
        cfg,
    )
    .is_some()
}

/// All currently running protected processes, unique by exe name.
pub fn running_protected(all: &[ProcInfo], cfg: &Config) -> Vec<ProtectedHit> {
    let mut seen = std::collections::HashSet::new();
    let mut hits = Vec::new();
    for p in all {
        if let Some((exe, kind, pause)) = match_process(p, cfg) {
            if !seen.insert(exe.clone()) {
                continue;
            }
            let title = BUILTIN
                .iter()
                .find(|a| a.exes.iter().any(|e| e.eq_ignore_ascii_case(&exe)))
                .map(|a| a.title.to_string())
                .unwrap_or_else(|| {
                    if kind == "Добавлено вручную" {
                        exe.clone()
                    } else {
                        exe.trim_end_matches(".exe").to_string()
                    }
                });
            hits.push(ProtectedHit {
                pid: p.pid,
                exe,
                title,
                kind,
                pause,
            });
        }
    }
    hits.sort_by(|a, b| b.pause.cmp(&a.pause).then_with(|| a.title.cmp(&b.title)));
    hits
}

/// Number of applications under the shield (builtin base + user-added).
pub fn protected_total(cfg: &Config) -> usize {
    let mut total = BUILTIN.len();
    for u in &cfg.protected_apps {
        let known = BUILTIN
            .iter()
            .any(|a| a.exes.iter().any(|e| e.eq_ignore_ascii_case(u)));
        if !known {
            total += 1;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_contains_only_launchers() {
        assert!(!BUILTIN.is_empty());
        for app in BUILTIN {
            assert!(!app.pause, "{} must not auto-pause", app.title);
            assert_eq!(app.kind, "Лаунчер", "{} must be a launcher", app.title);
        }
        // игр в базовом списке нет
        for game in ["fallout76.exe", "gta5.exe", "destiny2.exe", "league of legends.exe"] {
            assert!(!BUILTIN.iter().any(|a| a.exes.iter().any(|e| e.eq_ignore_ascii_case(game))));
        }
    }

    #[test]
    fn manual_games_are_protected_but_not_auto_detected() {
        let cfg = Config::default();
        let mut p = ProcInfo { pid: 1, name: "mygame.exe".into(), path: Some("C:\\Games\\MyGame\\mygame.exe".into()) };
        assert!(match_process(&p, &cfg).is_none());
        p.name = "steam.exe".into();
        assert!(match_process(&p, &cfg).is_some());
        let mut cfg2 = Config::default();
        cfg2.protected_apps.push("mygame.exe".into());
        p.name = "mygame.exe".into();
        let hit = match_process(&p, &cfg2).expect("manual protected");
        assert!(hit.2, "manually added apps pause in compat");
    }
}

/// Count entries of domain lists that intersect protected apps' domains.
pub fn count_conflicts(domain_lines: &[String]) -> usize {
    let mut count = 0;
    for raw in domain_lines {
        let line = raw.trim().trim_start_matches('^').to_ascii_lowercase();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for app in BUILTIN {
            // совпадение по границе метки: сам домен или его поддомен
            if app
                .domains
                .iter()
                .any(|d| line == *d || line.ends_with(&format!(".{}", d)))
            {
                count += 1;
                break;
            }
        }
    }
    count
}
