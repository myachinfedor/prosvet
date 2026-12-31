use crate::config::Paths;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Default YouTube WS mode in Flowseal bundle (`ws-disorder`), used when
/// `utils/youtube_ws.enabled` is absent (the default in the upstream repo).
const YT_OPTIONS: &str = "--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"..\\lua\\wssize-retry.lua\"";
const YT_PROFILE: &str = "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero --new";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Strategy {
    /// display name, e.g. "FAKE TLS AUTO ALT3" or "Default"
    pub name: String,
    /// original bat file name
    pub file: String,
    /// short description derived from args
    pub summary: String,
    /// winws2.exe arguments (already expanded, relative to runtime/bin cwd)
    pub args: Vec<String>,
}

/// Parse a Flowseal `general*.bat` file the same way `service.bat` does:
/// take everything after `winws2.exe` on the `start ...` line, glue caret
/// continuation lines, expand placeholders and split into argv tokens.
pub fn parse_bat(text: &str, game_filter: bool) -> Result<Vec<String>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| {
            let t = l.trim_start().to_ascii_lowercase();
            t.starts_with("start ") && t.contains("winws2.exe")
        })
        .ok_or_else(|| "не найдена строка запуска winws2.exe".to_string())?;

    let low = lines[start].to_ascii_lowercase();
    let pos = low.find("winws2.exe").unwrap() + "winws2.exe".len();
    let mut parts: Vec<String> = Vec::new();
    let mut push = |raw: &str| -> bool {
        let s = raw.trim();
        if let Some(stripped) = s.strip_suffix('^') {
            parts.push(stripped.trim().to_string());
            false
        } else {
            parts.push(s.to_string());
            true
        }
    };

    // the exe path is quoted in the bat: `start "..." /min "%BIN%winws2.exe" --args...`
    // the closing quote belongs to the path, not to the arguments (same as service.bat)
    let after_exe = lines[start][pos..].strip_prefix('"').unwrap_or(&lines[start][pos..]);
    let mut terminated = push(after_exe);
    let mut i = start + 1;
    while !terminated && i < lines.len() {
        let l = lines[i];
        i += 1;
        if l.trim().is_empty() {
            continue;
        }
        terminated = push(l);
    }
    if !terminated {
        return Err("команда winws2 не завершена".into());
    }

    let mut cmd = parts.join(" ");
    let gf = if game_filter { "1024-65535" } else { "12" };
    cmd = cmd
        .replace("%BIN%", ".\\")
        .replace("%LISTS%", "..\\lists\\")
        .replace("%LUA%", "..\\lua\\");
    cmd = cmd
        .replace("%GameFilterTCP%", gf)
        .replace("%GameFilterUDP%", gf)
        .replace("%GameFilter%", gf);
    cmd = cmd
        .replace("%YoutubeWSOptions%", YT_OPTIONS)
        .replace("%YoutubeWSProfile%", YT_PROFILE);

    if cmd.contains('%') {
        let snippet = match cmd.find('%') {
            Some(i) => cmd[i..(i + 32).min(cmd.len())].to_string(),
            None => String::new(),
        };
        return Err(format!("неизвестная переменная в команде: {}", snippet));
    }

    let tokens = tokenize(&cmd)?;
    if tokens.is_empty() {
        return Err("пустая команда".into());
    }
    Ok(tokens)
}

/// CRT-like command line splitter (quotes toggle, whitespace splits, quotes are removed).
pub fn tokenize(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut has = false;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_q = !in_q;
                has = true;
            }
            c if c.is_whitespace() && !in_q => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => cur.push(c),
        }
    }
    if in_q {
        return Err("незакрытая кавычка".into());
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn display_name(file_stem: &str) -> String {
    if file_stem == "general" {
        "Default (general)".to_string()
    } else if let Some(inner) = file_stem
        .strip_prefix("general (")
        .and_then(|s| s.strip_suffix(')'))
    {
        inner.trim().to_string()
    } else {
        file_stem.to_string()
    }
}

fn summarize(args: &[String]) -> String {
    let joined = args.join(" ");
    let mut tags: Vec<&str> = Vec::new();
    if joined.contains("quic") {
        tags.push("QUIC");
    }
    if joined.contains("multisplit") || joined.contains("multidisorder") {
        tags.push("SPLIT");
    }
    if joined.contains("hostfakesplit") {
        tags.push("HOSTFAKE");
    }
    if joined.contains("fake:") && !tags.contains(&"HOSTFAKE") {
        tags.push("FAKE");
    }
    if joined.contains("wssize") {
        tags.push("YT-WS");
    }
    let profiles = args.iter().filter(|a| a.as_str() == "--new").count() + 1;
    format!("{} · {} профилей", tags.join(" + "), profiles)
}

pub fn load_library(paths: &Paths, game_filter: bool) -> (Vec<Strategy>, Vec<String>) {
    let dir = paths.strategies();
    let mut list: Vec<Strategy> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let rd = match std::fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("не удалось открыть {}: {}", dir.display(), e));
            return (list, errors);
        }
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let low = file_name.to_ascii_lowercase();
        if !low.starts_with("general") || !low.ends_with(".bat") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{}: {}", file_name, e));
                continue;
            }
        };
        match parse_bat(&text, game_filter) {
            Ok(args) => list.push(Strategy {
                name: display_name(stem),
                file: file_name.to_string(),
                summary: summarize(&args),
                args,
            }),
            Err(e) => errors.push(format!("{}: {}", file_name, e)),
        }
    }
    list.sort_by(|a, b| {
        let da = a.file == "general.bat";
        let db = b.file == "general.bat";
        db.cmp(&da)
            .then_with(|| natural_key(&a.name).cmp(&natural_key(&b.name)))
    });
    (list, errors)
}

fn natural_key(s: &str) -> (String, u32) {
    let lower = s.to_ascii_lowercase();
    match lower.rfind(|c: char| c.is_ascii_digit()) {
        Some(i) => {
            let digits: String = lower[i..]
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let prefix = lower[..i + 1 - digits.len()].to_string();
            (prefix, digits.parse().unwrap_or(0))
        }
        None => (lower, 0),
    }
}

/// Build a ready-to-spawn command for winws2.exe from a strategy.
pub fn winws2_command(paths: &Paths, strat: &Strategy) -> Result<std::process::Command, String> {
    winws2_command_args(paths, &strat.args)
}

/// Команда winws2.exe для произвольного набора аргументов (гибридный конфиг).
pub fn winws2_command_args(
    paths: &Paths,
    args: &[String],
) -> Result<std::process::Command, String> {
    let exe = paths.bin().join("winws2.exe");
    if !exe.exists() {
        return Err(format!("не найден {}", exe.display()));
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(args).current_dir(paths.bin());
    Ok(cmd)
}

/// Группа сервиса профиля winws2 (мультистратегия «профили по сервисам»).
pub fn profile_group(name: &str) -> &'static str {
    match name {
        "Youtube" | "Googlevideo" | "GooglevideoWS" => "google",
        "Discord Voice" | "Discord Media" => "discord",
        "Domain TLS" | "Domain Quic" | "IP TLS" | "IP Quic" => "general",
        "GameFilter TCP" | "GameFilter UDP" => "games",
        _ => "general",
    }
}

pub fn split_new(args: &[String]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for a in args {
        if a == "--new" {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(a.clone());
        }
    }
    out.push(cur);
    out
}

fn join_new(chunks: &[Vec<String>]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        if i > 0 {
            out.push("--new".to_string());
        }
        out.extend(c.iter().cloned());
    }
    out
}

fn seg_name(chunk: &[String]) -> Option<String> {
    chunk.iter().find_map(|a| {
        a.strip_prefix("--name=")
            .map(|s| s.trim_matches('"').trim().to_string())
    })
}

/// Собрать гибридный конфиг compat: глобальные параметры и профили по
/// умолчанию — из основной стратегии; для групп `google` (Youtube/Googlevideo),
/// `discord` (Voice/Media), `general` (Domain/IP TLS/QUIC) и `games` профили
/// заменяются на одноимённые из выбранных стратегий. Недостающие профили
/// выбранной стратегии добавляются, нужные ей `--blob=`/`--lua-init=`
/// доклеиваются в глобальную часть. Пустой overrides = основная стратегия.
pub fn hybrid_args(
    paths: &Paths,
    primary: &Strategy,
    overrides: &std::collections::BTreeMap<String, String>,
    game_filter: bool,
) -> Result<Vec<String>, String> {
    let fresh_primary = load_one(paths, &primary.file, game_filter)?;
    let mut active: Vec<(String, Strategy)> = Vec::new();
    if !overrides.is_empty() {
        let (lib, _) = load_library(paths, game_filter);
        for (group, name) in overrides {
            if name.is_empty() || name == &fresh_primary.name || name == &primary.name {
                continue;
            }
            if !matches!(group.as_str(), "google" | "discord" | "general" | "games") {
                continue;
            }
            if let Some(st) = lib.iter().find(|s| &s.name == name) {
                if let Ok(loaded) = load_one(paths, &st.file, game_filter) {
                    active.push((group.clone(), loaded));
                }
            }
        }
    }
    if active.is_empty() {
        return Ok(fresh_primary.args);
    }
    let mut chunks = split_new(&fresh_primary.args);
    let mut extras: Vec<String> = Vec::new();
    let mut over_profile_maps: Vec<(String, std::collections::HashMap<String, Vec<String>>)> =
        Vec::new();
    for (group, st) in &active {
        let sc = split_new(&st.args);
        let mut profiles = std::collections::HashMap::new();
        for c in &sc {
            match seg_name(c) {
                Some(n) => {
                    profiles.insert(n, c.clone());
                }
                None => {
                    for a in c {
                        if (a.starts_with("--blob=") || a.starts_with("--lua-init="))
                            && !fresh_primary.args.iter().any(|p| p == a)
                            && !extras.iter().any(|p| p == a)
                        {
                            extras.push(a.clone());
                        }
                    }
                }
            }
        }
        over_profile_maps.push((group.clone(), profiles));
    }
    if !extras.is_empty() {
        if let Some(first) = chunks.first_mut() {
            if seg_name(first).is_none() {
                let pos = first
                    .iter()
                    .position(|a| a.starts_with("--template="))
                    .unwrap_or(first.len());
                for (k, e) in extras.into_iter().enumerate() {
                    first.insert(pos + k, e);
                }
            }
        }
    }
    let mut present: std::collections::HashSet<String> = std::collections::HashSet::new();
    for c in chunks.iter() {
        if let Some(n) = seg_name(c) {
            present.insert(n);
        }
    }
    for c in chunks.iter_mut() {
        let Some(name) = seg_name(c) else { continue };
        let group = profile_group(&name);
        if let Some((_, map)) = over_profile_maps.iter().find(|(g, _)| g == group) {
            if let Some(rep) = map.get(&name) {
                *c = rep.clone();
            }
        }
    }
    for (group, map) in &over_profile_maps {
        let mut names: Vec<&String> = map.keys().collect();
        names.sort();
        for n in names {
            if present.contains(n) || profile_group(n) != group {
                continue;
            }
            chunks.push(map[n].clone());
            present.insert(n.clone());
        }
    }
    Ok(join_new(&chunks))
}

/// Проверка выбора «профилей по сервисам» для UI/диагностики: возвращает
/// предупреждения, если выбранная стратегия отсутствует или не имеет профилей
/// для своей группы (тогда останутся профили основной стратегии).
pub fn hybrid_warnings(
    lib: &[Strategy],
    primary_name: &str,
    overrides: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    if !lib.iter().any(|s| s.name == primary_name) {
        out.push(format!(
            "Основная стратегия «{}» не найдена в библиотеке",
            primary_name
        ));
    }
    for group in ["google", "discord", "general", "games"] {
        let Some(name) = overrides.get(group) else {
            continue;
        };
        if name.trim().is_empty() || name == primary_name {
            continue;
        }
        let Some(st) = lib.iter().find(|s| &s.name == name) else {
            out.push(format!(
                "Группа {}: стратегия «{}» не найдена — используется основная",
                group, name
            ));
            continue;
        };
        let has_group_profile = split_new(&st.args)
            .iter()
            .filter_map(|c| seg_name(c))
            .any(|n| profile_group(&n) == group);
        if !has_group_profile {
            out.push(format!(
                "Группа {}: у стратегии «{}» нет профилей этой группы — останутся профили основной",
                group, name
            ));
        }
    }
    out
}

/// Re-read and re-parse one strategy file with the current game-filter setting.
pub fn load_one(paths: &Paths, file: &str, game_filter: bool) -> Result<Strategy, String> {
    let path = paths.strategies().join(file);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("не удалось прочитать {}: {}", file, e))?;
    let mut args = parse_bat(&text, game_filter)?;
    // Подключаем расширенный список заблокированных доменов (Re:filter) туда же,
    // куда Flowseal подключает пользовательский list-general-user.txt
    // (профили Domain TLS / Domain QUIC).
    let user_list = "--hostlist=..\\lists\\list-general-user.txt";
    let extra_list = "--hostlist=..\\lists\\list-extra.txt";
    let builtin_list = "--hostlist=..\\lists\\list-builtin-extra.txt";
    let mut i = 0;
    while i < args.len() {
        if args[i] == user_list && !args.iter().any(|a| a == extra_list) {
            args.insert(i + 1, extra_list.to_string());
            i += 1;
        }
        i += 1;
    }
    // Встроенные домены (SoundCloud и др.) — рядом с list-extra, чтобы не
    // зависеть от обновлений внешних списков.
    if let Some(pos) = args.iter().position(|a| a == extra_list) {
        if !args.iter().any(|a| a == builtin_list) {
            args.insert(pos + 1, builtin_list.to_string());
        }
    }
    let stem = Path::new(file).file_stem().and_then(|s| s.to_str()).unwrap_or(file);
    Ok(Strategy {
        name: display_name(stem),
        file: file.to_string(),
        summary: summarize(&args),
        args,
    })
}

pub fn is_known(paths: &Paths, name: &str) -> bool {
    Path::new(&paths.strategies().join(format!("general ({}).bat", name))).exists()
        || name == "Default (general)"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths() -> Paths {
        let rt = Path::new(env!("CARGO_MANIFEST_DIR")).join("dist").join("Prosvet").join("runtime");
        Paths {
            exe_dir: rt.clone(),
            runtime: rt,
            data_dir: std::env::temp_dir().join("prosvet-test-data"),
        }
    }

    #[test]
    fn parses_all_bundled_strategies() {
        let paths = test_paths();
        let (lib, errs) = load_library(&paths, false);
        assert!(errs.is_empty(), "errors: {:?}", errs);
        assert!(lib.len() >= 20, "too few strategies: {}", lib.len());
        let file_prefixes = [
            "--hostlist=",
            "--hostlist-exclude=",
            "--ipset=",
            "--ipset-exclude=",
            "--lua-init=@",
        ];
        for s in &lib {
            assert!(
                s.args.first().map(|a| a.starts_with("--wf-tcp-out=")).unwrap_or(false),
                "{}: first arg {:?}",
                s.name,
                s.args.first()
            );
            assert!(s.args.iter().all(|a| !a.contains('%')), "{}: unresolved variable", s.name);
            for a in &s.args {
                if let Some(rest) = file_prefixes.iter().find_map(|p| a.strip_prefix(p)) {
                    let p = paths.bin().join(rest);
                    assert!(p.exists(), "{}: missing file {} (arg {})", s.name, p.display(), a);
                }
            }
        }
    }

    #[test]
    fn game_filter_switches_ports() {
        let text = "start \"x\" /min \"%BIN%winws2.exe\" --wf-tcp-out=80,%GameFilterTCP% --wf-udp-out=443,%GameFilterUDP% ^\n\n--lua-init=@\"%LUA%blobs.lua\" ^\n--new ^\n%YoutubeWSProfile%\n";
        let off = parse_bat(text, false).unwrap();
        assert!(off.iter().any(|a| a.contains("80,12")), "{:?}", off);
        let on = parse_bat(text, true).unwrap();
        assert!(on.iter().any(|a| a.contains("80,1024-65535")), "{:?}", on);
        assert!(on.iter().any(|a| a.starts_with("--name=GooglevideoWS")));
    }

    #[test]
    fn tokenizer_handles_embedded_quotes() {
        let toks = tokenize("--a=1 --lua-init=@\"..\\lua\\blobs.lua\" \"--name=Hello world\"").unwrap();
        assert_eq!(toks[0], "--a=1");
        assert_eq!(toks[1], "--lua-init=@..\\lua\\blobs.lua");
        assert_eq!(toks[2], "--name=Hello world");
    }

    #[test]
    fn hybrid_swaps_only_selected_service_profiles() {
        use std::collections::BTreeMap;
        let paths = test_paths();
        let (lib, _) = load_library(&paths, false);
        let primary = lib.iter().find(|s| s.name == "ALT13").expect("ALT13");
        let alt = lib
            .iter()
            .find(|s| {
                s.name != "ALT13"
                    && split_new(&s.args)
                        .iter()
                        .any(|c| seg_name(c).as_deref() == Some("Youtube"))
            })
            .expect("alt strategy with Youtube profile");
        let p_args = load_one(&paths, &primary.file, false).unwrap().args;
        let p_chunks = split_new(&p_args);
        let alt_args = load_one(&paths, &alt.file, false).unwrap().args;
        let alt_chunks = split_new(&alt_args);
        let mut ov = BTreeMap::new();
        ov.insert("google".to_string(), alt.name.clone());
        let h = hybrid_args(&paths, primary, &ov, false).unwrap();
        assert_ne!(h, p_args);
        let h_chunks = split_new(&h);
        let get = |chunks: &[Vec<String>], name: &str| -> Vec<String> {
            chunks
                .iter()
                .find(|c| seg_name(c).as_deref() == Some(name))
                .unwrap_or_else(|| panic!("no profile {} in {:?}", name, chunks))
                .clone()
        };
        // Youtube заменён на профиль из выбранной стратегии
        assert_eq!(
            get(&h_chunks, "Youtube"),
            get(&alt_chunks, "Youtube")
        );
        // Discord Voice и Domain TLS остались из основной
        assert_eq!(
            get(&h_chunks, "Discord Voice"),
            get(&p_chunks, "Discord Voice")
        );
        assert_eq!(
            get(&h_chunks, "Domain TLS"),
            get(&p_chunks, "Domain TLS")
        );
        // глобальные параметры основной на месте
        assert!(h.iter().any(|a| a.starts_with("--wf-tcp-out=")));
        assert!(h.iter().any(|a| a == "--lua-init=@..\\lua\\blobs.lua"));
        // пустые overrides = исходные аргументы основной
        let h0 = hybrid_args(&paths, primary, &BTreeMap::new(), false).unwrap();
        assert_eq!(h0, p_args);
    }

    #[test]
    fn hybrid_warnings_reports_missing_strategy() {
        use std::collections::BTreeMap;
        let paths = test_paths();
        let (lib, _) = load_library(&paths, false);
        let mut ov = BTreeMap::new();
        ov.insert("google".to_string(), "NoSuchStrategy".to_string());
        let w = hybrid_warnings(&lib, "ALT13", &ov);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("NoSuchStrategy"), "{:?}", w);
        let mut ov2 = BTreeMap::new();
        ov2.insert("google".to_string(), "Default (general)".to_string());
        assert!(hybrid_warnings(&lib, "ALT13", &ov2).is_empty());
        assert!(hybrid_warnings(&lib, "ALT13", &BTreeMap::new()).is_empty());
    }
}
