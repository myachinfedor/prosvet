use prosvet::config::{Config, Paths};
use prosvet::probe;
use prosvet::procs;
use prosvet::shield;
use prosvet::strategies;
use prosvet::{lists, util};
use std::path::PathBuf;
use std::time::Duration;

fn paths_with_runtime(rt: &str) -> Paths {
    let runtime = PathBuf::from(rt);
    let data_dir = std::env::temp_dir().join("prosvet-cli-data");
    Paths {
        exe_dir: runtime.clone(),
        runtime,
        data_dir,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    if cmd == "warp-reg" {
        let dir = args.get(1).map(PathBuf::from).unwrap_or_else(|| {
            std::env::var_os("PROSVET_DATA")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("APPDATA")
                        .map(|a| PathBuf::from(a).join("Prosvet"))
                })
                .unwrap_or_else(|| std::env::temp_dir().join("prosvet-warp"))
        });
        match prosvet::warp_tunnel::load_or_register(&dir) {
            Ok(c) => println!(
                "warp config: endpoint={} addr={} reserved={:?} device={}",
                c.endpoint, c.address_v4, c.reserved, c.device_id
            ),
            Err(e) => {
                println!("warp reg error: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }
    if cmd == "warp-check" {
        let dir = args.get(1).map(PathBuf::from).unwrap_or_else(|| {
            std::env::var_os("PROSVET_DATA")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("APPDATA")
                        .map(|a| PathBuf::from(a).join("Prosvet"))
                })
                .unwrap_or_else(|| std::env::temp_dir().join("prosvet-warp"))
        });
        match prosvet::warp_tunnel::check_connection(&dir) {
            Ok(msg) => println!("WARPCHECK_OK {}", msg),
            Err(e) => {
                println!("WARPCHECK_FAIL {}", e);
                std::process::exit(1);
            }
        }
        return;
    }
    match cmd {
        "parse" | "args" | "try" | "stats" | "update" | "add" | "shields" | "sniff" | "intercept" => {
            let rt = args.get(1).cloned().unwrap_or_else(|| {
                let exe = std::env::current_exe().unwrap();
                exe.parent()
                    .unwrap()
                    .join("runtime")
                    .display()
                    .to_string()
            });
            let paths = paths_with_runtime(&rt);
            match cmd {
                "parse" => {
                    let (lib, errs) = strategies::load_library(&paths, false);
                    println!("parsed {} strategies, {} errors", lib.len(), errs.len());
                    for s in &lib {
                        println!(
                            "- {:<26} {} args, {} | {}",
                            s.name,
                            s.args.len(),
                            s.file,
                            s.summary
                        );
                    }
                    for e in &errs {
                        println!("ERROR: {}", e);
                    }
                    let bad: Vec<&str> = lib
                        .iter()
                        .filter(|s| !s.args.first().map(|a| a.starts_with("--wf-")).unwrap_or(false))
                        .map(|s| s.name.as_str())
                        .collect();
                    println!("unexpected leading args: {:?}", bad);
                }
                "args" => {
                    let name = args.get(2).cloned().unwrap_or_default();
                    let (lib, _) = strategies::load_library(&paths, false);
                    match lib.iter().find(|s| s.name.eq_ignore_ascii_case(&name) || s.file == name) {
                        Some(s) => {
                            let fresh = strategies::load_one(&paths, &s.file, false).unwrap_or_else(|_| s.clone());
                            println!("strategy: {} ({})", s.name, s.file);
                            println!("exe: {}", paths.bin().join("winws2.exe").display());
                            println!("cwd: {}", paths.bin().display());
                            for a in &fresh.args {
                                println!("  [{}]", a);
                            }
                            let extra = fresh.args.iter().filter(|a| a.as_str() == "--hostlist=..\\lists\\list-extra.txt").count();
                            println!("extra hostlist injected: {} times", extra);
                        }
                        None => println!("strategy not found: {}", name),
                    }
                }
                "try" => {
                    let name = args.get(2).cloned().unwrap_or_default();
                    let (lib, _) = strategies::load_library(&paths, false);
                    let strat = match lib
                        .iter()
                        .find(|s| s.name.eq_ignore_ascii_case(&name) || s.file == name)
                    {
                        Some(s) => s.clone(),
                        None => {
                            println!("strategy not found");
                            return;
                        }
                    };
                    let log = paths.data_dir.join("logs").join("engine.log");
                    let _ = std::fs::create_dir_all(log.parent().unwrap());
                    let fresh = strategies::load_one(&paths, &strat.file, false).unwrap();
                    let mut c = strategies::winws2_command(&paths, &fresh).unwrap();
                    use std::os::windows::process::CommandExt;
                    let out = std::fs::File::create(&log).unwrap();
                    let err = out.try_clone().unwrap();
                    let mut child = c
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::from(out))
                        .stderr(std::process::Stdio::from(err))
                        .creation_flags(util::CREATE_NO_WINDOW)
                        .spawn()
                        .expect("spawn winws2");
                    std::thread::sleep(Duration::from_millis(1800));
                    let st = child.try_wait();
                    println!("after 1.8s try_wait: {:?}", st);
                    let _ = child.kill();
                    let _ = child.wait();
                    let text = std::fs::read_to_string(&log).unwrap_or_default();
                    let clean: String = text
                        .chars()
                        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
                        .collect();
                    println!("--- engine log ---\n{}", util::truncate_chars(clean.trim(), 1800));
                }
                "stats" => {
                    let st = lists::compute_stats(&paths);
                    println!("domains={} ips={} files={} bytes={} conflicts={} updated={:?}",
                        st.domains, st.ips, st.files, st.total_bytes, st.conflicts, st.updated);
                    for f in &st.per_file {
                        println!("  {:<22} domains={:<7} ips={:<8} bytes={}", f.file, f.domains, f.ips, f.bytes);
                    }
                    let cfg = Config::default();
                    println!("protected_total={}", shield::protected_total(&cfg));
                }
                "update" => match lists::update_lists(&paths) {
                    Ok(st) => println!(
                        "updated: domains={} ips={} conflicts={} updated={:?}",
                        st.domains, st.ips, st.conflicts, st.updated
                    ),
                    Err(e) => println!("update error: {}", e),
                },
                "add" => {
                    let d = args.get(2).cloned().unwrap_or_default();
                    match lists::add_user_domain(&paths, &d) {
                        Ok(()) => println!("added {}", d),
                        Err(e) => println!("error: {}", e),
                    }
                }
                "intercept" => {
                    // ЭКСПЕРИМЕНТАЛЬНЫЙ native-режим (WinDivert flags=0): ALT13-профили
                    // (Domain TLS/HTTP, Googlevideo, Youtube, IP Quic, Discord Voice).
                    let routing = prosvet::planner::NativeRouting::load(&paths.runtime);
                    let blobs = prosvet::planner::Alt13Blobs::load(&paths.runtime);
                    let mut opts = prosvet::planner::PlanOpts::from_env();
                    // Стратегия Flowseal в native-виде: основная + per-group overrides.
                    let main_strat = std::env::var("PROSVET_NATIVE_STRATEGY").unwrap_or_default();
                    let group_spec = std::env::var("PROSVET_GROUP_STRATEGIES").unwrap_or_default();
                    if !main_strat.trim().is_empty() || !group_spec.trim().is_empty() {
                        let (lib, _) = strategies::load_library(&paths, false);
                        let resolve = |name: &str| -> Option<&strategies::Strategy> {
                            let n = name.trim();
                            lib.iter().find(|s| {
                                s.file.eq_ignore_ascii_case(n) || s.name.eq_ignore_ascii_case(n)
                            })
                        };
                        if let Some(st) = resolve(&main_strat) {
                            opts.strategy =
                                Some(prosvet::native_strategy::NativeStrategy::parse(&st.args));
                        }
                        for pair in group_spec.split(';') {
                            if let Some((g, name)) = pair.split_once('=') {
                                if let Some(st) = resolve(name) {
                                    opts.group_strategies.insert(
                                        g.trim().to_string(),
                                        prosvet::native_strategy::NativeStrategy::parse(&st.args),
                                    );
                                }
                            }
                        }
                    }
                    // реальный конфиг пользователя (%APPDATA%\Prosvet): щит и
                    // список защищённых приложений для жёсткого исключения по процессу
                    // Конфиг щита берём из того же каталога данных, что и backend
                    // (PROSVET_DATA), иначе портативный режим/тесты читают чужой профиль.
                    let user_data = std::env::var_os("PROSVET_DATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            std::env::var_os("APPDATA")
                                .map(PathBuf::from)
                                .unwrap_or_default()
                                .join("Prosvet")
                        });
                    let cfg: Config = prosvet::config::load(&user_data);
                    let dll = paths.bin().join("WinDivert.dll");
                    let filter = args
                        .get(2)
                        .cloned()
                        .unwrap_or_else(|| prosvet::native_engine::INTERCEPT_FILTER.to_string());
                    println!(
                        "intercept: elevated={} general={} google={} googlevideo={} ipset={} blobs(sochi={} stun2={} g2={} quic={} discord={}) ttl={} tls_profile={} autottl={:?} shield={} filter={:?}",
                        procs::is_elevated(),
                        routing.general.len(),
                        routing.google.len(),
                        routing.googlevideo.len(),
                        routing.ipset.len(),
                        blobs.sochi.len(),
                        blobs.stun2.len(),
                        blobs.tls_google2.len(),
                        blobs.quic_google.len(),
                        blobs.active_discord.len(),
                        opts.fake_ttl,
                        opts.tls_profile.id(),
                        opts.autottl,
                        cfg.shield_enabled,
                        filter
                    );
                    {
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                    }
                    let res = prosvet::native_engine::run_intercept(
                        &dll,
                        &filter,
                        &routing,
                        &blobs,
                        &opts,
                        &cfg,
                        |st| {
                            println!(
                                "progress: packets={} bypassed={} passed={} errors={} desync_packets={} skip_shield={} autottl={} ttl={} [tls={} googlevideo={} youtube={} domain_quic={} ip_quic={} discord={} ip_tls={} telegram={} dot={}]",
                                st.packets,
                                st.bypassed,
                                st.passed,
                                st.errors,
                                st.desync_packets,
                                st.protected_skipped,
                                st.autottl_flows,
                                st.autottl_last_ttl,
                                st.by_domain_tls,
                                st.by_googlevideo,
                                st.by_youtube,
                                st.by_domain_quic,
                                st.by_ip_quic,
                                st.by_discord_voice,
                                st.by_ip_tls,
                                st.by_telegram,
                                st.by_dot
                            );
                            use std::io::Write;
                            let _ = std::io::stdout().flush();
                        },
                    );
                    match res {
                        Ok(st) => println!("intercept done: {:?}", st),
                        Err(e) => println!("intercept error: {}", e),
                    }
                }
                "sniff" => {
                    // native-движок, режим наблюдения: WinDivert SNIFF + разбор TLS/QUIC
                    let mut text = String::new();
                    for f in ["list-extra.txt", "list-general.txt", "list-google.txt"] {
                        if let Ok(t) = std::fs::read_to_string(paths.lists().join(f)) {
                            text.push_str(&t);
                            text.push('\n');
                        }
                    }
                    let matcher = prosvet::native::DomainMatcher::from_lines(&text);
                    let dll = paths.bin().join("WinDivert.dll");
                    let filter = args
                        .get(2)
                        .cloned()
                        .unwrap_or_else(|| prosvet::native_engine::SNIFF_FILTER.to_string());
                    let max_packets: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(20000);
                    let idle_timeout: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(4000);
                    println!(
                        "sniff: elevated={} domains={} dll={} filter={:?} max={} timeout_ms={}",
                        procs::is_elevated(),
                        matcher.len(),
                        dll.display(),
                        filter,
                        max_packets,
                        idle_timeout
                    );
                    match prosvet::native_engine::sniff_timed(&dll, &filter, max_packets, idle_timeout, &matcher) {
                        Ok(st) => println!("sniff ok: {:?}", st),
                        Err(e) => println!("sniff error: {}", e),
                    }
                }
                "shields" => {
                    println!("elevated={}", procs::is_elevated());
                    let cfg = Config::default();
                    let ps = procs::enumerate_processes();
                    println!("processes={} protected_total={}", ps.len(), shield::protected_total(&cfg));
                    for h in shield::running_protected(&ps, &cfg) {
                        println!("  hit: pid={} exe={} title={} kind={}", h.pid, h.exe, h.title, h.kind);
                    }
                }
                _ => {}
            }
        }
        "procs" => {
            println!("elevated={}", procs::is_elevated());
            let ps = procs::enumerate_processes();
            println!("processes={}", ps.len());
            for p in procs::user_facing_processes(&ps).into_iter().take(40) {
                println!("  {:>6}  {:<28} {}", p.pid, p.name, p.path.unwrap_or_default());
            }
        }
        "probe" => {
            let user_data = std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join("Prosvet");
            let cfg: Config = prosvet::config::load(&user_data);
            prosvet::doh::init_meta_cache(&user_data);
            let use_doh = cfg.doh_enabled
                || std::env::var("PROSVET_DOH").map(|v| v == "1").unwrap_or(false);
            let hosts: Vec<(String, String)> = if args.len() > 1 {
                args[1..].iter().map(|h| (h.clone(), h.clone())).collect()
            } else {
                probe::TARGETS
                    .iter()
                    .map(|t| (t.name.to_string(), t.host.to_string()))
                    .collect()
            };
            println!("probe: doh={}", use_doh);
            let timeout_ms = if use_doh { 4000 } else { 2500 };
            for (name, host) in hosts {
                match probe::probe_host_ex(&host, timeout_ms, use_doh) {
                    Ok(ms) => println!("OK   {:<14} {:<28} {} ms", name, host, ms),
                    Err(e) => println!("FAIL {:<14} {:<28} {}", name, host, e),
                }
            }
        }
        "hosts" => {
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_default();
            let runtime = std::env::var_os("PROSVET_RUNTIME")
                .map(PathBuf::from)
                .unwrap_or_else(|| exe_dir.join("runtime"));
            let paths = Paths {
                exe_dir,
                runtime,
                data_dir: std::env::var_os("PROSVET_DATA")
                    .map(PathBuf::from)
                    .unwrap_or_default(),
            };
            match args.get(1).map(|s| s.as_str()).unwrap_or("status") {
                "apply" => match lists::apply_hosts(&paths) {
                    Ok(n) => println!("hosts applied: {} записей", n),
                    Err(e) => {
                        println!("hosts error: {}", e);
                        std::process::exit(1);
                    }
                },
                "remove" => match lists::remove_hosts() {
                    Ok(()) => println!("hosts block removed"),
                    Err(e) => {
                        println!("hosts error: {}", e);
                        std::process::exit(1);
                    }
                },
                _ => println!("hosts applied={}", lists::hosts_applied()),
            }
        }
        "doh" => {
            let user_data = std::env::var_os("PROSVET_DATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("APPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_default()
                        .join("Prosvet")
                });
            let cfg: Config = prosvet::config::load(&user_data);
            prosvet::doh::init_meta_cache(&user_data);
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "resolve" => {
                    let host = args.get(2).cloned().unwrap_or_default();
                    match prosvet::doh::resolve_a(&host) {
                        Ok(ips) => {
                            let v: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                            println!("DoH {} -> {}", host, v.join(", "));
                        }
                        Err(e) => {
                            println!("DoH error: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "on" => match prosvet::doh::apply_system(&user_data) {
                    Ok(msg) => {
                        let mut c = cfg.clone();
                        c.doh_enabled = true;
                        let _ = prosvet::config::save(&user_data, &c);
                        println!("{}", msg);
                    }
                    Err(e) => {
                        println!("doh error: {}", e);
                        std::process::exit(1);
                    }
                },
                "off" => match prosvet::doh::revert_system(&user_data) {
                    Ok(msg) => {
                        let mut c = cfg.clone();
                        c.doh_enabled = false;
                        let _ = prosvet::config::save(&user_data, &c);
                        println!("{}", msg);
                    }
                    Err(e) => {
                        println!("doh error: {}", e);
                        std::process::exit(1);
                    }
                },
                _ => println!(
                    "doh_enabled={} backup={} elevated={}",
                    cfg.doh_enabled,
                    prosvet::doh::backup_path(&user_data).exists(),
                    procs::is_elevated()
                ),
            }
        }
        "appupdate" => {
            let data = std::env::var_os("PROSVET_DATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("APPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_default()
                        .join("Prosvet")
                });
            let cfg: Config = prosvet::config::load(&data);
            // Ссылка автообновления вшита в приложение (GitHub-манифест), не меняется.
            let url = prosvet::update::DEFAULT_UPDATE_URL.to_string();
            let _ = &cfg;
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("check");
            match sub {
                "check" => match prosvet::update::fetch_manifest(&url) {
                    Ok(m) => {
                        println!(
                            "current={} remote={} available={} notes={}",
                            prosvet::VERSION,
                            m.version,
                            prosvet::update::is_newer(&m.version, prosvet::VERSION),
                            m.notes
                        );
                    }
                    Err(e) => {
                        println!("update error: {}", e);
                        std::process::exit(1);
                    }
                },
                "download" => match prosvet::update::fetch_manifest(&url) {
                    Ok(m) => {
                        if !prosvet::update::is_newer(&m.version, prosvet::VERSION) {
                            println!("already latest ({})", prosvet::VERSION);
                        } else {
                            let exe_dir = std::env::current_exe()
                                .ok()
                                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                                .unwrap_or_default();
                            match prosvet::update::download_and_stage(&m, &data, &exe_dir) {
                                Ok(msg) => println!("{} (data={})", msg, data.display()),
                                Err(e) => {
                                    println!("update error: {}", e);
                                    std::process::exit(1);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        println!("update error: {}", e);
                        std::process::exit(1);
                    }
                },
                _ => println!("appupdate check|download"),
            }
        }
        // End-to-end проверка встроенного Telegram-прокси: tg-check <127.0.0.1:port> <secret>.
        // Шлёт настоящий MTProto req_pq_multi через локальный слушатель и ждёт resPQ.
        "tg-check" => {
            let addr: std::net::SocketAddr = match args.get(1).and_then(|s| s.parse().ok()) {
                Some(a) => a,
                None => {
                    println!("TGCHECK_FAIL bad addr");
                    std::process::exit(2);
                }
            };
            // Секрет лучше передавать через окружение (не виден в списке процессов).
            let secret = args
                .get(2)
                .cloned()
                .or_else(|| std::env::var("PROSVET_TG_SECRET").ok())
                .unwrap_or_default();
            let line = format!(
                "tg-ws-proxy --host 127.0.0.1 --port {} --secret {}",
                addr.port(),
                secret.trim()
            );
            let mut tcfg = match tg_ws_proxy_rs::config::Config::try_from_cli_line(&line) {
                Ok(c) => c,
                Err(e) => {
                    println!("TGCHECK_FAIL config: {}", e);
                    std::process::exit(2);
                }
            };
            tcfg.cf_domains.clear();
            tcfg.cf_worker_domains.clear();
            tcfg.check = true;
            tcfg.check_listener = true;
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    println!("TGCHECK_FAIL runtime: {}", e);
                    std::process::exit(2);
                }
            };
            let outbound = tg_ws_proxy_rs::outbound::OutboundConnector::direct();
            let ok = rt.block_on(async {
                tg_ws_proxy_rs::check::run_check_with_outbound(&tcfg, &outbound, Some(addr)).await
            });
            println!("{}", if ok { "TGCHECK_OK" } else { "TGCHECK_FAIL" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        // Сбор диагностики из консоли (то же, что кнопка в Настройках → О программе).
        "diag" => {
            let user_data = std::env::var_os("PROSVET_DATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("APPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_default()
                        .join("Prosvet")
                });
            let cfg: Config = prosvet::config::load(&user_data);
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_default();
            let runtime = std::env::var_os("PROSVET_RUNTIME")
                .map(PathBuf::from)
                .unwrap_or_else(|| exe_dir.join("runtime"));
            let paths = Paths {
                exe_dir,
                runtime,
                data_dir: user_data.clone(),
            };
            let history: Vec<prosvet::backend::HistoryEntry> =
                std::fs::read_to_string(user_data.join("switch_history.json"))
                    .ok()
                    .and_then(|s| {
                        serde_json::from_str(s.trim_start_matches('\u{feff}')).ok()
                    })
                    .unwrap_or_default();
            let input = prosvet::diag::DiagInput {
                cfg: &cfg,
                report: None,
                history: &history,
                summary: format!("version={}\n(CLI diagnostics)", prosvet::VERSION),
                events: Vec::new(),
            };
            match prosvet::diag::collect(&paths, &input) {
                Ok(p) => println!("diag: {}", p),
                Err(e) => {
                    println!("diag error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "autostart" => {
            println!("enabled={}", util::autostart_enabled());
            if args.get(1).map(|s| s.as_str()) == Some("on") {
                println!("{:?}", util::set_autostart(true, true));
            } else if args.get(1).map(|s| s.as_str()) == Some("off") {
                println!("{:?}", util::set_autostart(false, false));
            }
        }
        _ => {
            println!("prosvet-cli commands: parse|args|try|stats|update|appupdate check|download|add|shields|procs|probe|doh|hosts|tg-check|diag|warp-reg|warp-check|sniff|intercept|autostart [on|off] (runtime_dir for parse/args/try/sniff/intercept)");
        }
    }
}
