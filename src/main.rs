#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use prosvet::ui::{App, LaunchOpts};

/// Один экземпляр приложения на сессию (иначе два контроллера будут конфликтовать
/// за winws2). Возвращает HANDLE мьютекса, который нужно держать до выхода.
fn acquire_single_instance() -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\ProsvetSingleton\0".encode_utf16().collect();
    unsafe {
        match CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
            Ok(h) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(h);
                    None
                } else {
                    Some(h)
                }
            }
            Err(_) => None,
        }
    }
}

/// Показать окно уже запущенного экземпляра (повторный запуск ярлыка).
fn show_existing_window() {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };
    unsafe {
        for title in ["Просвет", "Prosvet"] {
            let w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
            if let Ok(h) = FindWindowW(None, PCWSTR(w.as_ptr())) {
                if !h.0.is_null() {
                    let _ = ShowWindow(h, SW_RESTORE);
                    let _ = SetForegroundWindow(h);
                    return;
                }
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    // Фоновый сторож системного DNS (запускается самим Prosvet при включении
    // локального DNS-прокси 127.0.0.1:53): после выхода приложения возвращает
    // удалённые DoH-серверы, чтобы интернет не остался без DNS.
    if let Some(pos) = args.iter().position(|a| a == "--dns-watchdog") {
        let pid = args
            .get(pos + 1)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        prosvet::doh::watchdog_run(pid);
        return Ok(());
    }
    // Небольшая ретрай-петля: при перезапуске с UAC старый процесс может ещё
    // несколько миллисекунд держать мьютекс.
    // При перезапуске с повышением прав (--elevated) старый экземпляр ещё
    // завершает backend и держит мьютекс — ждём его выхода дольше. Обычный
    // повторный запуск при уже работающем Просвете выходит почти сразу.
    let relaunch = args.iter().any(|a| a == "--elevated");
    let tries = if relaunch { 25 } else { 2 };
    let mut instance = None;
    for i in 0..tries {
        instance = acquire_single_instance();
        if instance.is_some() {
            break;
        }
        if i + 1 < tries {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    }
    let _instance = match instance {
        Some(h) => h,
        None => {
            // Просвет уже запущен (возможно, свёрнут в трей) — показываем окно.
            show_existing_window();
            return Ok(());
        }
    };
    let start = args.iter().any(|a| a == "--start");
    let minimized = args.iter().any(|a| a == "--minimized");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--runtime" {
            if let Some(v) = args.get(i + 1) {
                std::env::set_var("PROSVET_RUNTIME", v);
            }
        }
        if args[i] == "--data" {
            if let Some(v) = args.get(i + 1) {
                std::env::set_var("PROSVET_DATA", v);
            }
        }
        i += 1;
    }

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_inner_size([1320.0, 860.0])
        .with_min_inner_size([1040.0, 700.0])
        .with_transparent(true)
        .with_title("Просвет");
    // Иконка окна / панели задач — фирменный знак «Просвет» (градиентный квадрат с молнией),
    // а не стандартная «e» от egui.
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-128.png")) {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Просвет",
        options,
        Box::new(move |cc| {
            Ok(Box::new(App::new(
                cc,
                LaunchOpts { start, minimized },
            )))
        }),
    )
}
