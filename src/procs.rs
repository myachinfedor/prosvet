//! Process enumeration, elevation helpers — raw Win32 via the `windows` crate.

use crate::util::CREATE_NO_WINDOW;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Жив ли процесс с данным pid (сторож дочерних туннелей/движков).
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        // SYNCHRONIZE нужен для WaitForSingleObject (0x00100000).
        let access = windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS(
            PROCESS_QUERY_LIMITED_INFORMATION.0 | 0x0010_0000,
        );
        let h = match OpenProcess(access, false, pid) {
            Ok(h) => h,
            Err(_) => {
                // Отказ в доступе (например, защищённый/повышенный процесс) не
                // означает, что процесс мёртв — считаем живым; остальные ошибки
                // (неверный PID) — процесса нет.
                let err = windows::Win32::Foundation::GetLastError();
                return err == windows::Win32::Foundation::ERROR_ACCESS_DENIED;
            }
        };
        // WaitForSingleObject(0) различает «жив» и «завершился с кодом 259».
        let alive = windows::Win32::System::Threading::WaitForSingleObject(h, 0)
            == windows::Win32::Foundation::WAIT_TIMEOUT;
        let _ = CloseHandle(h);
        alive
    }
}

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
}

impl ProcInfo {
    pub fn exe_lower(&self) -> String {
        self.name.to_ascii_lowercase()
    }
}

unsafe fn handle_to_string(h: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut len: u32 = buf.len() as u32;
    let pw = PWSTR(buf.as_mut_ptr());
    match QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, pw, &mut len) {
        Ok(()) => Some(String::from_utf16_lossy(&buf[..len as usize])),
        Err(_) => None,
    }
}

pub fn enumerate_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    unsafe {
        let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) => h,
            Err(_) => return out,
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let name_end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);
                let pid = entry.th32ProcessID;
                let mut path = None;
                if pid != 0 {
                    if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        path = handle_to_string(h);
                        let _ = CloseHandle(h);
                    }
                }
                out.push(ProcInfo { pid, name, path });
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

/// Выровненный (8 байт) буфер для Win32-таблиц: `Vec<u8>` имеет выравнивание 1,
/// и кастовать его к структурам с u32/u64 — формально UB.
struct Align8(Vec<u64>);

impl Align8 {
    fn zeroed(bytes: usize) -> Self {
        Align8(vec![0u64; (bytes + 7) / 8])
    }
    fn len_bytes(&self) -> usize {
        self.0.len() * 8
    }
    fn as_mut_ptr<T>(&mut self) -> *mut T {
        self.0.as_mut_ptr() as *mut T
    }
    fn as_ptr<T>(&self) -> *const T {
        self.0.as_ptr() as *const T
    }
}

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

/// PID процесса, владеющего локальным UDP-портом (GetExtendedUdpTable,
/// UDP_TABLE_OWNER_PID) — сначала IPv4-таблица, затем IPv6/dual-stack.
/// None — порт не найден/нет прав.
pub fn udp_owner_pid(local_port: u16) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    if local_port == 0 {
        return None;
    }
    unsafe {
        let no_order = windows::Win32::Foundation::BOOL(0);
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(None, &mut size, no_order, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if size as usize >= std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
            let mut buf = Align8::zeroed(size as usize);
            let rc = GetExtendedUdpTable(
                Some(buf.as_mut_ptr::<core::ffi::c_void>()),
                &mut size,
                no_order,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc == 0 {
                let table = &*buf.as_ptr::<MIB_UDPTABLE_OWNER_PID>();
                let max_n = buf.len_bytes().saturating_sub(4) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                let n = (table.dwNumEntries as usize).min(max_n);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), n);
                for row in rows {
                    // dwLocalPort хранится в сетевом порядке байт в младших 16 битах
                    let port = u16::from_be(row.dwLocalPort as u16);
                    if port == local_port {
                        return Some(row.dwOwningPid);
                    }
                }
            }
        }
        // IPv6 / dual-stack сокеты
        let mut size6: u32 = 0;
        let _ = GetExtendedUdpTable(None, &mut size6, no_order, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        if size6 as usize >= std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() {
            let mut buf = Align8::zeroed(size6 as usize);
            let rc = GetExtendedUdpTable(
                Some(buf.as_mut_ptr::<core::ffi::c_void>()),
                &mut size6,
                no_order,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc == 0 {
                let table = &*buf.as_ptr::<MIB_UDP6TABLE_OWNER_PID>();
                let max_n = buf.len_bytes().saturating_sub(4) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                let n = (table.dwNumEntries as usize).min(max_n);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), n);
                for row in rows {
                    let port = u16::from_be(row.dwLocalPort as u16);
                    if port == local_port {
                        return Some(row.dwOwningPid);
                    }
                }
            }
        }
    }
    None
}

/// PID процесса, владеющего локальным TCP-портом (GetExtendedTcpTable,
/// TCP_TABLE_OWNER_PID_ALL; IPv4, затем IPv6/dual-stack).
/// remote_port=0 — любой удалённый порт.
pub fn tcp_owner_pid(local_port: u16, remote_port: u16) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    if local_port == 0 {
        return None;
    }
    unsafe {
        let no_order = windows::Win32::Foundation::BOOL(0);
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(None, &mut size, no_order, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if size as usize >= std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
            let mut buf = Align8::zeroed(size as usize);
            let rc = GetExtendedTcpTable(
                Some(buf.as_mut_ptr::<core::ffi::c_void>()),
                &mut size,
                no_order,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == 0 {
                let table = &*buf.as_ptr::<MIB_TCPTABLE_OWNER_PID>();
                let max_n = buf.len_bytes().saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                let n = (table.dwNumEntries as usize).min(max_n);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), n);
                for row in rows {
                    let lp = u16::from_be(row.dwLocalPort as u16);
                    let rp = u16::from_be(row.dwRemotePort as u16);
                    if row.dwOwningPid != 0 && lp == local_port && (remote_port == 0 || rp == remote_port) {
                        return Some(row.dwOwningPid);
                    }
                }
            }
        }
        let mut size6: u32 = 0;
        let _ = GetExtendedTcpTable(None, &mut size6, no_order, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if size6 as usize >= std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
            let mut buf = Align8::zeroed(size6 as usize);
            let rc = GetExtendedTcpTable(
                Some(buf.as_mut_ptr::<core::ffi::c_void>()),
                &mut size6,
                no_order,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == 0 {
                let table = &*buf.as_ptr::<MIB_TCP6TABLE_OWNER_PID>();
                let max_n = buf.len_bytes().saturating_sub(4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                let n = (table.dwNumEntries as usize).min(max_n);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), n);
                for row in rows {
                    let lp = u16::from_be(row.dwLocalPort as u16);
                    let rp = u16::from_be(row.dwRemotePort as u16);
                    if row.dwOwningPid != 0 && lp == local_port && (remote_port == 0 || rp == remote_port) {
                        return Some(row.dwOwningPid);
                    }
                }
            }
        }
    }
    None
}

/// Информация о процессе (имя exe + полный путь) по PID.
pub fn process_info(pid: u32) -> Option<ProcInfo> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let path = handle_to_string(h);
        let _ = CloseHandle(h);
        let path = path?;
        let name = std::path::Path::new(&path)
            .file_name()?
            .to_string_lossy()
            .to_string();
        Some(ProcInfo {
            pid,
            name,
            path: Some(path),
        })
    }
}

/// Имя exe (lowercase, с расширением) по PID.
pub fn process_exe_name(pid: u32) -> Option<String> {
    process_info(pid).map(|p| p.exe_lower())
}

/// Процесс, владеющий локальным UDP-портом (для Discord Voice и щита native).
pub fn udp_owner_proc(local_port: u16) -> Option<ProcInfo> {
    let pid = udp_owner_pid(local_port)?;
    process_info(pid)
}

/// Процесс, владеющий локальным TCP-соединением.
pub fn tcp_owner_proc(local_port: u16, remote_port: u16) -> Option<ProcInfo> {
    let pid = tcp_owner_pid(local_port, remote_port)?;
    process_info(pid)
}

/// Имя exe-процесса, владеющего локальным UDP-портом (для Discord Voice).
pub fn udp_owner_exe(local_port: u16) -> Option<String> {
    udp_owner_proc(local_port).map(|p| p.exe_lower())
}

/// Глобальная горячая клавиша Ctrl+Alt+P (опрос состояния клавиш; работает
/// независимо от фокуса окна, пока запущен Просвет).
pub fn hotkey_ctrl_alt_p() -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    unsafe {
        let down = |vk: i32| (GetAsyncKeyState(vk) as u16 & 0x8000) != 0;
        let p = GetAsyncKeyState(0x50) as u16; // 'P'
        down(0x11) && down(0x12) && ((p & 0x8000) != 0 || (p & 0x0001) != 0)
    }
}

/// True when the current process has an elevated token.
/// Проверка через токен процесса (без запуска внешних утилит).
pub fn is_elevated() -> bool {
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Аргументы перезапуска с повышением прав: сохраняют --data/--runtime,
/// если приложение запущено с нестандартными каталогами.
pub fn elevated_relaunch_args() -> Vec<String> {
    let mut v = vec!["--elevated".to_string(), "--start".to_string()];
    if let Ok(d) = std::env::var("PROSVET_DATA") {
        let d = d.trim();
        if !d.is_empty() {
            v.push("--data".to_string());
            v.push(format!("\"{}\"", d));
        }
    }
    if let Ok(r) = std::env::var("PROSVET_RUNTIME") {
        let r = r.trim();
        if !r.is_empty() {
            v.push("--runtime".to_string());
            v.push(format!("\"{}\"", r));
        }
    }
    v
}

/// Relaunch this executable elevated (UAC prompt) with extra arguments.
pub fn relaunch_elevated(extra_args: &[String]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_s = exe.display().to_string().replace('\'', "''");
    let args_s = extra_args.join(" ").replace('\'', "''");
    let ps = format!(
        "Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs",
        exe_s, args_s
    );
    // Абсолютный путь к powershell, а не поиск по PATH/текущему каталогу
    // (иначе подложенный powershell.exe выполнится с повышением прав).
    let ps_exe = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let ps_exe = if ps_exe.exists() {
        ps_exe
    } else {
        crate::util::powershell_exe()
    };
    let status = Command::new(ps_exe)
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("запрос прав администратора отклонён или не удался".into())
    }
}

/// Processes worth showing in the "protect app" picker (non-system, unique by exe name).
pub fn user_facing_processes(all: &[ProcInfo]) -> Vec<ProcInfo> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<ProcInfo> = Vec::new();
    for p in all {
        let exe = p.exe_lower();
        if exe.is_empty() || !seen.insert(exe.clone()) {
            continue;
        }
        let path_low = p.path.as_deref().unwrap_or("").to_ascii_lowercase();
        let system = path_low.starts_with("c:\\windows\\")
            || p.pid == 0
            || p.pid == 4
            || exe == "prosvet.exe";
        if system {
            continue;
        }
        out.push(p.clone());
    }
    out.sort_by(|a, b| a.exe_lower().cmp(&b.exe_lower()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_udp_socket_owner_is_detected() {
        // Чистый IPv6-сокет есть только в таблице AF_INET6.
        let Ok(sock) = std::net::UdpSocket::bind("[::1]:0") else {
            return;
        };
        let port = sock.local_addr().unwrap().port();
        assert_eq!(udp_owner_pid(port), Some(std::process::id()));
    }
}
