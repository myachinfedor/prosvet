//! Динамическая загрузка WinDivert.dll (runtime/bin) через LoadLibraryW/GetProcAddress.
//! Без линковки на этапе сборки: DLL грузится из runtime рядом с exe.
//! Используется native-движком (режим наблюдения и будущие desync-действия).

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const FLAG_SNIFF: u64 = 1;

type OpenFn = unsafe extern "system" fn(*const i8, i32, i16, u64) -> *mut c_void;
type RecvFn = unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32, *mut c_void) -> i32;
type SendFn = unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut u32, *const c_void) -> i32;
type CloseFn = unsafe extern "system" fn(*mut c_void) -> i32;
type SetParamFn = unsafe extern "system" fn(*mut c_void, i32, u64) -> i32;
type ShutdownFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;

/// WINDIVERT_SHUTDOWN_RECV из windivert.h (Recv=1, Send=2, Both=3).
const SHUTDOWN_RECV: u32 = 1;

struct Api {
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    close: CloseFn,
    #[allow(dead_code)]
    set_param: Option<SetParamFn>,
    shutdown: Option<ShutdownFn>,
    _module: isize,
}
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

// Кэшируем только успешную загрузку: временная ошибка (например, DLL занята
// антивирусом при первом вызове) не должна навсегда ломать WinDivert в процессе.
static API: std::sync::Mutex<Option<&'static Api>> = std::sync::Mutex::new(None);

fn api(dll: &Path) -> Result<&'static Api, String> {
    let mut guard = API
        .lock()
        .map_err(|_| "windivert api lock poisoned".to_string())?;
    if let Some(a) = *guard {
        return Ok(a);
    }
    let loaded = unsafe {
        let wide: Vec<u16> = dll
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let module = LoadLibraryW(PCWSTR(wide.as_ptr()))
            .map_err(|e| format!("LoadLibraryW {}: {}", dll.display(), e))?;
        let sym = |name: &str| -> Result<usize, String> {
            let c = std::ffi::CString::new(name).unwrap();
            let p = GetProcAddress(module, PCSTR(c.as_ptr() as *const u8))
                .ok_or_else(|| format!("в WinDivert.dll нет экспорта {}", name))?;
            Ok(p as usize)
        };
        Api {
            open: std::mem::transmute(sym("WinDivertOpen")?),
            recv: std::mem::transmute(sym("WinDivertRecv")?),
            send: std::mem::transmute(sym("WinDivertSend")?),
            close: std::mem::transmute(sym("WinDivertClose")?),
            set_param: sym("WinDivertSetParam")
                .ok()
                .map(|a| std::mem::transmute::<usize, SetParamFn>(a)),
            shutdown: sym("WinDivertShutdown")
                .ok()
                .map(|a| std::mem::transmute::<usize, ShutdownFn>(a)),
            _module: module.0 as isize,
        }
    };
    let leaked: &'static Api = Box::leak(Box::new(loaded));
    *guard = Some(leaked);
    Ok(leaked)
}

pub struct Handle {
    h: *mut c_void,
    api: &'static Api,
}
unsafe impl Send for Handle {}
// WinDivert-хэндл потокобезопасен (IOCTL recv/send/shutdown можно вызывать из
// разных потоков): нужен для фонового потока-читателя пакетов.
unsafe impl Sync for Handle {}

/// Пакет из WinDivert вместе с WINDIVERT_ADDRESS.
pub type RecvPacket = (Vec<u8>, [u8; 128]);

impl Handle {
    /// Открыть WinDivert. layer=0 (NETWORK), priority=0.
    /// flags: 0 — перехват (нужен send), FLAG_SNIFF — только копия пакетов (безопасно).
    pub fn open(dll: &Path, filter: &str, flags: u64) -> Result<Handle, String> {
        let a = api(dll)?;
        let cf = std::ffi::CString::new(filter).map_err(|e| e.to_string())?;
        let h = unsafe { (a.open)(cf.as_ptr(), 0, 0, flags) };
        // WinDivertOpen при ошибке возвращает INVALID_HANDLE_VALUE (-1), а не NULL
        if h.is_null() || h as isize == -1 {
            let code = unsafe { GetLastError().0 };
            let msg = match code {
                5 => "отказано в доступе (нужны права администратора)".to_string(),
                87 => "неверный фильтр WinDivert".to_string(),
                _ => format!("код ошибки {}", code),
            };
            return Err(format!("WinDivertOpen: {}", msg));
        }
        Ok(Handle { h, api: a })
    }

    /// Разбудить заблокированный WinDivertRecv (после этого recv вернёт ошибку,
    /// и поток-читатель завершится). В WinDivert 2.2 нет параметра RECV_TIMEOUT
    /// (WinDivertSetParam(3) — это VERSION_MAJOR, только чтение), поэтому
    /// таймаутов у WinDivertRecv нет — используем поток-читатель + shutdown.
    pub fn shutdown_recv(&self) {
        if let Some(f) = self.api.shutdown {
            unsafe {
                let _ = f(self.h, SHUTDOWN_RECV);
            }
        }
    }

    /// Принять пакет (блокируется до пакета, таймаута или закрытия хэндла).
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, String> {
        let mut addr = [0u8; 128];
        self.recv_with_addr(buf, &mut addr)
    }

    /// Принять пакет вместе с WINDIVERT_ADDRESS (нужен для send обратно).
    pub fn recv_with_addr(&self, buf: &mut [u8], addr: &mut [u8; 128]) -> Result<usize, String> {
        let mut len = 0u32;
        let ok = unsafe {
            (self.api.recv)(
                self.h,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut len,
                addr.as_mut_ptr() as *mut c_void,
            )
        };
        if ok == 0 {
            return Err(format!("WinDivertRecv: код {}", unsafe { GetLastError().0 }));
        }
        Ok(len as usize)
    }

    /// Инжектировать входящий IPv4-пакет (как будто он пришёл из сети).
    /// Контрольные суммы уже посчитаны; флаги валидности выставляем.
    /// `if_idx`/`sub_if_idx` — индекс интерфейса из WINDIVERT_ADDRESS исходного
    /// исходящего пакета (WFP receive-injection без IfIdx=0 молча отбрасывает
    /// пакет), поэтому их обязательно нужно передавать.
    pub fn send_inbound(&self, packet: &[u8], if_idx: u32, sub_if_idx: u32) -> Result<(), String> {
        let mut addr = [0u8; 128];
        // WINDIVERT_ADDRESS: offset 8..12 — Layer=NETWORK(0), Event=0,
        // Outbound=0, IPv6 (bit 20), IPChecksum/TCPChecksum/UDPChecksum = 1;
        // offset 16..20 — IfIdx, 20..24 — SubIfIdx (WINDIVERT_DATA_NETWORK).
        let v6 = packet.first().map(|b| (b >> 4) == 6).unwrap_or(false);
        let flags: u32 = if v6 { 1 << 20 } else { 1 << 21 } | (1 << 22) | (1 << 23);
        addr[8..12].copy_from_slice(&flags.to_le_bytes());
        let if_idx = if if_idx != 0 {
            if_idx
        } else {
            best_if_index_for_packet(packet)
        };
        addr[16..20].copy_from_slice(&if_idx.to_le_bytes());
        addr[20..24].copy_from_slice(&sub_if_idx.to_le_bytes());
        self.send(packet, &addr)
    }

    pub fn send(&self, packet: &[u8], addr: &[u8; 128]) -> Result<(), String> {
        let mut len = 0u32;
        let ok = unsafe {
            (self.api.send)(
                self.h,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut len,
                addr.as_ptr() as *const c_void,
            )
        };
        if ok == 0 {
            return Err(format!("WinDivertSend: код {}", unsafe { GetLastError().0 }));
        }
        Ok(())
    }
}

/// Запасной вариант, если в WINDIVERT_ADDRESS не оказалось IfIdx: индекс
/// интерфейса по адресу назначения пакета (локальному IP).
fn best_if_index_for_packet(packet: &[u8]) -> u32 {
    use windows::Win32::NetworkManagement::IpHelper::GetBestInterface;
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return 0;
    }
    let dst = u32::from_ne_bytes([packet[16], packet[17], packet[18], packet[19]]);
    let mut idx = 0u32;
    let rc = unsafe { GetBestInterface(dst, &mut idx) };
    if rc == 0 {
        idx
    } else {
        0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.h);
        }
    }
}

/// Фоновый поток-читатель пакетов WinDivert. Нужен, чтобы основной цикл мог
/// периодически (recv_timeout) обслуживать poll_inbound/tick/управление даже
/// при полном отсутствии пакетов — WinDivertRecv сам по себе блокирующий.
pub fn spawn_reader(
    handle: std::sync::Arc<Handle>,
) -> (
    std::sync::mpsc::Receiver<RecvPacket>,
    std::thread::JoinHandle<()>,
) {
    // Ограниченная очередь: при переполнении читатель блокируется (backpressure
    // на буфер WinDivert), не позволяя очереди расти до OOM.
    let (tx, rx) = std::sync::mpsc::sync_channel(4096);
    let h = handle;
    let join = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65575];
        let mut addr = [0u8; 128];
        loop {
            match h.recv_with_addr(&mut buf, &mut addr) {
                Ok(n) => {
                    let pkt = buf[..n].to_vec();
                    if tx.send((pkt, addr)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    (rx, join)
}
