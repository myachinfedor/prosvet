//! Динамическая загрузка WinDivert.dll (runtime/bin) через LoadLibraryW/GetProcAddress.
//! Без линковки на этапе сборки: DLL грузится из runtime рядом с exe.
//! Используется native-движком (режим наблюдения и будущие desync-действия).

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const FLAG_SNIFF: u64 = 1;

type OpenFn = unsafe extern "C" fn(*const i8, i32, i16, u64) -> *mut c_void;
type RecvFn = unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut u32, *mut c_void) -> i32;
type SendFn = unsafe extern "C" fn(*mut c_void, *const c_void, u32, *mut u32, *const c_void) -> i32;
type CloseFn = unsafe extern "C" fn(*mut c_void) -> i32;
type SetParamFn = unsafe extern "C" fn(*mut c_void, i32, u64) -> i32;

/// WINDIVERT_PARAM_RECV_TIMEOUT (windivert.h: QUEUE_LENGTH=0, QUEUE_TIME=1, QUEUE_SIZE=2, RECV_TIMEOUT=3)
const PARAM_RECV_TIMEOUT: i32 = 3;

struct Api {
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    close: CloseFn,
    set_param: Option<SetParamFn>,
    _module: isize,
}
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

static API: OnceLock<Result<Api, String>> = OnceLock::new();

fn api(dll: &Path) -> Result<&'static Api, String> {
    let res = API.get_or_init(|| unsafe {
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
        Ok(Api {
            open: std::mem::transmute(sym("WinDivertOpen")?),
            recv: std::mem::transmute(sym("WinDivertRecv")?),
            send: std::mem::transmute(sym("WinDivertSend")?),
            close: std::mem::transmute(sym("WinDivertClose")?),
            set_param: sym("WinDivertSetParam")
                .ok()
                .map(|a| std::mem::transmute::<usize, SetParamFn>(a)),
            _module: module.0 as isize,
        })
    });
    match res {
        Ok(a) => Ok(a),
        Err(e) => Err(e.clone()),
    }
}

pub struct Handle {
    h: *mut c_void,
    api: &'static Api,
}
unsafe impl Send for Handle {}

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

    /// Таймаут WinDivertRecv в миллисекундах (0 — без таймаута).
    /// При таймауте recv вернёт ошибку с кодом 232 (ERROR_NO_DATA).
    pub fn set_recv_timeout(&self, ms: u64) -> bool {
        match self.api.set_param {
            Some(f) => unsafe { (f)(self.h, PARAM_RECV_TIMEOUT, ms) != 0 },
            None => false,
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
        // Outbound=0, IPv6=0, IPChecksum/TCPChecksum/UDPChecksum = 1;
        // offset 16..20 — IfIdx, 20..24 — SubIfIdx (WINDIVERT_DATA_NETWORK).
        let flags: u32 = (1 << 21) | (1 << 22) | (1 << 23);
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
