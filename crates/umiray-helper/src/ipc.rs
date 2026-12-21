//! Локальный IPC-транспорт `umiray-service ↔ umiray-helper` (Unix Domain Socket / Named Pipe, T-006).

use crate::{HelperRequest, HelperResponse, HelperRuntime};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use thiserror::Error;

pub const MAX_HELPER_FRAME_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum HelperIpcError {
    #[error("ошибка ввода-вывода IPC помощника: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка сериализации IPC помощника: {0}")]
    Json(#[from] serde_json::Error),
    #[error("размер сообщения IPC превышает лимит {MAX_HELPER_FRAME_BYTES} байт")]
    FrameTooLarge,
    #[error("транспорт IPC не поддерживается на текущей платформе: {0}")]
    UnsupportedTransport(String),
}

/// Локальная точка подключения к `umiray-helper` без публичных TCP-портов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

impl HelperEndpoint {
    pub fn default_platform() -> Self {
        #[cfg(windows)]
        {
            Self::WindowsNamedPipe(umiray_core::paths::HELPER_PIPE_NAME.to_string())
        }
        #[cfg(not(windows))]
        {
            Self::UnixSocket(umiray_core::paths::default_helper_socket_path())
        }
    }

    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self::UnixSocket(path.into())
    }
}

/// Клиент локального IPC для отправки команд привилегированному помощнику.
#[derive(Debug, Clone)]
pub struct HelperClient {
    endpoint: HelperEndpoint,
    timeout: Duration,
}

impl HelperClient {
    pub fn new(endpoint: HelperEndpoint) -> Self {
        Self {
            endpoint,
            timeout: Duration::from_secs(3),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn endpoint(&self) -> &HelperEndpoint {
        &self.endpoint
    }

    pub fn send(&self, req: &HelperRequest) -> Result<HelperResponse, HelperIpcError> {
        match &self.endpoint {
            HelperEndpoint::UnixSocket(path) => send_unix(path, req, self.timeout),
            HelperEndpoint::WindowsNamedPipe(pipe) => {
                Err(HelperIpcError::UnsupportedTransport(format!(
                    "Windows Named Pipe «{pipe}» доступен на Windows-сборке"
                )))
            }
        }
    }
}

#[cfg(unix)]
fn send_unix(
    path: &Path,
    req: &HelperRequest,
    timeout: Duration,
) -> Result<HelperResponse, HelperIpcError> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    if payload.len() > MAX_HELPER_FRAME_BYTES {
        return Err(HelperIpcError::FrameTooLarge);
    }
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = read_bounded_line(&mut reader, &mut line, MAX_HELPER_FRAME_BYTES)?;
    if n == 0 {
        return Err(HelperIpcError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "помощник закрыл соединение без ответа",
        )));
    }
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(not(unix))]
fn send_unix(
    path: &Path,
    _req: &HelperRequest,
    _timeout: Duration,
) -> Result<HelperResponse, HelperIpcError> {
    Err(HelperIpcError::UnsupportedTransport(format!(
        "Unix socket «{}» недоступен на этой ОС",
        path.display()
    )))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> Result<usize, HelperIpcError> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                raw.push(byte[0]);
                if raw.len() > max_bytes {
                    return Err(HelperIpcError::FrameTooLarge);
                }
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(e) => return Err(HelperIpcError::Io(e)),
        }
    }
    let text = String::from_utf8(raw).map_err(|e| {
        HelperIpcError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })?;
    let len = text.len();
    buf.push_str(&text);
    Ok(len)
}

/// Управление фоновым сервером `umiray-helper`.
pub struct HelperServerHandle {
    stop: Arc<AtomicBool>,
    endpoint: HelperEndpoint,
    join: Option<thread::JoinHandle<()>>,
}

impl HelperServerHandle {
    pub fn endpoint(&self) -> &HelperEndpoint {
        &self.endpoint
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        if let HelperEndpoint::UnixSocket(path) = &self.endpoint {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for HelperServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        if let HelperEndpoint::UnixSocket(path) = &self.endpoint {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Запускает локальный IPC-сервер помощника в фоновом потоке.
#[cfg(unix)]
pub fn spawn_helper_server(
    path: impl Into<PathBuf>,
    runtime: Arc<Mutex<HelperRuntime>>,
) -> Result<HelperServerHandle, HelperIpcError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = path.into();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }

    let listener = UnixListener::bind(&path)?;
    // Системный помощник работает от root (`umiray-helper.service`), а клиенты (`umiray-service`,
    // `umiray --killswitch-off`) — от обычного пользователя; права 0666 позволяют локальное подключение.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);

    let join = thread::spawn(move || {
        while !stop_worker.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap_or_else(|_| {
                        panic!("clone unix stream");
                    }));
                    let mut line = String::new();
                    let response = match read_bounded_line(&mut reader, &mut line, MAX_HELPER_FRAME_BYTES)
                    {
                        Ok(0) => continue,
                        Ok(_) => match serde_json::from_str::<HelperRequest>(line.trim()) {
                            Ok(req) => {
                                let mut guard = runtime.lock().expect("helper runtime lock");
                                guard.handle(req)
                            }
                            Err(e) => HelperResponse::Error {
                                code: "invalid_request".to_string(),
                                message: format!("некорректный запрос помощника: {e}"),
                            },
                        },
                        Err(e) => HelperResponse::Error {
                            code: "frame_error".to_string(),
                            message: e.to_string(),
                        },
                    };
                    if let Ok(mut out) = serde_json::to_string(&response) {
                        out.push('\n');
                        let _ = stream.write_all(out.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    Ok(HelperServerHandle {
        stop,
        endpoint: HelperEndpoint::UnixSocket(path),
        join: Some(join),
    })
}
