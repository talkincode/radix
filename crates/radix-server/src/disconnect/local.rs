//! A private Unix socket bridges the local operator to the running RadSec listener.
use super::*;
use crate::{config::RadSecDisconnectConfig, radsec::Transport};
use std::{
    fs::{self, Metadata, Permissions},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncReader},
    net::{UnixListener, UnixStream},
    runtime::{Builder, Handle},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

const LOCAL_LIMIT: usize = 8;
const LOCAL_REPLY: Duration = Duration::from_secs(12);
const UNSAFE_SOCKET: &str = "RadSec Disconnect requires an owned private socket directory";

fn effective_uid() -> io::Result<u32> {
    let (end, _peer) = UnixStream::pair()?;
    Ok(end.peer_cred()?.uid())
}

fn socket_path(path: &Path) -> Result<PathBuf, &'static str> {
    let parent = path.parent().ok_or(UNSAFE_SOCKET)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let directory = fs::canonicalize(parent).map_err(|_| UNSAFE_SOCKET)?;
    let meta = fs::metadata(&directory).map_err(|_| UNSAFE_SOCKET)?;
    if !meta.is_dir()
        || meta.mode() & 0o7777 != 0o700
        || effective_uid().map_err(|_| UNSAFE_SOCKET)? != meta.uid()
    {
        return Err(UNSAFE_SOCKET);
    }
    Ok(directory.join(path.file_name().ok_or(UNSAFE_SOCKET)?))
}

struct SocketFile {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl SocketFile {
    fn new(path: PathBuf, meta: &Metadata) -> Self {
        Self {
            path,
            device: meta.dev(),
            inode: meta.ino(),
        }
    }

    fn matches(&self, meta: &Metadata) -> bool {
        meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| self.matches(&meta)) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct Server {
    database: PathBuf,
    target: RadSecDisconnectConfig,
    secret: Zeroizing<Vec<u8>>,
    transport: Arc<Transport>,
}

pub(crate) fn start_control(
    listeners: &mut JoinSet<io::Result<()>>,
    config: &Config,
    transport: Option<Arc<Transport>>,
) -> Result<(), &'static str> {
    if config.radsec_disconnect.is_empty() {
        return Ok(());
    }
    let transport = transport.ok_or("missing RadSec listener")?;
    for target in &config.radsec_disconnect {
        let server = Arc::new(Server {
            database: config.database.clone(),
            target: target.clone(),
            secret: Zeroizing::new(
                config
                    .nas_secret(&target.nas)
                    .ok_or("missing NAS secret")?
                    .to_vec(),
            ),
            transport: transport.clone(),
        });
        let path = socket_path(&target.socket)?;
        let listener =
            UnixListener::bind(&path).map_err(|_| "RadSec Disconnect socket unavailable")?;
        let meta =
            fs::symlink_metadata(&path).map_err(|_| "RadSec Disconnect socket unavailable")?;
        let socket = SocketFile::new(path, &meta);
        fs::set_permissions(&socket.path, Permissions::from_mode(0o600))
            .map_err(|_| "RadSec Disconnect socket unavailable")?;
        listeners.spawn(async move {
            let _socket = socket;
            let capacity = Arc::new(Semaphore::new(LOCAL_LIMIT));
            let mut sessions = JoinSet::new();
            loop {
                let stream = tokio::select! {
                    _=sessions.join_next(), if !sessions.is_empty()=>continue,
                    stream=listener.accept()=>stream?.0,
                };
                if stream.peer_cred().map(|cred| cred.uid()).ok() != Some(meta.uid()) {
                    continue;
                }
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    continue;
                };
                let server = server.clone();
                let runtime = Handle::current();
                sessions.spawn_blocking(move || {
                    let _permit = permit;
                    serve(stream, &server, &runtime);
                });
            }
        });
    }
    Ok(())
}

async fn exchange(
    conn: &mut AsyncReader<UnixStream>,
    event: Option<Value>,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if let Some(event) = event {
        write_event(conn.get_mut(), event).await?;
    }
    read_frame(conn, OBSERVATION_TIMEOUT).await
}

async fn read_frame(
    conn: &mut AsyncReader<UnixStream>,
    limit: Duration,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut line = Zeroizing::new(Vec::new());
    timeout(
        limit,
        conn.take(FRAME_LIMIT + 1).read_until(b'\n', &mut line),
    )
    .await
    .map_err(|_| "unknown")?
    .map_err(|_| "unknown")?;
    if line.len() as u64 > FRAME_LIMIT || !line.ends_with(b"\n") {
        return Err("unknown");
    }
    Ok(line)
}

async fn write_event(conn: &mut UnixStream, value: Value) -> Result<(), &'static str> {
    let wire = format!("{value}\n");
    timeout(OBSERVATION_TIMEOUT, conn.write_all(wire.as_bytes()))
        .await
        .map_err(|_| "unknown")?
        .map_err(|_| "unknown")
}

fn serve(stream: UnixStream, server: &Server, runtime: &Handle) {
    let mut conn = AsyncReader::new(stream);
    let outcome = dispatch(server, runtime, &mut conn).unwrap_or_else(|err| err);
    let _ = runtime.block_on(write_event(conn.get_mut(), result_event(outcome)));
}

fn dispatch(
    server: &Server,
    runtime: &Handle,
    conn: &mut AsyncReader<UnixStream>,
) -> Result<&'static str, &'static str> {
    let attempt: Attempt = parse(runtime.block_on(exchange(conn, None))?)?;
    let Prepared {
        key,
        request,
        operator,
        device,
    } = prepare(
        &server.database,
        Target {
            nas: &server.target.nas,
            identifier: &server.target.nas_identifier,
            require_selectors: server.target.require_accounting_selectors,
            wire: Wire::RadSec,
        },
        &server.secret,
        attempt,
        |event| runtime.block_on(exchange(conn, event)),
    )?;
    let database = server.database.clone();
    let claim = key.clone();
    runtime
        .block_on(server.transport.disconnect(key, request, move || {
            check(&database, &operator, &device, &claim)
        }))
        .map(outcome)
}

async fn relay(
    targets: &[RadSecDisconnectConfig],
    frames: &Frames,
) -> Result<Value, &'static str> {
    let first = frames
        .recv_timeout(OBSERVATION_TIMEOUT)
        .map_err(|_| "unknown")?;
    let attempt: Attempt = parse(first.clone())?;
    let target = targets
        .iter()
        .find(|t| t.nas == attempt.nas)
        .ok_or("ineligible")?;
    let path = socket_path(&target.socket)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| "unavailable")?;
    let uid = effective_uid().map_err(|_| "unavailable")?;
    if !meta.file_type().is_socket() || meta.mode() & 0o7777 != 0o600 || meta.uid() != uid {
        return Err("unavailable");
    }
    let stream = timeout(OBSERVATION_TIMEOUT, UnixStream::connect(&path))
        .await
        .map_err(|_| "unavailable")?
        .map_err(|_| "unavailable")?;
    if stream.peer_cred().map(|cred| cred.uid()).ok() != Some(uid) {
        return Err("unavailable");
    }
    let mut conn = AsyncReader::new(stream);
    timeout(OBSERVATION_TIMEOUT, conn.get_mut().write_all(&first))
        .await
        .map_err(|_| "unknown")?
        .map_err(|_| "unknown")?;
    let result: Value = parse(read_frame(&mut conn, LOCAL_REPLY).await?)?;
    if result["event"] == "observe" {
        emit(result).map_err(|_| "unknown")?;
        let observed = frames
            .recv_timeout(OBSERVATION_TIMEOUT)
            .map_err(|_| "unknown")?;
        timeout(OBSERVATION_TIMEOUT, conn.get_mut().write_all(&observed))
            .await
            .map_err(|_| "unknown")?
            .map_err(|_| "unknown")?;
        return parse(read_frame(&mut conn, LOCAL_REPLY).await?);
    }
    Ok(result)
}

pub(super) fn run(config: &Config) -> ExitCode {
    if config.radsec_disconnect.is_empty() {
        eprintln!("RadSec Disconnect requires explicit configuration");
        return ExitCode::FAILURE;
    }
    let runtime = match Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("RadSec Disconnect runtime unavailable");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(relay(&config.radsec_disconnect, &frames()));
    let result = match result {
        Ok(event) if event["event"] == "result" => event,
        Ok(_) => result_event("unknown"),
        Err(UNSAFE_SOCKET) => {
            eprintln!("{UNSAFE_SOCKET}");
            return ExitCode::FAILURE;
        }
        Err(reason) => result_event(reason),
    };
    if emit(result).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
