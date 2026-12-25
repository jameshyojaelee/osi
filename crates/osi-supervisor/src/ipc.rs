use hmac::{Hmac, Mac};
use osi_core::canonical::uuid_v7;
use osi_core::{ErrorCode, OsiError, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

type HmacSha256 = Hmac<Sha256>;

const MAX_IPC_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Largest JSON body in a length-framed message. The 4-byte prefix is not counted.
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[cfg(unix)]
const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(5);

fn auth_err(msg: &'static str) -> OsiError {
    OsiError::new(ErrorCode::SignatureVerificationFailed, msg)
}

pub fn generate_hmac_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

pub fn write_key_file_0600(path: &Path, key: &[u8; 32]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir_0700(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Refusing to write key to symlink",
            ))
        }
        _ => {}
    }
    let tmp = path.with_extension(format!("tmp.{}", uuid_v7()));
    let encoded = hex::encode(key);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(encoded.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn read_key_file(path: &Path) -> Result<[u8; 32]> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Refusing to read key from symlink",
        ));
    }
    #[cfg(unix)]
    if meta.mode() & 0o077 != 0 {
        return Err(auth_err("IPC key file permissions are too permissive"));
    }
    let raw = fs::read_to_string(path)?;
    let bytes = hex::decode(raw.trim()).map_err(|_| auth_err("Malformed IPC key"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| auth_err("Invalid IPC key length"))?;
    Ok(key)
}

pub fn ensure_private_dir_0700(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "IPC directory cannot be a symlink",
            ))
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let meta = fs::metadata(dir)?;
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid || (meta.mode() & 0o077) != 0 {
            return Err(auth_err("IPC directory must be owned by current user with 0700 permissions"));
        }
    }
    Ok(())
}

pub fn verify_private_dir_0700(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "IPC directory must be a non-symlink directory",
        ));
    }
    #[cfg(unix)]
    {
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid || (meta.mode() & 0o077) != 0 {
            return Err(auth_err("IPC directory permissions or ownership invalid"));
        }
    }
    Ok(())
}

pub fn compute_hmac_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key accepts 32 bytes");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_hmac_hex(key: &[u8; 32], message: &[u8], tag_hex: &str) -> bool {
    let Ok(provided) = hex::decode(tag_hex) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key accepts 32 bytes");
    mac.update(message);
    let expected = mac.finalize().into_bytes();
    provided.len() == expected.len() && bool::from(provided.as_slice().ct_eq(expected.as_slice()))
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    unsafe {
        let rc = libc::kill(pid as libc::pid_t, 0);
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error().raw_os_error();
        err == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerHello {
    server_nonce: String,
    server_pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientAuth {
    client_nonce: String,
    client_pid: u32,
    client_mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerAuth {
    server_mac: String,
}

fn handshake_transcript(
    role: &str,
    primary_nonce: &str,
    secondary_nonce: &str,
    pid: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"osi-ipc-v1:");
    buf.extend_from_slice(role.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(primary_nonce.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(secondary_nonce.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(&pid.to_le_bytes());
    buf
}

fn random_nonce_hex() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn validate_unix_peer_creds(
    uid_rc: i32,
    my_uid: u32,
    peer_uid: u32,
    pid_check: Option<(i32, usize, usize, i32)>,
    claimed_pid: u32,
) -> Result<()> {
    if uid_rc != 0 {
        return Err(auth_err(
            "Failed to query Unix socket peer UID credentials",
        ));
    }
    if peer_uid != my_uid {
        return Err(auth_err("IPC peer UID mismatch"));
    }
    if let Some((pid_rc, actual_len, expected_len, peer_pid)) = pid_check {
        if pid_rc != 0 || actual_len != expected_len || peer_pid <= 0 {
            return Err(auth_err(
                "Failed to query Unix socket peer PID credentials",
            ));
        }
        if peer_pid as u32 != claimed_pid {
            return Err(auth_err("IPC peer PID mismatch"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_unix_peer(stream: &UnixStream, claimed_pid: u32) -> Result<()> {
    if !is_pid_alive(claimed_pid) {
        return Err(auth_err("Claimed peer PID is not alive"));
    }
    let fd = stream.as_raw_fd();
    let my_uid = unsafe { libc::geteuid() } as u32;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let mut peer_uid: libc::uid_t = u32::MAX;
        let mut peer_gid: libc::gid_t = u32::MAX;
        let uid_rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };

        let mut peer_pid: libc::pid_t = 0;
        let expected_len = std::mem::size_of::<libc::pid_t>();
        let mut len = expected_len as libc::socklen_t;
        let pid_rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut peer_pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        return validate_unix_peer_creds(
            uid_rc,
            my_uid,
            peer_uid as u32,
            Some((pid_rc, len as usize, expected_len, peer_pid as i32)),
            claimed_pid,
        );
    }

    #[cfg(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut peer_uid: libc::uid_t = u32::MAX;
        let mut peer_gid: libc::gid_t = u32::MAX;
        let uid_rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
        return validate_unix_peer_creds(uid_rc, my_uid, peer_uid as u32, None, claimed_pid);
    }

    #[cfg(target_os = "linux")]
    unsafe {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let expected_len = std::mem::size_of::<libc::ucred>();
        let mut len = expected_len as libc::socklen_t;
        let rc = libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        );
        if rc != 0 || (len as usize) != expected_len {
            return Err(auth_err(
                "Failed to query Unix socket SO_PEERCRED credentials",
            ));
        }
        return validate_unix_peer_creds(
            0,
            my_uid,
            cred.uid as u32,
            Some((0, len as usize, expected_len, cred.pid as i32)),
            claimed_pid,
        );
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        let _ = fd;
        Err(auth_err(
            "Unix socket peer credential verification unsupported on this OS",
        ))
    }
}

#[cfg(unix)]
pub struct IpcServer {
    socket_path: PathBuf,
    listener: UnixListener,
    key: [u8; 32],
}

#[cfg(unix)]
impl IpcServer {
    pub fn bind(dir: &Path, socket_name: &str, key: [u8; 32]) -> Result<Self> {
        if socket_name.is_empty()
            || socket_name.contains(['/', '\\', '\0'])
            || socket_name.starts_with('.')
        {
            return Err(OsiError::new(ErrorCode::PathTraversal, "Invalid socket name"));
        }
        verify_or_init_dir(dir)?;
        let socket_path = dir.join(socket_name);
        match fs::symlink_metadata(&socket_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Socket path cannot be a symlink",
                ))
            }
            Ok(_) => {
                let _ = fs::remove_file(&socket_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            socket_path,
            listener,
            key,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn accept_authenticated(&self) -> Result<(IpcConnection, u32)> {
        let (stream, _) = self.listener.accept()?;
        self.authenticate(stream, HANDSHAKE_IO_TIMEOUT)
    }

    /// Like [`Self::accept_authenticated`], but gives up with `JOB_TIMEOUT` after `timeout`, or as
    /// soon as `abandon` returns an error (for example because the expected child has exited).
    pub fn accept_authenticated_within(
        &self,
        timeout: Duration,
        mut abandon: impl FnMut() -> Result<()>,
    ) -> Result<(IpcConnection, u32)> {
        let deadline = Instant::now() + timeout;
        self.listener.set_nonblocking(true)?;
        let accepted = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break Ok(stream),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Err(e) = abandon() {
                        break Err(e);
                    }
                    if Instant::now() >= deadline {
                        break Err(OsiError::new(
                            ErrorCode::JobTimeout,
                            "No IPC peer connected before the deadline",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e.into()),
            }
        };
        self.listener.set_nonblocking(false)?;
        let stream = accepted?;
        // BSD and macOS sockets inherit the listener's non-blocking flag.
        stream.set_nonblocking(false)?;
        // A zero timeout would mean "wait forever".
        let left = deadline
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_millis(1), HANDSHAKE_IO_TIMEOUT);
        self.authenticate(stream, left)
    }

    fn authenticate(
        &self,
        stream: UnixStream,
        io_timeout: Duration,
    ) -> Result<(IpcConnection, u32)> {
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;

        let server_nonce = random_nonce_hex();
        let server_pid = std::process::id();
        let hello = ServerHello {
            server_nonce: server_nonce.clone(),
            server_pid,
        };
        write_json_line(&mut writer, &serde_json::to_value(&hello)?)?;

        let auth_val = read_json_line(&mut reader)?;
        let auth: ClientAuth =
            serde_json::from_value(auth_val).map_err(|_| auth_err("Invalid client auth frame"))?;

        check_unix_peer(&writer, auth.client_pid)?;

        let expected_client_msg =
            handshake_transcript("client", &auth.client_nonce, &server_nonce, auth.client_pid);
        if !verify_hmac_hex(&self.key, &expected_client_msg, &auth.client_mac) {
            return Err(auth_err("Client HMAC verification failed"));
        }

        let server_msg =
            handshake_transcript("server", &server_nonce, &auth.client_nonce, server_pid);
        let server_mac = compute_hmac_hex(&self.key, &server_msg);
        write_json_line(&mut writer, &serde_json::to_value(&ServerAuth { server_mac })?)?;

        let peer_pid = auth.client_pid;
        Ok((IpcConnection { reader, writer }, peer_pid))
    }
}

#[cfg(unix)]
impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
fn verify_or_init_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        verify_private_dir_0700(dir)
    } else {
        ensure_private_dir_0700(dir)
    }
}

#[cfg(unix)]
pub struct IpcConnection {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

#[cfg(unix)]
impl IpcConnection {
    pub fn connect_authenticated(socket_path: &Path, key: &[u8; 32]) -> Result<Self> {
        let parent = socket_path
            .parent()
            .ok_or_else(|| OsiError::new(ErrorCode::PathTraversal, "Missing socket parent"))?;
        verify_private_dir_0700(parent)?;
        let meta = fs::symlink_metadata(socket_path)?;
        if meta.file_type().is_symlink() {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Socket cannot be a symlink",
            ));
        }

        let stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;

        let hello_val = read_json_line(&mut reader)?;
        let hello: ServerHello =
            serde_json::from_value(hello_val).map_err(|_| auth_err("Invalid server hello"))?;
        check_unix_peer(&writer, hello.server_pid)?;

        let client_nonce = random_nonce_hex();
        let client_pid = std::process::id();
        let client_msg =
            handshake_transcript("client", &client_nonce, &hello.server_nonce, client_pid);
        let client_mac = compute_hmac_hex(key, &client_msg);
        write_json_line(
            &mut writer,
            &serde_json::to_value(&ClientAuth {
                client_nonce: client_nonce.clone(),
                client_pid,
                client_mac,
            })?,
        )?;

        let server_auth_val = read_json_line(&mut reader)?;
        let server_auth: ServerAuth = serde_json::from_value(server_auth_val)
            .map_err(|_| auth_err("Invalid server auth frame"))?;
        let expected_server_msg =
            handshake_transcript("server", &hello.server_nonce, &client_nonce, hello.server_pid);
        if !verify_hmac_hex(key, &expected_server_msg, &server_auth.server_mac) {
            return Err(auth_err("Server HMAC verification failed"));
        }

        Ok(Self { reader, writer })
    }

    pub fn send(&mut self, msg: &Value) -> Result<()> {
        write_json_line(&mut self.writer, msg)
    }

    pub fn recv(&mut self) -> Result<Value> {
        read_json_line(&mut self.reader)
    }

    /// Switch an authenticated connection from newline-delimited JSON (the handshake and Lane 1
    /// broker traffic) to length-framed JSON for Lane 2 sidecars. Both peers must switch together.
    pub fn into_framed(self) -> FramedIpcConnection {
        FramedIpcConnection {
            reader: self.reader,
            writer: self.writer,
        }
    }
}

/// An authenticated connection that carries 4-byte length-framed JSON. Every call takes one absolute
/// deadline for the whole frame, so a peer that sends a byte at a time cannot extend it.
#[cfg(unix)]
pub struct FramedIpcConnection {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

#[cfg(unix)]
impl FramedIpcConnection {
    pub fn send_by(&mut self, msg: &Value, deadline: Instant) -> Result<()> {
        write_length_framed(
            &mut DeadlineWriter {
                stream: &mut self.writer,
                deadline,
            },
            msg,
        )
    }

    pub fn recv_by(&mut self, deadline: Instant) -> Result<Value> {
        read_length_framed(&mut DeadlineReader {
            reader: &mut self.reader,
            deadline,
        })
    }
}

/// Time left before `deadline`, as a socket timeout. Zero would mean "wait forever", so it is an error.
#[cfg(unix)]
fn time_left(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .map(|left| left.max(Duration::from_millis(1)))
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

#[cfg(unix)]
struct DeadlineReader<'a> {
    reader: &'a mut BufReader<UnixStream>,
    deadline: Instant,
}

#[cfg(unix)]
impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(time_left(self.deadline)?))?;
        self.reader.read(buf)
    }
}

#[cfg(unix)]
struct DeadlineWriter<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl Write for DeadlineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream
            .set_write_timeout(Some(time_left(self.deadline)?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(windows)]
pub fn windows_pipe_name(id: &str) -> String {
    format!(r"\\.\pipe\osi-{id}")
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let serialized = serde_json::to_string(value)?;
    if serialized.len() > MAX_IPC_LINE_BYTES {
        return Err(OsiError::invalid("IPC frame exceeds max size"));
    }
    writer.write_all(serialized.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn read_json_line<R: BufRead>(reader: &mut R) -> Result<Value> {
    let mut line = String::new();
    let n = reader
        .take((MAX_IPC_LINE_BYTES + 1) as u64)
        .read_line(&mut line)?;
    if n == 0 || line.len() > MAX_IPC_LINE_BYTES {
        return Err(auth_err("IPC connection closed or oversized frame"));
    }
    Ok(serde_json::from_str(line.trim())?)
}

fn frame_io_error(e: std::io::Error) -> OsiError {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            OsiError::new(ErrorCode::JobTimeout, "IPC deadline exceeded")
        }
        _ => OsiError::new(ErrorCode::SubprocessError, "IPC peer closed the connection"),
    }
}

fn frame_size_error() -> OsiError {
    OsiError::invalid("IPC frame must hold between 1 byte and 4 MiB")
}

/// Write one JSON message as a big-endian `u32` byte count followed by that many bytes of JSON.
pub fn write_length_framed<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(frame_size_error());
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    writer.write_all(&frame).map_err(frame_io_error)?;
    writer.flush().map_err(frame_io_error)
}

/// Read one message written by [`write_length_framed`]. The size is checked before any allocation.
pub fn read_length_framed<R: Read>(reader: &mut R) -> Result<Value> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix).map_err(frame_io_error)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(frame_size_error());
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(frame_io_error)?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn uds_mutual_hmac_handshake_and_permission_checks() {
        let dir = tempdir().unwrap();
        let sock_dir = dir.path().join("ipc");
        ensure_private_dir_0700(&sock_dir).unwrap();
        let key = generate_hmac_key();
        let key_path = sock_dir.join("broker.key");
        write_key_file_0600(&key_path, &key).unwrap();
        assert_eq!(read_key_file(&key_path).unwrap(), key);

        let dir_mode = fs::metadata(&sock_dir).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let server = IpcServer::bind(&sock_dir, "broker.sock", key).unwrap();
        let sock_path = server.socket_path().to_path_buf();
        let sock_mode = fs::metadata(&sock_path).unwrap().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        let handle = std::thread::spawn(move || {
            let (mut conn, peer_pid) = server.accept_authenticated().unwrap();
            assert_eq!(peer_pid, std::process::id());
            let req = conn.recv().unwrap();
            conn.send(&json!({"echo": req})).unwrap();
        });

        let mut client = IpcConnection::connect_authenticated(&sock_path, &key).unwrap();
        client.send(&json!({"op": "ping"})).unwrap();
        let resp = client.recv().unwrap();
        assert_eq!(resp["echo"]["op"], "ping");
        handle.join().unwrap();
    }

    #[test]
    fn rejects_wrong_hmac_and_permissive_directory() {
        let dir = tempdir().unwrap();
        let sock_dir = dir.path().join("ipc");
        ensure_private_dir_0700(&sock_dir).unwrap();
        let key = generate_hmac_key();
        let wrong_key = generate_hmac_key();

        let server = IpcServer::bind(&sock_dir, "broker.sock", key).unwrap();
        let sock_path = server.socket_path().to_path_buf();

        let handle = std::thread::spawn(move || server.accept_authenticated());
        let client_res = IpcConnection::connect_authenticated(&sock_path, &wrong_key);
        assert!(client_res.is_err());
        let server_res = handle.join().unwrap();
        assert_eq!(
            server_res.err().unwrap().code,
            ErrorCode::SignatureVerificationFailed
        );

        // Permissive dir rejected
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(IpcServer::bind(&sock_dir, "bad.sock", key).is_err());
    }

    #[test]
    fn length_framing_round_trips_and_enforces_the_cap() {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "result": {"text": "line\nbreak µm"}});
        let mut buf = Vec::new();
        write_length_framed(&mut buf, &msg).unwrap();
        let declared = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
        assert_eq!(declared, buf.len() - 4);
        assert_eq!(read_length_framed(&mut buf.as_slice()).unwrap(), msg);

        // A string of exactly cap - 2 bytes plus its quotes fills the largest legal frame.
        let largest = Value::String("x".repeat(MAX_IPC_FRAME_BYTES - 2));
        let mut buf = Vec::new();
        write_length_framed(&mut buf, &largest).unwrap();
        assert_eq!(read_length_framed(&mut buf.as_slice()).unwrap(), largest);

        let too_big = Value::String("x".repeat(MAX_IPC_FRAME_BYTES - 1));
        let mut buf = Vec::new();
        let err = write_length_framed(&mut buf, &too_big).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(buf.is_empty(), "nothing is written for a refused frame");

        // The reader refuses on the prefix alone, without waiting for or allocating a body.
        for bad in [0u32, MAX_IPC_FRAME_BYTES as u32 + 1, u32::MAX] {
            let err = read_length_framed(&mut bad.to_be_bytes().as_slice()).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument);
        }
        // A truncated body is a closed peer, not a short message.
        let mut cut = 10u32.to_be_bytes().to_vec();
        cut.extend_from_slice(b"{}");
        let err = read_length_framed(&mut cut.as_slice()).unwrap_err();
        assert_eq!(err.code, ErrorCode::SubprocessError);
    }

    #[test]
    fn framed_deadline_covers_the_whole_frame_not_each_read() {
        let dir = tempdir().unwrap();
        let sock_dir = dir.path().join("ipc");
        ensure_private_dir_0700(&sock_dir).unwrap();
        let key = generate_hmac_key();
        let server = IpcServer::bind(&sock_dir, "s.sock", key).unwrap();
        let sock_path = server.socket_path().to_path_buf();

        let drip = std::thread::spawn(move || {
            let conn = IpcConnection::connect_authenticated(&sock_path, &key).unwrap();
            let mut raw = conn.into_framed().writer;
            // Promise 100 bytes, then send one every 40 ms. Each single read succeeds quickly.
            raw.write_all(&100u32.to_be_bytes()).unwrap();
            for _ in 0..50 {
                if raw.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let (conn, _) = server
            .accept_authenticated_within(Duration::from_secs(5), || Ok(()))
            .unwrap();
        let mut framed = conn.into_framed();
        let start = Instant::now();
        let err = framed
            .recv_by(start + Duration::from_millis(250))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::JobTimeout);
        assert!(start.elapsed() < Duration::from_millis(1500));
        drop(framed);
        drip.join().unwrap();
    }

    #[test]
    fn bounded_accept_times_out_or_abandons() {
        let dir = tempdir().unwrap();
        let sock_dir = dir.path().join("ipc");
        let server = IpcServer::bind(&sock_dir, "s.sock", generate_hmac_key()).unwrap();
        let err = server
            .accept_authenticated_within(Duration::from_millis(40), || Ok(()))
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::JobTimeout);

        let start = Instant::now();
        let err = server
            .accept_authenticated_within(Duration::from_secs(30), || {
                Err(OsiError::new(ErrorCode::SubprocessError, "Child exited"))
            })
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::SubprocessError);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn check_unix_peer_fails_closed_on_syscall_error_uid_mismatch_or_pid_spoof() {
        // 1. Unit tests on validate_unix_peer_creds: fail-closed on non-zero rc, UID mismatch,
        //    truncated sockopt length, non-positive peer_pid, or PID mismatch.
        assert_eq!(
            validate_unix_peer_creds(-1, 501, 501, Some((0, 4, 4, 1234)), 1234)
                .unwrap_err()
                .code,
            ErrorCode::SignatureVerificationFailed
        );
        assert_eq!(
            validate_unix_peer_creds(0, 501, 502, Some((0, 4, 4, 1234)), 1234)
                .unwrap_err()
                .code,
            ErrorCode::SignatureVerificationFailed
        );
        assert_eq!(
            validate_unix_peer_creds(0, 501, 501, Some((-1, 4, 4, 1234)), 1234)
                .unwrap_err()
                .code,
            ErrorCode::SignatureVerificationFailed
        );
        assert_eq!(
            validate_unix_peer_creds(0, 501, 501, Some((0, 2, 4, 1234)), 1234)
                .unwrap_err()
                .code,
            ErrorCode::SignatureVerificationFailed
        );
        assert_eq!(
            validate_unix_peer_creds(0, 501, 501, Some((0, 4, 4, 0)), 1234)
                .unwrap_err()
                .code,
            ErrorCode::SignatureVerificationFailed
        );
        assert_eq!(
            validate_unix_peer_creds(0, 501, 501, Some((0, 4, 4, 9999)), 1234)
                .unwrap_err()
                .code,
            ErrorCode::SignatureVerificationFailed
        );
        validate_unix_peer_creds(0, 501, 501, Some((0, 4, 4, 1234)), 1234).unwrap();

        // 2. Live UnixStream handshake spoofing PID 1 (alive, valid HMAC, wrong peer PID!) MUST fail closed
        let dir = tempdir().unwrap();
        let sock_dir = dir.path().join("ipc");
        ensure_private_dir_0700(&sock_dir).unwrap();
        let key = generate_hmac_key();
        let server = IpcServer::bind(&sock_dir, "spoof.sock", key).unwrap();
        let sock_path = server.socket_path().to_path_buf();

        let spoof_client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let hello: ServerHello =
                serde_json::from_value(read_json_line(&mut reader).unwrap()).unwrap();
            let spoofed_pid = 1u32; // launchd/init is alive, but NOT our process PID!
            let client_nonce = random_nonce_hex();
            let msg =
                handshake_transcript("client", &client_nonce, &hello.server_nonce, spoofed_pid);
            let client_mac = compute_hmac_hex(&key, &msg);
            let _ = write_json_line(
                &mut stream,
                &serde_json::to_value(ClientAuth {
                    client_nonce,
                    client_pid: spoofed_pid,
                    client_mac,
                })
                .unwrap(),
            );
        });

        let res = server.accept_authenticated();
        spoof_client.join().unwrap();
        assert_eq!(
            res.err().unwrap().code,
            ErrorCode::SignatureVerificationFailed
        );

        // 3. Oversized line without newline is bounded by Read::take and rejected cleanly
        let oversized = vec![b'a'; MAX_IPC_LINE_BYTES + 64];
        let mut cursor = std::io::Cursor::new(oversized);
        assert_eq!(
            read_json_line(&mut cursor).unwrap_err().code,
            ErrorCode::SignatureVerificationFailed
        );
    }
}
