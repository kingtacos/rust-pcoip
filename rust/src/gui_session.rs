//! Private pipe bridge for the native AppKit login application. The authenticated
//! broker session is retained between discovery, allocation and desktop sessions.
use crate::{Error, Result, broker, broker_session::BrokerSession, live_desktop};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

// JSON strings holding credentials are wiped even if message validation fails.
struct PrivateMessage(Value);
impl std::ops::Deref for PrivateMessage {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl std::ops::DerefMut for PrivateMessage {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}
impl Drop for PrivateMessage {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(items) => items.iter_mut().for_each(wipe),
                Value::Object(items) => items.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}
fn read_message(reader: &mut impl BufRead) -> Result<Option<PrivateMessage>> {
    // Bound before allocation; the raw password-bearing JSON is zeroized on drop.
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(Error::Truncated)
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(available.len(), |index| index + 1);
        if bytes.len() + count > 16384 {
            return Err(Error::Limit);
        }
        bytes.extend_from_slice(&available[..count]);
        reader.consume(count);
        if newline.is_some() {
            return serde_json::from_slice(&bytes)
                .map(|value| Some(PrivateMessage(value)))
                .map_err(|_| Error::Invalid("invalid login application message"));
        }
    }
}
struct PrivatePipe {
    messages: mpsc::Receiver<Result<Option<PrivateMessage>>>,
    closed: Arc<AtomicBool>,
}
impl PrivatePipe {
    fn open() -> Self {
        // A single queued message bounds password-bearing memory and applies
        // backpressure. EOF remains observable while the main thread runs the
        // desktop rather than waiting for another login response.
        let (sender, messages) = mpsc::sync_channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let reader_closed = closed.clone();
        std::thread::spawn(move || {
            let mut reader = io::stdin().lock();
            loop {
                match read_message(&mut reader) {
                    // App mode: the sign-in app ends this sign-in without closing
                    // the pipe (`run_app` then starts the next one on the same pipe).
                    Ok(Some(message)) if message.get("control").and_then(Value::as_str) == Some("stop") => {
                        reader_closed.store(true, Ordering::Release);
                        if sender.send(Ok(None)).is_err() {
                            break;
                        }
                    }
                    Ok(Some(message)) => {
                        if sender.send(Ok(Some(message))).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        INPUT_ENDED.store(true, Ordering::Release);
                        reader_closed.store(true, Ordering::Release);
                        break;
                    }
                    Err(error) => {
                        reader_closed.store(true, Ordering::Release);
                        let _ = sender.send(Err(error));
                        break;
                    }
                }
            }
        });
        Self { messages, closed }
    }
}
fn receive(reader: &mut PrivatePipe) -> Result<Option<PrivateMessage>> {
    loop {
        // As the app, AppKit is served while waiting (menu, Dock, ⌘Tab).
        match reader.messages.recv_timeout(Duration::from_millis(20)) {
            Ok(message) => return message,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if crate::desktop::app_idle() {
                    let _ = emit(json!({"event":"show_window"}));
                }
            }
        }
    }
}
/// The sign-in app's side of the pipe has closed: it has quit.
static INPUT_ENDED: AtomicBool = AtomicBool::new(false);

/// Rust PCoIP as one app (artist 2026-10-29: one Dock tile). This process is
/// the app: it starts the sign-in app (Contents/Helpers, no Dock tile) with its
/// stdin/stdout as this process's pipe, so the private-pipe protocol is the
/// one `run` always spoke, and runs one sign-in after another until the
/// sign-in app quits. Quitting here ends the sign-in app (its input closes).
pub fn run_app() -> Result<()> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn dup2(old: i32, new: i32) -> i32;
    }
    let exe = std::env::current_exe()?;
    let contents = exe.parent().and_then(|macos| macos.parent()).ok_or(Error::Invalid("app bundle not found"))?;
    let signin = contents.join("Helpers/Rust PCoIP Sign-in.app/Contents/MacOS/RustPCoIP");
    let mut child = std::process::Command::new(&signin)
        .env("RUST_PCOIP_HOSTED", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    crate::desktop::SIGN_IN_PID.store(child.id() as i32, Ordering::Relaxed);
    let (to_child, from_child) = (child.stdin.take(), child.stdout.take());
    let (Some(to_child), Some(from_child)) = (to_child, from_child) else {
        return Err(Error::Invalid("sign-in app pipes"));
    };
    if unsafe { dup2(from_child.as_raw_fd(), 0) } < 0 || unsafe { dup2(to_child.as_raw_fd(), 1) } < 0 {
        return Err(Error::Invalid("sign-in app pipes"));
    }
    drop((to_child, from_child));
    crate::desktop::enter_app_mode();
    let mut stdin = PrivatePipe::open();
    while !INPUT_ENDED.load(Ordering::Acquire) {
        stdin.closed.store(false, Ordering::Release);
        if let Err(error) = run_with_pipe(&mut stdin) {
            let broken_pipe = matches!(&error, Error::Io(io) if io.kind() == io::ErrorKind::BrokenPipe);
            eprintln!("{error}");
            if broken_pipe {
                break;
            }
        }
    }
    let _ = child.wait();
    Ok(())
}
fn take_string(value: &mut Value, name: &str) -> Result<String> {
    match value.as_object_mut().and_then(|object| object.remove(name)) {
        Some(Value::String(text)) => Ok(text),
        _ => Err(Error::Invalid("missing login field")),
    }
}
fn emit(value: Value) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &value)
        .map_err(|_| Error::Invalid("cannot write login application response"))?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}
fn progress(message: &str) -> Result<()> {
    emit(json!({"event":"progress", "message":message}))
}
fn desktop_credentials(
    reader: &mut PrivatePipe,
    challenge_id: u64,
    challenge: &broker::AllocationAuthentication,
    username: &str,
    domain: &str,
) -> Result<Option<[Zeroizing<String>; 3]>> {
    let default_domain =
        if challenge.domains.is_empty() || challenge.domains.iter().any(|d| d == domain) {
            domain
        } else {
            &challenge.domains[0]
        };
    let domain_label = if challenge.domains.is_empty() {
        "Domain".to_owned()
    } else {
        format!("Domain ({})", challenge.domains.join(", "))
    };
    emit(
        json!({"event":"authentication_challenge", "challenge_id":challenge_id,
            "prompt":"Sign in to your desktop", "error_text":"",
            "fields":[
                {"id":"username","label":"Username","hidden":false,"read_only":false,"value":username},
                {"id":"domain","label":domain_label,"hidden":false,"read_only":false,"value":default_domain},
                {"id":"password","label":"Password","hidden":true,"read_only":false,"value":""}
            ],
            "buttons":[{"id":"connect","label":"Connect","is_default":true}]
        }),
    )?;
    let Some(mut response) = receive(reader)? else {
        return Ok(None);
    };
    if response.get("challenge_id").and_then(Value::as_u64) != Some(challenge_id)
        || response.get("button_id").and_then(Value::as_str) != Some("connect")
    {
        return Err(Error::Invalid(
            "the desktop login dialog expired; sign in again",
        ));
    }
    let values = response
        .get_mut("fields")
        .and_then(Value::as_array_mut)
        .filter(|v| v.len() == 3)
        .ok_or(Error::Invalid("invalid desktop login response"))?;
    let mut credentials: [Option<Zeroizing<String>>; 3] = [None, None, None];
    for value in values {
        let text = Zeroizing::new(take_string(value, "text")?);
        let id = take_string(value, "id")?;
        let index = ["username", "domain", "password"]
            .iter()
            .position(|name| *name == id)
            .ok_or(Error::Invalid("invalid desktop login field"))?;
        if credentials[index].is_some() {
            return Err(Error::Invalid("duplicate desktop login field"));
        }
        credentials[index] = Some(text);
    }
    Ok(Some(credentials.map(|value| {
        value.expect("three distinct supported fields")
    })))
}
fn safe_error(error: &Error) -> String {
    // Fixed protocol messages are safe; HTTP/XML errors can contain peer text or
    // URLs, so do not send their original display strings to the UI or logs.
    match error {
        Error::Invalid(reason) => reason.to_string(),
        Error::Broker(code) => match code.as_str() {
            "AUTH_FAILED_UNKNOWN_USERNAME_OR_PASSWORD" => "The username or password is incorrect.".into(),
            "AUTH_FAILED_EXPIRED_PASSWORD" => "Your password has expired. Change it, then sign in again.".into(),
            "AUTH_FAILED_ACCESS_DENIED" => "The broker denied access for this account.".into(),
            "AUTH_FAILED_USER_HAS_NO_RESOURCE" => "No desktops are assigned to this account.".into(),
            _ => format!("The broker reported {code}."),
        },
        Error::PeerReply(start) => format!("The desktop replied unexpectedly: {start}"),
        Error::Http(error) if error.is_timeout() => "The broker did not respond in time. Try again.".into(),
        Error::Http(_) => "Cannot reach or trust the broker. Check its address, network connection and CA certificate.".into(),
        Error::Io(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => "The desktop did not respond in time.".into(),
        Error::Io(_) => "The connection was interrupted or a selected file could not be read.".into(),
        Error::Crypto => "The server authentication or encrypted response could not be verified.".into(),
        Error::Xml(_) => "The broker returned an invalid response.".into(),
        Error::Truncated => "The connection ended with an incomplete response.".into(),
        Error::Limit => "A response exceeded the client's supported limits.".into(),
    }
}
/// A rejected password or code: the app then pauses automatic sign-in so
/// repeated attempts cannot lock the account.
fn authentication_failed(error: &Error) -> bool {
    matches!(error, Error::Broker(code) if code.starts_with("AUTH_FAILED"))
}
/// Whether an automatic reconnect may try again after this error: network
/// and timeout failures yes; rejected credentials, trust failures and
/// protocol surprises no (retrying cannot fix them and could lock an account).
fn retryable(error: &Error) -> bool {
    match error {
        Error::Http(_) | Error::Io(_) | Error::Truncated => true,
        // Never sign in again on the broker's word (a locked or disabled
        // account must not be retried into a lockout).
        Error::Broker(_) => false,
        Error::Invalid(reason) => matches!(
            *reason,
            "remote desktop produced no video frame"
                | "signaling receive timed out"
                | "server did not activate keyboard/mouse input"
        ),
        _ => false,
    }
}
/// Redacted record of the last GUI session for troubleshooting: stage
/// timeline, broker protocol facts, route class, error class/code and media
/// counters. Never credentials, tags, keys, cookies, addresses or server text.
struct Diagnostics {
    started: std::time::Instant,
    record: std::cell::RefCell<serde_json::Map<String, Value>>,
    timeline: std::cell::RefCell<Vec<Value>>,
    /// Timeline length at the last write.
    written: std::cell::Cell<Option<usize>>,
}
impl Diagnostics {
    fn new() -> Self {
        Self {
            started: std::time::Instant::now(),
            record: Default::default(),
            timeline: Default::default(),
            written: Default::default(),
        }
    }
    fn stage(&self, stage: &str) {
        self.timeline
            .borrow_mut()
            .push(json!({"stage": stage, "ms": self.started.elapsed().as_millis() as u64}));
    }
    fn note(&self, key: &str, value: Value) {
        self.record.borrow_mut().insert(key.into(), value);
    }
    /// Write unless the last write already covered everything (no stage
    /// since and no error).
    fn write_if_new(&self, stage: &str, error: Option<&Error>) {
        if error.is_some() || self.written.get() != Some(self.timeline.borrow().len()) {
            self.write(stage, error);
        }
    }
    fn write(&self, stage: &str, error: Option<&Error>) {
        self.written.set(Some(self.timeline.borrow().len()));
        let mut record = self.record.borrow().clone();
        record.insert("build".into(), env!("CARGO_PKG_VERSION").into());
        record.insert(
            "finished_unix".into(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                .into(),
        );
        record.insert(
            "elapsed_ms".into(),
            (self.started.elapsed().as_millis() as u64).into(),
        );
        record.insert("final_stage".into(), stage.into());
        record.insert(
            "timeline".into(),
            Value::Array(self.timeline.borrow().clone()),
        );
        record.insert(
            "outcome".into(),
            match error {
                None => json!({"status": "ended"}),
                Some(error) => json!({"status": "error", "message": safe_error(error), "detail": error_detail(error)}),
            },
        );
        // PCOIP_LOG_DIR keeps synthetic test sessions out of the user's real log.
        let directory = match (std::env::var_os("PCOIP_LOG_DIR"), std::env::var_os("HOME")) {
            (Some(directory), _) => std::path::PathBuf::from(directory),
            (None, Some(home)) => std::path::Path::new(&home).join("Library/Logs/Rust PCoIP"),
            (None, None) => return,
        };
        if std::fs::create_dir_all(&directory).is_err() {
            return;
        }
        let line = Value::Object(record).to_string();
        let write = |name: &str, contents: &str, append: bool| {
            use std::os::unix::fs::OpenOptionsExt;
            let path = directory.join(name);
            if append && std::fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
                let _ = std::fs::remove_file(&path);
            }
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .append(append)
                .truncate(!append)
                .mode(0o600)
                .open(path)
            {
                let _ = writeln!(file, "{contents}");
            }
        };
        write("last-session.json", &line, false);
        write("sessions.jsonl", &line, true);
    }
}
/// Error class and fixed detail. HTTP/XML display strings can carry peer
/// text or URLs, so only their structured facts are kept.
fn error_detail(error: &Error) -> Value {
    match error {
        Error::Invalid(reason) => json!({"class": "invalid", "reason": reason}),
        Error::Broker(code) => json!({"class": "broker", "code": code}),
        Error::PeerReply(start) => json!({"class": "peer-reply", "start_line": start}),
        Error::Http(error) => json!({
            "class": "http",
            "connect": error.is_connect(),
            "timeout": error.is_timeout(),
            "status": error.status().map(|s| s.as_u16()),
        }),
        Error::Io(error) => json!({
            "class": "io",
            "kind": format!("{:?}", error.kind()),
            "os_error": error.raw_os_error(),
        }),
        Error::Crypto => json!({"class": "crypto"}),
        Error::Xml(error) => json!({"class": "xml", "position": error.pos().to_string()}),
        Error::Truncated => json!({"class": "truncated"}),
        Error::Limit => json!({"class": "limit"}),
    }
}
pub fn run() -> Result<()> {
    let mut stdin = PrivatePipe::open();
    run_with_pipe(&mut stdin)
}
fn run_with_pipe(mut stdin: &mut PrivatePipe) -> Result<()> {
    let mut stage = "broker-login";
    let diagnostics = Diagnostics::new();
    diagnostics.stage(stage);
    let result = (|| -> Result<()> {
        let Some(mut login) = receive(&mut stdin)? else {
            return Ok(());
        };
        // Remove the password first so every later validation error drops a
        // zeroizing owner. It is never passed as an argument or written to disk.
        let mut password = Some(Zeroizing::new(take_string(&mut login, "password")?));
        let mut unlock_password: Option<Zeroizing<String>> = None;
        let server = take_string(&mut login, "server")?;
        let username = take_string(&mut login, "username")?;
        let domain = take_string(&mut login, "domain")?;
        let ca = take_string(&mut login, "ca")?;
        let hostname = take_string(&mut login, "hostname")?;
        let device_id = take_string(&mut login, "device_id")?;
        let url = reqwest::Url::parse(&server)
            .map_err(|_| Error::Invalid("Enter a valid HTTPS broker address."))?;
        let metadata = broker::ClientInfo {
            product_name: crate::client_profile::text("broker_product_name").into(),
            product_version: crate::client_profile::text("broker_product_version").into(),
            platform: "macOS".into(),
            locale: "en_US".into(),
            hostname,
            serial_number: device_id,
            server_ip: String::new(),
            server_hostname: url.host_str().unwrap_or_default().into(),
        };
        let ca_bytes = if ca.is_empty() {
            None
        } else {
            Some(std::fs::read(ca)?)
        };
        progress("Contacting broker…")?;
        let mut session = BrokerSession::connect(&server, ca_bytes.as_deref(), &metadata)?;
        diagnostics.note(
            "broker",
            json!({
                "version": session.hello().version.wire(),
                "methods": session.hello().authentication_methods,
                "session_certificate": !session.hello().session_certificates.is_empty(),
            }),
        );
        let mut challenge_id = 0;
        let mut authentication_steps = 0;
        while !session.authentication_complete() {
            authentication_steps += 1;
            if authentication_steps > 32 {
                return Err(Error::Limit);
            }
            if let Some(notice) = session.pending_disclaimer() {
                stage = "broker-disclaimer";
                diagnostics.stage(stage);
                challenge_id += 1;
                emit(
                    json!({"event":"authentication_challenge", "kind":"disclaimer", "challenge_id":challenge_id,
                    "prompt":notice,"error_text":"","fields":[],
                    "buttons":[{"id":"accept","label":"Accept","is_default":false},
                        {"id":"decline","label":"Decline","is_default":true}]}),
                )?;
                let Some(mut response) = receive(&mut stdin)? else {
                    return Ok(());
                };
                if response.get("challenge_id").and_then(Value::as_u64) != Some(challenge_id)
                    || !response
                        .get("fields")
                        .and_then(Value::as_array)
                        .is_some_and(|fields| fields.is_empty())
                {
                    return Err(Error::Invalid("the server notice expired; sign in again"));
                }
                let accepted = match take_string(&mut response, "button_id")?.as_str() {
                    "accept" => true,
                    "decline" => false,
                    _ => return Err(Error::Invalid("invalid server notice response")),
                };
                progress("Submitting server notice choice…")?;
                session.authenticate_disclaimer(accepted)?;
                continue;
            }
            let Some(challenge) = session.pending_dialog() else {
                if !session
                    .hello()
                    .authentication_methods
                    .iter()
                    .any(|m| m == "AUTHENTICATE_VIA_PASSWORD")
                {
                    return Err(Error::Invalid(
                        "the broker requested an unsupported authentication method",
                    ));
                }
                if username.trim().is_empty() {
                    return Err(Error::Invalid(
                        "Enter a username to sign in to this broker.",
                    ));
                }
                progress("Signing in…")?;
                let password = password
                    .take()
                    .ok_or(Error::Invalid("a new password is required; sign in again"))?;
                // Keyboard ▸ Unlock Workstation Automatically: a copy for the
                // desktop's lock screen, handed over only once the broker accepts it.
                if crate::lock_watch::option_on() {
                    unlock_password = Some(password.clone());
                }
                session.begin_password(&username, &domain, &password)?;
                continue;
            };
            stage = "broker-additional-authentication";
            diagnostics.stage(stage);
            challenge_id += 1;
            if challenge_id > 32 {
                return Err(Error::Limit);
            }
            // Hidden/confidential defaults stay in Rust, not in outgoing events.
            emit(
                json!({"event":"authentication_challenge", "challenge_id":challenge_id,
                    "prompt":challenge.prompt, "error_text":challenge.error_text,
                    "fields":challenge.fields.iter().map(|field| json!({"id":field.id,"label":field.label,
                        "hidden":field.hidden || field.do_not_log, "read_only":field.read_only,
                        "value":if field.hidden || field.do_not_log { "" } else { &field.value }
                    })).collect::<Vec<_>>(),
                    "buttons":challenge.buttons.iter().map(|button| json!({"id":button.id,
                        "label":button.label,"is_default":button.is_default})).collect::<Vec<_>>()
                }),
            )?;
            let Some(mut response) = receive(&mut stdin)? else {
                return Ok(());
            };
            if response.get("challenge_id").and_then(Value::as_u64) != Some(challenge_id) {
                return Err(Error::Invalid("the login dialog expired; sign in again"));
            }
            let button_id = take_string(&mut response, "button_id")?;
            let values = response
                .get_mut("fields")
                .and_then(Value::as_array_mut)
                .filter(|values| values.len() <= 16)
                .ok_or(Error::Invalid("invalid authentication dialog response"))?;
            let mut answers = Vec::new();
            for value in values {
                let text = Zeroizing::new(take_string(value, "text")?);
                answers.push(broker::DialogAnswer {
                    id: take_string(value, "id")?,
                    text,
                });
            }
            progress("Verifying additional authentication…")?;
            session.authenticate_dialog(&button_id, answers)?;
        }
        drop(password);
        if let Some(accepted) = unlock_password.take()
            && let Ok(mut held) = crate::lock_watch::PASSWORD.lock()
        {
            *held = Some(accepted);
        }
        stage = "desktop-list";
        diagnostics.stage(stage);
        progress("Loading your desktops…")?;
        let resources = session.resources()?;
        let desktops: Vec<_> = resources
            .into_iter()
            .filter(|resource| {
                resource
                    .protocols
                    .iter()
                    .any(|protocol| protocol == "PCOIP")
            })
            .collect();
        emit(
            json!({"event":"desktops", "items": desktops.iter().map(|resource|
            json!({"id":resource.id,"name":resource.name,"state":resource.state})
        ).collect::<Vec<_>>() }),
        )?;
        loop {
            let Some(mut request) = receive(&mut stdin)? else {
                return Ok(());
            };
            let resource_id = take_string(&mut request, "resource_id")?;
            if !desktops.iter().any(|desktop| desktop.id == resource_id) {
                return Err(Error::Invalid("Select a desktop from your broker's list."));
            }
            stage = "desktop-allocation";
            diagnostics.stage(stage);
            progress("Preparing your desktop…")?;
            let allocation_metadata = session.allocation_metadata()?;
            let allocation_request = broker::Allocation {
                resource_id: &resource_id,
                timezone: &allocation_metadata.timezone,
                client_ip: &allocation_metadata.client_ip,
                mac_address: &allocation_metadata.mac_address,
            };
            let mut allocation = session.allocate_waiting_cancellable(
                &allocation_request,
                Duration::from_secs(120),
                |_| {},
                || stdin.closed.load(Ordering::Acquire),
            )?;
            let mut desktop_challenges = 0;
            let target = loop {
                match allocation {
                    broker::AllocationOutcome::Ready(target) => break target,
                    broker::AllocationOutcome::PendingAuthentication(challenge) => {
                        stage = "desktop-additional-authentication";
                        diagnostics.stage(stage);
                        desktop_challenges += 1;
                        challenge_id += 1;
                        if desktop_challenges > 16 {
                            return Err(Error::Limit);
                        }
                        let Some([desktop_username, desktop_domain, desktop_password]) =
                            desktop_credentials(
                                &mut stdin,
                                challenge_id,
                                &challenge,
                                &username,
                                &domain,
                            )?
                        else {
                            return Ok(());
                        };
                        progress("Signing in to your desktop…")?;
                        allocation = session.allocate_password(
                            &allocation_request,
                            &challenge,
                            &desktop_username,
                            &desktop_domain,
                            &desktop_password,
                        )?;
                    }
                    broker::AllocationOutcome::PendingRetry => {
                        stage = "desktop-allocation";
                        diagnostics.stage(stage);
                        progress("Waiting for your desktop…")?;
                        // A pending reply resumes normal allocation polling; do not
                        // replay the submitted password during readiness polling.
                        allocation = session.allocate_waiting_cancellable(
                            &allocation_request,
                            Duration::from_secs(120),
                            |_| {},
                            || stdin.closed.load(Ordering::Acquire),
                        )?;
                    }
                    broker::AllocationOutcome::Failed(code) => {
                        return Err(broker::broker_code(&code));
                    }
                }
            };
            let mut target = target;
            target.route_via_broker(&allocation_metadata.broker_ip);
            diagnostics.note(
                "target",
                json!({
                    "route": if target.use_broker_address { "broker-address" } else { "direct" },
                    "sni": match target.sni.as_str() {
                        "" => "empty",
                        "pcoip-default-sg-sni" => "security-gateway-default",
                        _ => "custom",
                    },
                    "port": target.port,
                    "certificate": target.certificate.is_some(),
                    "mutual_authentication": session.has_session_key(),
                }),
            );
            stage = "desktop-authentication";
            diagnostics.stage(stage);
            progress("Authenticating desktop…")?;
            let mut signaling =
                crate::session_probe::open(&target, false, session.has_session_key())?;
            diagnostics.note(
                "version",
                json!({
                    "negotiated": signaling.authentication.negotiated_version,
                    "spi_from_peer": signaling.authentication.spi_preference.is_some(),
                }),
            );
            stage = "media-negotiation";
            diagnostics.stage(stage);
            progress("Connecting video and keyboard/mouse…")?;
            let media = signaling.negotiate_h264_input()?;
            stage = "media-activation";
            diagnostics.stage(stage);
            let peer = target
                .ip_address
                .parse()
                .map_err(|_| Error::Invalid("invalid desktop address"))?;
            emit(json!({"event":"opening_desktop"}))?;
            let mut statistics = live_desktop::Statistics::default();
            let outcome = live_desktop::run_cancellable(
                signaling,
                media,
                peer,
                &mut statistics,
                stdin.closed.clone(),
            );
            stage = statistics.stage;
            diagnostics.stage(stage);
            diagnostics.note(
                "media",
                json!({
                    "media_activated": statistics.media_activated,
                    "input_activated": statistics.input_activated,
                    "decoded_frames": statistics.decoded_frames,
                    "first_frame_ms": statistics.first_frame_ms,
                    "decode_errors": statistics.decode_errors,
                    "input_records": statistics.input_records,
                    "unsupported_keys": statistics.unsupported_keys,
                    "wheel_notches": statistics.wheel_notches,
                    "middle_presses": statistics.middle_presses,
                    "input_thinned": statistics.input_thinned,
                    "dropped_datagrams": statistics.dropped_datagrams,
                    "foreign_video_packets": statistics.foreign_video_packets,
                    "signaling_close": statistics.signaling_close,
                    "udp_sent": statistics.udp_sent,
                    "udp_received": statistics.udp_received,
                    "udp_rejected": statistics.udp_rejected,
                    "udp_other_port": statistics.udp_other_port,
                    "udp_foreign": statistics.udp_foreign,
                    "udp_network_down": statistics.udp_network_down,
                    "end_reason": statistics.end_reason,
                    "latency": statistics.latency,
                    "audio": statistics.audio,
                    "layout_events": statistics.layout_events,
                    "plane": statistics.plane_summary,
                    "signaling_closed_ms": statistics.signaling_closed_ms,
                }),
            );
            emit(
                json!({"event":"session_result", "media_activated":statistics.media_activated,
                "input_activated":statistics.input_activated, "frames":statistics.decoded_frames,
                "input_records":statistics.input_records}),
            )?;
            // Each session is logged when it ends (the helper may run several
            // before it exits, and may not exit cleanly).
            diagnostics.write(stage, outcome.as_ref().err());
            outcome?;
            emit(json!({"event":"ended", "reason":statistics.end_reason}))?;
        }
    })();
    // Anything after the last logged session (a sign-in or allocation that
    // failed, say) is logged on the way out.
    diagnostics.write_if_new(stage, result.as_ref().err());
    if let Err(error) = result {
        emit(
            json!({"event":"error", "stage":stage, "message":safe_error(&error),
            "retryable":retryable(&error),
            "authentication_failed":authentication_failed(&error)}),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod sign_in_safety_tests {
    use super::{authentication_failed, retryable};
    use crate::Error;

    /// Automatic re-sign-in only follows network trouble, never a broker
    /// verdict, and rejected credentials are flagged for the app.
    #[test]
    fn broker_verdicts_are_never_retried_and_rejections_are_flagged() {
        for code in ["AUTH_FAILED_UNKNOWN_USERNAME_OR_PASSWORD", "AUTH_FAILED_ACCESS_DENIED", "ACCOUNT_LOCKED", "LIST_FAILED"] {
            assert!(!retryable(&Error::Broker(code.into())), "{code}");
        }
        assert!(authentication_failed(&Error::Broker("AUTH_FAILED_UNKNOWN_USERNAME_OR_PASSWORD".into())));
        assert!(!authentication_failed(&Error::Broker("LIST_FAILED".into())));
        assert!(retryable(&Error::Truncated));
        assert!(!authentication_failed(&Error::Truncated));
    }
}
