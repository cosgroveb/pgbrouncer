use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;

use bytes::Bytes;

use crate::protocol::{error_message, frame, frame_body, frame_kind, parameter_status};

/// Parameters tracked without configuration, in PgBouncer's spelling.
const DEFAULT_TRACKED: [&str; 10] = [
    "DateStyle",
    "client_encoding",
    "TimeZone",
    "standard_conforming_strings",
    "application_name",
    "default_transaction_read_only",
    "IntervalStyle",
    "search_path",
    "scram_iterations",
    "session_authorization",
];

const SEARCH_PATH: &str = "search_path";

/// Tracked parameter names and the startup ignore list.
#[derive(Clone, Debug)]
pub struct Tracking {
    /// Lowercase name to canonical name.
    names: HashMap<String, String>,
    ignored: HashSet<String>,
}

impl Tracking {
    /// Reads `track_extra_parameters` and `ignore_startup_parameters` from the
    /// global options. Both are comma or space separated lists.
    pub fn from_options(options: &HashMap<String, String>) -> io::Result<Self> {
        let mut names = HashMap::new();
        for name in DEFAULT_TRACKED {
            names.insert(name.to_ascii_lowercase(), name.to_owned());
        }
        for name in list_words(options.get("track_extra_parameters")) {
            if !valid_name(name) {
                return Err(invalid_input(format!(
                    "invalid track_extra_parameters name: {name}"
                )));
            }
            names
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| name.to_owned());
        }
        let ignored = list_words(options.get("ignore_startup_parameters"))
            .map(str::to_owned)
            .collect();
        Ok(Self { names, ignored })
    }

    pub fn is_tracked(&self, name: &str) -> bool {
        self.canonical(name).is_some()
    }

    /// Exact token match, as the upstream ignore list.
    pub fn is_ignored(&self, name: &str) -> bool {
        self.ignored.contains(name)
    }

    /// Stores a value under the canonical name. Returns false if the name is
    /// not tracked.
    pub fn set(&self, vars: &mut Vars, name: &str, value: &[u8]) -> bool {
        let Some(canonical) = self.canonical(name) else {
            return false;
        };
        vars.values
            .insert(canonical.to_owned(), Bytes::copy_from_slice(value));
        true
    }

    /// Records a ParameterStatus frame in the backend state and, when a client
    /// is linked, in the client state. Returns true if the name is tracked.
    pub fn observe_status(
        &self,
        server: &mut Vars,
        client: Option<&mut Vars>,
        frame: &[u8],
    ) -> bool {
        let Some((name, value)) = parameter_status(frame) else {
            return false;
        };
        let Ok(name) = std::str::from_utf8(name) else {
            return false;
        };
        if !self.set(server, name, value) {
            return false;
        }
        if let Some(client) = client {
            self.set(client, name, value);
        }
        true
    }

    fn canonical(&self, name: &str) -> Option<&str> {
        self.names
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Tracked values. A missing entry is NULL.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Vars {
    values: BTreeMap<String, Bytes>,
}

impl Vars {
    /// Looks up a value by its canonical name.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.values.get(name).map(|value| value.as_ref())
    }

    fn assign(&mut self, name: &str, value: Option<Bytes>) {
        match value {
            Some(value) => {
                self.values.insert(name.to_owned(), value);
            }
            None => {
                self.values.remove(name);
            }
        }
    }
}

/// Applies one client startup parameter. The caller handles `database`,
/// `user`, `options`, `replication` and `_pq_.*`.
pub fn apply_startup_param(
    tracking: &Tracking,
    client: &mut Vars,
    key: &str,
    value: &[u8],
) -> io::Result<()> {
    // application_name is stored even when ignored, as upstream does.
    if key != "application_name" && tracking.is_ignored(key) {
        return Ok(());
    }
    if tracking.set(client, key, value) {
        return Ok(());
    }
    Err(invalid_input(format!(
        "unsupported startup parameter: {key}"
    )))
}

/// Startup values the server reports for tracked parameters, plus the other
/// welcome frames. One per identity, from its first backend.
#[derive(Clone, Debug)]
pub struct Welcome {
    vars: Vars,
    frames: Vec<Bytes>,
}

impl Welcome {
    /// `frames` holds R0, S* and Z. Tracked S frames are removed from the
    /// frame list and their values are kept in `vars()`.
    pub fn from_frames(tracking: &Tracking, frames: &[Bytes]) -> Self {
        let mut vars = Vars::default();
        let mut kept = Vec::with_capacity(frames.len());
        for message in frames {
            let tracked = match parameter_status(message) {
                Some((name, value)) => {
                    std::str::from_utf8(name).is_ok_and(|name| tracking.set(&mut vars, name, value))
                }
                None => false,
            };
            if !tracked {
                kept.push(message.clone());
            }
        }
        Self { vars, frames: kept }
    }

    pub fn vars(&self) -> &Vars {
        &self.vars
    }

    /// Fills unset client values from this welcome, then returns the frames to
    /// send to the client. The client's tracked S frames go before the final Z.
    pub fn client_frames(&self, client: &mut Vars) -> io::Result<Vec<Bytes>> {
        for (name, value) in &self.vars.values {
            if !client.values.contains_key(name) {
                client.values.insert(name.clone(), value.clone());
            }
        }
        let tracked = client
            .values
            .iter()
            .map(|(name, value)| status_frame(name, value))
            .collect::<io::Result<Vec<_>>>()?;

        let split = match self.frames.last() {
            Some(last) if frame_kind(last) == b'Z' => self.frames.len() - 1,
            _ => self.frames.len(),
        };
        let mut frames = Vec::with_capacity(self.frames.len() + tracked.len());
        frames.extend_from_slice(&self.frames[..split]);
        frames.extend(tracked);
        frames.extend_from_slice(&self.frames[split..]);
        Ok(frames)
    }

    /// Call after a successful `Attach`. Returns upstream-style debug messages.
    pub fn finish_attach(&self, server: &mut Vars, client: &mut Vars) -> Vec<String> {
        let mut logs = Vec::new();
        let keys: Vec<String> = names(server, client)
            .into_iter()
            .map(str::to_owned)
            .collect();
        for name in &keys {
            let server_value = server.values.get(name.as_str()).cloned();
            let client_value = client.values.get(name.as_str()).cloned();

            if !self.vars.values.contains_key(name.as_str()) {
                // The server never reports this parameter, so its reply says
                // nothing about the value. Copy the applied client value to
                // the server and never copy back to the client.
                if client_value != server_value {
                    logs.push(match &client_value {
                        Some(value) => format!(
                            "varcache_set_canonical: unreported server var {name} set to client value {}",
                            String::from_utf8_lossy(value)
                        ),
                        None => format!(
                            "varcache_set_canonical: unreported server var {name} reset to NULL"
                        ),
                    });
                    server.assign(name, client_value);
                }
                continue;
            }

            match (client_value, server_value) {
                (Some(client_value), Some(server_value)) if client_value != server_value => {
                    logs.push(format!(
                        "varcache_set_canonical: setting {name} to its canonical version {} -> {}",
                        String::from_utf8_lossy(&client_value),
                        String::from_utf8_lossy(&server_value)
                    ));
                    client.assign(name, Some(server_value));
                }
                (Some(client_value), None) => {
                    logs.push(format!(
                        "varcache_set_canonical: server var {name} set to client value {}",
                        String::from_utf8_lossy(&client_value)
                    ));
                    server.assign(name, Some(client_value));
                }
                (None, Some(_)) => {
                    logs.push(format!(
                        "varcache_set_canonical: server var {name} reset to NULL"
                    ));
                    server.assign(name, None);
                }
                _ => {}
            }
        }
        logs
    }
}

/// The SET/RESET batch that makes a backend match a client.
#[derive(Clone, Debug)]
pub struct Attach {
    sql: String,
    statements: usize,
    completed: usize,
}

impl Attach {
    /// Returns None when the backend already matches the client.
    pub fn plan(server: &Vars, client: &Vars) -> Option<Self> {
        let mut sql = String::new();
        let mut statements = 0;
        for name in names(server, client) {
            let statement = match (server.get(name), client.get(name)) {
                (None, None) => continue,
                (Some(server_value), Some(client_value)) if server_value == client_value => {
                    continue;
                }
                (_, None) => format!("RESET {name};"),
                (_, Some(value)) => format!("SET {name}={};", value_literal(name, value)),
            };
            sql.push_str(&statement);
            statements += 1;
        }
        (statements > 0).then_some(Self {
            sql,
            statements,
            completed: 0,
        })
    }

    /// Log text is "varcache_apply: {sql}". All SQL is ASCII.
    pub fn sql(&self) -> &str {
        &self.sql
    }

    pub fn query_frame(&self) -> io::Result<Bytes> {
        let mut body = Vec::with_capacity(self.sql.len() + 1);
        body.extend_from_slice(self.sql.as_bytes());
        body.push(0);
        frame(b'Q', &body)
    }

    /// Feeds one backend frame. Returns Ok(true) at ReadyForQuery when every
    /// statement completed and the backend is idle. An error means the
    /// backend must be retired.
    pub fn observe(
        &mut self,
        tracking: &Tracking,
        server: &mut Vars,
        client: &mut Vars,
        message: &[u8],
    ) -> io::Result<bool> {
        match frame_kind(message) {
            b'S' => {
                tracking.observe_status(server, Some(client), message);
                Ok(false)
            }
            b'N' => Ok(false),
            b'C' => {
                self.completed += 1;
                if self.completed > self.statements {
                    return Err(attach_error("more results than statements"));
                }
                Ok(false)
            }
            b'E' => Err(attach_error(&format!(
                "session settings failed: {}",
                error_message(message).unwrap_or("unknown error")
            ))),
            b'Z' => {
                if self.completed != self.statements {
                    return Err(attach_error("reply does not match the statements"));
                }
                match frame_body(message).first() {
                    Some(b'I') => Ok(true),
                    _ => Err(attach_error("backend is still in a transaction")),
                }
            }
            kind => Err(attach_error(&format!(
                "unexpected message {} during session settings",
                char::from(kind)
            ))),
        }
    }
}

fn names<'a>(server: &'a Vars, client: &'a Vars) -> BTreeSet<&'a str> {
    server
        .values
        .keys()
        .chain(client.values.keys())
        .map(String::as_str)
        .collect()
}

fn list_words(list: Option<&String>) -> impl Iterator<Item = &str> {
    list.map(String::as_str)
        .unwrap_or_default()
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|word| !word.is_empty())
}

fn valid_name(name: &str) -> bool {
    name.split('.').all(|part| {
        let mut bytes = part.bytes();
        matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn value_literal(name: &str, value: &[u8]) -> String {
    // PostgreSQL reads an empty search_path written as "" as an empty
    // identifier, so the empty list is spelled as an empty string.
    if name.eq_ignore_ascii_case(SEARCH_PATH) && value == b"\"\"" {
        return "''".to_owned();
    }
    quote_literal(value)
}

/// Encodes a value as a SQL string literal. Values that are printable ASCII
/// without backslash use '...'. Everything else uses E'...' with explicit
/// escapes, so the SQL is ASCII and does not depend on the session encoding.
fn quote_literal(value: &[u8]) -> String {
    let plain = value
        .iter()
        .all(|&byte| matches!(byte, b' '..=b'~') && byte != b'\\');
    let mut literal = String::with_capacity(value.len() + 3);
    literal.push_str(if plain { "'" } else { "E'" });
    for &byte in value {
        match byte {
            b'\'' => literal.push_str("''"),
            b'\\' if !plain => literal.push_str("\\\\"),
            b' '..=b'~' => literal.push(char::from(byte)),
            _ => literal.push_str(&format!("\\x{byte:02x}")),
        }
    }
    literal.push('\'');
    literal
}

fn status_frame(name: &str, value: &[u8]) -> io::Result<Bytes> {
    if value.contains(&0) {
        return Err(invalid_input(format!("{name} value contains a NUL byte")));
    }
    let mut body = Vec::with_capacity(name.len() + value.len() + 2);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(value);
    body.push(0);
    frame(b'S', &body)
}

fn invalid_input(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn attach_error(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("varcache apply: {message}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::error_response;

    fn tracking(extra: &str, ignore: &str) -> Tracking {
        let mut options = HashMap::new();
        options.insert("track_extra_parameters".to_owned(), extra.to_owned());
        options.insert("ignore_startup_parameters".to_owned(), ignore.to_owned());
        Tracking::from_options(&options).unwrap()
    }

    fn status(name: &str, value: &str) -> Bytes {
        status_frame(name, value.as_bytes()).unwrap()
    }

    #[test]
    fn quotes_values_as_ascii_literals() {
        assert_eq!(quote_literal(b"ISO"), "'ISO'");
        assert_eq!(quote_literal(b""), "''");
        assert_eq!(quote_literal(b"it's"), "'it''s'");
        assert_eq!(quote_literal(br"a\b"), r"E'a\\b'");
        assert_eq!(quote_literal(b"a'\\"), r"E'a''\\'");
        assert_eq!(quote_literal("é".as_bytes()), r"E'\xc3\xa9'");
        assert_eq!(quote_literal(b"x\0y"), r"E'x\x00y'");
    }

    #[test]
    fn tracked_names_match_case_insensitively() {
        let tracking = tracking("enable_seqscan", "");
        assert!(tracking.is_tracked("datestyle"));
        assert!(tracking.is_tracked("ENABLE_SEQSCAN"));
        assert!(!tracking.is_tracked("work_mem"));

        let mut vars = Vars::default();
        assert!(tracking.set(&mut vars, "DATESTYLE", b"ISO"));
        assert_eq!(vars.get("DateStyle"), Some(&b"ISO"[..]));
        assert!(!tracking.set(&mut vars, "work_mem", b"1MB"));
    }

    #[test]
    fn rejects_invalid_track_names_and_accepts_lists() {
        let mut options = HashMap::new();
        options.insert("track_extra_parameters".to_owned(), "9bad".to_owned());
        assert!(Tracking::from_options(&options).is_err());

        options.insert(
            "track_extra_parameters".to_owned(),
            "ext.one, ext_two".to_owned(),
        );
        let tracking = Tracking::from_options(&options).unwrap();
        assert!(tracking.is_tracked("ext.one"));
        assert!(tracking.is_tracked("EXT_TWO"));
    }

    #[test]
    fn ignore_list_is_an_exact_token_match() {
        let tracking = tracking("", "search_path, extra_float_digits");
        assert!(tracking.is_ignored("search_path"));
        assert!(tracking.is_ignored("extra_float_digits"));
        assert!(!tracking.is_ignored("Search_Path"));
        assert!(!tracking.is_ignored("search"));
    }

    #[test]
    fn attach_sets_changed_values_and_resets_missing_ones() {
        let tracking = tracking("enable_seqscan", "");
        let mut server = Vars::default();
        tracking.set(&mut server, "DateStyle", b"ISO, MDY");
        tracking.set(&mut server, "enable_seqscan", b"off");
        let mut client = Vars::default();
        tracking.set(&mut client, "DateStyle", b"German, DMY");

        let attach = Attach::plan(&server, &client).unwrap();
        assert_eq!(
            attach.sql(),
            "SET DateStyle='German, DMY';RESET enable_seqscan;"
        );
    }

    #[test]
    fn attach_is_none_when_the_backend_matches() {
        let tracking = tracking("", "");
        let mut server = Vars::default();
        let mut client = Vars::default();
        tracking.set(&mut server, "TimeZone", b"Europe/Rome");
        tracking.set(&mut client, "TimeZone", b"Europe/Rome");

        assert!(Attach::plan(&server, &client).is_none());
    }

    #[test]
    fn search_path_keeps_list_text_and_maps_empty_list() {
        let tracking = tracking("", "");
        let mut client = Vars::default();
        tracking.set(&mut client, "search_path", b"\"Foo\"");
        let attach = Attach::plan(&Vars::default(), &client).unwrap();
        assert_eq!(attach.sql(), "SET search_path='\"Foo\"';");

        let mut client = Vars::default();
        tracking.set(&mut client, "search_path", b"\"\"");
        let attach = Attach::plan(&Vars::default(), &client).unwrap();
        assert_eq!(attach.sql(), "SET search_path='';");
    }

    #[test]
    fn ignore_list_takes_precedence_over_tracking() {
        let tracking = tracking("", "search_path");
        let mut client = Vars::default();
        apply_startup_param(&tracking, &mut client, "search_path", b"foo").unwrap();
        assert_eq!(client.get("search_path"), None);
    }

    #[test]
    fn startup_params_store_application_name_even_when_ignored() {
        let tracking = tracking("", "application_name");
        let mut client = Vars::default();
        apply_startup_param(&tracking, &mut client, "application_name", b"worker").unwrap();
        assert_eq!(client.get("application_name"), Some(&b"worker"[..]));

        let error = apply_startup_param(&tracking, &mut client, "unsupported", b"x").unwrap_err();
        assert_eq!(
            error.to_string(),
            "unsupported startup parameter: unsupported"
        );
    }

    #[test]
    fn welcome_splits_tracked_values_and_reports_them_per_client() {
        let tracking = tracking("", "");
        let welcome = Welcome::from_frames(
            &tracking,
            &[
                frame(b'R', &0u32.to_be_bytes()).unwrap(),
                status("server_version", "18.0"),
                status("DateStyle", "ISO, MDY"),
                frame(b'Z', b"I").unwrap(),
            ],
        );
        assert_eq!(welcome.vars().get("DateStyle"), Some(&b"ISO, MDY"[..]));

        let mut client = Vars::default();
        let frames = welcome.client_frames(&mut client).unwrap();
        let kinds: Vec<u8> = frames.iter().map(|message| frame_kind(message)).collect();
        assert_eq!(kinds, b"RSSZ".to_vec());
        assert_eq!(client.get("DateStyle"), Some(&b"ISO, MDY"[..]));
    }

    #[test]
    fn client_keeps_its_own_values_over_the_welcome() {
        let tracking = tracking("", "");
        let welcome = Welcome::from_frames(
            &tracking,
            &[status("DateStyle", "ISO, MDY"), frame(b'Z', b"I").unwrap()],
        );
        let mut client = Vars::default();
        apply_startup_param(&tracking, &mut client, "DateStyle", b"German").unwrap();
        let frames = welcome.client_frames(&mut client).unwrap();
        assert_eq!(client.get("DateStyle"), Some(&b"German"[..]));
        assert_eq!(frame_body(&frames[0]), b"DateStyle\0German\0");
    }

    #[test]
    fn observe_status_updates_backend_and_linked_client() {
        let tracking = tracking("", "");
        let mut server = Vars::default();
        let mut client = Vars::default();

        assert!(tracking.observe_status(
            &mut server,
            Some(&mut client),
            &status("TimeZone", "Europe/Rome"),
        ));
        assert_eq!(server.get("TimeZone"), Some(&b"Europe/Rome"[..]));
        assert_eq!(client.get("TimeZone"), Some(&b"Europe/Rome"[..]));

        assert!(tracking.observe_status(&mut server, None, &status("TimeZone", "UTC")));
        assert_eq!(server.get("TimeZone"), Some(&b"UTC"[..]));
        assert_eq!(client.get("TimeZone"), Some(&b"Europe/Rome"[..]));

        assert!(!tracking.observe_status(&mut server, None, &status("server_version", "18")));
    }

    #[test]
    fn canonical_reply_is_copied_back_to_the_client() {
        let tracking = tracking("", "");
        let welcome = Welcome::from_frames(
            &tracking,
            &[status("DateStyle", "ISO, MDY"), frame(b'Z', b"I").unwrap()],
        );
        let mut server = welcome.vars().clone();
        let mut client = Vars::default();
        apply_startup_param(&tracking, &mut client, "DateStyle", b"ISO").unwrap();

        let mut attach = Attach::plan(&server, &client).unwrap();
        assert_eq!(attach.sql(), "SET DateStyle='ISO';");
        let command = frame(b'C', b"SET\0").unwrap();
        let ready = frame(b'Z', b"I").unwrap();
        assert!(
            !attach
                .observe(&tracking, &mut server, &mut client, &command)
                .unwrap()
        );
        assert!(
            attach
                .observe(&tracking, &mut server, &mut client, &ready)
                .unwrap()
        );

        let logs = welcome.finish_attach(&mut server, &mut client);
        assert_eq!(client.get("DateStyle"), Some(&b"ISO, MDY"[..]));
        assert_eq!(
            logs,
            ["varcache_set_canonical: setting DateStyle to its canonical version ISO -> ISO, MDY"]
        );
    }

    #[test]
    fn unreported_values_follow_the_last_applied_client() {
        let tracking = tracking("enable_seqscan", "");
        let welcome = Welcome::from_frames(&tracking, &[frame(b'Z', b"I").unwrap()]);
        let mut server = welcome.vars().clone();

        let mut first = Vars::default();
        apply_startup_param(&tracking, &mut first, "enable_seqscan", b"off").unwrap();
        let mut attach = Attach::plan(&server, &first).unwrap();
        assert_eq!(attach.sql(), "SET enable_seqscan='off';");
        let complete = [frame(b'C', b"SET\0").unwrap(), frame(b'Z', b"I").unwrap()];
        for message in &complete {
            attach
                .observe(&tracking, &mut server, &mut first, message)
                .unwrap();
        }
        welcome.finish_attach(&mut server, &mut first);
        assert_eq!(server.get("enable_seqscan"), Some(&b"off"[..]));

        let mut second = Vars::default();
        welcome.client_frames(&mut second).unwrap();
        let mut attach = Attach::plan(&server, &second).unwrap();
        assert_eq!(attach.sql(), "RESET enable_seqscan;");
        for message in &complete {
            attach
                .observe(&tracking, &mut server, &mut second, message)
                .unwrap();
        }
        welcome.finish_attach(&mut server, &mut second);
        assert_eq!(server.get("enable_seqscan"), None);
        assert_eq!(second.get("enable_seqscan"), None);
    }

    #[test]
    fn attach_checks_every_reply() {
        let tracking = tracking("", "");
        let mut client = Vars::default();
        tracking.set(&mut client, "TimeZone", b"UTC");
        let planned = client.clone();
        let plan = || Attach::plan(&Vars::default(), &planned).unwrap();

        let mut server = Vars::default();
        let command = frame(b'C', b"SET\0").unwrap();
        let ready = frame(b'Z', b"I").unwrap();
        let busy = frame(b'Z', b"T").unwrap();
        let unexpected = frame(b'T', b"").unwrap();
        let failed = error_response("22023", "bad");

        let mut attach = plan();
        let error = attach
            .observe(&tracking, &mut server, &mut client, &failed)
            .unwrap_err();
        assert!(error.to_string().contains("bad"));

        let mut attach = plan();
        let error = attach
            .observe(&tracking, &mut server, &mut client, &ready)
            .unwrap_err();
        assert!(error.to_string().contains("does not match"));

        let mut attach = plan();
        attach
            .observe(&tracking, &mut server, &mut client, &command)
            .unwrap();
        let error = attach
            .observe(&tracking, &mut server, &mut client, &busy)
            .unwrap_err();
        assert!(error.to_string().contains("transaction"));

        let mut attach = plan();
        let error = attach
            .observe(&tracking, &mut server, &mut client, &unexpected)
            .unwrap_err();
        assert!(error.to_string().contains("unexpected message T"));
    }

    #[test]
    fn query_frame_is_a_nul_terminated_simple_query() {
        let tracking = tracking("", "");
        let mut client = Vars::default();
        tracking.set(&mut client, "TimeZone", b"UTC");
        let attach = Attach::plan(&Vars::default(), &client).unwrap();
        let query = attach.query_frame().unwrap();
        assert_eq!(frame_kind(&query), b'Q');
        assert_eq!(frame_body(&query), b"SET TimeZone='UTC';\0");
    }
}
