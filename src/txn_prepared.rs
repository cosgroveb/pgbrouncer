//! Prepared statements for transaction pooling.
//!
//! Clients name their statements, and two clients can use one name for
//! different text. `ClientStatements` maps each client name to statement text.
//! `BackendStatements` holds the texts that a backend has, under names that the
//! pooler picks (`PGBOUNCER_<id>`). A backend gets a Parse only for text that it
//! does not hold yet.
//!
//! `Exchange` tracks one attachment. It records each request that waits for a
//! server response, in send order. A response is forwarded, dropped (for a Parse
//! or Close that the client did not send), or replaced by a local reply that
//! waits behind the responses before it. When the server reports an error, the
//! requests up to the next Sync are dropped. Their effects on both caches are
//! undone, because the server never ran them.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::ops::AddAssign;
use std::sync::Arc;

use bytes::Bytes;

use crate::protocol::{command_tag, frame, frame_body, frame_kind};
use crate::txn_config::{Level, log};

/// Prefix of every statement name that the pooler sends to a backend.
const SERVER_NAME_PREFIX: &str = "PGBOUNCER_";
const PARSE_COMPLETE: &[u8] = b"1\0\0\0\x04";
const CLOSE_COMPLETE: &[u8] = b"3\0\0\0\x04";

/// Statement counters for the database statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Named Parse messages from clients.
    pub client_parse: u64,
    /// Parse messages sent to a backend for named statements.
    pub server_parse: u64,
    /// Named Bind messages from clients.
    pub bind: u64,
}

impl AddAssign for Counts {
    fn add_assign(&mut self, other: Self) {
        self.client_parse += other.client_parse;
        self.server_parse += other.server_parse;
        self.bind += other.bind;
    }
}

/// Result of one client message.
#[derive(Debug, Default)]
pub struct ClientOutput {
    /// Messages to write to the backend, in order.
    pub to_backend: Vec<Bytes>,
    /// Replies the pooler makes itself, to write to the client now, in order.
    pub to_client: Vec<Bytes>,
    pub counts: Counts,
}

/// Client-side statement names. Kept for the whole client session, across
/// backend changes.
#[derive(Debug, Default)]
pub struct ClientStatements {
    /// Sequence number of the latest client message. It orders names against
    /// the Query and Execute requests that DISCARD ALL and DEALLOCATE ALL end.
    seq: u64,
    names: HashMap<Vec<u8>, Binding>,
}

/// A client name and the statement text that it refers to.
#[derive(Clone, Debug)]
struct Binding {
    key: Arc<[u8]>,
    seq: u64,
}

impl ClientStatements {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of prepared statement names known to this client.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    fn tick(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }
}

/// Server-side statements of one backend. Kept for the whole life of the backend,
/// across client changes.
#[derive(Debug, Default)]
pub struct BackendStatements {
    /// Last statement id given out. Ids are not reused on a backend.
    last_id: u64,
    /// Last LRU stamp given out.
    clock: u64,
    /// Statement text to id.
    by_key: HashMap<Arc<[u8]>, u64>,
    entries: HashMap<u64, Entry>,
    /// Ids by stamp. The first id is the least recently used.
    lru: BTreeMap<u64, u64>,
}

#[derive(Clone, Debug)]
struct Entry {
    key: Arc<[u8]>,
    stamp: u64,
    /// The Parse that created this entry has not been answered yet.
    pending: bool,
}

impl BackendStatements {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of statements that the backend holds, including pending ones.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn lookup(&self, key: &[u8]) -> Option<u64> {
        self.by_key.get(key).copied()
    }

    fn touch(&mut self, id: u64) {
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        self.lru.remove(&entry.stamp);
        self.clock += 1;
        entry.stamp = self.clock;
        self.lru.insert(self.clock, id);
    }

    fn insert(&mut self, key: Arc<[u8]>) -> u64 {
        self.last_id += 1;
        self.clock += 1;
        let id = self.last_id;
        self.by_key.insert(key.clone(), id);
        self.lru.insert(self.clock, id);
        self.entries.insert(
            id,
            Entry {
                key,
                stamp: self.clock,
                pending: true,
            },
        );
        id
    }

    fn remove(&mut self, id: u64) -> Option<Entry> {
        let entry = self.entries.remove(&id)?;
        self.lru.remove(&entry.stamp);
        if self.by_key.get(&entry.key) == Some(&id) {
            self.by_key.remove(&entry.key);
        }
        Some(entry)
    }

    /// Puts back an entry that an eviction removed, after its Close did not run.
    fn restore(&mut self, id: u64, entry: Entry) {
        self.by_key.insert(entry.key.clone(), id);
        self.lru.insert(entry.stamp, id);
        self.entries.insert(
            id,
            Entry {
                pending: false,
                ..entry
            },
        );
    }

    fn pop_lru(&mut self) -> Option<(u64, Entry)> {
        let id = *self.lru.values().next()?;
        let entry = self.remove(id)?;
        Some((id, entry))
    }

    fn confirm(&mut self, id: u64) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.pending = false;
        }
    }

    /// Forgets the statements that the server has run. Statements that a pending
    /// Parse will create stay, because that Parse runs after the reset.
    fn forget_confirmed(&mut self) {
        let confirmed: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, entry)| !entry.pending)
            .map(|(id, _)| *id)
            .collect();
        for id in confirmed {
            self.remove(id);
        }
    }
}

/// Requests of one attachment that have no response yet, in send order.
#[derive(Debug, Default)]
pub struct Exchange {
    pending: VecDeque<Pending>,
    /// The server sent an ErrorResponse. It ignores requests until the next Sync.
    failed: bool,
    /// The server waits for COPY IN data.
    copy_in: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Parse,
    Bind,
    Describe,
    Close,
    Execute,
    Query,
    Function,
    Sync,
    CopyEnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    /// The client waits for this response. Forward it.
    Forward,
    /// The client sent no request for this response. Drop it.
    Skip,
    /// The pooler replies for this request. Send the reply in order.
    Fake,
}

#[derive(Debug)]
struct Pending {
    expect: Expect,
    action: Action,
    /// Sequence number of the client message. Zero for requests the pooler made.
    seq: u64,
    /// Backend statement that this Parse registered.
    registered: Option<u64>,
    /// Backend statement that this Parse's registration evicted, with its Close.
    evicted: Option<(u64, Entry)>,
    /// Client name change made by this request.
    change: Option<Change>,
}

#[derive(Debug)]
enum Change {
    /// A Parse added this name. Rollback removes it if it still refers to that Parse.
    Added { name: Vec<u8>, seq: u64 },
    /// A Close removed this name. Rollback puts it back.
    Removed { name: Vec<u8>, binding: Binding },
}

impl Pending {
    fn new(expect: Expect, action: Action, seq: u64) -> Self {
        Self {
            expect,
            action,
            seq,
            registered: None,
            evicted: None,
            change: None,
        }
    }
}

impl Exchange {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when no request waits for a response. The backend can be released
    /// after its ReadyForQuery reports the idle state.
    pub fn is_idle(&self) -> bool {
        self.pending.is_empty()
    }

    /// Translates one frontend message. `limit` is `max_prepared_statements`. Zero
    /// passes every message through unchanged. Terminate is not accepted here.
    ///
    /// An error leaves the caches in an unknown state. Close the client and
    /// retire the backend.
    pub fn client_frame(
        &mut self,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        frame: Bytes,
    ) -> io::Result<ClientOutput> {
        let kind = message_kind(&frame)?;
        let seq = client.tick();
        let mut out = ClientOutput::default();
        match kind {
            b'P' => self.client_parse(client, backend, limit, seq, frame, &mut out)?,
            b'B' => self.client_bind(client, backend, limit, seq, frame, &mut out)?,
            b'D' => self.client_describe(client, backend, limit, seq, frame, &mut out)?,
            b'C' => self.client_close(client, limit, seq, frame, &mut out)?,
            b'E' => self.forward(Expect::Execute, seq, frame, &mut out),
            b'Q' => self.forward(Expect::Query, seq, frame, &mut out),
            b'F' => self.forward(Expect::Function, seq, frame, &mut out),
            b'S' => self.forward(Expect::Sync, seq, frame, &mut out),
            // Flush and CopyData get no response.
            b'H' | b'd' => out.to_backend.push(frame),
            // The server answers CopyDone or CopyFail only while it waits for
            // COPY IN data.
            b'c' | b'f' => {
                if self.copy_in {
                    self.forward(Expect::CopyEnd, seq, frame, &mut out);
                } else {
                    out.to_backend.push(frame);
                }
            }
            other => {
                return Err(invalid(format!(
                    "unexpected frontend message type '{}'",
                    char::from(other)
                )));
            }
        }
        Ok(out)
    }

    /// Translates one backend message. Returns the frames for the client, in
    /// order: the message itself when it is forwarded, then any replies that the
    /// pooler owes the client.
    ///
    /// An error leaves the caches in an unknown state. Close the client and
    /// retire the backend.
    pub fn server_frame(
        &mut self,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        frame: Bytes,
    ) -> io::Result<Vec<Bytes>> {
        let kind = message_kind(&frame)?;
        let mut forward = true;
        match kind {
            b'1' => {
                let done = self.complete(Expect::Parse, kind)?;
                forward = done.action == Action::Forward;
                if let Some(id) = done.registered {
                    backend.confirm(id);
                }
            }
            b'2' => {
                self.complete(Expect::Bind, kind)?;
            }
            b'3' => {
                forward = self.complete(Expect::Close, kind)?.action == Action::Forward;
            }
            // NoData and RowDescription answer a Describe. A simple Query can also
            // send RowDescription, and then no Describe waits.
            b'n' | b'T' => {
                self.take(&[Expect::Describe]);
            }
            b'I' | b's' => {
                self.take(&[Expect::Execute]);
            }
            b'C' => self.command_complete(client, backend, limit, &frame),
            b'E' => {
                if self.copy_in {
                    self.copy_in = false;
                    self.clear_until(client, backend, Expect::CopyEnd);
                }
                self.failed = true;
            }
            b'Z' => {
                let answered = self
                    .take(&[Expect::Sync, Expect::Query, Expect::Function])
                    .is_some();
                if !answered && self.failed {
                    self.clear_until(client, backend, Expect::Sync);
                }
                self.failed = false;
            }
            b'G' | b'W' => self.copy_in = true,
            // Messages that change no request state.
            b'N' | b'S' | b'A' | b't' | b'd' | b'c' | b'D' | b'H' | b'V' => {}
            other => {
                return Err(invalid(format!(
                    "unexpected backend message type '{}'",
                    char::from(other)
                )));
            }
        }

        let mut out = Vec::new();
        if forward {
            out.push(frame);
        }
        self.flush_fakes(&mut out);
        Ok(out)
    }

    fn client_parse(
        &mut self,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        seq: u64,
        frame: Bytes,
        out: &mut ClientOutput,
    ) -> io::Result<()> {
        if limit == 0 {
            self.forward(Expect::Parse, seq, frame, out);
            return Ok(());
        }
        let (name, key) = parse_parts(&frame)?;
        if name.is_empty() {
            self.forward(Expect::Parse, seq, frame, out);
            return Ok(());
        }
        if client.names.contains_key(name) {
            let message = format!(
                "prepared statement '{}' was already prepared",
                String::from_utf8_lossy(name)
            );
            log(Level::Error, &message);
            return Err(invalid(message));
        }

        out.counts.client_parse += 1;
        let key: Arc<[u8]> = Arc::from(key);
        let change = Change::Added {
            name: name.to_vec(),
            seq,
        };
        client.names.insert(
            name.to_vec(),
            Binding {
                key: key.clone(),
                seq,
            },
        );
        if backend.lookup(&key).is_some() {
            self.answer(Expect::Parse, seq, Some(change), out);
        } else {
            self.send_parse(backend, limit, key, Action::Forward, seq, Some(change), out)?;
        }
        Ok(())
    }

    fn client_bind(
        &mut self,
        client: &ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        seq: u64,
        frame: Bytes,
        out: &mut ClientOutput,
    ) -> io::Result<()> {
        if limit == 0 {
            self.forward(Expect::Bind, seq, frame, out);
            return Ok(());
        }
        let (portal, statement, tail) = bind_parts(&frame)?;
        if statement.is_empty() {
            self.forward(Expect::Bind, seq, frame, out);
            return Ok(());
        }

        let key = client_key(client, statement)?;
        out.counts.bind += 1;
        let id = self.prepare(backend, limit, &key, out)?;
        out.to_backend
            .push(bind_frame(portal, &server_name(id), tail)?);
        self.pending
            .push_back(Pending::new(Expect::Bind, Action::Forward, seq));
        Ok(())
    }

    fn client_describe(
        &mut self,
        client: &ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        seq: u64,
        frame: Bytes,
        out: &mut ClientOutput,
    ) -> io::Result<()> {
        let target = statement_target(&frame).ok_or_else(|| malformed("Describe"))?;
        if limit == 0 || target.0 != b'S' || target.1.is_empty() {
            self.forward(Expect::Describe, seq, frame, out);
            return Ok(());
        }

        let key = client_key(client, target.1)?;
        let id = self.prepare(backend, limit, &key, out)?;
        out.to_backend
            .push(statement_frame(b'D', &server_name(id))?);
        self.pending
            .push_back(Pending::new(Expect::Describe, Action::Forward, seq));
        Ok(())
    }

    fn client_close(
        &mut self,
        client: &mut ClientStatements,
        limit: usize,
        seq: u64,
        frame: Bytes,
        out: &mut ClientOutput,
    ) -> io::Result<()> {
        let target = statement_target(&frame).ok_or_else(|| malformed("Close"))?;
        if limit == 0 || target.0 != b'S' || target.1.is_empty() {
            self.forward(Expect::Close, seq, frame, out);
            return Ok(());
        }

        // The backend keeps its copy until an eviction closes it. Only the client
        // name goes away here.
        let name = target.1;
        let change = client.names.remove(name).map(|binding| Change::Removed {
            name: name.to_vec(),
            binding,
        });
        self.answer(Expect::Close, seq, change, out);
        Ok(())
    }

    /// Makes sure the backend holds `key` and returns its id. When it does not,
    /// the Parse is sent with an action that hides the response from the client.
    fn prepare(
        &mut self,
        backend: &mut BackendStatements,
        limit: usize,
        key: &Arc<[u8]>,
        out: &mut ClientOutput,
    ) -> io::Result<u64> {
        if let Some(id) = backend.lookup(key) {
            backend.touch(id);
            return Ok(id);
        }
        self.send_parse(backend, limit, key.clone(), Action::Skip, 0, None, out)
    }

    /// Registers `key` on the backend and sends its Parse. Then closes the least
    /// recently used statements until the backend is within `limit`.
    #[allow(clippy::too_many_arguments)]
    fn send_parse(
        &mut self,
        backend: &mut BackendStatements,
        limit: usize,
        key: Arc<[u8]>,
        action: Action,
        seq: u64,
        change: Option<Change>,
        out: &mut ClientOutput,
    ) -> io::Result<u64> {
        let id = backend.insert(key.clone());
        out.to_backend.push(parse_frame(&server_name(id), &key)?);
        out.counts.server_parse += 1;
        let mut pending = Pending::new(Expect::Parse, action, seq);
        pending.registered = Some(id);
        pending.change = change;
        self.pending.push_back(pending);

        while backend.len() > limit {
            let Some((evicted_id, entry)) = backend.pop_lru() else {
                break;
            };
            out.to_backend
                .push(statement_frame(b'C', &server_name(evicted_id))?);
            let mut close = Pending::new(Expect::Close, Action::Skip, 0);
            close.evicted = Some((evicted_id, entry));
            self.pending.push_back(close);
        }
        Ok(id)
    }

    /// Replies to a request without sending it to the server. The reply goes out
    /// now when nothing is pending. Otherwise it waits behind the earlier responses.
    fn answer(&mut self, expect: Expect, seq: u64, change: Option<Change>, out: &mut ClientOutput) {
        if self.pending.is_empty() {
            out.to_client.push(fake_reply(expect));
            return;
        }
        let mut pending = Pending::new(expect, Action::Fake, seq);
        pending.change = change;
        self.pending.push_back(pending);
    }

    /// Queues a request whose response the server sends to the client as is.
    fn forward(&mut self, expect: Expect, seq: u64, frame: Bytes, out: &mut ClientOutput) {
        self.pending
            .push_back(Pending::new(expect, Action::Forward, seq));
        out.to_backend.push(frame);
    }

    /// Pops the head request if it waits for one of `expects`.
    fn take(&mut self, expects: &[Expect]) -> Option<Pending> {
        let head = self.pending.front()?;
        if expects.contains(&head.expect) {
            self.pending.pop_front()
        } else {
            None
        }
    }

    /// Pops the head request, which must wait for `expect`.
    fn complete(&mut self, expect: Expect, kind: u8) -> io::Result<Pending> {
        match self.take(&[expect]) {
            Some(pending) if pending.action != Action::Fake => Ok(pending),
            _ => Err(invalid(format!(
                "server sent '{}' out of order",
                char::from(kind)
            ))),
        }
    }

    fn command_complete(
        &mut self,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        frame: &[u8],
    ) {
        if self.copy_in {
            self.copy_in = false;
            self.clear_until(client, backend, Expect::CopyEnd);
        }
        if limit > 0 && matches!(command_tag(frame), Some("DISCARD ALL" | "DEALLOCATE ALL")) {
            // The server dropped its statements and the client names bound before
            // this request. Pending requests run after the reset, so their
            // statements and names stay.
            let seq = self.current_seq().unwrap_or(u64::MAX);
            backend.forget_confirmed();
            client.names.retain(|_, binding| binding.seq > seq);
        }
        self.take(&[Expect::Execute]);
    }

    /// Sequence number of the first Query or Execute that is still pending.
    fn current_seq(&self) -> Option<u64> {
        self.pending
            .iter()
            .find(|pending| matches!(pending.expect, Expect::Query | Expect::Execute))
            .map(|pending| pending.seq)
    }

    /// Drops the requests up to the first one that waits for `stop`, and undoes
    /// their effects. Does nothing when no such request is pending.
    fn clear_until(
        &mut self,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        stop: Expect,
    ) {
        let Some(end) = self
            .pending
            .iter()
            .position(|pending| pending.expect == stop)
        else {
            return;
        };
        let dropped: Vec<Pending> = self.pending.drain(..=end).collect();
        // Undo the newest request first, so each undo sees the state that its
        // request left behind.
        for pending in dropped.into_iter().rev() {
            undo(pending, client, backend);
        }
    }

    /// Sends the replies that the pooler made, once they reach the head of the queue.
    fn flush_fakes(&mut self, out: &mut Vec<Bytes>) {
        while let Some(front) = self.pending.front() {
            if front.action != Action::Fake {
                break;
            }
            out.push(fake_reply(front.expect));
            self.pending.pop_front();
        }
    }
}

fn undo(pending: Pending, client: &mut ClientStatements, backend: &mut BackendStatements) {
    match pending.change {
        Some(Change::Added { name, seq }) => {
            if client
                .names
                .get(&name)
                .is_some_and(|binding| binding.seq == seq)
            {
                client.names.remove(&name);
            }
        }
        Some(Change::Removed { name, binding }) => {
            client.names.insert(name, binding);
        }
        None => {}
    }
    if let Some((id, entry)) = pending.evicted {
        backend.restore(id, entry);
    }
    if let Some(id) = pending.registered {
        backend.remove(id);
    }
}

fn client_key(client: &ClientStatements, name: &[u8]) -> io::Result<Arc<[u8]>> {
    match client.names.get(name) {
        Some(binding) => Ok(binding.key.clone()),
        None => {
            let message = format!(
                "prepared statement did not exist: '{}'",
                String::from_utf8_lossy(name)
            );
            log(Level::Error, &message);
            Err(invalid(message))
        }
    }
}

/// Reply for a request that the pooler answers. Only Parse and Close are answered.
fn fake_reply(expect: Expect) -> Bytes {
    match expect {
        Expect::Close => Bytes::from_static(CLOSE_COMPLETE),
        _ => Bytes::from_static(PARSE_COMPLETE),
    }
}

fn server_name(id: u64) -> String {
    format!("{SERVER_NAME_PREFIX}{id}")
}

fn message_kind(frame: &[u8]) -> io::Result<u8> {
    if frame.len() < 5 {
        return Err(invalid("PostgreSQL message is shorter than its header"));
    }
    Ok(frame_kind(frame))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn malformed(kind: &str) -> io::Error {
    invalid(format!("malformed {kind} message"))
}

/// Splits at the first NUL. Returns the text before it and the bytes after it.
fn split_cstr(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    Some((&bytes[..end], &bytes[end + 1..]))
}

/// Returns the statement name and the rest of a Parse, which is the statement
/// text followed by its parameter types. The rest is the statement's identity.
fn parse_parts(frame: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let (name, rest) = split_cstr(frame_body(frame)).ok_or_else(|| malformed("Parse"))?;
    let (_, parameters) = split_cstr(rest).ok_or_else(|| malformed("Parse"))?;
    let count = parameters
        .first_chunk::<2>()
        .map(|bytes| usize::from(u16::from_be_bytes(*bytes)))
        .ok_or_else(|| malformed("Parse"))?;
    if parameters.len() != 2 + 4 * count {
        return Err(malformed("Parse"));
    }
    Ok((name, rest))
}

/// Returns portal, statement name, and the bytes after the statement name.
fn bind_parts(frame: &[u8]) -> io::Result<(&[u8], &[u8], &[u8])> {
    let (portal, rest) = split_cstr(frame_body(frame)).ok_or_else(|| malformed("Bind"))?;
    let (statement, tail) = split_cstr(rest).ok_or_else(|| malformed("Bind"))?;
    Ok((portal, statement, tail))
}

/// Returns the target kind and name of a Describe or Close: 'S' or 'P', then a name.
fn statement_target(frame: &[u8]) -> Option<(u8, &[u8])> {
    let (&kind, rest) = frame_body(frame).split_first()?;
    let (name, _) = split_cstr(rest)?;
    Some((kind, name))
}

/// Bind with its statement name replaced. The portal and the rest of the message stay.
fn bind_frame(portal: &[u8], name: &str, tail: &[u8]) -> io::Result<Bytes> {
    let mut body = Vec::with_capacity(portal.len() + name.len() + tail.len() + 2);
    body.extend_from_slice(portal);
    body.push(0);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(tail);
    frame(b'B', &body)
}

fn parse_frame(name: &str, key: &[u8]) -> io::Result<Bytes> {
    let mut body = Vec::with_capacity(name.len() + 1 + key.len());
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(key);
    frame(b'P', &body)
}

/// Describe ('D') or Close ('C') of a named statement.
fn statement_frame(kind: u8, name: &str) -> io::Result<Bytes> {
    let mut body = Vec::with_capacity(name.len() + 2);
    body.push(b'S');
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    frame(kind, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::error_response;

    fn message(kind: u8, body: &[u8]) -> Bytes {
        frame(kind, body).unwrap()
    }

    fn cstr(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for part in parts {
            body.extend_from_slice(part);
            body.push(0);
        }
        body
    }

    /// Parse with no parameter types.
    fn parse(name: &str, query: &str) -> Bytes {
        let mut body = cstr(&[name.as_bytes(), query.as_bytes()]);
        body.extend_from_slice(&[0, 0]);
        message(b'P', &body)
    }

    /// Bind with no parameters, portal name, and statement name.
    fn bind(portal: &str, statement: &str) -> Bytes {
        let mut body = cstr(&[portal.as_bytes(), statement.as_bytes()]);
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        message(b'B', &body)
    }

    fn describe(name: &str) -> Bytes {
        let mut body = vec![b'S'];
        body.extend_from_slice(&cstr(&[name.as_bytes()]));
        message(b'D', &body)
    }

    fn close(name: &str) -> Bytes {
        let mut body = vec![b'S'];
        body.extend_from_slice(&cstr(&[name.as_bytes()]));
        message(b'C', &body)
    }

    fn sync() -> Bytes {
        message(b'S', &[])
    }

    fn query(sql: &str) -> Bytes {
        message(b'Q', &cstr(&[sql.as_bytes()]))
    }

    fn ready() -> Bytes {
        message(b'Z', b"I")
    }

    fn command_complete(tag: &str) -> Bytes {
        message(b'C', &cstr(&[tag.as_bytes()]))
    }

    fn server(kind: u8) -> Bytes {
        message(kind, &[])
    }

    fn failure() -> Bytes {
        error_response("42601", "syntax error")
    }

    fn kinds(frames: &[Bytes]) -> Vec<u8> {
        frames.iter().map(|frame| frame_kind(frame)).collect()
    }

    /// Name of a Parse, Bind, Describe, or Close sent to the backend.
    fn sent_name(frame: &Bytes) -> String {
        let body = frame_body(frame);
        let name = match frame_kind(frame) {
            b'P' => split_cstr(body).unwrap().0,
            b'B' => split_cstr(split_cstr(body).unwrap().1).unwrap().0,
            _ => split_cstr(&body[1..]).unwrap().0,
        };
        String::from_utf8(name.to_vec()).unwrap()
    }

    fn client(
        exchange: &mut Exchange,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        frame: Bytes,
    ) -> ClientOutput {
        exchange.client_frame(client, backend, 10, frame).unwrap()
    }

    fn sent(
        exchange: &mut Exchange,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        limit: usize,
        frame: Bytes,
    ) -> io::Result<ClientOutput> {
        exchange.client_frame(client, backend, limit, frame)
    }

    fn reply(
        exchange: &mut Exchange,
        client: &mut ClientStatements,
        backend: &mut BackendStatements,
        frame: Bytes,
    ) -> Vec<Bytes> {
        exchange.server_frame(client, backend, 10, frame).unwrap()
    }

    #[test]
    fn named_parse_goes_to_backend_under_server_name() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let out = client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        assert_eq!(out.to_backend.len(), 1);
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_1");
        assert!(out.to_client.is_empty());
        assert_eq!(
            out.counts,
            Counts {
                client_parse: 1,
                server_parse: 1,
                bind: 0
            }
        );

        client(&mut ex, &mut cs, &mut bs, sync());
        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, server(b'1'))), b"1");
        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
        assert!(ex.is_idle());
        assert_eq!(bs.len(), 1);
    }

    #[test]
    fn bind_uses_the_server_name_without_parsing_again() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        client(&mut ex, &mut cs, &mut bs, sync());
        reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        reply(&mut ex, &mut cs, &mut bs, ready());

        let out = client(&mut ex, &mut cs, &mut bs, bind("", "a"));
        assert_eq!(out.to_backend.len(), 1);
        assert_eq!(out.to_backend[0][0], b'B');
        assert_eq!(
            split_cstr(split_cstr(frame_body(&out.to_backend[0])).unwrap().1)
                .unwrap()
                .0,
            b"PGBOUNCER_1"
        );
        assert_eq!(out.counts.bind, 1);
        assert_eq!(out.counts.server_parse, 0);
    }

    #[test]
    fn known_statement_gets_a_reply_only_after_earlier_responses() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        let second = client(&mut ex, &mut cs, &mut bs, parse("b", "SELECT 1"));
        assert!(second.to_backend.is_empty());
        assert!(
            second.to_client.is_empty(),
            "reply must wait for the first ParseComplete"
        );
        assert_eq!(second.counts.server_parse, 0);
        client(&mut ex, &mut cs, &mut bs, sync());

        let frames = reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        assert_eq!(
            kinds(&frames),
            b"11",
            "forwarded reply first, then the local one"
        );

        let frames = reply(&mut ex, &mut cs, &mut bs, ready());
        assert_eq!(kinds(&frames), b"Z");
        assert!(ex.is_idle());
    }

    #[test]
    fn close_of_idle_name_is_answered_locally() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        client(&mut ex, &mut cs, &mut bs, sync());
        reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        reply(&mut ex, &mut cs, &mut bs, ready());

        let out = client(&mut ex, &mut cs, &mut bs, close("a"));
        assert!(out.to_backend.is_empty());
        assert_eq!(kinds(&out.to_client), b"3");
        // The backend keeps its statement until an eviction closes it.
        assert_eq!(bs.len(), 1);
        // The client name is gone, so Bind fails.
        assert!(
            ex.client_frame(&mut cs, &mut bs, 10, bind("", "a"))
                .is_err()
        );
    }

    #[test]
    fn close_waits_behind_pending_responses() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        let out = client(&mut ex, &mut cs, &mut bs, close("a"));
        assert!(out.to_client.is_empty());
        client(&mut ex, &mut cs, &mut bs, sync());

        let frames = reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        assert_eq!(
            kinds(&frames),
            b"13",
            "ParseComplete for a, then CloseComplete for the Close"
        );
        let frames = reply(&mut ex, &mut cs, &mut bs, ready());
        assert_eq!(kinds(&frames), b"Z");
    }

    #[test]
    fn eviction_closes_least_recently_used_statement_and_hides_the_reply() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let limit = 1;
        ex.client_frame(&mut cs, &mut bs, limit, parse("a", "SELECT 1"))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, server(b'1'))
            .unwrap();

        let out = ex
            .client_frame(&mut cs, &mut bs, limit, parse("b", "SELECT 2"))
            .unwrap();
        assert_eq!(out.to_backend.len(), 2);
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_2");
        assert_eq!(out.to_backend[1][0], b'C');
        assert_eq!(sent_name(&out.to_backend[1]), "PGBOUNCER_1");
        assert_eq!(out.counts.server_parse, 1);

        let frames = ex
            .server_frame(&mut cs, &mut bs, limit, server(b'1'))
            .unwrap();
        assert_eq!(kinds(&frames), b"1");
        let frames = ex
            .server_frame(&mut cs, &mut bs, limit, server(b'3'))
            .unwrap();
        assert!(
            frames.is_empty(),
            "the eviction's CloseComplete is not for the client"
        );
        assert_eq!(bs.len(), 1);
    }

    #[test]
    fn evicted_statement_is_prepared_again_on_next_use() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let limit = 1;
        ex.client_frame(&mut cs, &mut bs, limit, parse("a", "SELECT 1"))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, server(b'1'))
            .unwrap();
        ex.client_frame(&mut cs, &mut bs, limit, parse("b", "SELECT 2"))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, server(b'1'))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, server(b'3'))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, ready()).unwrap();

        let out = ex
            .client_frame(&mut cs, &mut bs, limit, bind("", "a"))
            .unwrap();
        assert_eq!(out.to_backend.len(), 3);
        assert_eq!(
            out.to_backend[0][0], b'P',
            "Parse of the evicted text comes first"
        );
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_3");
        assert_eq!(
            out.to_backend[1][0], b'C',
            "and it evicts the statement for b"
        );
        assert_eq!(out.to_backend[2][0], b'B');
        assert_eq!(out.counts.server_parse, 1);
        assert_eq!(out.counts.bind, 1);

        let frames = ex
            .server_frame(&mut cs, &mut bs, limit, server(b'1'))
            .unwrap();
        assert!(frames.is_empty(), "the client never sent that Parse");
        let frames = ex
            .server_frame(&mut cs, &mut bs, limit, server(b'3'))
            .unwrap();
        assert!(frames.is_empty());
        let frames = ex
            .server_frame(&mut cs, &mut bs, limit, server(b'2'))
            .unwrap();
        assert_eq!(kinds(&frames), b"2");
    }

    #[test]
    fn another_backend_gets_its_own_parse_for_a_known_client_name() {
        let (mut ex, mut cs, mut first) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut first, parse("a", "SELECT 1"));
        client(&mut ex, &mut cs, &mut first, sync());
        reply(&mut ex, &mut cs, &mut first, server(b'1'));
        reply(&mut ex, &mut cs, &mut first, ready());

        let mut second = BackendStatements::new();
        let mut ex = Exchange::new();
        let out = client(&mut ex, &mut cs, &mut second, bind("", "a"));
        assert_eq!(out.to_backend.len(), 2);
        assert_eq!(out.to_backend[0][0], b'P');
        assert_eq!(out.to_backend[1][0], b'B');
        assert_eq!(second.len(), 1);
        assert_eq!(first.len(), 1);
    }

    #[test]
    fn clients_that_reuse_a_name_for_different_text_do_not_collide() {
        let mut bs = BackendStatements::new();
        let mut first = ClientStatements::new();
        let mut second = ClientStatements::new();

        let mut ex = Exchange::new();
        client(&mut ex, &mut first, &mut bs, parse("s", "SELECT 1"));
        client(&mut ex, &mut first, &mut bs, sync());
        reply(&mut ex, &mut first, &mut bs, server(b'1'));
        reply(&mut ex, &mut first, &mut bs, ready());

        let mut ex = Exchange::new();
        let out = client(&mut ex, &mut second, &mut bs, parse("s", "SELECT 2"));
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_2");
        client(&mut ex, &mut second, &mut bs, sync());
        reply(&mut ex, &mut second, &mut bs, server(b'1'));
        reply(&mut ex, &mut second, &mut bs, ready());

        let out = client(&mut ex, &mut first, &mut bs, bind("", "s"));
        assert_eq!(out.to_backend.len(), 1);
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_1");
        assert_eq!(bs.len(), 2);
    }

    #[test]
    fn clients_that_parse_the_same_text_share_the_backend_statement() {
        let mut bs = BackendStatements::new();
        let mut first = ClientStatements::new();
        let mut second = ClientStatements::new();

        let mut ex = Exchange::new();
        client(&mut ex, &mut first, &mut bs, parse("a", "SELECT 1"));
        client(&mut ex, &mut first, &mut bs, sync());
        reply(&mut ex, &mut first, &mut bs, server(b'1'));
        reply(&mut ex, &mut first, &mut bs, ready());

        let mut ex = Exchange::new();
        let out = client(&mut ex, &mut second, &mut bs, parse("b", "SELECT 1"));
        assert!(
            out.to_backend.is_empty(),
            "the backend already holds this text"
        );
        assert_eq!(kinds(&out.to_client), b"1");
        assert_eq!(bs.len(), 1);
    }

    #[test]
    fn describe_of_named_statement_uses_the_server_name() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        client(&mut ex, &mut cs, &mut bs, sync());
        reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        reply(&mut ex, &mut cs, &mut bs, ready());

        let out = client(&mut ex, &mut cs, &mut bs, describe("a"));
        assert_eq!(out.to_backend.len(), 1);
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_1");
        assert_eq!(out.to_backend[0][0], b'D');
    }

    #[test]
    fn name_reuse_is_an_error() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        let error = sent(&mut ex, &mut cs, &mut bs, 10, parse("a", "SELECT 2")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .contains("prepared statement 'a' was already prepared")
        );
    }

    #[test]
    fn unknown_name_is_an_error() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let error = sent(&mut ex, &mut cs, &mut bs, 10, bind("", "missing")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("prepared statement did not exist")
        );
        let error = sent(&mut ex, &mut cs, &mut bs, 10, describe("missing")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("prepared statement did not exist")
        );
    }

    #[test]
    fn disabled_mode_passes_names_through_and_keeps_no_state() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let frame = parse("a", "SELECT 1");
        let out = sent(&mut ex, &mut cs, &mut bs, 0, frame.clone()).unwrap();
        assert_eq!(out.to_backend, vec![frame]);
        assert_eq!(out.counts, Counts::default());

        let out = sent(&mut ex, &mut cs, &mut bs, 0, bind("", "a")).unwrap();
        assert_eq!(sent_name(&out.to_backend[0]), "a");
        assert!(bs.is_empty());
        assert_eq!(ex.pending.len(), 2, "responses are still counted");
    }

    #[test]
    fn unnamed_parse_and_bind_are_not_cached() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let out = client(&mut ex, &mut cs, &mut bs, parse("", "SELECT 1"));
        assert_eq!(out.to_backend.len(), 1);
        assert_eq!(out.counts, Counts::default());
        assert!(bs.is_empty());
        let out = client(&mut ex, &mut cs, &mut bs, bind("", ""));
        assert_eq!(out.to_backend.len(), 1);
        assert!(bs.is_empty());
    }

    #[test]
    fn failed_parse_rolls_back_client_name_and_backend_entry() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "bad"));
        client(&mut ex, &mut cs, &mut bs, sync());

        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, failure())), b"E");
        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
        assert!(ex.is_idle());
        assert!(bs.is_empty());

        // The name is free again, as on PostgreSQL where the failed Parse made no statement.
        let out = sent(&mut ex, &mut cs, &mut bs, 10, parse("a", "SELECT 1")).unwrap();
        assert_eq!(out.to_backend.len(), 1);
    }

    #[test]
    fn error_drops_replies_queued_behind_it_until_sync() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("x", "SELECT 1"));
        reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        client(&mut ex, &mut cs, &mut bs, sync());
        reply(&mut ex, &mut cs, &mut bs, ready());

        client(&mut ex, &mut cs, &mut bs, parse("a", "bad"));
        let queued = client(&mut ex, &mut cs, &mut bs, parse("b", "SELECT 1"));
        assert!(queued.to_client.is_empty());
        client(&mut ex, &mut cs, &mut bs, sync());

        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, failure())), b"E");
        // PostgreSQL skips the Parse for b after the error, so no ParseComplete goes out.
        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
        assert!(ex.is_idle());
        // The name b never existed on the server.
        assert!(sent(&mut ex, &mut cs, &mut bs, 10, bind("", "b")).is_err());
    }

    #[test]
    fn error_restores_statement_evicted_by_a_dropped_parse() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        let limit = 1;
        ex.client_frame(&mut cs, &mut bs, limit, parse("a", "SELECT 1"))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, server(b'1'))
            .unwrap();
        ex.server_frame(&mut cs, &mut bs, limit, ready()).unwrap();

        ex.client_frame(&mut cs, &mut bs, limit, parse("b", "bad"))
            .unwrap();
        ex.client_frame(&mut cs, &mut bs, limit, sync()).unwrap();
        let frames = ex.server_frame(&mut cs, &mut bs, limit, failure()).unwrap();
        assert_eq!(kinds(&frames), b"E");
        ex.server_frame(&mut cs, &mut bs, limit, ready()).unwrap();

        assert_eq!(bs.len(), 1, "the statement for a is back");
        let out = ex
            .client_frame(&mut cs, &mut bs, limit, bind("", "a"))
            .unwrap();
        assert_eq!(out.to_backend.len(), 1, "a is used without a new Parse");
        assert_eq!(sent_name(&out.to_backend[0]), "PGBOUNCER_1");
    }

    #[test]
    fn undo_restores_closed_client_name_when_the_close_never_ran() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
        reply(&mut ex, &mut cs, &mut bs, server(b'1'));
        client(&mut ex, &mut cs, &mut bs, sync());
        reply(&mut ex, &mut cs, &mut bs, ready());

        client(&mut ex, &mut cs, &mut bs, parse("b", "bad"));
        let out = client(&mut ex, &mut cs, &mut bs, close("a"));
        assert!(
            out.to_client.is_empty(),
            "Close waits behind the failing Parse"
        );
        client(&mut ex, &mut cs, &mut bs, sync());

        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, failure())), b"E");
        reply(&mut ex, &mut cs, &mut bs, ready());
        // The Close never ran on the server, so a is still usable.
        let out = client(&mut ex, &mut cs, &mut bs, bind("", "a"));
        assert_eq!(out.to_backend.len(), 1);
    }

    #[test]
    fn discard_all_forgets_confirmed_statements_and_earlier_names() {
        for command in ["DISCARD ALL", "DEALLOCATE ALL"] {
            let (mut ex, mut cs, mut bs) = (
                Exchange::new(),
                ClientStatements::new(),
                BackendStatements::new(),
            );
            client(&mut ex, &mut cs, &mut bs, parse("a", "SELECT 1"));
            client(&mut ex, &mut cs, &mut bs, sync());
            reply(&mut ex, &mut cs, &mut bs, server(b'1'));
            reply(&mut ex, &mut cs, &mut bs, ready());

            // The reset, then a Parse that runs after it.
            client(&mut ex, &mut cs, &mut bs, query(command));
            client(&mut ex, &mut cs, &mut bs, parse("c", "SELECT 3"));
            client(&mut ex, &mut cs, &mut bs, sync());
            assert_eq!(bs.len(), 2, "a is confirmed and c is pending");

            let frames = reply(&mut ex, &mut cs, &mut bs, command_complete(command));
            assert_eq!(kinds(&frames), b"C");
            assert_eq!(
                bs.len(),
                1,
                "only the pending Parse for c survives the reset"
            );
            assert!(sent(&mut ex, &mut cs, &mut bs, 10, bind("", "a")).is_err());
            let out = sent(&mut ex, &mut cs, &mut bs, 10, bind("", "c")).unwrap();
            assert_eq!(
                out.to_backend.len(),
                1,
                "c is still known and needs no Parse"
            );
            client(&mut ex, &mut cs, &mut bs, sync());

            assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
            assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, server(b'1'))), b"1");
            assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
            assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, server(b'2'))), b"2");
            assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
            assert!(ex.is_idle());
        }
    }

    #[test]
    fn copy_in_error_clears_pending_requests_until_copy_end() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, query("COPY t FROM STDIN"));
        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, server(b'G'))), b"G");
        client(&mut ex, &mut cs, &mut bs, message(b'd', b"1\n"));
        let out = client(&mut ex, &mut cs, &mut bs, message(b'c', &[]));
        assert_eq!(out.to_backend.len(), 1);
        client(&mut ex, &mut cs, &mut bs, sync());

        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, failure())), b"E");
        assert_eq!(kinds(&reply(&mut ex, &mut cs, &mut bs, ready())), b"Z");
        assert!(ex.is_idle());
    }

    #[test]
    fn copy_done_is_tracked_only_while_copy_is_in_progress() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        client(&mut ex, &mut cs, &mut bs, message(b'c', &[]));
        assert!(ex.is_idle());
    }

    #[test]
    fn unknown_message_types_are_rejected() {
        let (mut ex, mut cs, mut bs) = (
            Exchange::new(),
            ClientStatements::new(),
            BackendStatements::new(),
        );
        assert!(sent(&mut ex, &mut cs, &mut bs, 10, message(b'Y', &[])).is_err());
        assert!(
            ex.server_frame(&mut cs, &mut bs, 10, message(b'Y', &[]))
                .is_err()
        );
    }

    #[test]
    fn counts_accumulate() {
        let mut total = Counts::default();
        total += Counts {
            client_parse: 1,
            server_parse: 2,
            bind: 3,
        };
        total += Counts {
            client_parse: 1,
            server_parse: 0,
            bind: 1,
        };
        assert_eq!(
            total,
            Counts {
                client_parse: 2,
                server_parse: 2,
                bind: 4,
            }
        );
    }
}
