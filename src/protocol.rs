use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

pub const MAX_STARTUP_PACKET: usize = 64 * 1024;
pub const MAX_FRAME_LENGTH: usize = 16 * 1024 * 1024;

pub struct FrameReader<R> {
    reader: R,
    buffer: BytesMut,
}

impl<R> FrameReader<R> {
    pub fn new(reader: R) -> Self {
        Self::with_buffer(reader, BytesMut::with_capacity(8 * 1024))
    }

    pub fn with_buffer(reader: R, buffer: BytesMut) -> Self {
        Self { reader, buffer }
    }

    pub fn buffer_is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Checks whether the reader has buffered or immediately available input.
    /// Any byte read from the underlying stream stays in the frame buffer.
    pub fn poll_has_data(&mut self) -> io::Result<bool> {
        if !self.buffer.is_empty() {
            return Ok(true);
        }

        let mut byte = [0; 1];
        let mut read_buffer = ReadBuf::new(&mut byte);
        let mut context = Context::from_waker(Waker::noop());
        match Pin::new(&mut self.reader).poll_read(&mut context, &mut read_buffer) {
            Poll::Pending => Ok(false),
            Poll::Ready(Ok(())) => {
                if read_buffer.filled().is_empty() {
                    Ok(true)
                } else {
                    self.buffer.extend_from_slice(read_buffer.filled());
                    Ok(true)
                }
            }
            Poll::Ready(Err(_)) => Ok(true),
        }
    }

    pub async fn read_frame(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            if self.buffer.len() >= 5 {
                let length = u32::from_be_bytes(self.buffer[1..5].try_into().unwrap()) as usize;
                if !(4..=MAX_FRAME_LENGTH).contains(&length) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid PostgreSQL frame length {length}"),
                    ));
                }
                let frame_length = 1 + length;
                if self.buffer.len() >= frame_length {
                    return Ok(Some(self.buffer.split_to(frame_length).freeze()));
                }
            }

            let read = self.reader.read_buf(&mut self.buffer).await?;
            if read == 0 {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection ended in a PostgreSQL frame",
                ));
            }
        }
    }
}

pub fn frame(kind: u8, body: &[u8]) -> io::Result<Bytes> {
    let length = body.len() + 4;
    if length > MAX_FRAME_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PostgreSQL frame exceeds the configured maximum",
        ));
    }
    let mut bytes = BytesMut::with_capacity(length + 1);
    bytes.extend_from_slice(&[kind]);
    bytes.extend_from_slice(&(length as u32).to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes.freeze())
}

pub fn frame_kind(frame: &[u8]) -> u8 {
    frame[0]
}

pub fn frame_body(frame: &[u8]) -> &[u8] {
    &frame[5..]
}

pub fn error_response(code: &str, message: &str) -> Bytes {
    let mut body = Vec::new();
    append_error_field(&mut body, b'S', "ERROR");
    append_error_field(&mut body, b'V', "ERROR");
    append_error_field(&mut body, b'C', code);
    append_error_field(&mut body, b'M', message);
    body.push(0);
    frame(b'E', &body).expect("short ErrorResponse is a valid frame")
}

fn append_error_field(body: &mut Vec<u8>, kind: u8, value: &str) {
    body.push(kind);
    body.extend(value.bytes().filter(|byte| *byte != 0));
    body.push(0);
}

pub fn parameter_status(frame: &[u8]) -> Option<(&[u8], &[u8])> {
    if frame_kind(frame) != b'S' {
        return None;
    }
    let body = frame_body(frame);
    let name_end = body.iter().position(|byte| *byte == 0)?;
    let value_end = body[name_end + 1..].iter().position(|byte| *byte == 0)? + name_end + 1;
    Some((&body[..name_end], &body[name_end + 1..value_end]))
}

pub fn command_tag(frame: &[u8]) -> Option<&str> {
    if frame_kind(frame) != b'C' {
        return None;
    }
    let body = frame_body(frame);
    let end = body.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&body[..end]).ok()
}

pub fn error_message(frame: &[u8]) -> Option<&str> {
    if frame_kind(frame) != b'E' {
        return None;
    }
    let body = frame_body(frame);
    let mut offset = 0;
    while offset < body.len() {
        let kind = body[offset];
        offset += 1;
        if kind == 0 {
            break;
        }
        let end = body[offset..].iter().position(|byte| *byte == 0)? + offset;
        if kind == b'M' {
            return std::str::from_utf8(&body[offset..end]).ok();
        }
        offset = end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    struct ErrorReader;

    impl AsyncRead for ErrorReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("read failed")))
        }
    }

    #[tokio::test]
    async fn frame_reader_keeps_a_split_header_and_large_body() {
        let message = frame(b'Q', &vec![b'x'; 128 * 1024]).unwrap();
        let (mut writer, reader) = duplex(32);
        let mut reader = FrameReader::new(reader);
        let sender = tokio::spawn(async move {
            writer.write_all(&message[..3]).await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(&message[3..]).await.unwrap();
        });

        let received = reader.read_frame().await.unwrap().unwrap();
        sender.await.unwrap();
        assert_eq!(received.len(), 1 + 4 + 128 * 1024);
        assert_eq!(frame_kind(&received), b'Q');
        assert_eq!(frame_body(&received).len(), 128 * 1024);
    }

    #[tokio::test]
    async fn poll_has_data_only_returns_false_when_no_input_is_ready() {
        let (mut writer, reader) = duplex(32);
        let mut reader = FrameReader::new(reader);
        assert!(!reader.poll_has_data().unwrap());

        writer.write_all(b"x").await.unwrap();
        assert!(reader.poll_has_data().unwrap());
        assert!(reader.poll_has_data().unwrap());
    }

    #[tokio::test]
    async fn poll_has_data_reports_eof_as_data() {
        let (writer, reader) = duplex(32);
        let mut reader = FrameReader::new(reader);
        drop(writer);
        assert!(reader.poll_has_data().unwrap());
    }

    #[test]
    fn poll_has_data_reports_read_errors_as_data() {
        let mut reader = FrameReader::new(ErrorReader);
        assert!(reader.poll_has_data().unwrap());
    }
}
