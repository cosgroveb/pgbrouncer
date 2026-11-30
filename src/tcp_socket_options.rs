use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;

use tokio::net::{TcpListener, TcpStream};

use crate::txn_config::bool_option;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TcpSocketOptions {
    keepalive: bool,
    keepidle: Option<libc::c_int>,
    keepintvl: Option<libc::c_int>,
    keepcnt: Option<libc::c_int>,
    user_timeout_ms: libc::c_int,
    defer_accept: bool,
}

impl TcpSocketOptions {
    pub(crate) fn from_options(options: &HashMap<String, String>) -> io::Result<Self> {
        Ok(Self {
            keepalive: bool_option(options, "tcp_keepalive", true)?,
            keepidle: parse_optional_int(options, "tcp_keepidle")?,
            keepintvl: parse_optional_int(options, "tcp_keepintvl")?,
            keepcnt: parse_optional_int(options, "tcp_keepcnt")?,
            user_timeout_ms: parse_int(options, "tcp_user_timeout", 0)?,
            defer_accept: bool_option(options, "tcp_defer_accept", cfg!(target_os = "linux"))?,
        })
    }

    pub(crate) fn apply_stream(&self, stream: &TcpStream) -> io::Result<()> {
        let fd = stream.as_raw_fd();
        set_int(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            i32::from(self.keepalive),
        )?;

        if self.keepalive {
            if let Some(value) = self.keepidle {
                set_keepidle(fd, value)?;
            }
            if let Some(value) = self.keepintvl {
                set_keepintvl(fd, value)?;
            }
            if let Some(value) = self.keepcnt {
                set_keepcnt(fd, value)?;
            }
        }

        if self.user_timeout_ms > 0 {
            #[cfg(target_os = "linux")]
            set_int(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                self.user_timeout_ms,
            )?;
            #[cfg(not(target_os = "linux"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_user_timeout is only supported on Linux",
            ));
        }

        Ok(())
    }

    pub(crate) fn apply_listener(&self, listener: &TcpListener) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        set_int(
            listener.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_DEFER_ACCEPT,
            if self.defer_accept { 45 } else { 0 },
        )?;

        #[cfg(not(target_os = "linux"))]
        if self.defer_accept {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_defer_accept is only supported on Linux",
            ));
        }

        #[cfg(not(target_os = "linux"))]
        let _ = listener;

        Ok(())
    }
}

fn parse_int(options: &HashMap<String, String>, name: &str, default: i32) -> io::Result<i32> {
    match options.get(name) {
        None => Ok(default),
        Some(value) => value.parse().map_err(|_| invalid_option(name, value)),
    }
}

fn parse_optional_int(options: &HashMap<String, String>, name: &str) -> io::Result<Option<i32>> {
    let value = parse_int(options, name, 0)?;
    if value < 0 {
        return Err(invalid_option(name, &value.to_string()));
    }
    Ok((value > 0).then_some(value))
}

fn invalid_option(name: &str, value: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid {name}: {value}"),
    )
}

fn set_int(
    fd: libc::c_int,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_optional_int(
    fd: libc::c_int,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    match set_int(fd, level, option, value) {
        Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => Ok(()),
        result => result,
    }
}

fn set_keepidle(fd: libc::c_int, value: libc::c_int) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        return set_optional_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPALIVE, value);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        return set_optional_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, value);
    }
    #[allow(unreachable_code)]
    {
        let _ = (fd, value);
        Ok(())
    }
}

fn set_keepintvl(fd: libc::c_int, value: libc::c_int) -> io::Result<()> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        return set_optional_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, value);
    }
    #[allow(unreachable_code)]
    {
        let _ = (fd, value);
        Ok(())
    }
}

fn set_keepcnt(fd: libc::c_int, value: libc::c_int) -> io::Result<()> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        return set_optional_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, value);
    }
    #[allow(unreachable_code)]
    {
        let _ = (fd, value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::TcpSocket;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        (client, accepted)
    }

    fn get_int(fd: libc::c_int, level: libc::c_int, option: libc::c_int) -> libc::c_int {
        let mut value = 0;
        let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                fd,
                level,
                option,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut length,
            )
        };
        assert_eq!(result, 0, "getsockopt({option}) failed");
        value
    }

    fn options(keepidle: i32) -> TcpSocketOptions {
        TcpSocketOptions::from_options(&HashMap::from([
            ("tcp_keepalive".to_owned(), "1".to_owned()),
            ("tcp_keepidle".to_owned(), keepidle.to_string()),
            ("tcp_keepintvl".to_owned(), "7".to_owned()),
            ("tcp_keepcnt".to_owned(), "4".to_owned()),
            ("tcp_user_timeout".to_owned(), "1234".to_owned()),
        ]))
        .unwrap()
    }

    #[test]
    fn defaults_match_the_documented_tcp_settings() {
        let options = TcpSocketOptions::from_options(&HashMap::new()).unwrap();

        assert!(options.keepalive);
        assert_eq!(options.keepidle, None);
        assert_eq!(options.keepintvl, None);
        assert_eq!(options.keepcnt, None);
        assert_eq!(options.user_timeout_ms, 0);
        assert_eq!(options.defer_accept, cfg!(target_os = "linux"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn applies_keepalive_and_user_timeout_values_to_tcp_streams() {
        let (_, stream) = tcp_pair().await;
        options(61).apply_stream(&stream).unwrap();
        let fd = stream.as_raw_fd();

        assert_eq!(get_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 61);
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 7);
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 4);
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT), 1234);
    }

    #[tokio::test]
    async fn disables_keepalive_when_configured_off() {
        let (_, stream) = tcp_pair().await;
        let options = TcpSocketOptions::from_options(&HashMap::from([(
            "tcp_keepalive".to_owned(),
            "0".to_owned(),
        )]))
        .unwrap();
        options.apply_stream(&stream).unwrap();

        assert_eq!(
            get_int(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE),
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn new_streams_use_reconfigured_values_and_old_streams_keep_their_values() {
        let (_, old_stream) = tcp_pair().await;
        options(61).apply_stream(&old_stream).unwrap();
        let (_, new_stream) = tcp_pair().await;
        options(89).apply_stream(&new_stream).unwrap();

        assert_eq!(
            get_int(
                old_stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE
            ),
            61
        );
        assert_eq!(
            get_int(
                new_stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE
            ),
            89
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn applies_defer_accept_to_tcp_listener_with_documented_timeout() {
        let socket = TcpSocket::new_v4().unwrap();
        let options = TcpSocketOptions::from_options(&HashMap::from([(
            "tcp_defer_accept".to_owned(),
            "1".to_owned(),
        )]))
        .unwrap();
        socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let listener = socket.listen(128).unwrap();
        options.apply_listener(&listener).unwrap();

        assert!(
            get_int(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT
            ) >= 45
        );

        let options = TcpSocketOptions::from_options(&HashMap::from([(
            "tcp_defer_accept".to_owned(),
            "0".to_owned(),
        )]))
        .unwrap();
        options.apply_listener(&listener).unwrap();
        assert_eq!(
            get_int(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT
            ),
            0
        );
    }
}
