// SPDX-License-Identifier: Apache-2.0

pub trait ErrorContext<T: std::fmt::Display> {
    fn context(self, msg: T) -> Self;
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ErrorKind {
    Timeout,
    InvalidArgument,
    InvalidDhcpMessage,
    IoError,
    NoLease,
    NotSupported,
    Bug,
    LeaseExpired,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct DhcpError {
    kind: ErrorKind,
    msg: String,
}

impl DhcpError {
    pub fn new(kind: ErrorKind, msg: String) -> Self {
        Self { kind, msg }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn msg(&self) -> &str {
        self.msg.as_str()
    }

    pub fn context<T>(self, msg: T) -> Self
    where
        T: std::fmt::Display,
    {
        Self {
            kind: self.kind,
            msg: format!("{}, caused by {}", msg, self.msg),
        }
    }
}

impl std::error::Error for DhcpError {}

impl<T: std::fmt::Display> ErrorContext<T> for DhcpError {
    fn context(self, msg: T) -> Self {
        Self {
            kind: self.kind,
            msg: format!("{}, caused by {}", msg, self.msg),
        }
    }
}

impl<T, M> ErrorContext<M> for Result<T, DhcpError>
where
    M: std::fmt::Display,
{
    fn context(self, msg: M) -> Result<T, DhcpError> {
        match self {
            Ok(t) => Ok(t),
            Err(e) => Err(e.context(msg)),
        }
    }
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::fmt::Display for DhcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl From<std::io::Error> for DhcpError {
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorKind::IoError, format!("I/O error: {e}"))
    }
}

impl From<std::ffi::NulError> for DhcpError {
    fn from(e: std::ffi::NulError) -> Self {
        Self::new(ErrorKind::InvalidArgument, format!("CString error: {e}"))
    }
}

impl From<std::net::AddrParseError> for DhcpError {
    fn from(e: std::net::AddrParseError) -> Self {
        Self::new(
            ErrorKind::InvalidArgument,
            format!("Address parse error: {e}"),
        )
    }
}

#[cfg(feature = "netlink")]
impl From<rtnetlink::Error> for DhcpError {
    fn from(e: rtnetlink::Error) -> Self {
        Self::new(ErrorKind::IoError, format!("netlink error: {e}"))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn io_errors_keep_io_kind() {
        let error = std::io::Error::other("test");
        let error = DhcpError::from(error);

        assert_eq!(error.kind(), ErrorKind::IoError);
    }

    #[test]
    fn nul_errors_are_argument_errors() {
        let error = std::ffi::CString::new("a\0b").unwrap_err();
        let error = DhcpError::from(error);

        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    }

    #[test]
    fn address_parse_errors_are_argument_errors() {
        let error = "not-an-address".parse::<std::net::IpAddr>().unwrap_err();
        let error = DhcpError::from(error);

        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    }
}
