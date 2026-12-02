//! Fortify's errors.

use std::fmt;

use laravel::http::StatusCode;

/// A misconfiguration that Fortify reports as a server error, such as a view that the
/// application didn't give: the PHP container's "target is not instantiable" exceptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misconfigured(pub String);

impl fmt::Display for Misconfigured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Misconfigured {}

/// A `500` error for a misconfiguration.
pub(crate) fn fail(message: impl Into<String>) -> laravel::Error {
    laravel::Error::new(StatusCode::INTERNAL_SERVER_ERROR, Misconfigured(message.into()))
}
