//! Reading request input by a field name that the configuration chooses, such as
//! `Fortify::username()`, as PHP's `$request->input($name)` does.

use laravel::http::Request;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value};

/// All of the request's body input.
pub fn all(request: &Request) -> Map<String, Value> {
    request.parse::<Map<String, Value>>().unwrap_or_default()
}

/// The input value at `key`, from the body, or else from the query string.
pub fn value(request: &Request, key: &str) -> Option<Value> {
    if let Some(value) = all(request).remove(key) {
        return Some(value);
    }

    query(request, key).map(Value::String)
}

/// The last value of the query string parameter `key`.
pub fn query(request: &Request, key: &str) -> Option<String> {
    query_pairs(request)
        .into_iter()
        .filter(|(name, _)| name == key)
        .map(|(_, value)| value)
        .next_back()
}

/// The query string's parameters, decoded, in order.
pub fn query_pairs(request: &Request) -> Vec<(String, String)> {
    request
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name), decode(value))
        })
        .collect()
}

/// A query string component, with `+` as a space and `%XX` escapes decoded.
fn decode(component: &str) -> String {
    let bytes = component.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' if index + 2 < bytes.len() => {
                let hex = |byte: u8| char::from(byte).to_digit(16);
                match (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        decoded.push(u8::try_from(high * 16 + low).unwrap_or_default());
                        index += 2;
                    }
                    _ => decoded.push(b'%'),
                }
            }
            byte => decoded.push(byte),
        }
        index += 1;
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

/// The input value at `key` as a string: `$request->input($key)` for a scalar.
pub fn string(request: &Request, key: &str) -> Option<String> {
    match value(request, key)? {
        Value::String(string) => Some(string),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(true) => Some("1".to_owned()),
        Value::Bool(false) => Some(String::new()),
        _ => None,
    }
}

/// Whether the input value at `key` is truthy: `$request->boolean($key)`, which accepts `1`,
/// `true`, `on`, and `yes`.
pub fn boolean(request: &Request, key: &str) -> bool {
    match value(request, key) {
        Some(Value::Bool(value)) => value,
        Some(Value::Number(number)) => number.as_i64() == Some(1),
        Some(Value::String(string)) => matches!(string.to_lowercase().as_str(), "1" | "true" | "on" | "yes"),
        _ => false,
    }
}

/// Whether the input has a non-empty value at `key`: `$request->filled($key)`.
pub fn filled(request: &Request, key: &str) -> bool {
    match value(request, key) {
        None | Some(Value::Null) => false,
        Some(Value::String(string)) => !string.trim().is_empty(),
        Some(_) => true,
    }
}

/// Whether the input has the key: `$request->has($key)`.
pub fn has(request: &Request, key: &str) -> bool {
    value(request, key).is_some()
}

/// Lowercases the input value at `key`, as `$request->merge([$key => Str::lower(..)])` does.
pub fn lowercase(request: &mut Request, key: &str) {
    let key = key.to_owned();

    request.transform_input(move |input| {
        if let Some(Value::String(value)) = input.get_mut(&key) {
            *value = value.to_lowercase();
        }
    });
}

/// The label of a field in Laravel's validation messages, such as `email` or `recovery code`.
fn label(field: &str) -> String {
    field.replace('_', " ")
}

/// The rules of a Fortify form request, checked against input whose field names come from the
/// configuration, with Laravel's messages.
#[derive(Debug, Default)]
pub(crate) struct Rules {
    errors: InvalidInput,
}

impl Rules {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// `required` (and `string`).
    pub(crate) fn required_string(mut self, request: &Request, field: &str) -> Self {
        match value(request, field) {
            None | Some(Value::Null) => {
                self.errors
                    .add(field, format!("The {} field is required.", label(field)));
            }
            Some(Value::String(string)) if string.trim().is_empty() => {
                self.errors
                    .add(field, format!("The {} field is required.", label(field)));
            }
            Some(Value::String(_)) => {}
            Some(_) => {
                self.errors
                    .add(field, format!("The {} field must be a string.", label(field)));
            }
        }
        self
    }

    /// `required`, for a value of any type.
    pub(crate) fn required(mut self, request: &Request, field: &str) -> Self {
        if !filled(request, field) {
            self.errors
                .add(field, format!("The {} field is required.", label(field)));
        }
        self
    }

    /// `required|email`.
    pub(crate) fn required_email(mut self, request: &Request, field: &str) -> Self {
        match string(request, field).filter(|value| !value.trim().is_empty()) {
            None => {
                self.errors
                    .add(field, format!("The {} field is required.", label(field)));
            }
            Some(email) if !is_email(&email) => {
                self.errors.add(
                    field,
                    format!("The {} field must be a valid email address.", label(field)),
                );
            }
            Some(_) => {}
        }
        self
    }

    /// `nullable|string`.
    pub(crate) fn nullable_string(mut self, request: &Request, field: &str) -> Self {
        match value(request, field) {
            None | Some(Value::Null | Value::String(_)) => {}
            Some(_) => {
                self.errors
                    .add(field, format!("The {} field must be a string.", label(field)));
            }
        }
        self
    }

    /// Fails with the errors, if any.
    pub(crate) fn check(self) -> laravel::Result<()> {
        if self.errors.is_empty() {
            return Ok(());
        }

        Err(self.errors.into())
    }
}

/// Whether `value` looks like an email address: a local part, `@`, and a domain, without spaces.
fn is_email(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };

    !local.is_empty() && !domain.is_empty() && !value.chars().any(char::is_whitespace) && !domain.starts_with('.')
}
