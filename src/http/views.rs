//! `Laravel\Fortify\Http\Responses\SimpleViewResponse`: the views of Fortify's `GET` routes.

use laravel::http::{IntoResponse, Request, Response};
use laravel::view::{data, view};
use serde_json::{Map, Value, json};

use crate::errors::fail;
use crate::state::{State, ViewKind, ViewSpec};

/// Renders the application's view for `kind`: a view name with the request's data, or the
/// response of the closure it gave.
///
/// # Errors
///
/// Fails with a server error when the application gave no view for `kind`, as PHP fails to resolve
/// the unbound view response contract.
pub(crate) fn render(state: &State, kind: ViewKind, request: &Request) -> laravel::Result<Response> {
    match state.views.get(&kind) {
        Some(ViewSpec::Name(name)) => {
            Ok(view(name.as_str(), data! { request => request_data(request) }).into_response())
        }
        Some(ViewSpec::Using(render)) => render(request),
        None => Err(fail(format!(
            "Target [Laravel\\Fortify\\Contracts\\{}] is not instantiable: give Fortify the view with \
             `FortifyServiceProvider::{}`",
            kind.contract(),
            kind.method()
        ))),
    }
}

/// What a view receives as `request`, in place of PHP's request object: the path and URL, the
/// query string's parameters, and the route's parameters (such as the password reset `token`).
pub fn request_data(request: &Request) -> Value {
    let query: Map<String, Value> = crate::input::query_pairs(request)
        .into_iter()
        .map(|(name, value)| (name, Value::String(value)))
        .collect();

    let route: Map<String, Value> = ["token", "id", "hash"]
        .into_iter()
        .filter_map(|name| Some((name.to_owned(), Value::String(request.route(name)?.to_owned()))))
        .collect();

    json!({
        "path": request.path(),
        "url": request.url(),
        "full_url": request.full_url(),
        "query": query,
        "route": route,
    })
}
