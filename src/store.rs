//! Writes to the user's own row, as `$user->forceFill([..])->save()` does.

use laravel::db::Values;
use laravel::model::Model;

/// Updates the model's row with `values`, and reloads the model so it has the new values.
///
/// # Errors
///
/// Fails when the update or the reload fails, or the row no longer exists.
pub(crate) async fn save<M: Model>(model: &mut M, values: Values) -> laravel::Result<()> {
    let key = M::META.key.get(model).clone();

    laravel::model::__query::<M>()
        .filter(M::META.key.eq(key.clone()))
        .update_values(values)
        .await?;

    *model = find::<M>(key).await?;

    Ok(())
}

/// The model with the key, which must exist.
pub(crate) async fn find<M: Model>(key: M::Key) -> laravel::Result<M> {
    laravel::model::__query::<M>()
        .find(key)
        .await?
        .ok_or_else(|| crate::errors::fail(format!("the {} row no longer exists", M::META.name)))
}
