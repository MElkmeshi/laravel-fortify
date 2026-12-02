use laravel::hash::Password;
use laravel::model::update;
use laravel::prelude::*;
use laravel_fortify::contracts::ResetsUserPasswords;

use crate::models::User;

#[laravel::input]
#[validate(anyone)]
struct ResetPassword {
    #[validate(required, password, confirmed)]
    password: Password,
}

/// Validates and resets the user's forgotten password.
pub struct ResetUserPassword;

impl ResetsUserPasswords<User> for ResetUserPassword {
    async fn reset(&self, user: &User, request: &Request) -> laravel::Result<()> {
        let input: ResetPassword = request.validate().await?;
        let mut user = user.clone();

        update!(user {
            password: &input.password
        })
        .await
    }
}
