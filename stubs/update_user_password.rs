use laravel::hash::Password;
use laravel::model::update;
use laravel::prelude::*;
use laravel_fortify::contracts::UpdatesUserPasswords;

use crate::models::User;

#[laravel::input]
#[validate(authenticated, form = "updatePassword")]
struct UpdatePassword {
    #[validate(required, current_password)]
    current_password: Password,
    #[validate(required, password, confirmed)]
    password: Password,
}

/// Validates and updates the user's password.
pub struct UpdateUserPassword;

impl UpdatesUserPasswords<User> for UpdateUserPassword {
    async fn update(&self, user: &User, request: &Request) -> laravel::Result<()> {
        let input: UpdatePassword = request.validate().await?;
        let mut user = user.clone();

        update!(user {
            password: &input.password
        })
        .await
    }
}
