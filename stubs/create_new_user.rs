use laravel::hash::Password;
use laravel::model::create;
use laravel::prelude::*;
use laravel_fortify::contracts::CreatesNewUsers;

use crate::models::User;

#[laravel::input]
#[validate(anyone)]
struct NewUser {
    #[validate(required, max_length(255))]
    name: String,
    #[validate(required, email, max_length(255), unique(User::email))]
    email: String,
    #[validate(required, password, confirmed)]
    password: Password,
}

/// Validates and creates a newly registered user.
pub struct CreateNewUser;

impl CreatesNewUsers<User> for CreateNewUser {
    async fn create(&self, request: &Request) -> laravel::Result<User> {
        let input: NewUser = request.validate().await?;

        create!(User {
            name: &input.name,
            email: &input.email,
            password: &input.password,
        })
        .await
    }
}
