use laravel::model::update;
use laravel::prelude::*;
use laravel_fortify::contracts::UpdatesUserProfileInformation;

use crate::models::User;

#[laravel::input]
#[validate(authenticated, form = "updateProfileInformation")]
struct ProfileInformation {
    #[validate(required, max_length(255))]
    name: String,
    #[validate(required, email, max_length(255), unique(User::email, ignore = user))]
    email: String,
}

/// Validates and updates the user's profile information.
pub struct UpdateUserProfileInformation;

impl UpdatesUserProfileInformation<User> for UpdateUserProfileInformation {
    async fn update(&self, user: &User, request: &Request) -> laravel::Result<()> {
        let input: ProfileInformation = request.validate().await?;
        let mut user = user.clone();

        if input.email != user.email {
            // A new address must be verified again: the user asks for a new link at
            // `/email/verification-notification`.
            update!(user {
                name: &input.name,
                email: &input.email,
                email_verified_at: None,
            })
            .await
        } else {
            update!(user {
                name: &input.name,
                email: &input.email,
            })
            .await
        }
    }
}
