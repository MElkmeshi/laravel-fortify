//! `PasswordValidationRules`: the rules Fortify's actions validate passwords with.

use laravel::validation::Rule;

/// `passwordRules()`: `['required', 'string', Password::default(), 'confirmed']`. The input
/// structs of the actions declare the same rules as `#[validate(required, password, confirmed)]`.
#[allow(dead_code)]
pub fn password_rules() -> Vec<Rule> {
    vec![Rule::required(), Rule::password(), Rule::confirmed()]
}
