//! `fortify:install`: Fortify's `InstallCommand`. It writes the published actions and provider,
//! and adds the provider to `src/app.rs`.

use std::path::Path;

use laravel::console::{Console, command};

const STUBS: [(&str, &str); 7] = [
    ("src/actions/fortify/mod.rs", include_str!("../stubs/mod.rs")),
    (
        "src/actions/fortify/create_new_user.rs",
        include_str!("../stubs/create_new_user.rs"),
    ),
    (
        "src/actions/fortify/password_validation_rules.rs",
        include_str!("../stubs/password_validation_rules.rs"),
    ),
    (
        "src/actions/fortify/reset_user_password.rs",
        include_str!("../stubs/reset_user_password.rs"),
    ),
    (
        "src/actions/fortify/update_user_password.rs",
        include_str!("../stubs/update_user_password.rs"),
    ),
    (
        "src/actions/fortify/update_user_profile_information.rs",
        include_str!("../stubs/update_user_profile_information.rs"),
    ),
    ("src/providers/fortify.rs", include_str!("../stubs/fortify.rs")),
];

const PROVIDER: &str = "providers.add(crate::providers::fortify::provider());";

/// Writes the stubs under `base`, without overwriting files that exist, and adds the provider to
/// `src/app.rs`. Returns the written paths and whether the provider was added.
pub(crate) fn install(base: &Path) -> std::io::Result<(Vec<String>, bool)> {
    let mut written = Vec::new();
    for (path, contents) in STUBS {
        let target = base.join(path);
        if target.exists() {
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, contents)?;
        written.push(path.to_owned());
    }

    // `ServiceProvider::addProviderToBootstrapFile()`.
    let app = base.join("src/app.rs");
    let mut added = false;
    if let Ok(source) = std::fs::read_to_string(&app)
        && !source.contains(PROVIDER)
        && let Some(position) = source.find(".with_providers(|providers| {")
    {
        let line_end = position + source[position..].find('\n').unwrap_or(source.len() - position);
        let indent: String = source[..position]
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_whitespace())
            .collect();
        let mut updated = source.clone();
        updated.insert_str(line_end, &format!("\n{indent}    {PROVIDER}"));
        std::fs::write(&app, updated)?;
        added = true;
    }
    Ok((written, added))
}

/// Install all of the Fortify resources.
#[command("fortify:install")]
pub async fn install_command(console: &mut Console) -> laravel::Result<()> {
    let base = laravel::config().app.base_path.clone();
    let (written, added) = install(&base)?;
    for path in &written {
        console.info(format!("Created [{path}]."));
    }
    if added {
        console.info("Added the Fortify provider to [src/app.rs].");
    } else {
        console.warn(format!("Add the Fortify provider in src/app.rs: `{PROVIDER}`"));
    }
    console.info("With two-factor authentication enabled (the default), declare `two_factor_secret: Option<String>`, `two_factor_recovery_codes: Option<String>`, and `two_factor_confirmed_at: Option<Timestamp>` on your `User`.");
    console.info("Declare the modules if they're new: `mod actions;` with `pub mod fortify;` in src/actions/mod.rs, and `mod providers;` with `pub mod fortify;` in src/providers/mod.rs.");
    console.success("Fortify scaffolding installed successfully.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_the_stubs_and_the_provider() {
        let base = std::env::temp_dir().join(format!("fortify-install-{}", std::process::id()));
        std::fs::create_dir_all(base.join("src")).unwrap();
        std::fs::write(
            base.join("src/app.rs"),
            "fn app() {\n    Application::configure()\n        .with_providers(|providers| {\n            providers.add(Other);\n        })\n}\n",
        )
        .unwrap();

        let (written, added) = install(&base).unwrap();
        assert_eq!(written.len(), 7);
        assert!(added);
        let app = std::fs::read_to_string(base.join("src/app.rs")).unwrap();
        assert!(app.contains("        .with_providers(|providers| {\n            providers.add(crate::providers::fortify::provider());\n"), "{app}");

        // A second run changes nothing.
        let (written, added) = install(&base).unwrap();
        assert!(written.is_empty() && !added);
        let _ = std::fs::remove_dir_all(base);
    }
}
