use archive_vault::crypto::generate_archive_password;

#[test]
fn full_pipeline_is_deterministic() {
    let secret = b"correct-horse-battery-staple-example-2026";
    let salt = [42u8; 16];

    let password1 = generate_archive_password(secret, &salt, "photos-2026").unwrap();

    let password2 = generate_archive_password(secret, &salt, "photos-2026").unwrap();

    assert_eq!(password1, password2);
    assert_eq!(password1.len(), 64);
}

#[test]
fn different_archives_have_different_passwords() {
    let secret = b"correct-horse-battery-staple-example-2026";
    let salt = [42u8; 16];

    let password1 = generate_archive_password(secret, &salt, "photos-2026").unwrap();

    let password2 = generate_archive_password(secret, &salt, "documents-2026").unwrap();

    assert_ne!(password1, password2);
}

#[test]
fn password_contains_only_hexadecimal_characters() {
    let password = generate_archive_password(
        b"correct-horse-battery-staple-example-2026",
        &[42u8; 16],
        "photos-2026",
    )
    .unwrap();

    assert!(password.chars().all(|c| c.is_ascii_hexdigit()));
}
