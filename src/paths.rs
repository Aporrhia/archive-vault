use directories::ProjectDirs;
use std::path::PathBuf;

pub fn vault_config_path() -> Option<PathBuf> {
    let project_dirs = ProjectDirs::from("com", "archiveVault", "archive-vault")?;
    Some(project_dirs.config_dir().join("config.toml"))
}
