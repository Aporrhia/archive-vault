use archive_vault::cli::commands::Cli;
use clap::Parser;

fn main() {
    let cli = Cli::parse();

    match cli.command {
        archive_vault::cli::commands::Commands::Init => {
            if let Err(error) = archive_vault::cli::commands::init() {
                eprintln!("Error: {error}");
                std::process::exit(1);
            }
        }
        archive_vault::cli::commands::Commands::Derive { identifier } => {
            if let Err(error) = archive_vault::cli::commands::derive(&identifier) {
                eprintln!("Error: {error}");
                std::process::exit(1);
            }
        }
        archive_vault::cli::commands::Commands::Info => {
            if let Err(error) = archive_vault::cli::commands::info() {
                eprintln!("Error: {error}");
                std::process::exit(1);
            }
        }
    }
}
