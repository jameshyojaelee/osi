//! Entrypoint for the `openscienceinfra` binary.

use clap::Parser;
use osi_cli::cli::{Cli, Commands, execute};
use std::process::ExitCode;

fn wants_json(cli: &Cli) -> bool {
    match &cli.command {
        Commands::Mcp(_) | Commands::JobRun(_) => true,
        Commands::Inspect(a) => a.json,
        Commands::Find(a) => a.json,
        Commands::Run(a) => a.json,
        Commands::Act(a) => a.json,
        Commands::Vault(a) => match &a.action {
            osi_cli::cli::VaultSubcommand::Init { json, .. }
            | osi_cli::cli::VaultSubcommand::List { json, .. }
            | osi_cli::cli::VaultSubcommand::Import { json, .. }
            | osi_cli::cli::VaultSubcommand::Check { json, .. }
            | osi_cli::cli::VaultSubcommand::Provenance { json, .. }
            | osi_cli::cli::VaultSubcommand::Review { json, .. } => *json,
            osi_cli::cli::VaultSubcommand::Handoff { action } => match action {
                osi_cli::cli::HandoffSubcommand::Publish { json, .. }
                | osi_cli::cli::HandoffSubcommand::Accept { json, .. } => *json,
            },
        },
        Commands::Recipe(a) => match &a.action {
            osi_cli::cli::RecipeSubcommand::Inspect { json, .. }
            | osi_cli::cli::RecipeSubcommand::Check { json, .. }
            | osi_cli::cli::RecipeSubcommand::Export { json, .. }
            | osi_cli::cli::RecipeSubcommand::Run { json, .. }
            | osi_cli::cli::RecipeSubcommand::Pull { json, .. } => *json,
        },
        Commands::Store(a) => match &a.action {
            osi_cli::cli::StoreSubcommand::List { json }
            | osi_cli::cli::StoreSubcommand::Install { json, .. }
            | osi_cli::cli::StoreSubcommand::Rollback { json, .. }
            | osi_cli::cli::StoreSubcommand::DiffPermissions { json, .. } => *json,
        },
        Commands::Connect(a) => a.json,
        Commands::Models(a) => match &a.action {
            osi_cli::cli::ModelsSubcommand::List { json, .. }
            | osi_cli::cli::ModelsSubcommand::Get { json, .. }
            | osi_cli::cli::ModelsSubcommand::Set { json, .. }
            | osi_cli::cli::ModelsSubcommand::Reset { json, .. } => *json,
        },
        Commands::Doctor(a) => a.json,
        Commands::Verify(a) => a.json,
        Commands::New(a) => a.json,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = wants_json(&cli);
    let is_mcp = matches!(cli.command, Commands::Mcp(_));
    let human_recipe_inspect = matches!(
        &cli.command,
        Commands::Recipe(a) if matches!(a.action, osi_cli::cli::RecipeSubcommand::Inspect { json: false, .. })
    );

    match execute(cli) {
        Ok(out) => {
            if !is_mcp && !out.value.is_null() {
                let text = if human_recipe_inspect
                    && let Ok(report) =
                        serde_json::from_value::<osi_core::recipe::RecipeInspection>(out.value.clone())
                {
                    osi_core::recipe::format_recipe_inspection_human(&report)
                } else if json_mode {
                    serde_json::to_string_pretty(&out.value).unwrap_or_else(|_| "{}".into())
                } else {
                    serde_json::to_string_pretty(&out.value).unwrap_or_else(|_| "{}".into())
                };
                println!("{text}");
            }
            if out.exit_code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(out.exit_code.clamp(1, 255) as u8)
            }
        }
        Err(err) => {
            let payload = serde_json::to_string_pretty(&err).unwrap_or_else(|_| err.message.clone());
            eprintln!("{payload}");
            ExitCode::FAILURE
        }
    }
}
