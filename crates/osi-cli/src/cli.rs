//! Clap v4 CLI definition and subcommand dispatch for `openscienceinfra`.

use crate::connect::{AgentTarget, ConnectOptions, run_connect};
use crate::contact_sheet;
use crate::mcp_server::{McpServer, McpServerOptions, parse_pinned_slugs, serve_http};
use crate::scaffold::{
    ScaffoldOptions, default_runtime_for_tier, scaffold_app_with_force, verify_app_dir,
};
use crate::{
    load_args_value, parse_privacy_tier, resolve_privacy_tier, resolve_repo_root,
    resolve_vault_root,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use osi_core::canonical::{canonical_sha256, uuid_v7};
use osi_core::handoff::{HandoffEnvelope, accept_handoff, publish_handoff, record_receipt};
use osi_core::ledger::{generate_methods_summary, verify_chain};
use osi_core::privacy::PrivacyTier;
use osi_core::recipe::{
    Packs, RecipeInspectOptions, Target as RecipeTarget, inspect_recipe_with_options, parse_recipe,
};
use osi_core::vault::{LogicalRef, MachineRoots, Vault};
use osi_core::{ErrorCode, OsiError, Result};
use osi_platform_core::permissions::UpgradeConsentToken;
use osi_supervisor::{
    ActOutcome, ActRequest, Broker, DynamicStore, PackCatalog, PackageFiles, PackagePaths,
    RunRequest, SniffOptions, default_osi_home, is_terminal_status,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "openscienceinfra",
    version,
    about = "OpenScienceInfra CLI, Meta-MCP server, agent installer, and Vault/Recipe orchestrator"
)]
pub struct Cli {
    /// Vault root override (defaults to $OSI_VAULT_ROOT or ~/OSI-Vault).
    #[arg(long, global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Repository / pack root override (defaults to $OSI_REPO_ROOT or discovered workspace root).
    #[arg(long, global = true, value_name = "PATH")]
    pub repo: Option<PathBuf>,

    /// OSI home directory override (defaults to $OSI_HOME or ~/.osi).
    #[arg(long, global = true, value_name = "PATH")]
    pub osi_home: Option<PathBuf>,

    /// Default privacy tier (summary_only | strict_offline | open_local_default).
    #[arg(long, global = true, value_name = "TIER")]
    pub privacy: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the 8-tool Meta-MCP server (STDIO by default, or HTTP).
    Mcp(McpArgs),
    /// Execute a durable SQLite job worker (invoked by osi_job or operator).
    JobRun(JobRunArgs),
    /// Magic-byte and header inspection of files or directories.
    Inspect(InspectArgs),
    /// Search installed studio packs and SKILL digests.
    Find(FindArgs),
    /// Brokered read/compute pack tool execution.
    Run(RunArgs),
    /// Brokered two-step mutation/egress pack tool execution.
    Act(ActArgs),
    /// Manage Project Vaults, imports, Attempt Ledger provenance, reviews, and handoffs.
    Vault(VaultArgs),
    /// Check, export, run, or pull osi.yaml recipes.
    Recipe(RecipeArgs),
    /// List, install, upgrade or roll back studios from the signed registry.
    Store(StoreArgs),
    /// Unified atomic (0600) AI client installer with live MCP handshake proof.
    Connect(ConnectArgs),
    /// Manage preferred AI models (presets or custom IDs) for local CLIs (Claude, Codex, Gemini).
    Models(ModelsArgs),
    /// Probe runtimes, Vault health, pack preflight, and AI client configs.
    Doctor(DoctorArgs),
    /// Verify pack manifests, closed schemas, and binary preflight readiness.
    Verify(VerifyArgs),
    /// Scaffold a new Tier B or Tier C app pack (WF5 App Factory).
    #[command(visible_alias = "scaffold")]
    New(NewArgs),
}

#[derive(Debug, Args)]
pub struct McpArgs {
    #[arg(long, default_value_t = false)]
    pub stdio: bool,
    #[arg(long, default_value_t = false)]
    pub http: bool,
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    #[arg(long, value_name = "PATH")]
    pub token: Option<PathBuf>,
    #[arg(long, value_name = "SLUGS")]
    pub pin: Option<String>,
    #[arg(long = "root", value_name = "DIR")]
    pub roots: Vec<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub attested_local_model: bool,
}

#[derive(Debug, Args)]
pub struct JobRunArgs {
    pub job_id: String,
    #[arg(long)]
    pub shard: Option<String>,
    #[arg(long)]
    pub design: Option<PathBuf>,
    #[arg(long)]
    pub input_id: Option<String>,
    #[arg(long, default_value_t = false)]
    pub attested_local_model: bool,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    pub path: PathBuf,
    #[arg(long = "root", value_name = "DIR")]
    pub roots: Vec<PathBuf>,
    #[arg(long, default_value_t = 8)]
    pub max_depth: usize,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FindArgs {
    pub query: String,
    #[arg(long)]
    pub modality: Option<String>,
    #[arg(long, default_value_t = false)]
    pub installed_only: bool,
    #[arg(long, default_value_t = 5)]
    pub limit: usize,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    pub app: String,
    pub tool: String,
    #[arg(long)]
    pub args: Option<String>,
    #[arg(long)]
    pub input_id: Option<String>,
    #[arg(long)]
    pub design: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub inferential: bool,
    #[arg(long, default_value_t = false)]
    pub require_calibration: bool,
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ActArgs {
    pub app: String,
    pub tool: String,
    #[arg(long)]
    pub args: Option<String>,
    #[arg(long, default_value_t = false)]
    pub plan: bool,
    #[arg(long)]
    pub plan_id: Option<String>,
    #[arg(long, default_value_t = false)]
    pub approve: bool,
    #[arg(long)]
    pub approval_token: Option<String>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct VaultArgs {
    #[command(subcommand)]
    pub action: VaultSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum VaultSubcommand {
    /// Initialize Vault root or a named project under the Vault.
    Init {
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List Vault or project contents.
    List {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Import assets via logical machine roots (copy <= 25 MiB, reference > 25 MiB).
    Import {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        batch: String,
        #[arg(long)]
        machine_config: PathBuf,
        #[arg(long = "ref", value_name = "ROOT:PATH", required = true)]
        refs: Vec<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify Attempt Ledger hash chain and optional asset references.
    Check {
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Summarize verified Attempt Ledger provenance for Methods reporting.
    Provenance {
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Persist a human QC review record inside Reviews/<artifact_id>/.
    Review {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        artifact: String,
        #[arg(long)]
        data: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Publish or accept an osi-handoff-v2 package.
    Handoff {
        #[command(subcommand)]
        action: HandoffSubcommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum HandoffSubcommand {
    Publish {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        contract: String,
        #[arg(long)]
        mime: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        source_sha256: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Accept {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        id: String,
        #[arg(long)]
        consumer: String,
        #[arg(long, default_value_t = false)]
        record_receipt: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct RecipeArgs {
    #[command(subcommand)]
    pub action: RecipeSubcommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportTargetArg {
    Cli,
    Python,
    Slurm,
}

#[derive(Debug, Subcommand)]
pub enum RecipeSubcommand {
    /// Offline preflight DAG validator and inspector for osi.yaml / JSON recipes (topological order, bindings, pins, calibration & design gates).
    Inspect {
        path: PathBuf,
        #[arg(long)]
        design: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validate osi.yaml syntax, DAG, pack capability resolution, and native SHA-256 locks (use --draft to allow sha256: null).
    Check {
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        locked: bool,
        #[arg(long, default_value_t = false)]
        draft: bool,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compile a locked osi.yaml recipe to CLI bash, Python, or SLURM scripts.
    Export {
        path: PathBuf,
        #[arg(long, value_enum)]
        target: ExportTargetArg,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute a recipe (or single --step) through the Broker.
    Run {
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        offline: bool,
        #[arg(long, default_value_t = false)]
        attested_local_model: bool,
        #[arg(long, default_value_t = false)]
        locked: bool,
        #[arg(long)]
        step: Option<String>,
        #[arg(long)]
        shard: Option<String>,
        #[arg(long)]
        design: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pull cluster outputs into the project Vault and write a blinded contact-sheet.json.
    Pull {
        source: PathBuf,
        #[arg(long)]
        out: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct StoreArgs {
    #[command(subcommand)]
    pub action: StoreSubcommand,
}

/// Which app version to read, and from where when not from the OSI home.
#[derive(Debug, Args)]
pub struct StorePackageArgs {
    pub app: String,
    /// Defaults to the first version in the registry that is not revoked.
    #[arg(long)]
    pub version: Option<String>,
    /// Signed registry (defaults to <osi-home>/registry.v2.json).
    #[arg(long, value_name = "FILE")]
    pub registry: Option<PathBuf>,
    /// Pinned publisher keys (defaults to <osi-home>/trusted_keys.json).
    #[arg(long, value_name = "FILE")]
    pub trusted_keys: Option<PathBuf>,
    /// Folder with bundle.bin, osi-app.json and schemas.json (defaults to <osi-home>/cache/<app>/<version>).
    #[arg(long, value_name = "DIR")]
    pub bundle_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum StoreSubcommand {
    /// List installed studios with their versions and permissions.
    List {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify and install a studio. An upgrade that asks for more access also needs --consent.
    Install {
        #[command(flatten)]
        package: StorePackageArgs,
        /// The diffSha256 that `store diff-permissions` printed for this upgrade.
        #[arg(long, value_name = "DIFF_SHA256")]
        consent: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Return a studio to the version that was active before.
    Rollback {
        app: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show how an upgrade changes a studio's permissions. Installs nothing.
    DiffPermissions {
        #[command(flatten)]
        package: StorePackageArgs,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    #[arg(long, default_value = "all")]
    pub target: String,
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    #[arg(long)]
    pub pin: Option<String>,
    #[arg(long)]
    pub mcpb_out: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ModelsArgs {
    #[command(subcommand)]
    pub action: ModelsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ModelsSubcommand {
    /// List curated model presets (including Claude 5.5/5.0/4.5, Codex, Gemini) and current preferences.
    List {
        /// Optional CLI filter: claude, codex, or gemini.
        cli: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show the active preferred model for a CLI (or all CLIs).
    Get {
        cli: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pin a preferred model preset or custom model ID for a local CLI (saved 0600 in $OSI_HOME).
    Set {
        /// Local CLI: claude, codex, or gemini.
        cli: String,
        /// Model preset or custom snapshot ID (e.g. claude-sonnet-5-5, claude-opus-4-5, gpt-5.4).
        model: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Clear a pinned model so the CLI uses its own default.
    Reset {
        /// Local CLI: claude, codex, or gemini.
        cli: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    #[arg(long, default_value_t = false)]
    pub all_packs: bool,
    #[arg(long)]
    pub pack: Option<PathBuf>,
    /// Verify an external standalone OSI app directory (schema, closed contracts, docs, Auto-UI hints, and live adapter smoke check).
    #[arg(long, value_name = "DIR")]
    pub app: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct NewArgs {
    pub slug: String,
    #[arg(long, default_value = "B")]
    pub tier: String,
    #[arg(long)]
    pub engine_owner: Option<String>,
    #[arg(long, default_value = "analysis")]
    pub discipline: String,
    #[arg(long)]
    pub runtime: Option<String>,
    #[arg(long, default_value = "packs")]
    pub out: PathBuf,
    /// Overwrite existing files in the target app directory.
    #[arg(long, default_value_t = false)]
    pub force: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct CliOutput {
    pub value: Value,
    pub exit_code: i32,
}

pub fn execute(cli: Cli) -> Result<CliOutput> {
    let vault_root = resolve_vault_root(cli.vault.as_deref());
    let repo_root = resolve_repo_root(cli.repo.as_deref());
    let osi_home = crate::resolve_osi_home(cli.osi_home.as_deref());
    let privacy = resolve_privacy_tier(cli.privacy.as_deref())?;

    match cli.command {
        Commands::Mcp(args) => {
            let privacy = match cli.privacy.as_deref() {
                Some(p) => parse_privacy_tier(p)?,
                None => privacy,
            };
            let opts = McpServerOptions {
                vault_root,
                repo_root,
                privacy,
                pinned_slugs: parse_pinned_slugs(args.pin.as_deref()),
                allowed_roots: args.roots,
                host_launched: true,
                attested_local_model: args.attested_local_model,
                osi_home,
                ..McpServerOptions::default()
            };
            if args.http {
                let token_file = args
                    .token
                    .unwrap_or_else(|| opts.vault_root.join(".osi/mcp-http.token"));
                serve_http(opts, args.port, &token_file)?;
            } else {
                let mut srv = McpServer::open(opts)?;
                srv.serve_stdio()?;
            }
            Ok(CliOutput {
                value: Value::Null,
                exit_code: 0,
            })
        }
        Commands::JobRun(args) => {
            let res = run_job_worker(&vault_root, &repo_root, privacy, osi_home.as_deref(), &args)?;
            Ok(CliOutput {
                value: res,
                exit_code: 0,
            })
        }
        Commands::Inspect(args) => {
            let broker = open_broker_with_osi_home(&vault_root, &repo_root, privacy, osi_home.as_deref())?;
            let (input_id, report) = broker.inspect_and_register(
                &args.path,
                &args.roots,
                SniffOptions {
                    max_depth: args.max_depth,
                    ..SniffOptions::default()
                },
            )?;
            Ok(CliOutput {
                value: json!({
                    "inputId": input_id,
                    "report": report
                }),
                exit_code: 0,
            })
        }
        Commands::Find(args) => {
            let catalog = PackCatalog::load_with_osi_home(&repo_root, osi_home.as_deref())?;
            let mut matches = catalog.find(&args.query, args.modality.as_deref(), args.limit * 2);
            if args.installed_only {
                matches.retain(|m| {
                    let bundle_active = osi_home
                        .as_ref()
                        .is_some_and(|h| crate::active_installed_app_dir(h, &m.app).is_some());
                    bundle_active
                        || catalog
                            .preflight(&m.app)
                            .is_ok_and(|p| p.status == osi_supervisor::PreflightStatus::Ready)
                });
            }
            matches.truncate(args.limit.max(1));
            Ok(CliOutput {
                value: json!({ "matches": matches }),
                exit_code: 0,
            })
        }
        Commands::Run(args) => {
            let mut broker = open_broker_with_osi_home(&vault_root, &repo_root, privacy, osi_home.as_deref())?;
            let parsed_args = load_args_value(args.args.as_deref())?;
            let design = if let Some(ref design_path) = args.design {
                crate::connect::reject_symlinks_in_path(design_path)?;
                let bytes = crate::connect::read_regular_file_bounded(design_path, 4 * 1024 * 1024)?;
                Some(serde_json::from_slice::<Value>(&bytes)?)
            } else {
                None
            };
            let target_path = crate::mcp_server::extract_target_path_for_privacy(&parsed_args);
            let env = broker.run(RunRequest {
                session_id: format!("cli_{}", uuid_v7()),
                app: args.app,
                tool: args.tool,
                args: parsed_args,
                input_id: args.input_id,
                design,
                inferential: args.inferential,
                require_calibration: args.require_calibration,
                dry_run: args.dry_run,
                host_launched: true,
                attested_local_model: false,
                target_path,
            })?;
            Ok(CliOutput {
                value: serde_json::to_value(env)?,
                exit_code: 0,
            })
        }
        Commands::Act(args) => {
            let mut broker = open_broker_with_osi_home(&vault_root, &repo_root, privacy, osi_home.as_deref())?;
            let parsed_args = load_args_value(args.args.as_deref())?;
            let sess = format!("cli_{}", uuid_v7());

            if args.plan {
                let outcome = broker.act(ActRequest {
                    session_id: sess,
                    app: args.app,
                    tool: args.tool,
                    args: parsed_args,
                    plan_id: None,
                    approval_token: None,
                    host_launched: true,
                    attested_local_model: false,
                    target_path: None,
                })?;
                return Ok(CliOutput {
                    value: serde_json::to_value(outcome)?,
                    exit_code: 0,
                });
            }

            let (plan_id, approval_token) = if args.approve {
                let pid = match args.plan_id {
                    Some(p) => p,
                    None => {
                        let out = broker.act(ActRequest {
                            session_id: sess.clone(),
                            app: args.app.clone(),
                            tool: args.tool.clone(),
                            args: parsed_args.clone(),
                            plan_id: None,
                            approval_token: None,
                            host_launched: true,
                            attested_local_model: false,
                            target_path: None,
                        })?;
                        match out {
                            ActOutcome::PlanRequired { plan, .. } => plan.plan_id,
                            ActOutcome::Executed { envelope } => {
                                return Ok(CliOutput {
                                    value: serde_json::to_value(envelope)?,
                                    exit_code: 0,
                                });
                            }
                        }
                    }
                };
                let tok = match args.approval_token {
                    Some(t) => t,
                    None => {
                        let args_sha = canonical_sha256(&parsed_args)?;
                        broker
                            .jobs()
                            .issue_app_approval(&args.app, &args.tool, &args_sha, None, 300)?
                    }
                };
                (Some(pid), Some(tok))
            } else {
                (args.plan_id, args.approval_token)
            };

            let outcome = broker.act(ActRequest {
                session_id: sess,
                app: args.app,
                tool: args.tool,
                args: parsed_args,
                plan_id,
                approval_token,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })?;
            Ok(CliOutput {
                value: serde_json::to_value(outcome)?,
                exit_code: 0,
            })
        }
        Commands::Vault(vargs) => handle_vault(&vault_root, vargs),
        Commands::Recipe(rargs) => {
            handle_recipe(&vault_root, &repo_root, privacy, osi_home.as_deref(), rargs)
        }
        Commands::Store(args) => {
            let osi_home = osi_home.map_or_else(default_osi_home, Ok)?;
            Ok(CliOutput {
                value: handle_store(&osi_home, args.action)?,
                exit_code: 0,
            })
        }
        Commands::Connect(cargs) => {
            let targets = AgentTarget::parse(&cargs.target)?;
            let mut opts = ConnectOptions::for_targets(targets, vault_root, repo_root);
            opts.dry_run = cargs.dry_run;
            opts.privacy = privacy;
            opts.include_repo_arg =
                cli.repo.is_some() || std::env::var_os("OSI_REPO_ROOT").is_some();
            opts.osi_home_override = osi_home;
            if let Some(pin) = cargs.pin.as_deref() {
                opts.pinned_slugs = parse_pinned_slugs(Some(pin));
            }
            opts.mcpb_out = cargs.mcpb_out;
            let report = run_connect(&opts)?;
            Ok(CliOutput {
                value: serde_json::to_value(report)?,
                exit_code: 0,
            })
        }
        Commands::Doctor(_) => {
            let report = crate::doctor_report_with_options(
                &vault_root,
                &repo_root,
                osi_home.as_deref(),
                None,
            )?;
            let code = if report.ok { 0 } else { 1 };
            Ok(CliOutput {
                value: serde_json::to_value(report)?,
                exit_code: code,
            })
        }
        Commands::Verify(vargs) => {
            if let Some(app_dir) = vargs.app.as_deref() {
                let report = verify_app_dir(app_dir, &repo_root)?;
                let code = if report.ok { 0 } else { 1 };
                return Ok(CliOutput {
                    value: serde_json::to_value(report)?,
                    exit_code: code,
                });
            }
            let single = if vargs.all_packs {
                None
            } else {
                vargs.pack.as_deref()
            };
            let report = crate::verify_packs_with_osi_home(
                &repo_root,
                single,
                osi_home.as_deref(),
            )?;
            let code = if report.ok { 0 } else { 1 };
            Ok(CliOutput {
                value: serde_json::to_value(report)?,
                exit_code: code,
            })
        }
        Commands::Models(margs) => {
            let resolved_home = osi_home.map_or_else(default_osi_home, Ok)?;
            let value = handle_models(&resolved_home, margs.action)?;
            Ok(CliOutput {
                value,
                exit_code: 0,
            })
        }
        Commands::New(nargs) => {
            let engine_owner = nargs.engine_owner.unwrap_or_else(|| nargs.slug.clone());
            let runtime = nargs
                .runtime
                .unwrap_or_else(|| default_runtime_for_tier(&nargs.tier).to_owned());
            let out_dir = if nargs.out.is_relative() {
                if nargs
                    .out
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    nargs.out
                } else {
                    repo_root.join(&nargs.out)
                }
            } else {
                nargs.out
            };
            let res = scaffold_app_with_force(
                &ScaffoldOptions {
                    slug: nargs.slug,
                    tier: nargs.tier,
                    engine_owner,
                    discipline: nargs.discipline,
                    runtime,
                    out_dir,
                },
                nargs.force,
            )?;
            Ok(CliOutput {
                value: serde_json::to_value(res)?,
                exit_code: 0,
            })
        }
    }
}

fn resolve_batch_item_path_key(
    broker: &Broker<impl osi_supervisor::ToolExecutor>,
    app: &str,
    tool: &str,
) -> String {
    const CANDIDATES: &[&str] = &[
        "image_path",
        "filePath",
        "file_path",
        "inputPath",
        "input_path",
        "slidePath",
        "slide_path",
        "imagePath",
        "path",
    ];
    if let Ok(pack) = broker.catalog().get(app) {
        if let Ok(cap) = pack.capability(tool) {
            if let Some(props) = cap.input_schema.get("properties").and_then(Value::as_object) {
                for &cand in CANDIDATES {
                    if props.contains_key(cand) {
                        return cand.to_owned();
                    }
                }
            }
        }
    }
    if app == "cytocount" {
        "image_path".to_owned()
    } else {
        "filePath".to_owned()
    }
}

fn open_broker_with_osi_home(
    vault_root: &Path,
    repo_root: &Path,
    privacy: PrivacyTier,
    osi_home: Option<&Path>,
) -> Result<Broker<osi_supervisor::LiveExecutor>> {
    let vault = Vault::new(vault_root)?;
    let catalog = PackCatalog::load_with_osi_home(repo_root, osi_home)?;
    let jobs = osi_supervisor::JobStore::open(vault.root())?;
    let executor = osi_supervisor::LiveExecutor::new(
        catalog.clone(),
        std::time::Duration::from_secs(30),
    );
    Ok(Broker::with_executor(vault, catalog, jobs, executor, privacy))
}

fn run_job_worker(
    vault_root: &Path,
    repo_root: &Path,
    privacy: PrivacyTier,
    osi_home: Option<&Path>,
    args: &JobRunArgs,
) -> Result<Value> {
    let mut broker = open_broker_with_osi_home(vault_root, repo_root, privacy, osi_home)?;
    let job = broker.jobs().get_job(&args.job_id)?;
    if is_terminal_status(&job.status) {
        return Ok(json!({
            "jobId": job.job_id,
            "status": job.status,
            "done": job.progress_done,
            "total": job.progress_total
        }));
    }

    let pid = std::process::id();
    broker.jobs().set_process_ids(&job.job_id, pid, pid as i32)?;

    let shard_filter = parse_shard(args.shard.as_deref())?;
    let base_args: Value = serde_json::from_str(&job.args_json)?;
    let items = broker.jobs().get_job_items(&job.job_id)?;

    let sidecar_path = vault_root
        .join(".osi")
        .join("job_meta")
        .join(format!("{}.json", job.job_id));
    let sidecar: Value = if sidecar_path.is_file()
        && !fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
    {
        fs::read(&sidecar_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    let design: Option<Value> = if let Some(ref dp) = args.design {
        crate::connect::reject_symlinks_in_path(dp)?;
        Some(serde_json::from_slice(&fs::read(dp)?)?)
    } else {
        sidecar.get("design").filter(|v| !v.is_null()).cloned()
    };

    let input_id: Option<String> = args.input_id.clone().or_else(|| {
        sidecar
            .get("inputId")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });

    // Never elevate local-model attestation from a disk sidecar: only the explicit host CLI flag may grant it.
    let attested_local_model = args.attested_local_model;

    let (cap_inferential, cap_require_cal) = match broker.catalog().get(&job.app) {
        Ok(pack) => {
            let inf = crate::mcp_server::is_inferential_capability(
                &job.app,
                &job.tool,
                &pack.schemas_doc,
            );
            let consumes_cal = pack.manifest.consumes.iter().any(|c| {
                c.get("requires")
                    .and_then(Value::as_array)
                    .is_some_and(|reqs| reqs.iter().any(|r| r == "um_per_px"))
            });
            let has_cal = pack
                .capability(&job.tool)
                .ok()
                .and_then(|c| c.input_schema.get("properties"))
                .and_then(Value::as_object)
                .is_some_and(|props| {
                    props.contains_key("um_per_px") || props.contains_key("px_per_um")
                });
            (inf, consumes_cal && has_cal)
        }
        Err(_) => (false, false),
    };

    let inferential = design.is_some()
        || cap_inferential
        || sidecar
            .get("inferential")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let require_calibration = cap_require_cal
        || sidecar
            .get("requireCalibration")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let mut any_failed = false;
    let mut any_flagged = false;
    let mut last_result_uri: Option<String> = None;
    let mut last_error_json: Option<String> = None;

    for item in &items {
        if let Some((shard_idx, shard_total)) = shard_filter {
            if (item.item_index as usize) % shard_total != shard_idx {
                continue;
            }
        }
        let current = broker.jobs().get_job(&job.job_id)?;
        if current.status == "cancelled" {
            return Ok(json!({ "jobId": job.job_id, "status": "cancelled" }));
        }
        if is_terminal_status(&item.status) {
            continue;
        }

        broker
            .jobs()
            .update_item_status(&job.job_id, item.item_index, "running", None, None)?;

        let mut item_args = base_args.clone();
        if item.item_key != "__single__" {
            let path_key = resolve_batch_item_path_key(&broker, &job.app, &job.tool);
            if let Some(obj) = item_args.as_object_mut() {
                for array_key in ["filePaths", "files", "items"] {
                    obj.remove(array_key);
                }
                obj.insert(path_key, Value::String(item.item_key.clone()));
            }
        }

        let target_path = crate::mcp_server::extract_target_path_for_privacy(&item_args);
        let item_clinical = target_path
            .as_deref()
            .is_some_and(crate::mcp_server::is_clinical_wsi_extension)
            || (item.item_key != "__single__"
                && crate::mcp_server::path_str_is_clinical_in_vault(
                    broker.vault(),
                    &item.item_key,
                ));
        if item_clinical && !attested_local_model {
            let err = OsiError::new(
                ErrorCode::StrictOfflineBlocked,
                "Strict offline policy blocks this operation",
            );
            any_failed = true;
            last_error_json = serde_json::to_string(&err).ok();
            broker.jobs().update_item_status(
                &job.job_id,
                item.item_index,
                "failed",
                None,
                Some(&err.message),
            )?;
            continue;
        }

        match broker.run(RunRequest {
            session_id: format!("job_{}", job.job_id),
            app: job.app.clone(),
            tool: job.tool.clone(),
            args: item_args,
            input_id: input_id.clone(),
            design: design.clone(),
            inferential,
            require_calibration,
            dry_run: false,
            host_launched: true,
            attested_local_model,
            target_path,
        }) {
            Ok(env) => {
                let sha = canonical_sha256(&env)?;
                let flagged = env.qc.get("auto").and_then(Value::as_str) == Some("flagged");
                let st = if flagged {
                    any_flagged = true;
                    "qc_flagged"
                } else {
                    "completed"
                };
                last_result_uri = Some(format!("vault://Ledger/attempts.jsonl#{}", env.run_id));
                broker
                    .jobs()
                    .update_item_status(&job.job_id, item.item_index, st, Some(&sha), None)?;
            }
            Err(e) => {
                any_failed = true;
                let msg = e.message.clone();
                last_error_json = serde_json::to_string(&e).ok();
                broker
                    .jobs()
                    .update_item_status(&job.job_id, item.item_index, "failed", None, Some(&msg))?;
            }
        }
    }

    let final_status = if any_failed {
        "failed"
    } else if any_flagged {
        "qc_flagged"
    } else {
        "completed"
    };
    broker.jobs().update_job_status(
        &job.job_id,
        final_status,
        None,
        last_result_uri.as_deref(),
        if any_failed {
            last_error_json.as_deref()
        } else {
            None
        },
    )?;
    let updated = broker.jobs().get_job(&job.job_id)?;
    Ok(json!({
        "jobId": updated.job_id,
        "status": updated.status,
        "done": updated.progress_done,
        "total": updated.progress_total,
        "resultUri": updated.result_uri
    }))
}

fn handle_vault(vault_root: &Path, args: VaultArgs) -> Result<CliOutput> {
    let base = Vault::new(vault_root)?;
    match args.action {
        VaultSubcommand::Init { project, .. } => {
            let v = match project.as_deref() {
                Some(name) => base.init_project(name)?,
                None => {
                    for (_, folder) in osi_core::vault::STUDIO_FOLDERS {
                        fs::create_dir_all(base.resolve_for_write(folder)?)?;
                    }
                    fs::create_dir_all(base.resolve_for_write("Raw")?)?;
                    fs::create_dir_all(base.resolve_for_write("Ledger")?)?;
                    fs::create_dir_all(base.resolve_for_write("Reviews")?)?;
                    base
                }
            };
            Ok(CliOutput {
                value: json!({ "initialized": true, "root": v.root() }),
                exit_code: 0,
            })
        }
        VaultSubcommand::List {
            project, target, ..
        } => {
            let v = base.project(project.as_deref())?;
            let dir = match target.as_deref() {
                Some(t) => v.resolve_existing(t)?,
                None => v.root().to_path_buf(),
            };
            let mut entries = Vec::new();
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let meta = entry.metadata()?;
                entries.push(json!({
                    "name": name,
                    "kind": if meta.is_dir() { "dir" } else { "file" },
                    "sizeBytes": meta.len()
                }));
            }
            entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            Ok(CliOutput {
                value: json!({ "root": v.root(), "entries": entries }),
                exit_code: 0,
            })
        }
        VaultSubcommand::Import {
            project,
            batch,
            machine_config,
            refs,
            ..
        } => {
            let v = base.project(project.as_deref())?;
            let roots = MachineRoots::load(&machine_config)?;
            let mut logical_refs = Vec::new();
            for item in refs {
                let (root, path) = item.split_once(':').ok_or_else(|| {
                    OsiError::invalid("--ref must be formatted as <root>:<relative_path>")
                })?;
                logical_refs.push(LogicalRef {
                    root: root.to_owned(),
                    path: path.to_owned(),
                });
            }
            let imported = v.import(&roots, &batch, &logical_refs)?;
            Ok(CliOutput {
                value: json!({ "batch": batch, "refs": imported }),
                exit_code: 0,
            })
        }
        VaultSubcommand::Check { project, .. } => {
            let v = base.project(project.as_deref())?;
            let entries = verify_chain(v.root())?;
            Ok(CliOutput {
                value: json!({
                    "verified": true,
                    "root": v.root(),
                    "ledgerEntries": entries.len()
                }),
                exit_code: 0,
            })
        }
        VaultSubcommand::Provenance { project, .. } => {
            let v = base.project(project.as_deref())?;
            let summary = generate_methods_summary(v.root())?;
            let entries = verify_chain(v.root())?;
            Ok(CliOutput {
                value: json!({
                    "verified": true,
                    "summary": summary,
                    "entries": entries
                }),
                exit_code: 0,
            })
        }
        VaultSubcommand::Review {
            project,
            artifact,
            data,
            ..
        } => {
            let v = base.project(project.as_deref())?;
            let review_val = load_args_value(Some(&data))?;
            let saved = v.save_review(&artifact, &review_val)?;
            Ok(CliOutput {
                value: json!({ "saved": true, "path": saved }),
                exit_code: 0,
            })
        }
        VaultSubcommand::Handoff { action } => match action {
            HandoffSubcommand::Publish {
                project,
                from,
                to,
                contract,
                mime,
                file,
                source_sha256,
                label,
                ..
            } => {
                let v = base.project(project.as_deref())?;
                let bytes = fs::read(&file)?;
                let fname = file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| OsiError::invalid("Invalid handoff file name"))?;
                let mut env = HandoffEnvelope::new(
                    &from,
                    &to,
                    &contract,
                    &mime,
                    fname,
                    &source_sha256,
                    &bytes,
                )?;
                env.label = label;
                publish_handoff(&v, &env, &bytes)?;
                Ok(CliOutput {
                    value: serde_json::to_value(env)?,
                    exit_code: 0,
                })
            }
            HandoffSubcommand::Accept {
                project,
                id,
                consumer,
                record_receipt: write_rcpt,
                ..
            } => {
                let v = base.project(project.as_deref())?;
                let accepted = accept_handoff(&v, &id, &consumer)?;
                let receipt_path = if write_rcpt {
                    Some(record_receipt(&v, &id, &consumer)?)
                } else {
                    None
                };
                Ok(CliOutput {
                    value: json!({
                        "legacy": accepted.legacy,
                        "manifest": accepted.manifest,
                        "payloadBytes": accepted.payload.len(),
                        "receiptPath": receipt_path
                    }),
                    exit_code: 0,
                })
            }
        },
    }
}

fn handle_store(osi_home: &Path, action: StoreSubcommand) -> Result<Value> {
    let store = DynamicStore::new(osi_home)?;
    let load = |args: StorePackageArgs| {
        let paths = PackagePaths {
            registry: args.registry,
            trusted_keys: args.trusted_keys,
            bundle_dir: args.bundle_dir,
        };
        PackageFiles::load(osi_home, &paths, &args.app, args.version.as_deref())
    };
    let value = match action {
        StoreSubcommand::List { .. } => serde_json::to_value(store.list_installed()?)?,
        StoreSubcommand::DiffPermissions { package, .. } => {
            serde_json::to_value(store.preview_permission_diff(&load(package)?.package())?)?
        }
        StoreSubcommand::Install { package, consent, .. } => {
            let files = load(package)?;
            let package = files.package();
            let token = match consent {
                None => None,
                // The digest names the change; `install_app` checks it against the current one.
                Some(diff_sha256) => {
                    let active = store.preview_permission_diff(&package)?.from_version;
                    active.map(|from| {
                        UpgradeConsentToken::new(package.app_id, &from, package.version, &diff_sha256)
                    })
                }
            };
            serde_json::to_value(store.install_app(&package, token.as_ref())?)?
        }
        StoreSubcommand::Rollback { app, .. } => {
            json!({ "ok": true, "appId": app, "activeVersion": store.rollback_app(&app)? })
        }
    };
    Ok(value)
}

fn handle_models(osi_home: &Path, action: ModelsSubcommand) -> Result<Value> {
    use osi_platform_core::{
        LocalCliId, clear_preferred_model, load_model_preferences, model_presets_for,
        set_preferred_model,
    };

    match action {
        ModelsSubcommand::List { cli, .. } => {
            let prefs = load_model_preferences(osi_home)?;
            let clis = match cli.as_deref() {
                Some(raw) => vec![LocalCliId::parse(raw)?],
                None => LocalCliId::all().to_vec(),
            };
            let providers: Vec<Value> = clis
                .into_iter()
                .map(|id| {
                    json!({
                        "cli": id.as_str(),
                        "label": id.display_label(),
                        "preferredModel": prefs.models.get(id.as_str()).cloned(),
                        "customModelAllowed": true,
                        "presets": model_presets_for(id),
                    })
                })
                .collect();
            Ok(json!({
                "ok": true,
                "preferencesPath": osi_platform_core::local_cli::model_preferences_path(osi_home),
                "providers": providers,
            }))
        }
        ModelsSubcommand::Get { cli, .. } => {
            let prefs = load_model_preferences(osi_home)?;
            if let Some(raw) = cli.as_deref() {
                let id = LocalCliId::parse(raw)?;
                Ok(json!({
                    "ok": true,
                    "cli": id.as_str(),
                    "model": prefs.models.get(id.as_str()).cloned(),
                }))
            } else {
                Ok(json!({
                    "ok": true,
                    "models": prefs.models,
                }))
            }
        }
        ModelsSubcommand::Set { cli, model, .. } => {
            let id = LocalCliId::parse(&cli)?;
            let (prefs, path) = set_preferred_model(osi_home, id, &model)?;
            Ok(json!({
                "ok": true,
                "cli": id.as_str(),
                "model": prefs.models.get(id.as_str()).cloned(),
                "preferencesPath": path,
            }))
        }
        ModelsSubcommand::Reset { cli, .. } => {
            let id = LocalCliId::parse(&cli)?;
            let (_prefs, path) = clear_preferred_model(osi_home, id)?;
            Ok(json!({
                "ok": true,
                "cli": id.as_str(),
                "model": Value::Null,
                "preferencesPath": path,
            }))
        }
    }
}

fn load_packs_map(repo_root: &Path, osi_home: Option<&Path>) -> Result<Packs> {
    let catalog = PackCatalog::load_with_osi_home(repo_root, osi_home)?;
    let mut packs: Packs = BTreeMap::new();
    for (id, loaded) in catalog.iter() {
        packs.insert(id.clone(), loaded.manifest.clone());
    }
    Ok(packs)
}

fn handle_recipe(
    vault_root: &Path,
    repo_root: &Path,
    privacy: PrivacyTier,
    osi_home: Option<&Path>,
    args: RecipeArgs,
) -> Result<CliOutput> {
    let base_vault = Vault::new(vault_root)?;
    let packs = load_packs_map(repo_root, osi_home)?;

    match args.action {
        RecipeSubcommand::Inspect {
            path,
            design,
            project,
            ..
        } => {
            crate::connect::reject_symlinks_in_path(&path)?;
            let proj_vault = base_vault.project(project.as_deref()).ok();
            let raw = fs::read_to_string(&path)?;

            let external_design = if let Some(dp) = design.as_deref() {
                crate::connect::reject_symlinks_in_path(dp)?;
                let bytes = fs::read(dp)?;
                let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| {
                    OsiError::invalid("Supplied --design file is not valid JSON")
                })?;
                Some(parsed)
            } else {
                None
            };

            let catalog = PackCatalog::load_with_osi_home(repo_root, osi_home)?;
            let mut pack_manifest_digests = BTreeMap::new();
            for (id, loaded) in catalog.iter() {
                let manifest_path = loaded.pack_dir.join("osi-app.json");
                if let Ok(bytes) = fs::read(&manifest_path) {
                    pack_manifest_digests.insert(id.clone(), osi_core::canonical::sha256_hex(&bytes));
                }
            }

            let opts = RecipeInspectOptions {
                project_vault: proj_vault.as_ref(),
                external_design: external_design.as_ref(),
                pack_manifest_digests,
            };
            let report = inspect_recipe_with_options(&raw, &packs, &opts);
            let exit_code = if report.ok { 0 } else { 1 };
            Ok(CliOutput {
                value: serde_json::to_value(&report)?,
                exit_code,
            })
        }
        RecipeSubcommand::Check {
            path,
            locked,
            draft,
            project,
            ..
        } => {
            if draft && locked {
                return Err(OsiError::new(
                    ErrorCode::InvalidArgument,
                    "Cannot pass both --draft and --locked to recipe check",
                ));
            }
            crate::connect::reject_symlinks_in_path(&path)?;
            let proj_vault = base_vault.project(project.as_deref())?;
            let yaml_bytes = osi_core::vault::read_regular_nofollow(&path, 4 * 1024 * 1024)?
                .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Recipe file not found"))?;
            let yaml = std::str::from_utf8(&yaml_bytes)
                .map_err(|_| OsiError::invalid("Recipe file is not valid UTF-8"))?;
            let recipe = parse_recipe(yaml)?;
            let plan = recipe.plan(&packs)?;
            if !draft {
                recipe.check_locked(&proj_vault)?;
            }
            Ok(CliOutput {
                value: json!({
                    "ok": true,
                    "locked": !draft,
                    "draft": draft,
                    "plan": plan
                }),
                exit_code: 0,
            })
        }
        RecipeSubcommand::Export {
            path,
            target,
            out,
            project,
            ..
        } => {
            crate::connect::reject_symlinks_in_path(&path)?;
            let proj_vault = base_vault.project(project.as_deref())?;
            let yaml_bytes = osi_core::vault::read_regular_nofollow(&path, 4 * 1024 * 1024)?
                .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Recipe file not found"))?;
            let yaml = std::str::from_utf8(&yaml_bytes)
                .map_err(|_| OsiError::invalid("Recipe file is not valid UTF-8"))?;
            let recipe = parse_recipe(yaml)?;
            let compile_target = match target {
                ExportTargetArg::Cli => RecipeTarget::Cli,
                ExportTargetArg::Python => RecipeTarget::Python,
                ExportTargetArg::Slurm => RecipeTarget::Slurm,
            };
            let compiled = recipe.compile(compile_target, &packs, &proj_vault)?;
            let out_root = out.unwrap_or_else(|| match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                Some(_) => PathBuf::from("."),
                None => proj_vault.root().to_path_buf(),
            });
            let out_vault = Vault::new(out_root)?;
            let mut written = Vec::new();
            for (rel, contents) in &compiled.files {
                let dest = out_vault.write_atomic(rel, contents.as_bytes())?;
                written.push(dest);
            }
            Ok(CliOutput {
                value: json!({
                    "ok": true,
                    "written": written,
                    "omitted": compiled.omitted,
                    "warnings": compiled.warnings
                }),
                exit_code: 0,
            })
        }
        RecipeSubcommand::Run {
            path,
            offline,
            attested_local_model,
            locked,
            step,
            shard,
            design: design_flag,
            project,
            ..
        } => {
            crate::connect::reject_symlinks_in_path(&path)?;
            let proj_vault = base_vault.project(project.as_deref())?;
            let yaml_bytes = osi_core::vault::read_regular_nofollow(&path, 4 * 1024 * 1024)?
                .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Recipe file not found"))?;
            let yaml = std::str::from_utf8(&yaml_bytes)
                .map_err(|_| OsiError::invalid("Recipe file is not valid UTF-8"))?;
            let recipe = parse_recipe(yaml)?;
            let plan = recipe.plan(&packs)?;
            if locked {
                recipe.check_locked(&proj_vault)?;
            }

            let (design_val, samples_items) = load_recipe_design_and_samples(
                &proj_vault,
                design_flag.as_deref(),
                recipe.samples.as_deref(),
            )?;
            let resolved_inputs = resolve_recipe_inputs(&proj_vault, &recipe)?;
            let state_key = compute_recipe_state_key(
                recipe.source_sha256(),
                &resolved_inputs,
                &samples_items,
            )?;

            let catalog = PackCatalog::load_with_osi_home(repo_root, osi_home)?;
            let mut broker = open_broker_with_osi_home(
                proj_vault.root(),
                repo_root,
                privacy,
                osi_home,
            )?;
            if offline {
                broker.set_force_offline_worker_env(true);
            }
            let mut step_outputs = load_persisted_step_outputs(&proj_vault, &state_key)?;
            let mut executed_steps = Vec::new();

            for planned in &plan.steps {
                if let Some(ref only) = step {
                    if &planned.id != only {
                        continue;
                    }
                }

                let pack = catalog.get(&planned.app)?;
                let cap = pack.capability(&planned.tool)?;
                let recipe_step = recipe
                    .steps
                    .iter()
                    .find(|s| s.id == planned.id)
                    .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Planned step missing"))?;

                let requires_design = crate::mcp_server::is_inferential_capability(
                    &planned.app,
                    &planned.tool,
                    &pack.schemas_doc,
                );
                let inferential = design_val.is_some() || requires_design;

                let native_info = resolve_and_verify_native(
                    planned.native.as_ref(),
                    cap.replays_native,
                    &proj_vault,
                    locked,
                )?;

                let consumes_requires_cal = pack.manifest.consumes.iter().any(|c| {
                    c.get("requires")
                        .and_then(Value::as_array)
                        .is_some_and(|reqs| reqs.iter().any(|r| r == "um_per_px"))
                });
                let schema_has_cal = cap
                    .input_schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some_and(|props| {
                        props.contains_key("um_per_px") || props.contains_key("px_per_um")
                    });
                let require_calibration = consumes_requires_cal && schema_has_cal;

                if let Some(ref foreach_port) = planned.foreach {
                    let items = resolve_foreach_items(
                        planned.bindings.get(foreach_port),
                        &resolved_inputs,
                        &samples_items,
                        &step_outputs,
                    );
                    let shard_filter = parse_shard_for_step(
                        shard.as_deref(),
                        planned.resources.shards,
                        items.len(),
                    )?;
                    let selected: Vec<(usize, Value)> = items
                        .into_iter()
                        .enumerate()
                        .filter(|(idx, _)| {
                            shard_filter.is_none_or(|(s_idx, s_tot)| idx % s_tot == s_idx)
                        })
                        .collect();

                    let mut aggregated_ports: BTreeMap<String, Vec<(usize, Value)>> = BTreeMap::new();
                    for (item_idx, item_val) in selected {
                        let mut args_map = planned.args.clone();
                        bind_native_into_args(&mut args_map, native_info.as_ref(), cap);
                        bind_non_foreach_inputs(
                            &mut args_map,
                            planned,
                            Some(foreach_port.as_str()),
                            cap,
                            &recipe,
                            &resolved_inputs,
                            &samples_items,
                            &step_outputs,
                            &proj_vault,
                        );
                        bind_port_value(&mut args_map, foreach_port, &item_val, cap);

                        let env = broker.run(RunRequest {
                            session_id: format!("recipe_{}", recipe.project.id),
                            app: planned.app.clone(),
                            tool: planned.tool.clone(),
                            args: Value::Object(args_map),
                            input_id: None,
                            design: design_val.clone(),
                            inferential,
                            require_calibration,
                            dry_run: false,
                            host_launched: true,
                            attested_local_model,
                            target_path: None,
                        })?;

                        for out_port in recipe_step.out.keys() {
                            let port_val = extract_step_port_value(&planned.id, out_port, &env);
                            aggregated_ports
                                .entry(out_port.clone())
                                .or_default()
                                .push((item_idx, port_val));
                        }

                        executed_steps.push(json!({
                            "stepId": planned.id,
                            "app": planned.app,
                            "tool": planned.tool,
                            "itemIndex": item_idx,
                            "shard": shard_filter.map(|(s_idx, _)| s_idx),
                            "item": item_val,
                            "native": native_info.as_ref().map(|n| json!({
                                "path": n.path,
                                "sha256": n.actual_sha256
                            })),
                            "runId": env.run_id,
                            "data": env.data
                        }));
                    }

                    let mut out_map = BTreeMap::new();
                    for (out_port, indexed_vals) in aggregated_ports {
                        let combined = persist_sharded_step_port_output(
                            &proj_vault,
                            &recipe.project.id,
                            &state_key,
                            &planned.id,
                            &out_port,
                            &indexed_vals,
                            shard_filter.is_none(),
                        )?;
                        out_map.insert(out_port, combined);
                    }
                    step_outputs.insert(planned.id.clone(), out_map);
                } else {
                    let shard_filter =
                        parse_shard_for_step(shard.as_deref(), planned.resources.shards, 1)?;
                    if let Some((s_idx, _)) = shard_filter {
                        if s_idx > 0 {
                            continue;
                        }
                    }

                    let mut args_map = planned.args.clone();
                    bind_native_into_args(&mut args_map, native_info.as_ref(), cap);
                    bind_non_foreach_inputs(
                        &mut args_map,
                        planned,
                        None,
                        cap,
                        &recipe,
                        &resolved_inputs,
                        &samples_items,
                        &step_outputs,
                        &proj_vault,
                    );

                    let env = broker.run(RunRequest {
                        session_id: format!("recipe_{}", recipe.project.id),
                        app: planned.app.clone(),
                        tool: planned.tool.clone(),
                        args: Value::Object(args_map),
                        input_id: None,
                        design: design_val.clone(),
                        inferential,
                        require_calibration,
                        dry_run: false,
                        host_launched: true,
                        attested_local_model,
                        target_path: None,
                    })?;

                    let mut out_map = BTreeMap::new();
                    for out_port in recipe_step.out.keys() {
                        let port_val = extract_step_port_value(&planned.id, out_port, &env);
                        persist_step_port_output(
                            &proj_vault,
                            &recipe.project.id,
                            &state_key,
                            &planned.id,
                            out_port,
                            &port_val,
                        )?;
                        out_map.insert(out_port.clone(), port_val);
                    }
                    step_outputs.insert(planned.id.clone(), out_map);

                    executed_steps.push(json!({
                        "stepId": planned.id,
                        "app": planned.app,
                        "tool": planned.tool,
                        "native": native_info.as_ref().map(|n| json!({
                            "path": n.path,
                            "sha256": n.actual_sha256
                        })),
                        "runId": env.run_id,
                        "data": env.data
                    }));
                }
            }
            if step.is_some() && executed_steps.is_empty() && shard.is_none() {
                return Err(OsiError::new(
                    ErrorCode::NotFound,
                    "Requested recipe step not found",
                ));
            }
            Ok(CliOutput {
                value: json!({
                    "ok": true,
                    "offline": offline,
                    "locked": locked,
                    "steps": executed_steps
                }),
                exit_code: 0,
            })
        }
        RecipeSubcommand::Pull {
            source,
            out,
            project,
            ..
        } => {
            let proj_vault = base_vault.project(project.as_deref())?;
            crate::connect::reject_symlinks_in_path(&source)?;
            if !source.is_dir() {
                return Err(OsiError::new(ErrorCode::NotFound, "Pull source directory not found"));
            }
            let target_rel = out.unwrap_or_else(|| "Raw/pulled".into());
            let mut copied = Vec::new();
            let mut artifacts = Vec::new();
            let mut skipped = Vec::new();
            for entry in fs::read_dir(&source)? {
                let entry = entry?;
                let p = entry.path();
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| OsiError::invalid("Invalid file name"))?;
                // A sheet from the source would be overwritten by the one written below.
                if fs::symlink_metadata(&p)?.file_type().is_symlink()
                    || !p.is_file()
                    || fname.eq_ignore_ascii_case(contact_sheet::FILE_NAME)
                {
                    skipped.push(fname.to_owned());
                    continue;
                }
                let rel = format!("{target_rel}/{fname}");
                let bytes = fs::read(&p)?;
                let dest = proj_vault.write_atomic(&rel, &bytes)?;
                copied.push(dest);
                artifacts.push(contact_sheet::Artifact::new(rel, &bytes));
            }
            skipped.sort();
            let sheet = contact_sheet::write(&proj_vault, &target_rel, artifacts)?;
            Ok(CliOutput {
                value: json!({
                    "ok": true,
                    "pulled": copied,
                    "contactSheet": sheet,
                    "skipped": skipped,
                }),
                exit_code: 0,
            })
        }
    }
}

fn parse_shard(raw: Option<&str>) -> Result<Option<(usize, usize)>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let (idx_s, total_s) = s
        .split_once('/')
        .ok_or_else(|| OsiError::invalid("--shard must be formatted as <idx>/<total>"))?;
    let idx: usize = idx_s
        .parse()
        .map_err(|_| OsiError::invalid("Invalid shard index"))?;
    let total: usize = total_s
        .parse()
        .map_err(|_| OsiError::invalid("Invalid shard total"))?;
    if total == 0 || idx >= total {
        return Err(OsiError::invalid("Shard index out of bounds"));
    }
    Ok(Some((idx, total)))
}

fn parse_shard_for_step(
    raw: Option<&str>,
    step_shards: Option<u32>,
    item_count: usize,
) -> Result<Option<(usize, usize)>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.contains('/') {
        return parse_shard(Some(s));
    }
    let idx: usize = s
        .trim()
        .parse()
        .map_err(|_| OsiError::invalid("Invalid --shard index"))?;
    let total = step_shards
        .map(|n| n as usize)
        .unwrap_or_else(|| item_count.max(idx + 1).max(2));
    if total == 0 || idx >= total {
        return Err(OsiError::invalid("Shard index out of bounds"));
    }
    Ok(Some((idx, total)))
}

fn resolve_recipe_rel(proj_vault: &Vault, rel: &str) -> Result<Option<PathBuf>> {
    match proj_vault.resolve_existing(rel) {
        Ok(p) => Ok(Some(p)),
        Err(e) if e.code == ErrorCode::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn load_recipe_design_and_samples(
    proj_vault: &Vault,
    design_flag: Option<&Path>,
    samples_rel: Option<&str>,
) -> Result<(Option<Value>, Vec<Value>)> {
    let mut design_val = if let Some(dp) = design_flag {
        crate::connect::reject_symlinks_in_path(dp)?;
        let bytes = osi_core::vault::read_regular_nofollow(dp, 16 * 1024 * 1024)?
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Design file not found"))?;
        Some(serde_json::from_slice::<Value>(&bytes)?)
    } else {
        None
    };

    let mut samples_items = Vec::new();
    if let Some(rel) = samples_rel {
        if let Some(path) = resolve_recipe_rel(proj_vault, rel)? {
            let bytes = osi_core::vault::read_regular_nofollow(&path, 16 * 1024 * 1024)?
                .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Samples file not found"))?;
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "json" {
                let val: Value = serde_json::from_slice(&bytes)?;
                if val.get("schemaVersion") == Some(&Value::String("design.v1".into())) {
                    if let Some(arr) = val.get("samples").and_then(Value::as_array) {
                        samples_items = arr.clone();
                    }
                    if design_val.is_none() {
                        design_val = Some(val);
                    }
                } else if let Some(arr) = val.as_array() {
                    samples_items = arr.clone();
                }
            } else {
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| OsiError::invalid("Samples file is not valid UTF-8"))?;
                let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
                let header = lines.next();
                for row in lines {
                    let first = row.split([',', '\t']).next().unwrap_or(row).trim();
                    if !first.is_empty() && header.is_some() {
                        samples_items.push(Value::String(first.to_owned()));
                    }
                }
            }
        }
    }

    Ok((design_val, samples_items))
}

fn resolve_recipe_inputs(
    proj_vault: &Vault,
    recipe: &osi_core::recipe::Recipe,
) -> Result<BTreeMap<String, Vec<Value>>> {
    let mut map = BTreeMap::new();
    for (name, inp) in &recipe.inputs {
        let mut items = Vec::new();
        if let Some(path) = resolve_recipe_rel(proj_vault, &inp.refs)? {
            if path.is_dir() {
                let mut entries: Vec<PathBuf> = fs::read_dir(&path)?
                    .filter_map(|e| e.ok().map(|de| de.path()))
                    .filter(|p| {
                        fs::symlink_metadata(p)
                            .map(|m| m.is_file() && !m.file_type().is_symlink())
                            .unwrap_or(false)
                            && !p
                                .file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|n| n.starts_with('.'))
                    })
                    .collect();
                entries.sort();
                for entry in entries {
                    let rel = entry
                        .strip_prefix(proj_vault.root())
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| entry.to_string_lossy().into_owned());
                    items.push(Value::String(rel));
                }
            } else if path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                && let Some(bytes) = osi_core::vault::read_regular_nofollow(&path, 16 * 1024 * 1024)?
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
            {
                if val.get("schema") == Some(&Value::String("osi.refs/1".into())) {
                    if let Some(refs) = val.get("refs").and_then(Value::as_array) {
                        for r in refs {
                            if let Some(local) = r.get("localCopy").and_then(Value::as_str) {
                                items.push(Value::String(local.to_owned()));
                            } else if let Some(src) = r.pointer("/source/path").and_then(Value::as_str) {
                                items.push(Value::String(src.to_owned()));
                            }
                        }
                    }
                } else if let Some(arr) = val.as_array() {
                    items = arr.clone();
                }
            }
        }
        if items.is_empty() {
            items.push(Value::String(inp.refs.clone()));
        }
        map.insert(name.clone(), items);
    }
    Ok(map)
}

fn resolve_foreach_items(
    binding: Option<&osi_core::recipe::Reference>,
    resolved_inputs: &BTreeMap<String, Vec<Value>>,
    samples_items: &[Value],
    step_outputs: &BTreeMap<String, BTreeMap<String, Value>>,
) -> Vec<Value> {
    match binding {
        Some(osi_core::recipe::Reference::Input { name }) => {
            resolved_inputs.get(name).cloned().unwrap_or_default()
        }
        Some(osi_core::recipe::Reference::Samples) => samples_items.to_vec(),
        Some(osi_core::recipe::Reference::Step { step, port }) => {
            match step_outputs.get(step).and_then(|m| m.get(port)) {
                Some(Value::Array(arr)) => arr.clone(),
                Some(v) => vec![v.clone()],
                None => Vec::new(),
            }
        }
        None => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_non_foreach_inputs(
    args_map: &mut serde_json::Map<String, Value>,
    planned: &osi_core::recipe::PlannedStep,
    foreach_port: Option<&str>,
    cap: &osi_core::manifest::Capability,
    recipe: &osi_core::recipe::Recipe,
    resolved_inputs: &BTreeMap<String, Vec<Value>>,
    samples_items: &[Value],
    step_outputs: &BTreeMap<String, BTreeMap<String, Value>>,
    proj_vault: &Vault,
) {
    for (port, binding) in &planned.bindings {
        if foreach_port == Some(port.as_str()) || args_map.contains_key(port) {
            continue;
        }
        match binding {
            osi_core::recipe::Reference::Input { name } => {
                if let Some(items) = resolved_inputs.get(name) {
                    if items.len() == 1 {
                        bind_port_value(args_map, port, &items[0], cap);
                    } else if !items.is_empty() {
                        let expects_array = cap
                            .input_schema
                            .pointer(&format!("/properties/{port}/type"))
                            .and_then(Value::as_str)
                            == Some("array");
                        if expects_array {
                            args_map.insert(port.clone(), Value::Array(items.clone()));
                        } else if let Some(inp) = recipe.inputs.get(name) {
                            args_map.insert(port.clone(), Value::String(inp.refs.clone()));
                        }
                    }
                } else if let Some(inp) = recipe.inputs.get(name) {
                    args_map.insert(port.clone(), Value::String(inp.refs.clone()));
                }
            }
            osi_core::recipe::Reference::Samples => {
                let expects_array = cap
                    .input_schema
                    .pointer(&format!("/properties/{port}/type"))
                    .and_then(Value::as_str)
                    == Some("array");
                if expects_array && !samples_items.is_empty() {
                    args_map.insert(port.clone(), Value::Array(samples_items.to_vec()));
                } else if let Some(ref s) = recipe.samples {
                    args_map.insert(port.clone(), Value::String(s.clone()));
                }
            }
            osi_core::recipe::Reference::Step { step, port: out_port } => {
                if let Some(val) = step_outputs.get(step).and_then(|m| m.get(out_port)) {
                    let expects_string = cap
                        .input_schema
                        .pointer(&format!("/properties/{port}/type"))
                        .and_then(Value::as_str)
                        == Some("string");
                    if expects_string && !val.is_string() {
                        let artifact_rel = format!(
                            "Stats/recipe_{}_{}_{}.json",
                            recipe.project.id, step, out_port
                        );
                        if proj_vault.resolve_existing(&artifact_rel).is_ok() {
                            args_map.insert(port.clone(), Value::String(artifact_rel));
                        } else {
                            bind_port_value(args_map, port, val, cap);
                        }
                    } else {
                        bind_port_value(args_map, port, val, cap);
                    }
                }
            }
        }
    }
}

fn bind_port_value(
    args_map: &mut serde_json::Map<String, Value>,
    port: &str,
    val: &Value,
    cap: &osi_core::manifest::Capability,
) {
    let expected_type = cap
        .input_schema
        .pointer(&format!("/properties/{port}/type"))
        .and_then(Value::as_str);

    let source_val = match (expected_type, val) {
        (Some("string" | "number"), Value::Array(arr)) if arr.len() == 1 => &arr[0],
        _ => val,
    };

    if expected_type == Some("string") {
        if let Some(s) = source_val.as_str() {
            args_map.insert(port.to_owned(), Value::String(s.to_owned()));
            return;
        }
        if let Some(s) = source_val
            .get("sampleId")
            .or_else(|| source_val.get("filePath"))
            .or_else(|| source_val.get("path"))
            .and_then(Value::as_str)
        {
            args_map.insert(port.to_owned(), Value::String(s.to_owned()));
            return;
        }
    }
    if expected_type == Some("number") {
        if let Some(n) = source_val
            .as_f64()
            .or_else(|| source_val.get("value").and_then(Value::as_f64))
        {
            if let Some(num) = serde_json::Number::from_f64(n) {
                args_map.insert(port.to_owned(), Value::Number(num));
                return;
            }
        }
    }
    args_map.insert(port.to_owned(), source_val.clone());
}

fn extract_step_port_value(
    step_id: &str,
    out_port: &str,
    env: &osi_core::envelope::OsiRunEnvelope,
) -> Value {
    if let Some(v) = env.data.get(out_port) {
        return v.clone();
    }
    if let Some(v) = env.data.pointer(&format!("/metrics/{out_port}")) {
        return v.clone();
    }
    json!({
        "runId": env.run_id,
        "stepId": step_id,
        "port": out_port,
        "calibration": env.calibration,
        "measurements": env.measurements,
        "data": env.data
    })
}

fn compute_recipe_state_key(
    recipe_sha256: &str,
    resolved_inputs: &BTreeMap<String, Vec<Value>>,
    samples_items: &[Value],
) -> Result<String> {
    let mut input_hashes: BTreeMap<String, Vec<Value>> = resolved_inputs.clone();
    input_hashes.insert("__samples__".into(), samples_items.to_vec());
    let bound = osi_core::canonical::canonical_json(&json!({
        "recipeSha256": recipe_sha256,
        "inputs": input_hashes,
    }))?;
    Ok(osi_core::canonical::sha256_hex(bound))
}

fn recipe_state_dir(proj_vault: &Vault, state_key: &str) -> Result<PathBuf> {
    let osi_dir = proj_vault.root().join(".osi");
    let state_parent = osi_dir.join("recipe_state");
    let state_dir = state_parent.join(state_key);
    for p in [&osi_dir, &state_parent, &state_dir] {
        if fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(OsiError::new(ErrorCode::PathTraversal, "Symlink rejected in recipe state"));
        }
    }
    Ok(state_dir)
}

fn persist_step_port_output(
    proj_vault: &Vault,
    project_id: &str,
    state_key: &str,
    step_id: &str,
    out_port: &str,
    val: &Value,
) -> Result<()> {
    let state_dir = recipe_state_dir(proj_vault, state_key)?;
    fs::create_dir_all(&state_dir)?;
    let bytes = serde_json::to_vec_pretty(val)?;
    osi_core::vault::atomic_write(&state_dir.join(format!("{step_id}.{out_port}.json")), &bytes)?;
    let stats_rel = format!("Stats/recipe_{project_id}_{step_id}_{out_port}.json");
    let _ = proj_vault.write_atomic(&stats_rel, &bytes)?;
    Ok(())
}

fn persist_sharded_step_port_output(
    proj_vault: &Vault,
    project_id: &str,
    state_key: &str,
    step_id: &str,
    out_port: &str,
    indexed_vals: &[(usize, Value)],
    reset_all: bool,
) -> Result<Value> {
    use fs2::FileExt;
    let state_dir = recipe_state_dir(proj_vault, state_key)?;
    fs::create_dir_all(&state_dir)?;
    let lock_file = osi_core::vault::open_lock_nofollow(
        &state_dir.join(format!("{step_id}.{out_port}.lock")),
    )?;
    FileExt::lock_exclusive(&lock_file)?;

    let res = (|| -> Result<Value> {
        let items_dir = state_dir.join(format!("{step_id}.{out_port}.items"));
        if fs::symlink_metadata(&items_dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(OsiError::new(ErrorCode::PathTraversal, "Symlink rejected in recipe state"));
        }
        if reset_all && items_dir.is_dir() {
            for entry in fs::read_dir(&items_dir)? {
                let entry = entry?;
                let p = entry.path();
                if fs::symlink_metadata(&p)?.file_type().is_symlink() {
                    return Err(OsiError::new(ErrorCode::PathTraversal, "Symlink rejected in recipe state"));
                }
                if p.is_file() {
                    fs::remove_file(&p)?;
                }
            }
        }
        fs::create_dir_all(&items_dir)?;
        for (idx, val) in indexed_vals {
            let item_bytes = serde_json::to_vec_pretty(val)?;
            osi_core::vault::atomic_write(&items_dir.join(format!("{idx:06}.json")), &item_bytes)?;
        }
        let mut collected: Vec<(usize, Value)> = Vec::new();
        for entry in fs::read_dir(&items_dir)? {
            let entry = entry?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)?;
            if meta.file_type().is_symlink() {
                return Err(OsiError::new(ErrorCode::PathTraversal, "Symlink rejected in recipe state"));
            }
            if !meta.is_file() {
                continue;
            }
            let Some(stem) = p
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<usize>().ok())
            else {
                continue;
            };
            let Some(raw) = osi_core::vault::read_regular_nofollow(&p, 16 * 1024 * 1024)? else {
                continue;
            };
            let val: Value = serde_json::from_slice(&raw)?;
            collected.push((stem, val));
        }
        collected.sort_by_key(|(idx, _)| *idx);
        let values: Vec<Value> = collected.into_iter().map(|(_, v)| v).collect();
        let combined = Value::Array(values);
        persist_step_port_output(proj_vault, project_id, state_key, step_id, out_port, &combined)?;
        Ok(combined)
    })();

    let _ = FileExt::unlock(&lock_file);
    res
}

fn load_persisted_step_outputs(
    proj_vault: &Vault,
    state_key: &str,
) -> Result<BTreeMap<String, BTreeMap<String, Value>>> {
    let mut out: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let dir = recipe_state_dir(proj_vault, state_key)?;
    if !dir.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".json") else {
            continue;
        };
        let Some((step_id, port)) = stem.split_once('.') else {
            continue;
        };
        if let Ok(Some(bytes)) = osi_core::vault::read_regular_nofollow(&p, 16 * 1024 * 1024)
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        {
            out.entry(step_id.to_owned())
                .or_default()
                .insert(port.to_owned(), val);
        }
    }
    Ok(out)
}

struct NativeInfo {
    path: String,
    actual_sha256: String,
    json_obj: Option<serde_json::Map<String, Value>>,
}

fn resolve_and_verify_native(
    native: Option<&osi_core::recipe::Native>,
    replays_native: Option<bool>,
    proj_vault: &Vault,
    locked: bool,
) -> Result<Option<NativeInfo>> {
    let Some(nat) = native else {
        return Ok(None);
    };
    if replays_native != Some(true) {
        return Err(OsiError::new(
            ErrorCode::ReplayUnsupported,
            "Capability does not support native recipe replay",
        ));
    }
    if locked && nat.sha256.is_none() {
        return Err(OsiError::new(
            ErrorCode::ReplayUnsupported,
            "Native recipe has no sha256, so it is only a draft",
        ));
    }
    let resolved = resolve_recipe_rel(proj_vault, &nat.path)?
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Native recipe file not found"))?;
    let bytes = osi_core::vault::read_regular_nofollow(&resolved, 64 * 1024 * 1024)?
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Native recipe file not found"))?;
    let actual_sha256 = osi_core::canonical::sha256_hex(&bytes);
    if let Some(ref expected) = nat.sha256 {
        if &actual_sha256 != expected {
            return Err(OsiError::new(
                ErrorCode::ReplayUnsupported,
                "Native recipe SHA-256 changed since it was locked",
            ));
        }
    }
    let json_obj = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v.as_object().cloned());
    Ok(Some(NativeInfo {
        path: nat.path.clone(),
        actual_sha256,
        json_obj,
    }))
}

fn bind_native_into_args(
    args_map: &mut serde_json::Map<String, Value>,
    native_info: Option<&NativeInfo>,
    cap: &osi_core::manifest::Capability,
) {
    let Some(info) = native_info else {
        return;
    };
    let Some(props) = cap.input_schema.get("properties").and_then(Value::as_object) else {
        return;
    };
    if let Some(ref obj) = info.json_obj {
        for (k, v) in obj {
            if props.contains_key(k) && !args_map.contains_key(k) {
                args_map.insert(k.clone(), v.clone());
            }
        }
    }
    for key in ["configPath", "recipePath", "nativePath", "workspacePath", "filePath"] {
        if props.contains_key(key) && !args_map.contains_key(key) {
            args_map.insert(key.to_owned(), Value::String(info.path.clone()));
            break;
        }
    }
}
