use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "flchain-node",
    version,
    about = "FLChain Substrate node",
    propagate_version = true,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub subcommand: Option<Commands>,

    #[clap(flatten)]
    pub run: sc_cli::RunCmd,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    BuildSpec(sc_cli::BuildSpecCmd),
    CheckBlock(sc_cli::CheckBlockCmd),
    ExportBlocks(sc_cli::ExportBlocksCmd),
    ExportState(sc_cli::ExportStateCmd),
    ImportBlocks(sc_cli::ImportBlocksCmd),
    #[command(subcommand)]
    Key(sc_cli::KeySubcommand),
    PurgeChain(sc_cli::PurgeChainCmd),
    Revert(sc_cli::RevertCmd),
}
