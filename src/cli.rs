use clap::{Args, Parser, Subcommand};
use std::{path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(
    version,
    about = "Tunless — native userspace VPN sessions and SSH routing"
)]
pub struct Cli {
    /// Configuration file
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Quick setup or interactive wizard
    Setup(Setup),
    /// Add another VPN and mixed listener. Supply GATEWAY or --server URL.
    Add(Setup),
    /// Remove a VPN and its listeners
    Remove(Remove),
    /// Inspect or edit saved settings
    #[command(subcommand)]
    Config(Settings),
    /// Manage VPN profiles
    #[command(subcommand)]
    Profile(Profiles),
    /// Manage the background service
    #[command(subcommand)]
    Service(Service),
    /// Run the service in the foreground
    Serve,
    /// Start the background service
    Start,
    /// Stop the background service
    Stop,
    /// Restart and apply saved settings
    Restart,
    /// Inspect sessions, connections and traffic
    Status(Status),
    /// Inspect private lifecycle logs
    Logs(Logs),
    /// Launch the optional desktop menu
    Tray {
        #[arg(long, help = "Render the model without launching the UI")]
        self_test: bool,
    },
    /// Authenticate or restore a VPN
    Login {
        /// Select a VPN profile
        #[arg(long)]
        via: Option<String>,
        #[command(flatten)]
        options: Login,
    },
    /// Close a VPN and forget saved authentication
    Logout {
        /// Select a VPN profile
        #[arg(long)]
        via: Option<String>,
    },
    /// Activate a VPN using saved authentication
    Connect { name: String },
    /// Pause a VPN without clearing authentication
    Disconnect { name: String },
    /// Replace a VPN session
    Reconnect { name: String },
    /// Relay stdin/stdout for OpenSSH
    #[command(name = "proxy-command")]
    Proxy {
        /// Select a VPN profile
        #[arg(long, required_unless_present = "policy", conflicts_with = "policy")]
        via: Option<String>,
        /// Select a routing policy
        #[arg(long)]
        policy: Option<String>,
        host: String,
        #[arg(value_parser=clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Run saved rules or forward LISTEN TARGET through --ssh or --via
    Forward {
        /// Select a VPN profile
        #[arg(long, conflicts_with = "ssh")]
        via: Option<String>,
        /// Use a native SSH profile
        #[arg(long)]
        ssh: Option<String>,
        /// Listen on the SSH host and connect locally
        #[arg(long, requires = "ssh", conflicts_with = "via")]
        reverse: bool,
        #[arg(required = true, value_name = "NAME_OR_ENDPOINT")]
        args: Vec<String>,
    },
    /// Send ICMP echo probes through a VPN
    Ping {
        #[command(flatten)]
        options: Probe,
        host: String,
    },
    /// Measure TCP connection time through a VPN
    Tcping {
        #[command(flatten)]
        options: Probe,
        host: String,
        #[arg(value_parser=clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Check configuration, daemon and an optional route, SSH profile or forward
    #[command(
        after_help = "Use --via NAME HOST PORT, --policy NAME HOST PORT, --ssh NAME [TARGET] or --forward NAME."
    )]
    Doctor(Doctor),
    /// Discover public gateway authentication methods (JSON)
    AuthInfo {
        /// HTTPS VPN gateway
        #[arg(long, value_name = "URL")]
        server: String,
        /// Limit discovery to a protocol
        #[arg(long,value_parser=["anyconnect","atrust"])]
        protocol: Option<String>,
        #[arg(long, help = "Emit JSON (default)")]
        json: bool,
    },
    /// Show version and platform
    Version,
}
#[derive(Subcommand)]
pub enum Service {
    /// Start the background service
    Start,
    /// Stop the background service
    Stop,
    /// Restart and apply saved settings
    Restart,
    /// Show whether the service is installed and running
    Status {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Register a user login service
    Install,
    /// Remove the user login service
    Uninstall,
}
#[derive(Subcommand)]
pub enum Settings {
    /// Show saved settings without secrets
    Show {
        name: Option<String>,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Change NAME.listen or listeners.ID.listen to a port or loopback address
    Set {
        #[arg(value_name = "NAME.listen")]
        key: String,
        port: String,
    },
}
#[derive(Subcommand)]
pub enum Profiles {
    /// List configured VPNs and observed states
    List {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    Show {
        name: String,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Add a named profile using setup options
    Add {
        name: String,
        #[command(flatten)]
        options: Box<SetupOptions>,
    },
    Remove(Remove),
}
#[derive(Args)]
pub struct Remove {
    pub name: String,
    /// Confirm removal
    #[arg(long)]
    pub yes: bool,
}
#[derive(Args)]
pub struct Setup {
    #[arg(conflicts_with = "server")]
    pub gateway: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[command(flatten)]
    pub options: SetupOptions,
}
#[derive(Args, Default)]
pub struct SetupOptions {
    /// HTTPS VPN gateway
    #[arg(long)]
    pub server: Option<String>,
    /// Override automatic gateway detection
    #[arg(long,value_parser=["anyconnect","atrust"])]
    pub protocol: Option<String>,
    /// VPN username
    #[arg(long)]
    pub username: Option<String>,
    /// Read a password from this environment variable
    #[arg(long)]
    pub password_env: Option<String>,
    /// Read an AnyConnect cookie from this environment variable
    #[arg(long)]
    pub cookie_env: Option<String>,
    /// Advertised login domain
    #[arg(long)]
    pub login_domain: Option<String>,
    /// Advertised authentication method
    #[arg(long)]
    pub auth_type: Option<String>,
    /// AnyConnect authentication group
    #[arg(long)]
    pub auth_group: Option<String>,
    /// Mixed proxy port or loopback IP:port
    #[arg(long)]
    pub listen: Option<String>,
    /// Save without starting the daemon
    #[arg(long, conflicts_with = "install_service")]
    pub no_start: bool,
    /// Save an unauthenticated draft
    #[arg(long, requires = "no_start")]
    pub skip_login: bool,
    /// Install a user service after authentication
    #[arg(long)]
    pub install_service: bool,
    /// Require flags or saved credentials, never prompt
    #[arg(long)]
    pub non_interactive: bool,
    /// Discard the dedicated browser profile after setup
    #[arg(long)]
    pub no_remember: bool,
    /// Chrome, Chromium or Edge executable
    #[arg(long)]
    pub browser: Option<String>,
}
#[derive(Args, Default)]
pub struct Login {
    /// Ignore cached authentication
    #[arg(long)]
    pub fresh: bool,
    /// Retain a private browser profile
    #[arg(long)]
    pub remember: bool,
    /// Require flags or saved credentials, never prompt
    #[arg(long)]
    pub non_interactive: bool,
    /// Chrome, Chromium or Edge executable
    #[arg(long)]
    pub browser: Option<String>,
}
#[derive(Args)]
pub struct Status {
    /// Emit JSON Lines when watching
    #[arg(long, conflicts_with = "text")]
    pub json: bool,
    /// Force a table even when redirected
    #[arg(long)]
    pub text: bool,
    /// Refresh every 250ms to 1m until interrupted
    #[arg(long)]
    pub watch: bool,
    /// Snapshot count, zero watches until interrupted
    #[arg(long, requires = "watch")]
    pub count: Option<u32>,
    #[arg(long,value_parser=humantime::parse_duration,default_value="1s",requires="watch")]
    pub interval: Duration,
}
#[derive(Args)]
pub struct Logs {
    /// Show the last 1 to 10000 lines
    #[arg(long,default_value_t=50,value_parser=clap::value_parser!(u32).range(1..=10000))]
    pub tail: u32,
    /// Follow new events until interrupted
    #[arg(long)]
    pub follow: bool,
    /// Print the event log path
    #[arg(long)]
    pub path: bool,
}
#[derive(Args)]
pub struct Probe {
    /// Select a VPN profile
    #[arg(long)]
    pub via: Option<String>,
    #[arg(long, default_value_t = 4)]
    pub count: u16,
    #[arg(long,value_parser=humantime::parse_duration,default_value="1s")]
    pub interval: Duration,
    #[arg(long,value_parser=humantime::parse_duration,default_value="2s")]
    pub timeout: Duration,
}
#[derive(Args)]
#[command(group=clap::ArgGroup::new("selector").args(["via","policy","ssh","forward"]))]
pub struct Doctor {
    /// Select a VPN profile
    #[arg(long)]
    pub via: Option<String>,
    /// Select a routing policy
    #[arg(long)]
    pub policy: Option<String>,
    /// Use a native SSH profile
    #[arg(long)]
    pub ssh: Option<String>,
    /// Probe a saved forwarding rule
    #[arg(long)]
    pub forward: Option<String>,
    /// Print machine-readable JSON
    #[arg(long)]
    pub json: bool,
    /// Overall diagnostic timeout
    #[arg(long,value_parser=humantime::parse_duration,default_value="10s")]
    pub timeout: Duration,
    #[arg(num_args=0..=2,value_name="HOST PORT or SSH_TARGET")]
    pub args: Vec<String>,
}
