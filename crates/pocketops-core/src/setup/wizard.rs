//! The setup wizard as a state machine: the front end shows
//! [`Wizard::question`], sends the user's [`Answer`], and carries out the
//! [`Effect`]s (connection tests, unlocking, saving), reporting back with
//! [`Wizard::tested`], [`Wizard::unlocked`] and [`Wizard::saved`].
//!
//! The device screens and `pocketops setup` over SSH drive the same machine,
//! so both show the same steps. Secrets arrive only as [`Answer::Secret`],
//! go straight into the draft's store, and never appear in a [`Question`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use url::Url;

use super::draft::{Draft, Kind, k8s_presets, secret_ref};
use super::{SetupError, TestOutcome};
use crate::config::{
    AlertmanagerSource, Auth, Config, ConsoleConfig, PrometheusSource, ProxmoxSource, Source, Tls,
    Transport, Unlock, UptimeKumaSource, is_valid_name, valid_basic_user, valid_datasource_uid,
    valid_serial_device, valid_token_id,
};
use crate::secrets::{Seal, SecretStore, StoreKey, check_new_passphrase};

/// Baud rates offered for CONSOLE (the ones config validation accepts).
const BAUD_RATES: [u32; 11] = [
    1200, 2400, 4800, 9600, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600,
];

/// What to show the user.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    /// One line.
    pub title: String,
    /// Explanation lines (hints, the review summary's context).
    pub body: Vec<String>,
    /// What kind of answer is expected.
    pub kind: Ask,
    /// Why the last answer was refused (shown in red).
    pub error: Option<String>,
    /// A caution that doesn't block (shown in red).
    pub warning: Option<String>,
}

/// The kind of answer a [`Question`] expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Pick one option ([`Answer::Choice`]).
    Choose {
        /// Option labels.
        options: Vec<String>,
        /// Index pre-selected.
        default: usize,
    },
    /// Pick any number ([`Answer::Choices`]).
    MultiChoose {
        /// Option labels.
        options: Vec<String>,
        /// Pre-selected flags, one per option.
        selected: Vec<bool>,
    },
    /// A line of text ([`Answer::Text`]); empty takes the default.
    Text {
        /// Used for an empty answer, and shown.
        default: Option<String>,
    },
    /// A token or key, masked ([`Answer::Secret`]).
    Secret,
    /// A new passphrase, masked ([`Answer::Secret`]).
    NewPassphrase,
    /// The current passphrase, masked ([`Answer::Secret`]).
    Passphrase,
    /// Yes or no.
    Confirm {
        /// Pre-selected answer.
        default: bool,
    },
    /// Confirm a certificate fingerprint ([`Answer::Yes`] if it matches).
    Fingerprint {
        /// SHA-256, upper-case and colon-separated.
        fingerprint: String,
        /// Where the user can read the same value.
        where_to_look: String,
    },
    /// A connection test is running; no answer expected.
    Testing {
        /// Source under test.
        source: String,
    },
    /// The summary before saving ([`Answer::Yes`] saves).
    Review {
        /// One line per source, then screens and unlock.
        lines: Vec<String>,
    },
}

/// The user's answer.
#[derive(Debug)]
pub enum Answer {
    /// Index into [`Ask::Choose`] options.
    Choice(usize),
    /// Flags for [`Ask::MultiChoose`] options.
    Choices(Vec<bool>),
    /// A line of text.
    Text(String),
    /// A token, key or passphrase.
    Secret(SecretString),
    /// Yes / confirm.
    Yes,
    /// No.
    No,
    /// Previous question.
    Back,
    /// Leave setup (asks first).
    Cancel,
}

/// Work for the front end.
#[derive(Debug)]
pub enum Effect {
    /// Run a connection test, then call [`Wizard::tested`].
    Test {
        /// Source to test.
        name: String,
        /// A config holding that source.
        cfg: Config,
        /// Its secrets.
        store: SecretStore,
    },
    /// Decrypt the store with this passphrase, then call [`Wizard::unlocked`].
    Unlock {
        /// The passphrase typed.
        pass: SecretString,
    },
    /// Save under the setup lock, then call [`Wizard::saved`].
    Save {
        /// The config to write.
        cfg: Config,
        /// The secrets to write.
        store: SecretStore,
        /// What seals the store (`None`: `unlock: none`, no store).
        seal: Option<Seal>,
    },
    /// Saved: start pocketops normally.
    Done,
    /// Left without saving.
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    Url,
    TokenId,
    Uid,
    Via,
    Auth,
    User,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AuthMode {
    #[default]
    None,
    Bearer,
    Basic,
}

const AUTH_OPTIONS: [&str; 3] = ["no authentication", "bearer token", "username and password"];

/// The source being entered or edited.
#[derive(Debug)]
struct Form {
    kind: Kind,
    editing: bool,
    name: String,
    /// Store entry the secret goes in (the source name, unless an existing
    /// hand-written config used another).
    secret_name: Option<String>,
    url: String,
    token_id: String,
    uid: String,
    via: String,
    auth: AuthMode,
    username: String,
    secret: Option<SecretString>,
    tls: Tls,
}

impl Form {
    fn new(kind: Kind, name: String) -> Self {
        Self {
            kind,
            editing: false,
            name,
            secret_name: None,
            url: String::new(),
            token_id: String::new(),
            uid: String::new(),
            via: String::new(),
            auth: match kind {
                Kind::PrometheusGrafana => AuthMode::Bearer,
                _ => AuthMode::None,
            },
            username: String::new(),
            secret: None,
            tls: Tls::default(),
        }
    }

    /// A form for editing an existing source.
    fn from_source(name: &str, src: &Source) -> Self {
        // Show a bare host URL as typed: `Url` adds a trailing `/`.
        let shown = |u: &Url| {
            let s = u.as_str();
            if u.path() == "/" && u.query().is_none() {
                s.trim_end_matches('/').to_owned()
            } else {
                s.to_owned()
            }
        };
        let auth_of = |a: Option<&Auth>| match a {
            None => (AuthMode::None, String::new()),
            Some(Auth::Bearer(_)) => (AuthMode::Bearer, String::new()),
            Some(Auth::Basic { username, .. }) => (AuthMode::Basic, username.clone()),
        };
        let mut f = match src {
            Source::Proxmox(p) => Self {
                url: shown(&p.url),
                token_id: p.token_id.clone(),
                ..Self::new(Kind::Proxmox, name.to_owned())
            },
            Source::UptimeKuma(k) => Self {
                url: shown(&k.url),
                ..Self::new(Kind::UptimeKuma, name.to_owned())
            },
            Source::Prometheus(p) => {
                let (auth, username) = auth_of(p.auth.as_ref());
                match &p.transport {
                    Transport::GrafanaProxy { datasource_uid } => Self {
                        url: shown(&p.url),
                        uid: datasource_uid.clone(),
                        ..Self::new(Kind::PrometheusGrafana, name.to_owned())
                    },
                    Transport::Direct => Self {
                        url: shown(&p.url),
                        auth,
                        username,
                        ..Self::new(Kind::Prometheus, name.to_owned())
                    },
                }
            }
            Source::Alertmanager(a) => {
                if let Some(via) = &a.via {
                    Self {
                        via: via.clone(),
                        uid: a.datasource_uid.clone().unwrap_or_default(),
                        ..Self::new(Kind::AlertmanagerGrafana, name.to_owned())
                    }
                } else {
                    let (auth, username) = auth_of(a.auth.as_ref());
                    Self {
                        url: a.url.as_ref().map(shown).unwrap_or_default(),
                        auth,
                        username,
                        ..Self::new(Kind::Alertmanager, name.to_owned())
                    }
                }
            }
        };
        f.editing = true;
        f.secret_name = src.secret_refs().first().map(|r| r.secret.clone());
        f.tls = src.tls().clone();
        f
    }

    fn fields(&self) -> Vec<Field> {
        let mut v = Vec::new();
        if !self.editing {
            v.push(Field::Name);
        }
        match self.kind {
            Kind::Proxmox => v.extend([Field::Url, Field::TokenId, Field::Secret]),
            Kind::UptimeKuma => v.extend([Field::Url, Field::Secret]),
            Kind::PrometheusGrafana => v.extend([Field::Url, Field::Uid, Field::Secret]),
            Kind::AlertmanagerGrafana => v.extend([Field::Via, Field::Uid]),
            Kind::Prometheus | Kind::Alertmanager => {
                v.extend([Field::Url, Field::Auth]);
                match self.auth {
                    AuthMode::None => {}
                    AuthMode::Bearer => v.push(Field::Secret),
                    AuthMode::Basic => v.extend([Field::User, Field::Secret]),
                }
            }
        }
        v
    }

    fn secret_name(&self) -> String {
        self.secret_name
            .clone()
            .unwrap_or_else(|| self.name.clone())
    }

    /// The source, assuming every field was validated.
    fn build(&self) -> Result<Source, String> {
        let url = || Url::parse(&self.url).map_err(|_| "that is not a valid URL".to_owned());
        let r = secret_ref(&self.secret_name());
        let auth = || match self.auth {
            AuthMode::None => None,
            AuthMode::Bearer => Some(Auth::Bearer(r.clone())),
            AuthMode::Basic => Some(Auth::Basic {
                username: self.username.clone(),
                password: r.clone(),
            }),
        };
        let tls = self.tls.clone();
        Ok(match self.kind {
            Kind::Proxmox => Source::Proxmox(ProxmoxSource {
                url: url()?,
                token_id: self.token_id.clone(),
                token_secret: r.clone(),
                tls,
            }),
            Kind::UptimeKuma => Source::UptimeKuma(UptimeKumaSource {
                url: url()?,
                api_key: r.clone(),
                tls,
            }),
            Kind::Prometheus => Source::Prometheus(PrometheusSource {
                url: url()?,
                transport: Transport::Direct,
                auth: auth(),
                tls,
            }),
            Kind::PrometheusGrafana => Source::Prometheus(PrometheusSource {
                url: url()?,
                transport: Transport::GrafanaProxy {
                    datasource_uid: self.uid.clone(),
                },
                auth: Some(Auth::Bearer(r.clone())),
                tls,
            }),
            Kind::Alertmanager => Source::Alertmanager(AlertmanagerSource {
                via: None,
                datasource_uid: None,
                url: Some(url()?),
                auth: auth(),
                tls,
            }),
            Kind::AlertmanagerGrafana => Source::Alertmanager(AlertmanagerSource {
                via: Some(self.via.clone()),
                datasource_uid: Some(self.uid.clone()),
                url: None,
                auth: None,
                tls,
            }),
        })
    }
}

/// Where the user creates a read-only token (one line; full guides are
/// separate documentation).
const fn token_hint(kind: Kind) -> &'static str {
    match kind {
        Kind::Proxmox => {
            "Datacenter → Permissions → API Tokens, role PVEAuditor, privilege separation on"
        }
        Kind::UptimeKuma => "Uptime Kuma: Settings → API Keys",
        Kind::PrometheusGrafana | Kind::AlertmanagerGrafana => {
            "Grafana: a Viewer service account token"
        }
        Kind::Prometheus | Kind::Alertmanager => "the token or password your server requires",
    }
}

const fn url_example(kind: Kind) -> &'static str {
    match kind {
        Kind::Proxmox => "for example https://pve.example.lan:8006",
        Kind::UptimeKuma => "for example https://status.example.lan",
        Kind::Prometheus => "for example https://prometheus.example.lan",
        Kind::PrometheusGrafana | Kind::AlertmanagerGrafana => {
            "the Grafana URL, for example https://grafana.example.lan"
        }
        Kind::Alertmanager => "for example https://alertmanager.example.lan",
    }
}

const fn where_to_look(kind: Kind) -> &'static str {
    match kind {
        Kind::Proxmox => "Proxmox: select the node → System → Certificates (SHA-256 fingerprint)",
        _ => "your browser's certificate details for this site (SHA-256 fingerprint)",
    }
}

/// API paths people paste by mistake; the wizard wants the base URL.
const API_SUFFIXES: [&str; 5] = [
    "/api2/json",
    "/metrics",
    "/api/v1",
    "/api/v2",
    "/api/datasources",
];

/// Check a typed URL and explain what's wrong in plain words.
fn check_url(input: &str) -> Result<Url, String> {
    let s = input.trim();
    if s.split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http"))
    {
        return Err("pocketops only connects over https".into());
    }
    if !s.contains("://") {
        return Err("include https:// at the start".into());
    }
    let url = Url::parse(s).map_err(|_| "that is not a valid URL".to_owned())?;
    if url.scheme() != "https" {
        return Err("pocketops only connects over https".into());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("the URL needs a host name".into());
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err("enter just the base URL, without ?…, #… or a user name".into());
    }
    let path = url.path().trim_end_matches('/');
    if let Some(suffix) = API_SUFFIXES.iter().find(|s| path.ends_with(*s)) {
        return Err(format!("enter the base URL, without {suffix}"));
    }
    Ok(url)
}

/// Trim a pasted secret; refuse empty values and line breaks inside.
fn clean_secret(s: &SecretString) -> Result<Option<SecretString>, String> {
    let t = s.expose_secret().trim();
    if t.contains(['\n', '\r']) {
        return Err("paste the token on one line".into());
    }
    Ok((!t.is_empty()).then(|| SecretString::from(t.to_owned())))
}

fn copy(s: &SecretString) -> SecretString {
    SecretString::from(s.expose_secret().to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Fresh,
    Edit,
    Repair,
}

/// Where a passphrase step leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Menu,
    Review,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Welcome,
    Broken,
    Unlock,
    UnlockFailed,
    Forgot,
    Menu,
    AddKind,
    PickEdit,
    PickRemove,
    ConfirmRemove(String),
    PickKinds,
    Field(usize),
    Testing(String),
    TestResult(String),
    TlsChoice(String),
    Fingerprint(String),
    CaPath(String),
    ConsoleAsk,
    ConsoleDevice,
    ConsolePath,
    ConsoleBaud,
    K8sPresets,
    NewPass,
    ConfirmPass,
    Repair(usize),
    Review,
    Saving,
    Done,
    ConfirmQuit,
}

impl Step {
    /// Steps that are never returned to with Back.
    const fn transient(&self) -> bool {
        matches!(self, Self::Testing(_) | Self::Saving | Self::ConfirmQuit)
    }
}

/// The setup wizard.
#[derive(Debug)]
pub struct Wizard {
    mode: Mode,
    step: Step,
    history: Vec<Step>,
    draft: Draft,
    form: Option<Form>,
    pending: Vec<Kind>,
    /// Sources this session created from the source list, by kind: picked
    /// again after Back they are edited, not duplicated; unpicked, removed.
    added: Vec<(Kind, String)>,
    /// Edit or repair: the saved config, until the store is unlocked.
    locked_cfg: Option<Config>,
    repairable: bool,
    reason: String,
    managed: bool,
    pass: Option<SecretString>,
    /// The key that opened the store, when it was handed over instead of
    /// typed (U5): it seals the store unless a new passphrase was chosen.
    key: Option<StoreKey>,
    new_pass: Option<SecretString>,
    after_pass: After,
    /// Connection test results this session (absent: not changed).
    tested: BTreeMap<String, bool>,
    outcome: Option<TestOutcome>,
    fingerprint: String,
    missing: Vec<String>,
    serial: Vec<PathBuf>,
    console_device: Option<PathBuf>,
    error: Option<String>,
}

impl Wizard {
    fn base(mode: Mode, step: Step) -> Self {
        Self {
            mode,
            step,
            history: Vec::new(),
            draft: Draft::new(),
            form: None,
            pending: Vec::new(),
            added: Vec::new(),
            locked_cfg: None,
            repairable: false,
            reason: String::new(),
            managed: false,
            pass: None,
            key: None,
            new_pass: None,
            after_pass: After::Review,
            tested: BTreeMap::new(),
            outcome: None,
            fingerprint: String::new(),
            missing: Vec::new(),
            serial: Vec::new(),
            console_device: None,
            error: None,
        }
    }

    /// First run: no config yet.
    #[must_use]
    pub fn fresh() -> Self {
        Self::base(Mode::Fresh, Step::Welcome)
    }

    /// Change a working setup. A config with secrets asks for the
    /// passphrase first ([`Effect::Unlock`]); `managed` adds a warning that
    /// automation will overwrite the changes.
    #[must_use]
    pub fn edit(cfg: Config, managed: bool) -> Self {
        let mut w = Self::base(Mode::Edit, Step::Unlock);
        w.managed = managed;
        if cfg.unlock == Unlock::None {
            w.draft = Draft::from_existing(cfg, SecretStore::new());
            w.step = Step::Menu;
        } else {
            w.locked_cfg = Some(cfg);
        }
        w.after_pass = After::Menu;
        w
    }

    /// Tab on the unlock screen ("forgot the passphrase"): [`Wizard::edit`],
    /// but it opens on a choice instead of the passphrase: enter it after
    /// all (the default), start over, or quit. Start over needs no wrong
    /// passphrase first; it deletes the tokens, never shows them. A config
    /// with nothing to unlock opens the menu as usual.
    #[must_use]
    pub fn forgot(cfg: Config, managed: bool) -> Self {
        let mut w = Self::edit(cfg, managed);
        if w.step == Step::Unlock {
            w.step = Step::Forgot;
        }
        w
    }

    /// pocketops can't start: show `reason` and offer Repair (only with a
    /// valid config whose store lacks secrets), Start over or Quit.
    #[must_use]
    pub fn broken(reason: String, repairable: Option<Config>) -> Self {
        let mut w = Self::base(Mode::Repair, Step::Broken);
        w.reason = reason;
        w.repairable = repairable.is_some();
        w.locked_cfg = repairable;
        w
    }

    /// Serial devices to offer for CONSOLE (the front end lists them with
    /// [`super::draft::serial_devices`]).
    #[must_use]
    pub fn with_serial_devices(mut self, devices: Vec<PathBuf>) -> Self {
        self.serial = devices;
        self
    }

    fn go(&mut self, step: Step) {
        if !self.step.transient() {
            self.history.push(self.step.clone());
        }
        self.step = step;
        self.error = None;
    }

    fn back(&mut self) {
        if let Some(prev) = self.history.pop() {
            self.step = prev;
        }
        self.error = None;
    }

    fn menu(&mut self) {
        self.history.clear();
        self.step = Step::Menu;
        self.error = None;
    }

    fn fail(&mut self, msg: impl Into<String>) -> Vec<Effect> {
        self.error = Some(msg.into());
        Vec::new()
    }

    fn form(&self) -> &Form {
        self.form
            .as_ref()
            .unwrap_or_else(|| unreachable!("a field step always has a form"))
    }

    fn form_mut(&mut self) -> &mut Form {
        self.form
            .as_mut()
            .unwrap_or_else(|| unreachable!("a field step always has a form"))
    }

    fn unique_name(&self, kind: Kind) -> String {
        let base = kind.default_name();
        let mut name = base.to_owned();
        let mut n = 2;
        while self.draft.source(&name).is_some() {
            name = format!("{base}{n}");
            n += 1;
        }
        name
    }

    fn grafana_sources(&self) -> Vec<String> {
        self.draft
            .source_names()
            .filter(|n| {
                matches!(
                    self.draft.source(n),
                    Some(Source::Prometheus(PrometheusSource {
                        transport: Transport::GrafanaProxy { .. },
                        ..
                    }))
                )
            })
            .map(str::to_owned)
            .collect()
    }

    fn editable_sources(&self) -> Vec<String> {
        self.draft.source_names().map(str::to_owned).collect()
    }

    /// The question to show now.
    #[must_use]
    pub fn question(&self) -> Question {
        let mut q = self.ask();
        if self.error.is_some() {
            q.error.clone_from(&self.error);
        }
        if q.warning.is_none() && self.managed && matches!(self.step, Step::Menu | Step::Review) {
            q.warning = Some(
                "this config is managed by automation, and your changes will be overwritten on its next run"
                    .into(),
            );
        }
        q
    }

    fn q(title: impl Into<String>, body: Vec<String>, kind: Ask) -> Question {
        Question {
            title: title.into(),
            body,
            kind,
            error: None,
            warning: None,
        }
    }

    fn choose(options: &[&str], default: usize) -> Ask {
        Ask::Choose {
            options: options.iter().map(|s| (*s).to_owned()).collect(),
            default,
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per step reads best as a table
    fn ask(&self) -> Question {
        match &self.step {
            Step::Welcome => Self::q(
                "Set up pocketops",
                vec![
                    "pocketops shows your lab's status. It only reads: it can't change anything."
                        .into(),
                    "You'll need a read-only token for each service you add.".into(),
                ],
                Ask::Confirm { default: true },
            ),
            Step::Broken => {
                let mut opts = Vec::new();
                if self.repairable {
                    opts.push("repair");
                }
                opts.extend(["start over", "quit"]);
                Self::q(
                    "pocketops can't start with this setup",
                    vec![self.reason.clone()],
                    Self::choose(&opts, 0),
                )
            }
            Step::Unlock => Self::q(
                "Unlock to change the setup",
                vec!["Enter the passphrase you unlock pocketops with.".into()],
                Ask::Passphrase,
            ),
            Step::Forgot => Self::q(
                "Forgot your passphrase?",
                vec![
                    "Starting over deletes the stored tokens; you enter them again.".into(),
                    "The current config is kept as config.yaml.bak.".into(),
                ],
                Self::choose(
                    &[
                        "enter the passphrase",
                        "start over (deletes the stored tokens)",
                        "quit",
                    ],
                    0,
                ),
            ),
            Step::UnlockFailed => Self::q(
                "Could not unlock",
                vec!["Forgot the passphrase? Start over and enter your tokens again.".into()],
                Self::choose(
                    &[
                        "try again",
                        "start over (the current config is kept as config.yaml.bak)",
                        "quit",
                    ],
                    0,
                ),
            ),
            Step::Menu => Self::q(
                "Change the setup",
                vec![],
                Self::choose(
                    &[
                        "add a source",
                        "edit a source",
                        "remove a source",
                        "serial console",
                        "change passphrase",
                        "save and exit",
                        "quit without saving",
                    ],
                    0,
                ),
            ),
            Step::AddKind => Self::q(
                "Add which source?",
                vec![],
                Ask::Choose {
                    options: Kind::ALL.iter().map(|k| k.label().to_owned()).collect(),
                    default: 0,
                },
            ),
            Step::PickEdit => Self::q(
                "Edit which source?",
                vec![],
                Ask::Choose {
                    options: self.editable_sources(),
                    default: 0,
                },
            ),
            Step::PickRemove => Self::q(
                "Remove which source?",
                vec![],
                Ask::Choose {
                    options: self.draft.source_names().map(str::to_owned).collect(),
                    default: 0,
                },
            ),
            Step::ConfirmRemove(name) => {
                let deps = self.draft.rows_using(name);
                let mut body = vec!["Its token is removed too.".to_owned()];
                if !deps.is_empty() {
                    body.push(format!("This also removes: {}", deps.join(", ")));
                }
                Self::q(
                    format!("Remove {name}?"),
                    body,
                    Ask::Confirm { default: false },
                )
            }
            Step::PickKinds => Self::q(
                "Which do you run?",
                vec!["Pick any; none is fine (PORTCHECK and CONSOLE need no source).".into()],
                Ask::MultiChoose {
                    options: Kind::ALL.iter().map(|k| k.label().to_owned()).collect(),
                    selected: vec![false; Kind::ALL.len()],
                },
            ),
            Step::Field(i) => self.ask_field(*i),
            Step::Testing(name) => Self::q(
                format!("Testing {name}…"),
                vec![],
                Ask::Testing {
                    source: name.clone(),
                },
            ),
            Step::TestResult(name) => self.ask_result(name),
            Step::TlsChoice(name) => Self::q(
                format!("{name}: the certificate isn't trusted"),
                if self
                    .draft
                    .source(name)
                    .is_some_and(|s| s.tls().ca_file.is_some())
                {
                    vec![
                        "Your CA file didn't verify it (wrong CA, or the name doesn't match the URL)."
                            .into(),
                        "Pin this certificate only if you expect it, or choose another CA file."
                            .into(),
                    ]
                } else {
                    vec![
                        "It isn't signed by a public CA (usual for Proxmox and home CAs).".into(),
                        "pocketops never skips the check: pin this certificate, or trust your CA."
                            .into(),
                    ]
                },
                Self::choose(
                    &[
                        "pin this certificate",
                        "use a CA file on the device",
                        "back",
                    ],
                    0,
                ),
            ),
            Step::Fingerprint(name) => Self::q(
                format!("Does {name}'s certificate match?"),
                vec!["Compare every character before you confirm.".into()],
                Ask::Fingerprint {
                    fingerprint: self.fingerprint.clone(),
                    where_to_look: self
                        .form
                        .as_ref()
                        .map_or(where_to_look(Kind::Prometheus), |f| where_to_look(f.kind))
                        .to_owned(),
                },
            ),
            Step::CaPath(name) => Self::q(
                format!("CA file for {name}"),
                vec![
                    "The full path of a PEM file already on the device (copy it with scp).".into(),
                ],
                Ask::Text { default: None },
            ),
            Step::ConsoleAsk => {
                let mut body =
                    vec!["CONSOLE talks to a switch or server over a USB serial adapter.".into()];
                if let Some(c) = self.draft.console() {
                    body.push(format!("Now: {} at {} baud.", c.device.display(), c.baud));
                }
                Self::q(
                    "Add a serial console?",
                    body,
                    Ask::Confirm {
                        default: self.draft.console().is_some(),
                    },
                )
            }
            Step::ConsoleDevice => {
                let mut options: Vec<String> = self
                    .serial
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                options.push("type a path".into());
                Self::q(
                    "CONSOLE: which serial device?",
                    vec!["Plug the adapter in first to see it listed.".into()],
                    Ask::Choose {
                        options,
                        default: 0,
                    },
                )
            }
            Step::ConsolePath => Self::q(
                "CONSOLE: serial device path",
                vec!["For example /dev/ttyUSB0 or /dev/serial/by-id/…".into()],
                Ask::Text {
                    default: Some("/dev/ttyUSB0".into()),
                },
            ),
            Step::ConsoleBaud => Self::q(
                "CONSOLE: baud rate",
                vec!["Most gear uses 115200 or 9600.".into()],
                Ask::Choose {
                    options: BAUD_RATES.iter().map(u32::to_string).collect(),
                    default: BAUD_RATES.iter().position(|b| *b == 115_200).unwrap_or(0),
                },
            ),
            Step::K8sPresets => Self::q(
                "K8S rows",
                vec!["Common checks; add your own PromQL rows in config.yaml over SSH.".into()],
                Ask::MultiChoose {
                    options: k8s_presets("x").into_iter().map(|r| r.label).collect(),
                    selected: vec![true; 3],
                },
            ),
            Step::NewPass => Self::q(
                "Choose a passphrase",
                vec![
                    "You type it each time pocketops starts. At least 8 characters.".into(),
                    "A short PIN only stops casual access: prefer a passphrase.".into(),
                ],
                Ask::NewPassphrase,
            ),
            Step::ConfirmPass => Self::q("Type the passphrase again", vec![], Ask::NewPassphrase),
            Step::Repair(i) => {
                let secret = self.missing.get(*i).map_or("", String::as_str);
                let owner = self.owner_of(secret);
                Self::q(
                    format!("Token for {owner}"),
                    vec![
                        format!("The secret store has no `{secret}`."),
                        self.kind_of(&owner).map_or("", token_hint).to_owned(),
                    ],
                    Ask::Secret,
                )
            }
            Step::Review => Self::q(
                "Save this setup?",
                vec![],
                Ask::Review {
                    lines: self.review_lines(),
                },
            ),
            Step::Saving => Self::q(
                "Saving…",
                vec![],
                Ask::Testing {
                    source: String::new(),
                },
            ),
            Step::Done => Self::q(
                "Saved",
                vec!["pocketops starts with this setup.".into()],
                Ask::Confirm { default: true },
            ),
            Step::ConfirmQuit => Self::q(
                "Leave setup without saving?",
                vec![],
                Ask::Confirm { default: false },
            ),
        }
    }

    fn ask_field(&self, i: usize) -> Question {
        let f = self.form();
        let label = f.kind.label();
        let fields = f.fields();
        let Some(field) = fields.get(i) else {
            return Self::q(
                "",
                vec![],
                Ask::Testing {
                    source: String::new(),
                },
            );
        };
        let text = |v: &str, fallback: Option<&str>| Ask::Text {
            default: (!v.is_empty())
                .then(|| v.to_owned())
                .or_else(|| fallback.map(str::to_owned)),
        };
        match field {
            Field::Name => Self::q(
                format!("Name for this {label} source"),
                vec!["A short name: a-z, 0-9, _ or -.".into()],
                text(&f.name, None),
            ),
            Field::Url => Self::q(
                format!("{} URL", f.name),
                vec![url_example(f.kind).into()],
                text(&f.url, None),
            ),
            Field::TokenId => Self::q(
                format!("{}: API token ID", f.name),
                vec![
                    "user@realm!tokenname, for example pocketops@pve!ro".into(),
                    token_hint(f.kind).into(),
                ],
                text(&f.token_id, None),
            ),
            Field::Uid => Self::q(
                format!("{}: Grafana datasource UID", f.name),
                vec!["Grafana: Connections → Data sources → the UID in its URL.".into()],
                text(
                    &f.uid,
                    Some(if f.kind == Kind::AlertmanagerGrafana {
                        "alertmanager"
                    } else {
                        "prometheus"
                    }),
                ),
            ),
            Field::Via => Self::q(
                format!("{}: read through which Grafana source?", f.name),
                vec![],
                Ask::Choose {
                    options: self.grafana_sources(),
                    default: 0,
                },
            ),
            Field::Auth => Self::q(
                format!("{}: authentication", f.name),
                vec![],
                Self::choose(
                    &AUTH_OPTIONS,
                    match f.auth {
                        AuthMode::None => 0,
                        AuthMode::Bearer => 1,
                        AuthMode::Basic => 2,
                    },
                ),
            ),
            Field::User => Self::q(
                format!("{}: user name", f.name),
                vec![],
                text(&f.username, None),
            ),
            Field::Secret => {
                let what = match (f.kind, f.auth) {
                    (Kind::UptimeKuma, _) => "API key",
                    (_, AuthMode::Basic) => "Password",
                    _ => "Token",
                };
                let mut body = vec![token_hint(f.kind).into()];
                if f.editing {
                    body.push("Leave empty to keep the current one.".into());
                }
                Self::q(format!("{what} for {}", f.name), body, Ask::Secret)
            }
        }
    }

    fn ask_result(&self, name: &str) -> Question {
        match &self.outcome {
            Some(TestOutcome::Ok { sample, warning }) => Question {
                warning: warning.clone(),
                ..Self::q(
                    format!("{name}: connected"),
                    vec![sample.clone()],
                    Self::choose(&["continue", "edit this source"], 0),
                )
            },
            other => {
                let why = match other {
                    Some(TestOutcome::PinChanged { expected, actual }) => format!(
                        "the certificate changed (pinned {expected}, now {actual}); re-pin only if you expected this"
                    ),
                    Some(TestOutcome::Rejected) => {
                        "the token was refused: check it and its permissions".into()
                    }
                    Some(TestOutcome::NotFound) => {
                        "not found: check the URL (and the datasource UID)".into()
                    }
                    Some(TestOutcome::Unreachable(m) | TestOutcome::Failed(m)) => m.clone(),
                    Some(TestOutcome::Timeout) => "no answer in time".into(),
                    _ => "the test did not finish".into(),
                };
                Question {
                    error: Some(why),
                    ..Self::q(
                        format!("{name}: test failed"),
                        vec!["You can save it anyway; it shows as untested.".into()],
                        Self::choose(
                            &[
                                if matches!(other, Some(TestOutcome::PinChanged { .. })) {
                                    "re-pin (compare the new certificate)"
                                } else {
                                    "try again"
                                },
                                "edit this source",
                                "continue without a working test",
                            ],
                            0,
                        ),
                    )
                }
            }
        }
    }

    fn owner_of(&self, secret: &str) -> String {
        self.draft
            .source_names()
            .find(|n| {
                self.draft
                    .source(n)
                    .is_some_and(|s| s.secret_refs().iter().any(|r| r.secret == secret))
            })
            .unwrap_or(secret)
            .to_owned()
    }

    fn kind_of(&self, name: &str) -> Option<Kind> {
        self.draft
            .source(name)
            .map(|s| Form::from_source(name, s))
            .map(|f| f.kind)
    }

    fn review_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .draft
            .source_names()
            .map(|n| {
                let what = self.kind_of(n).map_or("source", Kind::label);
                let url = self
                    .draft
                    .source(n)
                    .and_then(Source::url)
                    .map(Url::to_string)
                    .unwrap_or_default();
                let state = match self.tested.get(n) {
                    Some(true) => "tested",
                    Some(false) => "untested",
                    None => "not changed",
                };
                format!("{n}: {what} {url} ({state})").replace("  ", " ")
            })
            .collect();
        if lines.is_empty() {
            lines.push("no sources".into());
        }
        if let Some(c) = self.draft.console() {
            lines.push(format!(
                "console: {} at {} baud",
                c.device.display(),
                c.baud
            ));
        }
        lines.push(if self.draft.needs_secrets() {
            // The config's own value (`unlock: pin`), explained: it asks for
            // whatever the user chose, a PIN or a passphrase.
            "unlock: pin (PIN or passphrase)".into()
        } else {
            "unlock: none (no tokens)".into()
        });
        if self.mode == Mode::Edit {
            lines.push("config.yaml is rewritten (comments are not kept; the old file stays as config.yaml.bak)".into());
        }
        lines
    }

    /// Handle an answer to the current question.
    pub fn answer(&mut self, a: Answer) -> Vec<Effect> {
        match a {
            Answer::Back => {
                if !matches!(self.step, Step::Testing(_) | Step::Saving | Step::Done) {
                    self.back();
                }
                Vec::new()
            }
            Answer::Cancel => {
                if !matches!(self.step, Step::Saving | Step::Done | Step::ConfirmQuit) {
                    self.go(Step::ConfirmQuit);
                }
                Vec::new()
            }
            a => self.answer_step(a),
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per step
    fn answer_step(&mut self, a: Answer) -> Vec<Effect> {
        match (self.step.clone(), a) {
            (Step::ConfirmQuit, Answer::Yes)
            | (Step::UnlockFailed | Step::Forgot, Answer::Choice(2)) => vec![Effect::Quit],
            (Step::ConfirmQuit | Step::ConfirmRemove(_) | Step::Review, Answer::No) => {
                self.back();
                Vec::new()
            }
            (Step::Welcome, Answer::Yes) => {
                self.go(Step::PickKinds);
                Vec::new()
            }
            (Step::Welcome, Answer::No) => {
                self.go(Step::ConfirmQuit);
                Vec::new()
            }
            (Step::Broken, Answer::Choice(i)) => {
                let mut opts = Vec::new();
                if self.repairable {
                    opts.push("repair");
                }
                opts.extend(["start over", "quit"]);
                match opts.get(i).copied() {
                    Some("repair") => {
                        self.go(Step::Unlock);
                        Vec::new()
                    }
                    Some("start over") => {
                        self.mode = Mode::Fresh;
                        self.locked_cfg = None;
                        self.draft = Draft::new();
                        self.go(Step::Welcome);
                        Vec::new()
                    }
                    Some(_) => vec![Effect::Quit],
                    None => self.fail("pick one of the options"),
                }
            }
            (Step::Unlock, Answer::Secret(p)) => {
                if p.expose_secret().is_empty() {
                    return self.fail("enter the passphrase");
                }
                self.pass = Some(copy(&p));
                vec![Effect::Unlock { pass: p }]
            }
            (Step::UnlockFailed | Step::Forgot, Answer::Choice(0)) => {
                self.go(Step::Unlock);
                Vec::new()
            }
            (Step::UnlockFailed | Step::Forgot, Answer::Choice(1)) => {
                self.mode = Mode::Fresh;
                self.locked_cfg = None;
                self.draft = Draft::new();
                self.pass = None;
                self.key = None;
                self.history.clear();
                self.step = Step::Welcome;
                self.error = None;
                Vec::new()
            }
            (Step::Menu, Answer::Choice(i)) => self.menu_choice(i),
            (Step::AddKind, Answer::Choice(i)) => match Kind::ALL.get(i) {
                Some(&k) => {
                    if k == Kind::AlertmanagerGrafana && self.grafana_sources().is_empty() {
                        return self.fail("add Prometheus (via Grafana) first");
                    }
                    self.pending = vec![k];
                    self.next_source()
                }
                None => self.fail("pick one of the options"),
            },
            (Step::PickEdit, Answer::Choice(i)) => {
                let Some(name) = self.editable_sources().get(i).cloned() else {
                    return self.fail("pick one of the options");
                };
                self.form = self
                    .draft
                    .source(&name)
                    .map(|s| Form::from_source(&name, s));
                self.pending.clear();
                self.go(Step::Field(0));
                Vec::new()
            }
            (Step::PickRemove, Answer::Choice(i)) => {
                let picked = self.draft.source_names().nth(i).map(str::to_owned);
                match picked {
                    Some(name) => {
                        self.go(Step::ConfirmRemove(name));
                        Vec::new()
                    }
                    None => self.fail("pick one of the options"),
                }
            }
            (Step::ConfirmRemove(name), Answer::Yes) => {
                for gone in self.draft.rows_using(&name) {
                    if let Some(src) = gone.strip_prefix("source ") {
                        self.tested.remove(src);
                    }
                }
                self.draft.remove_source(&name);
                self.tested.remove(&name);
                self.menu();
                Vec::new()
            }
            (Step::PickKinds, Answer::Choices(v)) => {
                let kinds: Vec<Kind> = Kind::ALL
                    .iter()
                    .zip(v.iter().chain(std::iter::repeat(&false)))
                    .filter_map(|(k, on)| on.then_some(*k))
                    .collect();
                if kinds.contains(&Kind::AlertmanagerGrafana)
                    && !kinds.contains(&Kind::PrometheusGrafana)
                    && self.grafana_sources().is_empty()
                {
                    return self.fail(
                        "Alertmanager (via Grafana) reads through Prometheus (via Grafana): pick that too",
                    );
                }
                let dropped: Vec<String> = self
                    .added
                    .iter()
                    .filter(|(k, _)| !kinds.contains(k))
                    .map(|(_, n)| n.clone())
                    .collect();
                for n in &dropped {
                    self.draft.remove_source(n);
                    self.tested.remove(n);
                }
                self.added.retain(|(k, _)| kinds.contains(k));
                self.pending = kinds;
                self.next_source()
            }
            (Step::Field(i), a) => self.answer_field(i, a),
            (Step::TestResult(name), Answer::Choice(i)) => self.result_choice(&name, i),
            (Step::TlsChoice(name), Answer::Choice(i)) => match i {
                0 => {
                    self.go(Step::Fingerprint(name));
                    Vec::new()
                }
                1 => {
                    self.go(Step::CaPath(name));
                    Vec::new()
                }
                _ => {
                    self.back();
                    Vec::new()
                }
            },
            (Step::Fingerprint(name), Answer::Yes) => {
                let tls = Tls {
                    ca_file: None,
                    pin_sha256: Some(self.fingerprint.clone()),
                };
                self.set_tls(&name, tls)
            }
            (Step::Fingerprint(_), Answer::No) => {
                self.back();
                self.fail("not pinned: fix the URL, or compare the fingerprint again")
            }
            (Step::CaPath(name), Answer::Text(t)) => {
                let path = PathBuf::from(t.trim());
                if !path.is_absolute() {
                    return self.fail("enter the full path, starting with /");
                }
                let tls = Tls {
                    ca_file: Some(path),
                    pin_sha256: None,
                };
                self.set_tls(&name, tls)
            }
            (Step::ConsoleAsk, Answer::Yes) => {
                self.go(Step::ConsoleDevice);
                Vec::new()
            }
            (Step::ConsoleAsk, Answer::No) => {
                self.draft.set_console(None);
                self.after_console()
            }
            (Step::ConsoleDevice, Answer::Choice(i)) => {
                if let Some(p) = self.serial.get(i) {
                    self.console_device = Some(p.clone());
                    self.go(Step::ConsoleBaud);
                } else {
                    self.go(Step::ConsolePath);
                }
                Vec::new()
            }
            (Step::ConsolePath, Answer::Text(t)) => {
                let t = t.trim();
                let path = PathBuf::from(if t.is_empty() { "/dev/ttyUSB0" } else { t });
                if !valid_serial_device(&path) {
                    return self.fail(
                        "use /dev/ttyUSB*, /dev/ttyACM*, /dev/ttyAMA*, /dev/ttyS* or /dev/serial/by-id/…",
                    );
                }
                self.console_device = Some(path);
                self.go(Step::ConsoleBaud);
                Vec::new()
            }
            (Step::ConsoleBaud, Answer::Choice(i)) => {
                let (Some(&baud), Some(device)) = (BAUD_RATES.get(i), self.console_device.clone())
                else {
                    return self.fail("pick one of the options");
                };
                self.draft.set_console(Some(ConsoleConfig { device, baud }));
                self.after_console()
            }
            (Step::K8sPresets, Answer::Choices(v)) => {
                let source = self.first_prometheus().unwrap_or_default();
                let rows = k8s_presets(&source)
                    .into_iter()
                    .zip(v.iter().chain(std::iter::repeat(&false)))
                    .filter_map(|(r, on)| on.then_some(r))
                    .collect();
                self.draft.set_k8s_rows(rows);
                self.after_screens()
            }
            (Step::NewPass, Answer::Secret(p)) => {
                if let Err(e) = check_new_passphrase(&p) {
                    return self.fail(e.to_string());
                }
                self.new_pass = Some(p);
                self.go(Step::ConfirmPass);
                Vec::new()
            }
            (Step::ConfirmPass, Answer::Secret(p)) => {
                let same = self
                    .new_pass
                    .as_ref()
                    .is_some_and(|n| n.expose_secret() == p.expose_secret());
                if !same {
                    self.new_pass = None;
                    self.step = Step::NewPass;
                    return self.fail("the passphrases did not match; try again");
                }
                self.pass = self.new_pass.take();
                match self.after_pass {
                    After::Menu => self.menu(),
                    After::Review => self.go(Step::Review),
                }
                Vec::new()
            }
            (Step::Repair(i), Answer::Secret(s)) => {
                let value = match clean_secret(&s) {
                    Ok(Some(v)) => v,
                    Ok(None) => return self.fail("enter the token"),
                    Err(e) => return self.fail(e),
                };
                let name = self.missing.get(i).cloned().unwrap_or_default();
                if let Err(e) = self.draft.set_secret(&name, value) {
                    return self.fail(e.to_string());
                }
                if i + 1 < self.missing.len() {
                    self.go(Step::Repair(i + 1));
                } else {
                    self.go(Step::Review);
                }
                Vec::new()
            }
            (Step::Review, Answer::Yes) => self.save(),
            (Step::Done, _) => vec![Effect::Done],
            (Step::Testing(_) | Step::Saving, _) => Vec::new(),
            _ => self.fail("that answer doesn't fit this question"),
        }
    }

    fn menu_choice(&mut self, i: usize) -> Vec<Effect> {
        match i {
            0 => self.go(Step::AddKind),
            1 if !self.editable_sources().is_empty() => self.go(Step::PickEdit),
            2 if self.draft.source_names().next().is_some() => self.go(Step::PickRemove),
            1 | 2 => return self.fail("there are no sources yet"),
            3 => self.go(Step::ConsoleAsk),
            4 => {
                self.after_pass = After::Menu;
                self.go(Step::NewPass);
            }
            5 => {
                if self.draft.needs_secrets() && !self.can_seal() {
                    self.after_pass = After::Review;
                    self.go(Step::NewPass);
                } else {
                    self.go(Step::Review);
                }
            }
            6 => self.go(Step::ConfirmQuit),
            _ => return self.fail("pick one of the options"),
        }
        Vec::new()
    }

    /// Start the next picked source, or move on when none are left.
    fn next_source(&mut self) -> Vec<Effect> {
        if self.pending.is_empty() {
            if self.mode == Mode::Edit {
                self.menu();
            } else if self.serial.iter().any(|p| usb_serial(p)) {
                // Only worth asking with a USB adapter plugged in: a Pi
                // always has a built-in port (ttyS0/ttyAMA0). The edit
                // menu's "serial console" lists every port.
                self.go(Step::ConsoleAsk);
            } else {
                return self.after_console();
            }
            return Vec::new();
        }
        let kind = self.pending.remove(0);
        let created = self
            .added
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, n)| n.clone());
        if let Some(name) = created {
            // Picked again after Back: edit what was entered (token kept).
            self.form = self
                .draft
                .source(&name)
                .map(|s| Form::from_source(&name, s));
        } else {
            // Back before finishing a source, then the same choice: keep
            // what was typed.
            let keep = self.form.as_ref().is_some_and(|f| {
                f.kind == kind && !f.editing && self.draft.source(&f.name).is_none()
            });
            if !keep {
                self.form = Some(Form::new(kind, self.unique_name(kind)));
            }
        }
        // A new source starts at the source list: Back never re-enters the
        // previous source's steps, which belong to another form.
        let per_source = |s: &Step| {
            matches!(
                s,
                Step::Field(_)
                    | Step::TestResult(_)
                    | Step::TlsChoice(_)
                    | Step::Fingerprint(_)
                    | Step::CaPath(_)
                    | Step::Testing(_)
            )
        };
        while self.history.last().is_some_and(per_source) {
            self.history.pop();
        }
        if per_source(&self.step) {
            self.step = Step::Field(0);
            self.error = None;
        } else {
            self.go(Step::Field(0));
        }
        Vec::new()
    }

    fn answer_field(&mut self, i: usize, a: Answer) -> Vec<Effect> {
        let fields = self.form().fields();
        let Some(&field) = fields.get(i) else {
            return Vec::new();
        };
        let default = match self.ask_field(i).kind {
            Ask::Text { default } => default,
            _ => None,
        };
        let text = |t: &str| {
            let t = t.trim();
            if t.is_empty() {
                default.clone()
            } else {
                Some(t.to_owned())
            }
        };
        match (field, a) {
            (Field::Name, Answer::Text(t)) => {
                let Some(name) = text(&t) else {
                    return self.fail("enter a name");
                };
                if !is_valid_name(&name) {
                    return self.fail("use 1-64 of a-z, 0-9, _ or -");
                }
                if self.draft.source(&name).is_some() {
                    return self.fail(format!("a source called {name} already exists"));
                }
                self.form_mut().name = name;
            }
            (Field::Url, Answer::Text(t)) => {
                let Some(s) = text(&t) else {
                    return self.fail("enter the URL");
                };
                // Keep what was typed (offered again on Back); it is parsed
                // again when the source is built.
                if let Err(e) = check_url(&s) {
                    return self.fail(e);
                }
                self.form_mut().url = s;
            }
            (Field::TokenId, Answer::Text(t)) => {
                let s = text(&t).unwrap_or_default();
                if !valid_token_id(&s) {
                    return self.fail("use the form user@realm!tokenname");
                }
                self.form_mut().token_id = s;
            }
            (Field::Uid, Answer::Text(t)) => {
                let s = text(&t).unwrap_or_default();
                if !valid_datasource_uid(&s) {
                    return self.fail("a datasource UID is 1-40 of A-Z, a-z, 0-9, _ or -");
                }
                self.form_mut().uid = s;
            }
            (Field::User, Answer::Text(t)) => {
                let s = text(&t).unwrap_or_default();
                if s.is_empty() || !valid_basic_user(&s) {
                    return self.fail("enter a user name without `:`");
                }
                self.form_mut().username = s;
            }
            (Field::Via, Answer::Choice(c)) => match self.grafana_sources().get(c) {
                Some(v) => self.form_mut().via.clone_from(v),
                None => return self.fail("pick one of the options"),
            },
            (Field::Auth, Answer::Choice(c)) => {
                self.form_mut().auth = match c {
                    0 => AuthMode::None,
                    1 => AuthMode::Bearer,
                    2 => AuthMode::Basic,
                    _ => return self.fail("pick one of the options"),
                };
            }
            (Field::Secret, Answer::Secret(s)) => match clean_secret(&s) {
                Err(e) => return self.fail(e),
                Ok(Some(v)) => self.form_mut().secret = Some(v),
                Ok(None) => {
                    let f = self.form();
                    if !(f.editing && self.draft.has_secret(&f.secret_name())) {
                        return self.fail("enter the token");
                    }
                    self.form_mut().secret = None;
                }
            },
            _ => return self.fail("that answer doesn't fit this question"),
        }
        if i + 1 < self.form().fields().len() {
            self.go(Step::Field(i + 1));
            Vec::new()
        } else {
            self.commit_source()
        }
    }

    /// Put the finished form into the draft and test it.
    fn commit_source(&mut self) -> Vec<Effect> {
        let f = self.form();
        let (name, secret_name) = (f.name.clone(), f.secret_name());
        let src = match f.build() {
            Ok(s) => s,
            Err(e) => return self.fail(e),
        };
        let secret = self.form_mut().secret.take();
        let kind = self.form().kind;
        if self.mode != Mode::Edit && !self.added.iter().any(|(_, n)| *n == name) {
            self.added.push((kind, name.clone()));
        }
        if let Err(e) = self.draft.set_source(&name, src, None) {
            return self.fail(e.to_string());
        }
        if let Some(v) = secret
            && let Err(e) = self.draft.set_secret(&secret_name, v)
        {
            return self.fail(e.to_string());
        }
        self.start_test(&name)
    }

    fn start_test(&mut self, name: &str) -> Vec<Effect> {
        match self.draft.test_config(name) {
            Ok((cfg, store)) => {
                self.outcome = None;
                self.go(Step::Testing(name.to_owned()));
                vec![Effect::Test {
                    name: name.to_owned(),
                    cfg,
                    store,
                }]
            }
            Err(e) => self.fail(e.to_string()),
        }
    }

    fn set_tls(&mut self, name: &str, tls: Tls) -> Vec<Effect> {
        if let Some(f) = self.form.as_mut() {
            f.tls = tls.clone();
        }
        self.draft.set_tls(name, tls);
        self.start_test(name)
    }

    /// The result of the connection test the last [`Effect::Test`] asked for.
    pub fn tested(&mut self, name: &str, outcome: TestOutcome) -> Vec<Effect> {
        if self.step != Step::Testing(name.to_owned()) {
            return Vec::new();
        }
        if let TestOutcome::Untrusted { fingerprint } = outcome {
            self.fingerprint = fingerprint;
            self.go(Step::TlsChoice(name.to_owned()));
        } else {
            self.outcome = Some(outcome);
            self.go(Step::TestResult(name.to_owned()));
        }
        Vec::new()
    }

    fn result_choice(&mut self, name: &str, i: usize) -> Vec<Effect> {
        let ok = matches!(self.outcome, Some(TestOutcome::Ok { .. }));
        let repin = match &self.outcome {
            Some(TestOutcome::PinChanged { actual, .. }) => Some(actual.clone()),
            _ => None,
        };
        let choice = match (ok, i) {
            (true, 0) | (false, 2) => "continue",
            (true | false, 1) => "edit",
            (false, 0) if repin.is_some() => "repin",
            (false, 0) => "retry",
            _ => return self.fail("pick one of the options"),
        };
        match choice {
            "repin" => {
                self.fingerprint = repin.unwrap_or_default();
                self.go(Step::Fingerprint(name.to_owned()));
                Vec::new()
            }
            "continue" => {
                self.tested.insert(name.to_owned(), ok);
                self.next_source()
            }
            "retry" => self.start_test(name),
            _ => {
                if let Some(f) = self.form.as_mut() {
                    f.editing = true;
                    f.secret_name.get_or_insert_with(|| name.to_owned());
                }
                self.go(Step::Field(0));
                Vec::new()
            }
        }
    }

    fn first_prometheus(&self) -> Option<String> {
        self.draft
            .source_names()
            .find(|n| matches!(self.draft.source(n), Some(Source::Prometheus(_))))
            .map(str::to_owned)
    }

    fn after_console(&mut self) -> Vec<Effect> {
        let k8s_without_rows = self.first_prometheus().is_some()
            && self
                .draft
                .finish()
                .map_or(true, |(c, _)| c.k8s.rows.is_empty());
        if k8s_without_rows {
            self.go(Step::K8sPresets);
            return Vec::new();
        }
        self.after_screens()
    }

    fn after_screens(&mut self) -> Vec<Effect> {
        if self.mode == Mode::Edit {
            self.menu();
        } else if self.draft.needs_secrets() && !self.can_seal() {
            self.after_pass = After::Review;
            self.go(Step::NewPass);
        } else {
            self.go(Step::Review);
        }
        Vec::new()
    }

    fn save(&mut self) -> Vec<Effect> {
        let (cfg, store) = match self.draft.finish() {
            Ok(pair) => pair,
            Err(SetupError::Invalid(problems)) => return self.fail(problems.join("; ")),
            Err(e) => return self.fail(e.to_string()),
        };
        let seal = if cfg.unlock == Unlock::Pin {
            match (&self.pass, &self.key) {
                (Some(p), _) => Some(Seal::Passphrase(copy(p))),
                (None, Some(k)) => Some(Seal::Key(k.clone())),
                (None, None) => {
                    self.after_pass = After::Review;
                    self.go(Step::NewPass);
                    return Vec::new();
                }
            }
        } else {
            None
        };
        self.go(Step::Saving);
        vec![Effect::Save { cfg, store, seal }]
    }

    /// Whether the store can be sealed without asking for a passphrase.
    fn can_seal(&self) -> bool {
        self.pass.is_some() || self.key.is_some()
    }

    /// [`Wizard::unlocked`] with a store opened by a key handed over from
    /// the app (U5): the passphrase isn't asked, and the key seals the
    /// store on save unless a new passphrase is chosen.
    pub fn unlocked_with_key(&mut self, store: SecretStore, key: StoreKey) -> Vec<Effect> {
        if self.step != Step::Unlock {
            return Vec::new();
        }
        self.pass = None;
        self.key = Some(key);
        self.unlocked(Ok(store))
    }

    /// The store decrypted with the passphrase from [`Effect::Unlock`], or
    /// why not (shown, and the passphrase asked again).
    pub fn unlocked(&mut self, r: Result<SecretStore, String>) -> Vec<Effect> {
        if self.step != Step::Unlock {
            return Vec::new();
        }
        let store = match r {
            Ok(s) => s,
            Err(e) => {
                self.pass = None;
                self.key = None;
                self.go(Step::UnlockFailed);
                return self.fail(e);
            }
        };
        let Some(cfg) = self.locked_cfg.take() else {
            return Vec::new();
        };
        // A store that lacks secrets the config names is repaired first,
        // whether setup was opened to repair or to edit.
        self.missing = store.missing(&cfg).into_iter().map(str::to_owned).collect();
        self.draft = Draft::from_existing(cfg, store);
        self.history.clear();
        self.error = None;
        if !self.missing.is_empty() {
            self.mode = Mode::Repair;
            self.step = Step::Repair(0);
        } else if self.mode == Mode::Repair {
            self.step = Step::Review;
        } else {
            self.menu();
        }
        Vec::new()
    }

    /// The result of [`Effect::Save`].
    pub fn saved(&mut self, r: Result<(), SetupError>) -> Vec<Effect> {
        if self.step != Step::Saving {
            return Vec::new();
        }
        match r {
            Ok(()) => {
                self.step = Step::Done;
                self.error = None;
                vec![Effect::Done]
            }
            Err(e) => {
                self.step = Step::Review;
                self.fail(e.to_string())
            }
        }
    }
}

/// A USB serial adapter: `ttyUSB*`, `ttyACM*` or a `/dev/serial/by-id/` link
/// (those only exist for USB devices).
fn usb_serial(p: &Path) -> bool {
    let s = p.to_string_lossy();
    ["/dev/ttyUSB", "/dev/ttyACM", "/dev/serial/by-id/"]
        .iter()
        .any(|pre| s.starts_with(pre))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Source, Unlock};
    use secrecy::ExposeSecret;

    const TOKEN: &str = "s3cr3t-pve-token-value";
    const PASS: &str = "correct horse";

    fn text(s: &str) -> Answer {
        Answer::Text(s.to_owned())
    }

    fn secret(s: &str) -> Answer {
        Answer::Secret(SecretString::from(s.to_owned()))
    }

    /// Every question seen, for the "never contains a secret" check.
    #[derive(Default)]
    struct Seen(Vec<String>);

    impl Seen {
        fn look(&mut self, w: &Wizard) -> Question {
            let q = w.question();
            self.0.push(format!("{q:?}"));
            q
        }
        fn assert_clean(&self) {
            for q in &self.0 {
                for s in [TOKEN, PASS, "kuma-api-key", "grafana-sa-token"] {
                    assert!(!q.contains(s), "secret {s:?} in question {q}");
                }
            }
        }
    }

    fn pick(options: &[String], label: &str) -> usize {
        options
            .iter()
            .position(|o| o == label)
            .unwrap_or_else(|| panic!("{label:?} not in {options:?}"))
    }

    fn choose(w: &mut Wizard, label: &str) -> Vec<Effect> {
        match w.question().kind {
            Ask::Choose { options, .. } => w.answer(Answer::Choice(pick(&options, label))),
            other => panic!("expected Choose, got {other:?}"),
        }
    }

    fn kinds(picked: &[Kind]) -> Answer {
        Answer::Choices(Kind::ALL.iter().map(|k| picked.contains(k)).collect())
    }

    /// Fresh wizard through one Proxmox source up to its connection test.
    fn to_proxmox_test(seen: &mut Seen) -> (Wizard, Vec<Effect>) {
        let mut w = Wizard::fresh();
        seen.look(&w);
        w.answer(Answer::Yes); // welcome
        assert!(matches!(seen.look(&w).kind, Ask::MultiChoose { .. }));
        w.answer(kinds(&[Kind::Proxmox]));
        assert!(matches!(seen.look(&w).kind, Ask::Text { default: Some(ref d) } if d == "pve"));
        w.answer(text("")); // default name
        seen.look(&w);
        w.answer(text("https://pve.example.lan:8006"));
        seen.look(&w);
        w.answer(text("pocketops@pve!ro"));
        assert!(matches!(seen.look(&w).kind, Ask::Secret));
        let fx = w.answer(secret(TOKEN));
        assert!(matches!(seen.look(&w).kind, Ask::Testing { ref source } if source == "pve"));
        (w, fx)
    }

    fn ok() -> TestOutcome {
        TestOutcome::Ok {
            sample: "1 node, 4 guests".into(),
            warning: None,
        }
    }

    /// From the test result through passphrase and review to Save.
    fn finish_fresh(w: &mut Wizard, seen: &mut Seen) -> Vec<Effect> {
        choose(w, "continue");
        if matches!(seen.look(w).kind, Ask::NewPassphrase) {
            w.answer(secret(PASS));
            assert!(matches!(seen.look(w).kind, Ask::NewPassphrase));
            w.answer(secret(PASS));
        }
        assert!(matches!(seen.look(w).kind, Ask::Review { .. }));
        w.answer(Answer::Yes)
    }

    #[test]
    fn fresh_proxmox_path_reaches_save_with_valid_config() {
        let mut seen = Seen::default();
        let (mut w, fx) = to_proxmox_test(&mut seen);
        match fx.as_slice() {
            [Effect::Test { name, cfg, store }] => {
                assert_eq!(name, "pve");
                assert!(cfg.sources.contains_key("pve"));
                assert_eq!(store.get("pve").unwrap().expose_secret(), TOKEN);
            }
            other => panic!("{other:?}"),
        }
        w.tested("pve", ok());
        let fx = finish_fresh(&mut w, &mut seen);
        match fx.as_slice() {
            [Effect::Save { cfg, store, seal }] => {
                assert_eq!(cfg.unlock, Unlock::Pin);
                // Setup writes no `screens`: HOME's icons follow the sources.
                assert!(cfg.screens.is_empty(), "{:?}", cfg.screens);
                assert!(
                    matches!(cfg.sources["pve"], Source::Proxmox(ref p) if p.token_id == "pocketops@pve!ro")
                );
                assert_eq!(store.missing(cfg), Vec::<&str>::new());
                assert_eq!(passphrase_of(seal.as_ref()), PASS);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(w.saved(Ok(())).as_slice(), [Effect::Done]));
        seen.assert_clean();
    }

    #[test]
    fn fresh_setup_asks_no_screens_question_and_writes_no_screens() {
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        w.answer(kinds(&[]));
        assert!(
            matches!(w.question().kind, Ask::Review { .. }),
            "{:?}",
            w.question()
        );
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Save { cfg, .. }] => assert!(cfg.screens.is_empty(), "{cfg:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_serial_adapter_adds_the_console_question() {
        let fresh = || {
            let mut w = Wizard::fresh().with_serial_devices(vec!["/dev/ttyUSB0".into()]);
            w.answer(Answer::Yes);
            w.answer(kinds(&[]));
            w
        };
        let mut w = fresh();
        let q = w.question();
        assert_eq!(q.title, "Add a serial console?");
        assert!(matches!(q.kind, Ask::Confirm { default: false }));
        w.answer(Answer::Yes);
        assert_eq!(w.question().title, "CONSOLE: which serial device?");
        let mut w = fresh();
        w.answer(Answer::No);
        assert!(matches!(w.question().kind, Ask::Review { .. }));
    }

    #[test]
    fn a_built_in_serial_port_alone_skips_the_console_question() {
        // A Pi always has /dev/ttyS0 or /dev/ttyAMA0; only an adapter
        // plugged in makes the question worth asking.
        let mut w =
            Wizard::fresh().with_serial_devices(vec!["/dev/ttyS0".into(), "/dev/ttyAMA0".into()]);
        w.answer(Answer::Yes);
        w.answer(kinds(&[]));
        assert!(matches!(w.question().kind, Ask::Review { .. }));
        for usb in ["/dev/ttyACM0", "/dev/serial/by-id/usb-FTDI-if00-port0"] {
            let mut w = Wizard::fresh().with_serial_devices(vec!["/dev/ttyS0".into(), usb.into()]);
            w.answer(Answer::Yes);
            w.answer(kinds(&[]));
            assert_eq!(w.question().title, "Add a serial console?", "{usb}");
        }
    }

    #[test]
    fn the_review_shows_the_console_and_no_screens_line() {
        let review = |w: &Wizard| {
            let Ask::Review { lines } = w.question().kind else {
                panic!("not the review");
            };
            lines
        };
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        w.answer(kinds(&[]));
        let lines = review(&w);
        assert!(!lines.iter().any(|l| l.starts_with("screens")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.starts_with("console")), "{lines:?}");

        let mut w = Wizard::fresh().with_serial_devices(vec!["/dev/ttyUSB0".into()]);
        w.answer(Answer::Yes);
        w.answer(kinds(&[]));
        w.answer(Answer::Yes);
        w.answer(Answer::Choice(0));
        while !matches!(w.question().kind, Ask::Review { .. }) {
            w.answer(Answer::Choice(0)); // the default baud
        }
        let lines = review(&w);
        assert!(
            lines.iter().any(|l| l.starts_with("console: /dev/ttyUSB0")),
            "{lines:?}"
        );
    }

    #[test]
    fn the_edit_menu_offers_the_serial_console() {
        let cfg = Config::from_yaml("unlock: none\nsources: {}\n").unwrap();
        let w = Wizard::edit(cfg, false);
        let Ask::Choose { options, .. } = w.question().kind else {
            panic!("{:?}", w.question())
        };
        assert_eq!(options[3], "serial console");
        assert!(!options.iter().any(|o| o == "screens"));
    }

    #[test]
    fn no_sources_skips_passphrase_and_saves_unlock_none() {
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        w.answer(kinds(&[]));
        assert!(matches!(w.question().kind, Ask::Review { .. }));
        match w.answer(Answer::Yes).as_slice() {
            [
                Effect::Save {
                    cfg, seal: None, ..
                },
            ] => assert_eq!(cfg.unlock, Unlock::None),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn secret_answers_are_trimmed_and_reject_inner_newlines() {
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        w.answer(kinds(&[Kind::Proxmox]));
        w.answer(text(""));
        w.answer(text("https://pve.example.lan:8006"));
        w.answer(text("pocketops@pve!ro"));
        assert!(w.answer(secret("abc\ndef")).is_empty());
        let q = w.question();
        assert!(matches!(q.kind, Ask::Secret));
        assert!(q.error.unwrap().contains("one line"));
        assert!(w.answer(secret("   ")).is_empty());
        assert!(w.question().error.unwrap().contains("enter"));
        match w.answer(secret("  tok-123 \n")).as_slice() {
            [Effect::Test { store, .. }] => {
                assert_eq!(store.get("pve").unwrap().expose_secret(), "tok-123");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn bad_urls_are_explained_and_reasked() {
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        w.answer(kinds(&[Kind::Proxmox]));
        w.answer(text(""));
        let url_title = w.question().title;
        for (bad, why) in [
            // Built from parts: the plain-http Semgrep rule forbids the literal.
            (
                format!("{}://pve.lan:8006", "http"),
                "pocketops only connects over https",
            ),
            ("pve.lan".to_owned(), "include https://"),
            (
                "https://pve.lan:8006/api2/json".to_owned(),
                "enter the base URL, without /api2/json",
            ),
        ] {
            w.answer(text(&bad));
            let q = w.question();
            assert_eq!(q.title, url_title, "{bad} re-asks the URL");
            assert!(
                q.error.as_deref().unwrap_or("").contains(why),
                "{bad}: {q:?}"
            );
        }
        w.answer(text("https://pve.lan:8006"));
        assert!(w.question().error.is_none());
        assert_ne!(w.question().title, url_title);
    }

    #[test]
    fn short_new_passphrase_is_reasked_with_the_rule() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        w.tested("pve", ok());
        choose(&mut w, "continue");
        w.answer(secret("1234"));
        let q = w.question();
        assert!(matches!(q.kind, Ask::NewPassphrase));
        assert!(q.error.unwrap().contains("at least 8 characters"));
        w.answer(secret(PASS));
        w.answer(secret("something else"));
        let q = w.question();
        assert!(q.error.unwrap().contains("did not match"));
    }

    #[test]
    fn back_at_every_step_returns_to_the_previous_question() {
        let mut w = Wizard::fresh();
        let script = [
            Answer::Yes,
            kinds(&[Kind::Proxmox]),
            text("pve"),
            text("https://pve.example.lan:8006"),
            text("pocketops@pve!ro"),
        ];
        let mut titles = vec![w.question().title];
        for a in script {
            w.answer(a);
            titles.push(w.question().title);
        }
        // Walk all the way back, checking each step, then forward again.
        for i in (1..titles.len()).rev() {
            w.answer(Answer::Back);
            assert_eq!(w.question().title, titles[i - 1], "back from step {i}");
        }
        w.answer(Answer::Yes);
        w.answer(kinds(&[Kind::Proxmox]));
        // Earlier answers are offered again as defaults.
        assert!(matches!(w.question().kind, Ask::Text { default: Some(ref d) } if d == "pve"));
        w.answer(text(""));
        assert!(
            matches!(w.question().kind, Ask::Text { default: Some(ref d) } if d == "https://pve.example.lan:8006")
        );
    }

    #[test]
    fn failed_test_marks_source_untested_in_review_but_saves() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        w.tested(
            "pve",
            TestOutcome::Unreachable("cannot connect to pve.example.lan".into()),
        );
        let q = w.question();
        assert!(q.error.unwrap().contains("cannot connect"));
        choose(&mut w, "continue without a working test");
        w.answer(secret(PASS));
        w.answer(secret(PASS));
        let Ask::Review { lines } = w.question().kind else {
            panic!()
        };
        assert!(
            lines
                .iter()
                .any(|l| l.contains("pve") && l.contains("untested")),
            "{lines:?}"
        );
        assert!(matches!(
            w.answer(Answer::Yes).as_slice(),
            [Effect::Save { .. }]
        ));
    }

    #[test]
    fn untrusted_cert_asks_fingerprint_then_retests_with_pin() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        let fp = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        w.tested(
            "pve",
            TestOutcome::Untrusted {
                fingerprint: fp.into(),
            },
        );
        choose(&mut w, "pin this certificate");
        match seen.look(&w).kind {
            Ask::Fingerprint {
                fingerprint,
                where_to_look,
            } => {
                assert_eq!(fingerprint, fp);
                assert!(where_to_look.contains("Certificates"));
            }
            other => panic!("{other:?}"),
        }
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Test { cfg, .. }] => {
                assert_eq!(cfg.sources["pve"].tls().pin_sha256.as_deref(), Some(fp));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn untrusted_cert_offers_pin_or_ca_file_never_skip() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        w.tested(
            "pve",
            TestOutcome::Untrusted {
                fingerprint: "AA".repeat(32),
            },
        );
        let Ask::Choose { options, .. } = w.question().kind else {
            panic!()
        };
        assert_eq!(
            options,
            [
                "pin this certificate",
                "use a CA file on the device",
                "back"
            ]
        );
        choose(&mut w, "use a CA file on the device");
        assert!(matches!(w.question().kind, Ask::Text { .. }));
        match w.answer(text("/etc/ssl/homelab-ca.pem")).as_slice() {
            [Effect::Test { cfg, .. }] => {
                let tls = cfg.sources["pve"].tls();
                assert_eq!(
                    tls.ca_file.as_deref(),
                    Some(std::path::Path::new("/etc/ssl/homelab-ca.pem"))
                );
                assert!(tls.pin_sha256.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn alertmanager_via_grafana_offers_existing_grafana_sources() {
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        w.answer(kinds(&[Kind::PrometheusGrafana, Kind::AlertmanagerGrafana]));
        w.answer(text("grafana"));
        w.answer(text("https://grafana.example.lan"));
        w.answer(text("")); // datasource uid: default prometheus
        assert!(matches!(w.question().kind, Ask::Secret));
        w.answer(secret("grafana-sa-token"));
        w.tested("grafana", ok());
        choose(&mut w, "continue");
        // Alertmanager via Grafana: name, then which Grafana source, then the UID.
        w.answer(text("am"));
        let Ask::Choose { options, .. } = w.question().kind else {
            panic!("expected via choice, got {:?}", w.question())
        };
        assert_eq!(options, ["grafana"]);
        w.answer(Answer::Choice(0));
        assert!(
            matches!(w.question().kind, Ask::Text { default: Some(ref d) } if d == "alertmanager")
        );
        match w.answer(text("")).as_slice() {
            [Effect::Test { name, cfg, store }] => {
                assert_eq!(name, "am");
                assert!(
                    cfg.sources.contains_key("grafana"),
                    "the via source is tested with it"
                );
                assert!(store.get("grafana").is_some());
            }
            other => panic!("{other:?}"),
        }
    }

    fn kuma_through(w: &mut Wizard) {
        // Kuma form: name (default), URL, key, test ok.
        w.answer(text(""));
        w.answer(text("https://kuma.example.lan"));
        assert!(matches!(
            w.answer(secret("kuma-api-key")).as_slice(),
            [Effect::Test { .. }]
        ));
        w.tested("kuma", ok()); // left on the result; finish_fresh continues
    }

    #[test]
    fn back_across_sources_never_mixes_them() {
        let mut seen = Seen::default();
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        let kinds_title = w.question().title;
        w.answer(kinds(&[Kind::Proxmox, Kind::UptimeKuma]));
        w.answer(text(""));
        w.answer(text("https://pve.example.lan:8006"));
        w.answer(text("pocketops@pve!ro"));
        w.answer(secret(TOKEN));
        w.tested("pve", ok());
        choose(&mut w, "continue");
        // On Kuma's first question, Back goes to the source list, never into
        // Proxmox's finished steps with Kuma's form.
        w.answer(Answer::Back);
        assert_eq!(w.question().title, kinds_title);
        // Picking both again: Proxmox comes back as entered (token kept).
        w.answer(kinds(&[Kind::Proxmox, Kind::UptimeKuma]));
        assert!(
            matches!(seen.look(&w).kind, Ask::Text { default: Some(ref d) } if d == "https://pve.example.lan:8006"),
            "{:?}",
            w.question()
        );
        w.answer(text(""));
        w.answer(text(""));
        match w.answer(secret("")).as_slice() {
            [Effect::Test { store, .. }] => {
                assert_eq!(store.get("pve").unwrap().expose_secret(), TOKEN);
            }
            other => panic!("{other:?}"),
        }
        w.tested("pve", ok());
        choose(&mut w, "continue");
        kuma_through(&mut w);
        let fx = finish_fresh(&mut w, &mut seen);
        match fx.as_slice() {
            [Effect::Save { cfg, store, .. }] => {
                assert_eq!(cfg.sources.keys().collect::<Vec<_>>(), ["kuma", "pve"]);
                assert_eq!(store.get("pve").unwrap().expose_secret(), TOKEN);
                assert_eq!(store.get("kuma").unwrap().expose_secret(), "kuma-api-key");
                assert!(
                    matches!(cfg.sources["kuma"], Source::UptimeKuma(ref k) if k.api_key.secret == "kuma")
                );
            }
            other => panic!("{other:?}"),
        }
        seen.assert_clean();
    }

    #[test]
    fn unpicking_a_kind_after_back_removes_its_source() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        w.tested("pve", ok());
        let kinds_title = "Which do you run?";
        while w.question().title != kinds_title {
            w.answer(Answer::Back);
        }
        w.answer(kinds(&[]));
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Save { cfg, .. }] => assert!(cfg.sources.is_empty(), "{cfg:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn pin_changed_offers_repin_with_the_new_fingerprint() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        let new = "CD".repeat(32);
        w.tested(
            "pve",
            TestOutcome::PinChanged {
                expected: "AB".repeat(32),
                actual: new.clone(),
            },
        );
        choose(&mut w, "re-pin (compare the new certificate)");
        assert!(
            matches!(w.question().kind, Ask::Fingerprint { ref fingerprint, .. } if *fingerprint == new)
        );
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Test { cfg, .. }] => {
                assert_eq!(
                    cfg.sources["pve"].tls().pin_sha256.as_deref(),
                    Some(new.as_str())
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_ca_file_that_still_fails_is_named() {
        let mut seen = Seen::default();
        let (mut w, _) = to_proxmox_test(&mut seen);
        w.tested(
            "pve",
            TestOutcome::Untrusted {
                fingerprint: "AA".repeat(32),
            },
        );
        assert!(w.question().body.iter().any(|l| l.contains("public CA")));
        choose(&mut w, "use a CA file on the device");
        w.answer(text("/etc/ssl/homelab-ca.pem"));
        w.tested(
            "pve",
            TestOutcome::Untrusted {
                fingerprint: "AA".repeat(32),
            },
        );
        let q = w.question();
        assert!(
            q.body.iter().any(|l| l.contains("CA file didn't verify")),
            "{q:?}"
        );
    }

    fn existing() -> (Config, SecretStore) {
        let cfg = Config::from_yaml(
            "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://pve.example.lan:8006\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\n  kuma:\n    type: uptime_kuma\n    url: https://kuma.example.lan\n    api_key: { secret: kuma }\nscreens: [home, proxmox, alerts]\n",
        )
        .unwrap();
        let mut store = SecretStore::new();
        store
            .insert("pve", SecretString::from(TOKEN.to_owned()))
            .unwrap();
        (cfg, store)
    }

    /// [`existing`] with every token present (no repair needed).
    fn existing_full() -> (Config, SecretStore) {
        let (cfg, mut store) = existing();
        store
            .insert("kuma", SecretString::from("kuma-api-key".to_owned()))
            .unwrap();
        (cfg, store)
    }

    #[test]
    fn edit_starts_with_passphrase_and_shows_managed_warning() {
        let (cfg, _) = existing();
        let mut w = Wizard::edit(cfg, true);
        assert!(matches!(w.question().kind, Ask::Passphrase));
        match w.answer(secret(PASS)).as_slice() {
            [Effect::Unlock { pass }] => assert_eq!(pass.expose_secret(), PASS),
            other => panic!("{other:?}"),
        }
        w.unlocked(Err("wrong passphrase".into()));
        let q = w.question();
        assert_eq!(q.error.as_deref(), Some("wrong passphrase"));
        choose(&mut w, "try again");
        assert!(matches!(w.question().kind, Ask::Passphrase));
        w.answer(secret(PASS));
        let (_, store) = existing_full();
        w.unlocked(Ok(store));
        let q = w.question();
        assert!(matches!(q.kind, Ask::Choose { .. }), "edit menu");
        assert!(q.warning.unwrap().contains("overwritten"));
    }

    #[test]
    fn a_failed_unlock_can_start_over_or_quit() {
        let (cfg, _) = existing();
        let mut w = Wizard::edit(cfg, false);
        w.answer(secret("forgotten"));
        w.unlocked(Err(
            "wrong passphrase (or the store file was modified)".into()
        ));
        let Ask::Choose { options, .. } = w.question().kind else {
            panic!("{:?}", w.question())
        };
        assert_eq!(
            options,
            [
                "try again",
                "start over (the current config is kept as config.yaml.bak)",
                "quit"
            ]
        );
        choose(
            &mut w,
            "start over (the current config is kept as config.yaml.bak)",
        );
        assert_eq!(w.question().title, "Set up pocketops");
        let (cfg, _) = existing();
        let mut w = Wizard::edit(cfg, false);
        w.answer(secret("forgotten"));
        w.unlocked(Err("wrong passphrase".into()));
        assert!(matches!(choose(&mut w, "quit").as_slice(), [Effect::Quit]));
    }

    #[test]
    fn forgot_offers_start_over_without_a_wrong_passphrase() {
        // Tab on the unlock screen: no passphrase is asked before the
        // choice, and entering it after all is the default.
        let (cfg, _) = existing();
        let mut w = Wizard::forgot(cfg, false);
        let q = w.question();
        assert_eq!(q.title, "Forgot your passphrase?");
        let Ask::Choose { options, default } = q.kind else {
            panic!("{:?}", w.question())
        };
        assert_eq!(
            options,
            [
                "enter the passphrase",
                "start over (deletes the stored tokens)",
                "quit"
            ]
        );
        assert_eq!(default, 0);
        choose(&mut w, "start over (deletes the stored tokens)");
        assert_eq!(w.question().title, "Set up pocketops");

        let (cfg, _) = existing();
        let mut w = Wizard::forgot(cfg, false);
        choose(&mut w, "enter the passphrase");
        assert!(matches!(w.question().kind, Ask::Passphrase));
        // Back from the passphrase returns to the choice.
        w.answer(Answer::Back);
        assert_eq!(w.question().title, "Forgot your passphrase?");
        assert!(matches!(choose(&mut w, "quit").as_slice(), [Effect::Quit]));

        // A config with nothing to unlock has nothing to forget: the menu.
        let cfg = Config::from_yaml("unlock: none\nsources: {}\nscreens: [home]\n").unwrap();
        assert_eq!(
            Wizard::forgot(cfg, false).question().title,
            "Change the setup"
        );
    }

    #[test]
    fn edit_with_missing_secrets_asks_for_them_first() {
        let (cfg, store) = existing(); // the store lacks `kuma`
        let mut w = Wizard::edit(cfg, false);
        w.answer(secret(PASS));
        w.unlocked(Ok(store));
        let q = w.question();
        assert!(matches!(q.kind, Ask::Secret), "{q:?}");
        assert!(q.title.contains("kuma"), "{q:?}");
        w.answer(secret("kuma-api-key"));
        assert!(matches!(w.question().kind, Ask::Review { .. }));
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Save { cfg, store, .. }] => {
                assert_eq!(store.missing(cfg), Vec::<&str>::new());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn broken_offers_repair_only_when_repairable() {
        let w = Wizard::broken("config does not match the pocketops schema".into(), None);
        let q = w.question();
        assert!(q.body.iter().any(|l| l.contains("schema")));
        let Ask::Choose { options, .. } = q.kind else {
            panic!()
        };
        assert_eq!(options, ["start over", "quit"]);
        let (cfg, _) = existing();
        let Ask::Choose { options, .. } = Wizard::broken("the store lacks: kuma".into(), Some(cfg))
            .question()
            .kind
        else {
            panic!()
        };
        assert_eq!(options, ["repair", "start over", "quit"]);
    }

    fn passphrase_of(seal: Option<&Seal>) -> &str {
        match seal {
            Some(Seal::Passphrase(p)) => p.expose_secret(),
            other => panic!("not a passphrase: {other:?}"),
        }
    }

    #[test]
    fn a_handed_over_key_skips_the_passphrase_and_seals_with_it() {
        let (cfg, store) = existing(); // the store lacks `kuma`
        let (_, key) = store
            .seal(&Seal::Passphrase(SecretString::from(PASS.to_owned())))
            .unwrap();
        let mut w = Wizard::edit(cfg, false);
        assert!(matches!(w.question().kind, Ask::Passphrase));
        w.unlocked_with_key(store, key.clone());
        let q = w.question();
        assert!(matches!(q.kind, Ask::Secret), "{q:?}");
        w.answer(secret("kuma-api-key"));
        match w.answer(Answer::Yes).as_slice() {
            [
                Effect::Save {
                    seal: Some(Seal::Key(k)),
                    ..
                },
            ] => assert_eq!(k.to_bytes(), key.to_bytes()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_new_passphrase_wins_over_a_handed_over_key() {
        let (cfg, store) = existing();
        let mut full = store;
        full.insert("kuma", SecretString::from("k".to_owned()))
            .unwrap();
        let (_, key) = full
            .seal(&Seal::Passphrase(SecretString::from(PASS.to_owned())))
            .unwrap();
        let mut w = Wizard::edit(cfg, false);
        w.unlocked_with_key(full, key);
        choose(&mut w, "change passphrase");
        w.answer(secret("a new passphrase"));
        w.answer(secret("a new passphrase"));
        choose(&mut w, "save and exit");
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Save { seal, .. }] => {
                assert_eq!(passphrase_of(seal.as_ref()), "a new passphrase");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn repair_asks_only_for_missing_secrets() {
        let (cfg, store) = existing(); // the store lacks `kuma`
        let mut w = Wizard::broken("the store lacks: kuma".into(), Some(cfg));
        choose(&mut w, "repair");
        assert!(matches!(w.question().kind, Ask::Passphrase));
        w.answer(secret(PASS));
        w.unlocked(Ok(store));
        let q = w.question();
        assert!(matches!(q.kind, Ask::Secret));
        assert!(q.title.contains("kuma"), "{q:?}");
        w.answer(secret("kuma-api-key"));
        assert!(matches!(w.question().kind, Ask::Review { .. }));
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Save { cfg, store, seal }] => {
                assert_eq!(store.missing(cfg), Vec::<&str>::new());
                assert_eq!(store.get("pve").unwrap().expose_secret(), TOKEN, "kept");
                assert_eq!(passphrase_of(seal.as_ref()), PASS, "same passphrase");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cancel_asks_before_quitting() {
        let mut w = Wizard::fresh();
        w.answer(Answer::Yes);
        let before = w.question().title;
        w.answer(Answer::Cancel);
        assert!(matches!(w.question().kind, Ask::Confirm { default: false }));
        w.answer(Answer::No);
        assert_eq!(w.question().title, before);
        w.answer(Answer::Cancel);
        assert!(matches!(w.answer(Answer::Yes).as_slice(), [Effect::Quit]));
    }

    #[test]
    fn question_never_contains_a_secret() {
        // The other tests check their own questions; this one walks an edit
        // that keeps, replaces and reviews tokens.
        let mut seen = Seen::default();
        let (cfg, store) = existing_full();
        let mut w = Wizard::edit(cfg, false);
        seen.look(&w);
        w.answer(secret(PASS));
        w.unlocked(Ok(store));
        seen.look(&w);
        choose(&mut w, "edit a source");
        seen.look(&w);
        choose(&mut w, "pve");
        for _ in 0..2 {
            seen.look(&w);
            w.answer(text("")); // keep URL and token id (no rename when editing)
        }
        let q = seen.look(&w);
        assert!(matches!(q.kind, Ask::Secret));
        assert!(
            q.body
                .iter()
                .any(|l| l.to_lowercase().contains("leave empty"))
        );
        w.answer(secret("")); // keep the token
        seen.look(&w);
        w.tested("pve", ok());
        seen.look(&w);
        choose(&mut w, "continue");
        seen.look(&w);
        choose(&mut w, "save and exit");
        seen.look(&w);
        match w.answer(Answer::Yes).as_slice() {
            [Effect::Save { store, .. }] => {
                assert_eq!(store.get("pve").unwrap().expose_secret(), TOKEN);
            }
            other => panic!("{other:?}"),
        }
        seen.assert_clean();
    }
}
