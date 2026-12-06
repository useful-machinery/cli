use super::run;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::TcpListener;
use std::process::Output;

#[path = "../support/migration.rs"]
mod migration;

const HIDDEN: [&str; 2] = ["workflow run deliver", "workflow run event"];
const MIGRATION_HEADINGS: [&str; 2] = [
    "Earlier commands and their replacements",
    "Hidden earlier spellings",
];

fn listed_commands(help: &str) -> Option<impl Iterator<Item = &str>> {
    let (_, commands) = help.split_once("\nCommands:\n")?;
    Some(
        commands
            .lines()
            .take_while(|row| row.starts_with("  "))
            .map(|row| row.split_whitespace().next().unwrap()),
    )
}

fn installed_help() -> BTreeMap<String, String> {
    // Hidden leaves have their own help but are absent from their parent's listing.
    let mut pending = HIDDEN.map(str::to_owned).to_vec();
    pending.push(String::new());
    let mut tree = BTreeMap::new();
    while let Some(path) = pending.pop() {
        let mut args: Vec<_> = path.split_whitespace().collect();
        args.push("--help");
        let output = run(&args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        if let Some(commands) = listed_commands(&help) {
            pending.extend(
                commands
                    .filter(|child| *child != "help")
                    .map(|child| format!("{path} {child}").trim_start().to_owned()),
            );
        }
        assert!(
            !tree.contains_key(&path),
            "duplicate command or hidden command listed in help: {path}"
        );
        tree.insert(path, help);
    }
    tree
}

fn long_options(help: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    let options = help
        .split_once("\nOptions:\n")
        .map_or("", |(_, options)| options);
    options
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with(' '))
        .filter_map(|line| {
            let declaration = match line.as_bytes() {
                [b' ', b' ', b'-', _, b',', b' ', ..] => &line[6..],
                _ => line.strip_prefix("      ")?,
            }
            .strip_prefix("--")?;
            // Short help aligns descriptions in a second column. Long help
            // puts descriptions and blank lines between declarations.
            let syntax = declaration
                .split_once("  ")
                .map_or(declaration, |(syntax, _)| syntax);
            Some(
                syntax
                    .split_once(' ')
                    .map_or((syntax, None), |(name, values)| (name, Some(values))),
            )
        })
}

#[test]
fn installed_command_tree_has_the_declared_paths_visibility_and_options() {
    let tree = installed_help();
    let actual: BTreeSet<_> = tree
        .keys()
        .map(String::as_str)
        .filter(|path| !path.is_empty())
        .collect();
    let expected = include_str!("../fixtures/command-tree.txt")
        .lines()
        .collect();
    assert_eq!(actual, expected);

    let options: BTreeMap<_, BTreeSet<_>> = tree
        .iter()
        .map(|(path, help)| {
            (
                path.as_str(),
                long_options(help).map(|(name, _)| name).collect(),
            )
        })
        .collect();
    for &(option, retained) in migration::RETIRED_OPTIONS {
        let holders: BTreeSet<_> = options
            .iter()
            .filter_map(|(path, names)| names.contains(option).then_some(*path))
            .collect();
        assert_eq!(holders, retained.iter().copied().collect(), "--{option}");
    }

    for guide_row in MIGRATION_HEADINGS
        .into_iter()
        .flat_map(migration::guide_rows)
    {
        for replacement in guide_row.replacements.into_iter().flatten() {
            // The guide records a path that stayed the same even when it became
            // hidden, as with workflow run event.
            assert!(
                (replacement == guide_row.earlier || !HIDDEN.contains(&replacement.as_str()))
                    && tree
                        .get(&replacement)
                        .is_some_and(|help| listed_commands(help).is_none()),
                "migration replacement {replacement:?} for {:?} must be a leaf and visible if changed",
                guide_row.earlier
            );
        }
    }
}

fn documented_verbs() -> BTreeSet<&'static str> {
    let (_, guide) = include_str!("../../docs/output-style.md")
        .split_once("**Verb lexicon:**")
        .expect("output style guide has a verb lexicon");
    let (lexicon, _) = guide
        .split_once("\n- **")
        .expect("the verb lexicon ends at the next rule");
    let mut spans = lexicon.split('(');
    spans
        .next()
        .into_iter()
        .chain(spans.map(|span| span.split_once(')').unwrap().1))
        .flat_map(|span| span.split('`').skip(1).step_by(2))
        .collect()
}

fn usage_requires(help: &str, flag: &str) -> bool {
    let usage = help
        .lines()
        .find_map(|line| line.strip_prefix("Usage: "))
        .expect("command help has a Usage line");
    usage.split_whitespace().any(|argument| argument == flag)
}

#[test]
fn installed_command_tree_follows_the_command_grammar() {
    const OTHER_CONFIRMATIONS: [&str; 3] =
        ["org credential declare", "project update", "runner prune"];
    const UNPAGINATED_LISTS: [&str; 6] = [
        "account credential list",
        "account notification list",
        "org credential list",
        "org provider list",
        "runner join-key list",
        "workflow definition list",
    ];
    const COMMON_FLAGS: [&str; 3] = ["json", "api-key-file", "allow-insecure-http"];

    let tree = installed_help();
    let lexicon = documented_verbs();
    let mut verbs = BTreeSet::new();
    let mut summaries = BTreeMap::new();
    let mut placeholders = BTreeMap::new();

    for (path, help) in &tree {
        let options: Vec<_> = long_options(help).collect();
        let common = options
            .iter()
            .filter_map(|(name, _)| COMMON_FLAGS.iter().position(|flag| flag == name))
            .collect::<Vec<_>>();
        assert!(
            common.windows(2).all(|pair| pair[0] < pair[1]),
            "{path}: common flag order"
        );
        for &(name, placeholder) in &options {
            if let Some((earlier, command)) = placeholders.insert(name, (placeholder, path)) {
                assert_eq!(
                    earlier, placeholder,
                    "--{name} placeholder in {command} and {path}"
                );
            }
        }

        if let Some(commands) = listed_commands(help) {
            let commands: Vec<_> = commands.collect();
            let (last, children) = commands.split_last().expect("a group lists commands");
            assert_eq!(*last, "help", "{path}: help comes last");
            assert!(
                children.windows(2).all(|pair| pair[0] < pair[1]),
                "{path}: command order {children:?}"
            );
            continue;
        }

        let path = path.as_str();
        let verb = path
            .split_whitespace()
            .last()
            .expect("a leaf has a command path");
        assert!(
            lexicon.contains(verb),
            "{path}: {verb:?} is outside the verb lexicon"
        );
        verbs.insert(verb);
        let summary = help
            .lines()
            .next()
            .expect("leaf help begins with its summary");
        assert!(!summary.is_empty(), "{path}: empty summary");
        if let Some(other) = summaries.insert(summary, path) {
            panic!("{other} and {path} have the same summary");
        }

        let has = |flag| options.iter().any(|(name, _)| *name == flag);
        let destructive = matches!(
            verb,
            "delete" | "decline" | "disconnect" | "end" | "leave" | "remove" | "revoke"
        );
        let requires_yes = destructive
            && !matches!(
                path,
                "account credential disconnect" | "project webhook secret revoke"
            );
        let takes_yes = (destructive && path != "project webhook secret revoke")
            || OTHER_CONFIRMATIONS.contains(&path);
        assert_eq!(has("yes"), takes_yes, "{path}: --yes option");
        assert_eq!(
            usage_requires(help, "--yes"),
            requires_yes,
            "{path}: required --yes"
        );

        let has_cursor = has("cursor");
        assert_eq!(
            has_cursor,
            has("limit"),
            "{path}: --cursor and --limit go together"
        );
        if verb == "list" || path == "org integration team show" {
            assert_eq!(
                has_cursor,
                !UNPAGINATED_LISTS.contains(&path),
                "{path}: pagination options"
            );
        }
        if has_cursor {
            assert_eq!(
                help.lines().filter(|line| *line == "Pagination:").count(),
                1,
                "{path}: Pagination heading"
            );
        }
    }
    assert_eq!(
        verbs, lexicon,
        "the documented lexicon matches the installed verbs"
    );

    for row in fixtures::WAITS_ON_CLOUD {
        let help = &tree[row.command];
        assert!(
            long_options(help).any(|(name, _)| name == row.flag),
            "{}: missing --{}",
            row.command,
            row.flag
        );
        assert_eq!(
            usage_requires(help, &format!("--{}", row.flag)),
            row.required,
            "{}: required --{}",
            row.command,
            row.flag
        );
    }
}

#[test]
fn installed_cli_refuses_retired_command_spellings() {
    for heading in MIGRATION_HEADINGS {
        let rows = migration::guide_rows(heading);
        assert!(!rows.is_empty());
        for row in rows {
            if row
                .replacements
                .as_ref()
                .is_some_and(|paths| paths.contains(&row.earlier))
            {
                continue;
            }
            let mut args: Vec<_> = row.earlier.split_whitespace().collect();
            args.push("--help");
            assert_eq!(run(&args).status.code(), Some(2), "{}", row.earlier);
        }
    }
}

#[path = "../support/scenarios.rs"]
mod fixtures;

struct SignedOutCheckout {
    home: tempfile::TempDir,
}

impl SignedOutCheckout {
    fn new() -> Self {
        let home = super::private_credential_directory();
        std::fs::create_dir(home.path().join("checkout")).unwrap();
        let tools = home.path().join("tools");
        std::fs::create_dir(&tools).unwrap();
        // Keep Git out of PATH so it cannot change how a command sees this checkout.
        std::os::unix::fs::symlink("/bin/sh", tools.join("sh")).unwrap();
        Self { home }
    }

    fn path(&self) -> std::path::PathBuf {
        self.home.path().join("checkout")
    }

    fn run(&self, args: &[&str], origin: &str) -> Output {
        let home = self.home.path();
        let tools = home.join("tools");
        let useful_home = home.join("useful");
        let credentials = home.join("absent-credentials");
        let environment = [
            ("HOME", home.to_str().unwrap()),
            ("PATH", tools.to_str().unwrap()),
            ("USEFUL_HOME", useful_home.to_str().unwrap()),
            ("USEFUL_CREDENTIALS_FILE", credentials.to_str().unwrap()),
            ("USEFUL_API_URL", origin),
            ("USEFUL_AUTH_ISSUER", origin),
            ("USEFUL_AUTH_CLIENT_ID", "fixture"),
            ("USEFUL_AUTH_AUDIENCE", "fixture"),
        ];
        super::run_with_env_in(args, &environment, &self.path())
    }
}

#[test]
fn retired_org_credential_authorization_commands_are_unrecognized() {
    assert_retired_credential_authorization_commands("org", "github");
}

#[test]
fn retired_account_credential_authorization_commands_are_unrecognized() {
    assert_retired_credential_authorization_commands("account", "linear");
}

fn assert_retired_credential_authorization_commands(owner: &str, provider: &str) {
    let checkout = SignedOutCheckout::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());

    for verb in ["authorize", "deauthorize"] {
        let args = [
            owner,
            "credential",
            verb,
            provider,
            "--runner",
            "build-1",
            "--yes",
        ];
        let output = checkout.run(&args, &origin);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains(&format!("unrecognized subcommand '{verb}'")),
            "{stderr}"
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
            "{args:?} opened a network connection"
        );
    }
}

#[test]
fn earlier_and_conflicting_command_lines_are_usage_errors() {
    let checkout = SignedOutCheckout::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());

    // The migration-table test already exercises changed paths, and the help walk
    // checks the retired long options. These rows exercise arity, earlier paths
    // outside the guide, and conflicts that the installed help does not establish.
    for command in [
        "account integration list",
        "account credential list pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
        "account credential list --uses 20",
        "account status",
        "account invitation preview inv_01k0z6r1w8f4jy2m7q9v3x5abc",
        "account service credential list --api-key-file ci.key",
        "account service create --name builder --key-file new.key --api-key-file service.key",
        "connection",
        "gitlab",
        "org integration list",
        "org integration connect github",
        "org deletion request acme --yes",
        "org delete example --yes --api-key-file service.key",
        "project list acme",
        "project show acme prj_01k0z6r1w8f4jy2m7q9v3x5abc",
        "project create acme --name widget --installation-id github --repository-id 123",
        "project archive acme prj_01k0z6r1w8f4jy2m7q9v3x5abc",
        "project archive widget --project widget",
        "project show widget --project widget",
        "project webhook show acme prj_01k0z6r1w8f4jy2m7q9v3x5abc whs_01k0z6r1w8f4jy2m7q9v3x5abc",
        "project webhook delivery show dlv_01jcqe",
        "project update widget --clear-repository",
        "project update widget",
        "project update widget --yes --name gadget",
        "project update widget --clear-repository --yes --repository a/b",
        "project update widget --integration github --name gadget",
        "runner list acme",
        "runner list --pool builders --limit 5",
        "runner show acme builder-one",
        "runner show builder-one --config runner.json",
        "runner show --json",
        "runner show --org acme",
        "runner drain acme builder-one",
        "runner drain runner --config r.json",
        "runner drain --org acme",
        "runner pool list acme",
        "runner pool create --name builders",
        "runner credential list acme builder-one",
        "runner credential revoke acme builder-one rrc_01k0z6r1w8f4jy2m7q9v3x5abd --yes",
        "runner join-key issue acme --pool builders --expires-in 1d",
        "runner join-key issue --pool builders --expires-in 1d --join-key-file k",
        "runner join-key list --limit 5",
        "runner join-key issue --runner builder-one --expires-in 1d",
        "runner join-key list --runner builder-one --pool builders",
        "runner join-key issue --pool builders",
        "runner join-key issue --member pam@example.test --expires-in 1d",
        "runner join-key revoke rrc_01k0z6r1w8f4jy2m7q9v3x5abd --yes",
        "runner doctor --workflow workflow.yaml",
        "runner doctor --source-root .",
        "runner doctor --api-key-file key",
        "runner doctor --allow-insecure-http",
        "runner serve --replace-credential --personal",
        "runner serve --replace-credential --join-key",
        "runner serve --json",
        "runner serve --idle-timeout 0s",
        "runner serve --idle-timeout 5",
        "runner serve --idle-timeout 1.5m",
        "runner serve --idle-timeout +5m",
        "runner serve --idle-timeout 8d",
        "runner serve --idle-timeout 604801s",
        "workflow doctor",
        "workflow definition list --limit 5",
        "workflow definition list --on personal",
        "workflow definition set-principal engineering prn_01k0z6r1w8f4jy2m7q9v3x5abd",
        "workflow definition update engineering",
        "workflow definition publish .useful/engineering --on personal",
        "workflow definition publish .useful/engineering --to engineering --new",
        "workflow definition evaluation show wev_01k0z6r1w8f4jy2m7q9v3x5abc",
        "workflow definition evaluation list",
        "workflow input-set show acme ris_01k0z6r1w8f4jy2m7q9v3x5abd",
        "workflow run list --on cloud",
        "workflow run create engineering --on cloud",
        "workflow run linear history run_01jcq3m8x2k9v7t4r6p0w5n8yz",
        "workflow run input delete run_01jcq3m8x2k9v7t4r6p0w5n8yz",
        "workflow run publication show pub_01k0z6r1w8f4jy2m7q9v3x5abd",
        "workflow run publication create --export review",
        "workflow run handover run_1 --execution-root root",
        "workflow run resume run_1 --handover",
        "workflow run retry run_1 --handover",
        "workflow run retry run_1 --all --from build",
        "workflow run retry run_1 --all --workflow repair.yaml",
        "workflow run retry run_1 --all --execution-root root --handover",
        "run release acme run_01jcq3m8x2k9v7t4r6p0w5n8yz",
    ] {
        let args: Vec<_> = command.split_whitespace().collect();
        let output = checkout.run(&args, &origin);
        assert_eq!(output.status.code(), Some(2), "{command}: {output:?}");
        assert!(output.stdout.is_empty(), "{command}: {output:?}");
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
            "{command} opened a network connection"
        );
    }
}

#[test]
fn documented_scenario_arguments_reach_their_installed_leaf() {
    let inventory: BTreeSet<_> = include_str!("../fixtures/command-tree.txt")
        .lines()
        .collect();
    let checkout = SignedOutCheckout::new();
    let starter = checkout.path().join(".useful/starter");
    std::fs::create_dir_all(&starter).unwrap();
    std::fs::write(starter.join("workflow.yaml"), "schemaVersion: 1\nsteps:\n  verify:\n    kind: cmd\n    command:\n      argv: [sh, -c, 'exit 0']\n").unwrap();
    let refused = useful_test_support::RefusedPort::hold();
    let origin = format!("http://{}", refused.address());
    let invoke = |args: &[&str]| checkout.run(args, &origin);
    for scenario in fixtures::scenarios().unwrap() {
        for step in &scenario.steps {
            let mut args: Vec<&str> = step.iter().map(String::as_str).collect();
            let path = (1..=args.len())
                .map(|n| args[..n].join(" "))
                .take_while(|path| inventory.contains(path.as_str()))
                .last()
                .unwrap();
            let flag;
            if let Some(row) = fixtures::WAITS_ON_CLOUD
                .iter()
                .find(|row| row.command == path && row.required)
            {
                flag = format!("--{}", row.flag);
                let refused = invoke(&args);
                assert_eq!(
                    refused.status.code(),
                    Some(2),
                    "{}: {step:?}",
                    scenario.title
                );
                assert!(
                    String::from_utf8_lossy(&refused.stderr).contains(&flag),
                    "{}",
                    row.cloud_change
                );
                args.extend([&flag, row.value]);
            }
            let output = invoke(&args);
            let expected = match path.as_str() {
                "workflow run list" => 0,
                "runner show" | "runner sync" => 4,
                "workflow run create" if args.contains(&"--path") => 0,
                "workflow validate" => 0,
                "account signup"
                | "runner serve"
                | "workflow doctor"
                | "workflow definition publish"
                | "workflow run show"
                | "workflow run view"
                | "workflow run answer"
                | "workflow run approve"
                | "workflow run hand-back"
                | "workflow run pause"
                | "workflow run unpause"
                | "workflow run retry"
                | "workflow run upgrade"
                | "workflow run artifact list"
                | "workflow run artifact download"
                | "workflow run artifact validate"
                | "workflow run publication create"
                | "project webhook create"
                | "account credential connect" => 1,
                _ if args.contains(&"--api-key-file") => 1,
                _ => 3, // The command reached authentication with no saved sign-in.
            };
            assert_eq!(
                output.status.code(),
                Some(expected),
                "{}: {args:?}: {output:?}",
                scenario.title
            );
        }
    }
}
