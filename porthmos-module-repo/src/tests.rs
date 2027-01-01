//! The whole path with the real `git`, and a stand-in for `ssh` that runs the server's side here.

use std::{os::unix::fs::PermissionsExt, process::Command, sync::Mutex, time::Duration};

use super::*;

const PROJECT: &str = "format = 1\nname = \"shop\"\nhosts = [\"web1\"]\n\n[environments.dev]\n";
const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGa";
const KEY: &str = "secret-key-material";

struct Server {
    dir: tempfile::TempDir,
    fetcher: Fetcher,
    told: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["state", "runtime", "work"] {
            fs::create_dir(dir.path().join(folder)).unwrap();
        }
        // Notes what it was given, then runs the last argument, the remote command.
        let ssh = dir.path().join("ssh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{0}/arguments'\nenv >'{0}/environment'\n\
             cp '{0}/runtime/key' '{0}/seen' && stat -c %a '{0}/runtime/key' >'{0}/mode'\n\
             for last; do :; done\nexec sh -c \"$last\"\n",
            dir.path().display()
        );
        fs::write(&ssh, script).unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.path().join("users"), "").unwrap();
        let fetcher = Fetcher {
            folder: dir.path().join("state"),
            runtime: dir.path().join("runtime"),
            ssh,
            limits: LIMITS,
            users: Users::new(dir.path().join("users")),
        };
        let server = Self { dir, fetcher, told: Arc::default() };
        server.git(&["init", "-q", "-b", "main"]);
        server.commit("project.toml", PROJECT);
        server
    }

    fn work(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    fn git(&self, arguments: &[&str]) {
        let mut command = Command::new("git");
        command.current_dir(self.work()).env("GIT_CONFIG_GLOBAL", "/dev/null").args(arguments);
        for (name, value) in [
            ("GIT_AUTHOR_NAME", "t"),
            ("GIT_AUTHOR_EMAIL", "t@t"),
            ("GIT_COMMITTER_NAME", "t"),
            ("GIT_COMMITTER_EMAIL", "t@t"),
        ] {
            command.env(name, value);
        }
        assert!(command.status().unwrap().success(), "{arguments:?}");
    }

    fn commit(&self, file: &str, text: &str) {
        let path = self.work().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", "change", "--allow-empty"]);
    }

    fn named(&self, check: u64) -> Named {
        let url = format!("ssh://git@localhost{}", self.work().display());
        let repo = Repo {
            url,
            branch: "main".into(),
            host_key: HOST_KEY.into(),
            key: format!("{SECRETS}shop"),
            check,
            environment: None,
            host: None,
            every: 60,
        };
        Named { name: "shop".into(), repo, version: 1, key: Some(KEY.into()) }
    }

    async fn apply(&self, repos: Vec<Named>) -> bool {
        let told = self.told.clone();
        let publish: Publish = Arc::new(move |kind, about| told.lock().unwrap().push(format!("{kind} {about}")));
        apply(&self.fetcher, &Config { repos }, &publish).await
    }

    fn checkout(&self, file: &str) -> Option<String> {
        fs::read_to_string(self.fetcher.folder.join("checkout/shop").join(file)).ok()
    }

    /// No file holds the key once a fetch is over.
    fn key_is_gone(&self) {
        fn all(folder: &Path, found: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(folder).unwrap().flatten() {
                if entry.file_type().unwrap().is_dir() {
                    all(&entry.path(), found);
                } else {
                    found.push(entry.path());
                }
            }
        }
        let mut files = Vec::new();
        all(&self.fetcher.folder, &mut files);
        all(&self.fetcher.runtime, &mut files);
        for file in files {
            let text = fs::read(&file).unwrap();
            assert!(!String::from_utf8_lossy(&text).contains(KEY), "{}", file.display());
        }
        assert_eq!(fs::read_dir(&self.fetcher.runtime).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn reads_the_manifest_again_only_when_asked_and_keeps_the_last_good_one() {
    let server = Server::new();
    server.commit("env/dev.toml", "");
    server.commit("other", "not the manifest's");
    server.apply(vec![server.named(0)]).await;
    assert_eq!(*server.told.lock().unwrap(), ["repo.read shop"]);
    assert_eq!(server.checkout("project.toml").as_deref(), Some(PROJECT));
    assert_eq!(server.checkout("env/dev.toml").as_deref(), Some(""));
    assert_eq!(server.checkout("other"), None, "only the manifest's files");
    let read = |name: &str| fs::read_to_string(server.dir.path().join(name)).unwrap();
    assert_eq!(read("seen"), format!("{KEY}\n"));
    assert_eq!(read("mode"), "600\n");
    assert!(!read("arguments").contains(KEY) && !read("environment").contains(KEY));
    assert!(read("arguments").contains("StrictHostKeyChecking=yes"));
    server.key_is_gone();

    server.commit("project.toml", "format = 1\nname = \"shop\"\nnonsense = true\n");
    server.apply(vec![server.named(0)]).await;
    assert_eq!(server.told.lock().unwrap().len(), 1, "nothing changed in the entry");
    server.apply(vec![server.named(1)]).await;
    assert_eq!(server.told.lock().unwrap().last().unwrap(), "repo.failed shop");
    assert_eq!(server.checkout("project.toml").as_deref(), Some(PROJECT), "the last good one stays");
    server.key_is_gone();

    server.apply(Vec::new()).await;
    assert_eq!(server.checkout("project.toml"), None, "an entry taken away takes its checkout");
}

#[tokio::test]
async fn a_fetch_that_twice_never_ended_is_given_up() {
    let server = Server::new();
    let marker = server.fetcher.folder.join("tried-shop");
    // As left by a module that was killed during its second try.
    fs::write(&marker, format!("{} 2", digest(&server.named(0)))).unwrap();
    server.apply(vec![server.named(0)]).await;
    assert_eq!(*server.told.lock().unwrap(), ["repo.failed shop"]);
    assert!(!server.dir.path().join("arguments").exists(), "nothing is fetched");

    // One try that never ended is tried once more, and `check` starts over.
    fs::write(&marker, format!("{} 1", digest(&server.named(0)))).unwrap();
    server.apply(vec![server.named(0)]).await;
    server.apply(vec![server.named(1)]).await;
    assert_eq!(server.told.lock().unwrap()[1..], ["repo.read shop", "repo.read shop"]);
}

#[tokio::test]
async fn replaced_user_names_leave_the_fetch_to_a_new_process() {
    let server = Server::new();
    fs::write(server.dir.path().join("new"), "").unwrap();
    fs::rename(server.dir.path().join("new"), server.dir.path().join("users")).unwrap();
    assert!(!server.apply(vec![server.named(0)]).await);
    assert!(server.told.lock().unwrap().is_empty());
    assert!(!server.fetcher.folder.join("tried-shop").exists(), "the next one tries");
}

#[tokio::test]
async fn refuses_what_is_not_a_plain_small_manifest() {
    let server = Server::new();
    let code = async |check| server.fetcher.fetch(&server.named(check)).await;
    assert!(code(0).await.is_ok());

    server.commit("project.toml", &PROJECT.replace("shop", "other"));
    assert_eq!(code(1).await, Err("repo.other_project"));

    server.commit("project.toml", &"#".repeat(porthmos_manifest::MAX_FILE_BYTES + 1));
    assert_eq!(code(2).await, Err("repo.too_large"));

    server.commit("project.toml", PROJECT);
    std::os::unix::fs::symlink("/etc", server.work().join("env")).unwrap();
    server.git(&["add", "-A"]);
    server.git(&["commit", "-qm", "link"]);
    assert_eq!(code(3).await, Err("repo.unsafe_file"));

    fs::remove_file(server.work().join("env")).unwrap();
    fs::create_dir(server.work().join("env")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", server.work().join("env/dev.toml")).unwrap();
    server.git(&["add", "-A"]);
    server.git(&["commit", "-qm", "link"]);
    assert_eq!(code(4).await, Err("repo.unsafe_file"));

    let mut missing = server.named(5);
    missing.repo.branch = "nowhere".into();
    assert_eq!(server.fetcher.fetch(&missing).await, Err("repo.no_branch"));
    missing.key = None;
    assert_eq!(server.fetcher.fetch(&missing).await, Err("repo.no_key"));
    assert_eq!(server.checkout("project.toml").as_deref(), Some(PROJECT));
    server.key_is_gone();
}

#[tokio::test]
async fn a_fetch_over_its_limits_is_stopped() {
    let mut server = Server::new();
    // Does not compress away.
    let noise: Vec<u8> = (0..1_u32 << 20).flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
    fs::write(server.work().join("noise"), noise).unwrap();
    server.commit("project.toml", PROJECT);
    server.fetcher.limits.disk = 64 << 10;
    assert_eq!(server.fetcher.fetch(&server.named(0)).await, Err("repo.too_large"));

    // A server that never answers.
    fs::write(&server.fetcher.ssh, "#!/bin/sh\nexec sleep 60\n").unwrap();
    server.fetcher.limits = Limits { time: Duration::from_secs(1), ..LIMITS };
    assert_eq!(server.fetcher.fetch(&server.named(1)).await, Err("repo.timeout"));
    server.key_is_gone();
}

#[test]
fn an_entry_can_say_nothing_but_a_repository() {
    let good = Repo {
        url: "ssh://git@github.com/owner/repo.git".into(),
        branch: "main".into(),
        host_key: HOST_KEY.into(),
        key: "secret://node/repo/shop".into(),
        check: 0,
        environment: None,
        host: None,
        every: 60,
    };
    assert_eq!(good.validate(), Ok(()));
    let with = |change: fn(&mut Repo)| {
        let mut repo = good.clone();
        change(&mut repo);
        repo
    };
    assert_eq!(with(|r| r.url = "ssh://git@git.example:2222/~/repo".into()).validate(), Ok(()));
    for url in [
        "https://github.com/a/b",
        "file:///etc",
        "ext::sh -c id",
        "git@github.com:a/b",
        "ssh://github.com/a",
        "ssh://-oProxyCommand=id@h/a",
        "ssh://git@-oProxyCommand=id/a",
        "ssh://git@h:0/a",
        "ssh://git@h:x/a",
        "ssh://git@h/a b",
        "ssh://git@h/a;id",
        "ssh://git@h/a%h",
        "ssh://git@h/$(id)",
        "ssh://git@h/a\nb",
        "ssh://git@h/",
    ] {
        let repo = Repo { url: url.into(), ..good.clone() };
        assert!(repo.validate().is_err(), "{url:?}");
    }
    for branch in ["", "-x", "a..b", "a:b", "a b", "+a", "a*"] {
        assert!(Repo { branch: branch.into(), ..good.clone() }.validate().is_err(), "{branch:?}");
    }
    for host_key in ["", "ssh-ed25519", "ssh-dss AAAA", "ssh-ed25519 AAAA comment", "ssh-ed25519 AAAA\nssh-rsa B"] {
        assert!(Repo { host_key: host_key.into(), ..good.clone() }.validate().is_err(), "{host_key:?}");
    }
    for key in [
        "secret://node/notify/x",
        "secret://shop/prod/x",
        "secret://node/repo/a/b",
        "secret://node/repo/My_App",
        "secret://node/repo/..",
        "abc",
    ] {
        assert!(Repo { key: key.into(), ..good.clone() }.validate().is_err(), "{key}");
    }
    let watched = Repo { environment: Some("prod".into()), host: Some("web1".into()), ..good.clone() };
    assert_eq!(watched.validate(), Ok(()));
    assert!(Repo { host: None, ..watched.clone() }.validate().is_err(), "both or neither");
    assert!(Repo { environment: Some("../x".into()), ..watched.clone() }.validate().is_err());
    assert!(Repo { every: 1, ..watched }.validate().is_err());
    assert!(project_name("shop") && !project_name("node") && !project_name("..") && !project_name("a/b"));
}

const ROUTED: &str = "[apps.web]\nimage = \"nginx:1\"\nhosts = [\"web1\"]\nports = [\"8080:80\"]\n\n\
     [apps.web.env]\nLOG = \"info\"\nKEY = { plain = \"public\" }\nTOKEN = \"secret://shop/dev/token\"\n\n\
     [apps.db]\nimage = \"db:1\"\nhosts = [\"web1\"]\nfiles = { password = \"secret://shop/dev/db\" }\n\n[apps.other]\nimage = \"nginx:1\"\n\
     hosts = [\"web2\"]\n\n[routes.\"a.example.com\"]\napp = \"web\"\nport = 8080\n\n\
     [routes.\"b.example.com\"]\napp = \"other\"\nport = 81\n";

fn watched(server: &Server) -> Named {
    let mut named = server.named(0);
    named.repo.environment = Some("dev".into());
    named.repo.host = Some("web1".into());
    named
}

impl Server {
    async fn poll(&self, named: &Named, state: &mut Poll) -> Polled {
        let told = self.told.clone();
        let publish: Publish = Arc::new(move |kind, about| told.lock().unwrap().push(format!("{kind} {about}")));
        poll(&self.fetcher, named, state, &publish).await
    }
}

#[tokio::test]
async fn a_poll_fetches_only_a_moved_branch_and_reports_this_hosts_routes() {
    let server = Server::new();
    server.commit("project.toml", &PROJECT.replace("\"web1\"", "\"web1\", \"web2\""));
    let blueprints = "[blueprints.web]\nhosts = [\"web1\"]\nsource = \"builtin:caddy\"\nversion = 2\n\
        [blueprints.elsewhere]\nhosts = [\"web2\"]\nsource = \"builtin:caddy\"\nversion = 2\n";
    server.commit("env/dev.toml", &format!("{ROUTED}\n{blueprints}"));
    let (named, mut state) = (watched(&server), Poll::default());

    let first = server.poll(&named, &mut state).await;
    assert_eq!(first.error, None);
    assert_eq!(first.routes.as_ref().unwrap().keys().collect::<Vec<_>>(), ["a.example.com"]);
    assert_eq!(first.not_applied, ["app/db secret files"]);
    assert_eq!(first.blueprints.keys().collect::<Vec<_>>(), ["web"], "this host's only");
    assert_eq!((first.blueprints["web"].source.as_str(), first.blueprints["web"].version), ("builtin:caddy", 2));
    assert_eq!(first.apps.keys().collect::<Vec<_>>(), ["db", "web"]);
    assert_eq!(first.apps["db"], None);
    let web = first.apps["web"].as_ref().unwrap();
    assert_eq!((web.ports[0].host.get(), web.ports[0].container.get()), (8080, 80));
    assert_eq!((web.env["LOG"].as_str(), web.env["KEY"].as_str()), ("info", "public"));
    assert_eq!(web.env["TOKEN"], "secret://shop/dev/token", "the reference, not a value");
    assert!(first.commit.is_some());
    assert_eq!(state.wait(&named.repo), Duration::from_secs(60));

    assert_eq!(server.poll(&named, &mut state).await, first);
    assert_eq!(*server.told.lock().unwrap(), ["repo.read shop"], "an unmoved branch is not fetched again");

    server.commit("env/dev.toml", "nonsense = true\n");
    let broken = server.poll(&named, &mut state).await;
    assert_eq!((broken.error.as_deref(), &broken.routes), (Some("repo.invalid"), &None));
    assert_ne!(broken.commit, first.commit);
    // A new process neither fetches it again nor forgets what was wrong.
    assert_eq!(server.poll(&named, &mut Poll::default()).await, broken);
    assert_eq!(server.told.lock().unwrap()[1..], ["repo.failed shop"]);
}

#[tokio::test]
async fn a_failed_poll_waits_longer_each_time_and_keeps_the_last_routes() {
    let server = Server::new();
    server.commit("env/dev.toml", "");
    let (named, mut state) = (watched(&server), Poll::default());
    let good = server.poll(&named, &mut state).await;

    fs::write(&server.fetcher.ssh, "#!/bin/sh\nexit 255\n").unwrap();
    let mut waits = Vec::new();
    for _ in 0..5 {
        let failed = server.poll(&named, &mut state).await;
        assert_eq!(failed.error.as_deref(), Some("repo.unreachable"));
        assert_eq!((&failed.commit, &failed.routes), (&good.commit, &good.routes));
        waits.push(state.wait(&named.repo).as_secs());
    }
    assert_eq!(waits, [120, 240, 480, 900, 900]);
    assert_eq!(server.told.lock().unwrap()[1..], ["repo.failed shop"], "said once, when it starts");
    server.key_is_gone();
}

#[tokio::test]
async fn a_manifest_without_the_environment_or_host_gives_no_routes() {
    let server = Server::new();
    let mut named = watched(&server);
    named.repo.host = Some("web9".into());
    let polled = server.poll(&named, &mut Poll::default()).await;
    assert_eq!((polled.error.as_deref(), polled.routes), (Some("repo.no_host"), None));
    named.repo.host = Some("web1".into());
    named.repo.environment = Some("prod".into());
    let polled = server.poll(&named, &mut Poll::default()).await;
    assert_eq!(polled.error.as_deref(), Some("repo.no_environment"));
}

#[tokio::test]
async fn an_unreachable_server_does_not_bring_back_the_commit_before_a_bad_one() {
    let server = Server::new();
    server.commit("env/dev.toml", "");
    let (named, mut state) = (watched(&server), Poll::default());
    server.poll(&named, &mut state).await;
    server.commit("env/dev.toml", "nonsense = true\n");
    let bad = server.poll(&named, &mut state).await;
    fs::write(&server.fetcher.ssh, "#!/bin/sh\nexit 255\n").unwrap();
    let lost = server.poll(&named, &mut state).await;
    assert_eq!((lost.commit, lost.routes), (bad.commit, None));
}
