use porthmos_node::module::{Access, units};

#[test]
fn a_unit_gives_a_module_its_own_user_its_limits_and_no_network() {
    let units = units("probe", "/usr/lib/porthmos-node/probe", Access::Nothing).unwrap();
    let lines: Vec<&str> = units.service.lines().collect();
    for expected in [
        "User=porthmos-module-probe",
        "StateDirectory=porthmos-modules/probe",
        "ExecStart=/usr/lib/porthmos-node/probe",
        "MemoryMax=64M",
        "TasksMax=32",
        "CPUQuota=25%",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "WatchdogSec=10",
    ] {
        assert!(lines.contains(&expected), "no {expected}");
    }
    // Nothing that would hand a module more than its own.
    for refused in ["SupplementaryGroups", "DynamicUser", "ReadWritePaths", "BindPaths", "docker"] {
        assert!(!units.service.contains(refused), "{refused}");
    }
    assert!(units.socket.contains("\nSocketUser=porthmos\n") && units.socket.contains("\nSocketMode=0600\n"));
    assert_eq!(units.sysusers, "u porthmos-module-probe - \"Porthmos module probe\"\n");
}

#[test]
fn nothing_but_a_name_and_a_path_reaches_a_unit() {
    let program = "/usr/bin/module";
    for name in ["", "Root", "a b", "a\nUser=root", "../x", "a.b", "a%i", "1a", "-a", "abcdefghijklmnop"] {
        assert!(units(name, program, Access::Nothing).is_err(), "{name:?}");
    }
    assert!(units("abcdefghijklmno", program, Access::Nothing).is_ok());
    for program in
        ["module", "/bin/sh", "/usr/bin/a b", "/usr/bin/a\nUser=root", "/usr/../bin/sh", "/usr/bin/%h", "+/usr/bin/a"]
    {
        assert!(units("a", program, Access::Nothing).is_err(), "{program:?}");
    }
}

#[test]
fn reading_the_host_changes_only_what_it_says() {
    let program = "/usr/lib/porthmos-node/probe";
    let own = units("probe", program, Access::Nothing).unwrap().service;
    let host = units("probe", program, Access::ReadHost).unwrap().service;
    let only = |of: &str, not_in: &str| {
        let others: Vec<&str> = not_in.lines().collect();
        of.lines().filter(|line| !line.starts_with('#') && !others.contains(line)).map(String::from).collect::<Vec<_>>()
    };
    assert_eq!(
        only(&own, &host),
        ["PrivateNetwork=yes", "ProtectHome=yes", "ProtectHostname=yes", "ProtectProc=invisible", "ProcSubset=pid"]
    );
    assert_eq!(
        only(&host, &own),
        ["ProtectHome=read-only", "ProtectHostname=no", "ProtectProc=default", "ProcSubset=all"]
    );
}

#[test]
fn loopback_opens_the_network_to_nothing_else() {
    let program = "/usr/lib/porthmos-node/probe";
    let loopback = units("probe", program, Access::Loopback).unwrap().service;
    let lines: Vec<&str> = loopback.lines().collect();
    for expected in
        ["IPAddressDeny=any", "IPAddressAllow=localhost", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"]
    {
        assert!(lines.contains(&expected), "no {expected}");
    }
    assert_eq!(lines.iter().filter(|line| line.starts_with("IPAddressAllow")).count(), 1);
    assert!(!loopback.contains("PrivateNetwork"));
    for other in [Access::Nothing, Access::ReadHost] {
        let other = units("probe", program, other).unwrap().service;
        assert!(!other.contains("IPAddressAllow") && !other.contains("AF_INET"));
    }
}

#[test]
fn caddy_is_shown_its_socket_and_nothing_else_of_run() {
    let program = "/usr/lib/porthmos-node/probe";
    let own = units("probe", program, Access::Nothing).unwrap().service;
    let caddy = units("probe", program, Access::Caddy).unwrap().service;
    let others: Vec<&str> = own.lines().collect();
    let added: Vec<&str> = caddy.lines().filter(|line| !line.starts_with('#') && !others.contains(line)).collect();
    assert_eq!(
        added,
        [
            "UMask=0027",
            "SupplementaryGroups=porthmos-caddy",
            "TemporaryFileSystem=/run:ro",
            "BindReadOnlyPaths=/run/systemd/notify -/run/porthmos-caddy",
            "ReadWritePaths=-/var/lib/porthmos-caddy",
        ]
    );
    assert!(include_str!("../debian/porthmos-node.sysusers").contains("\ng porthmos-caddy -\n"));
}

#[test]
fn outbound_access_opens_the_network_but_link_local_and_multicast() {
    let program = "/usr/lib/porthmos-node/probe";
    let own = units("probe", program, Access::Nothing).unwrap().service;
    let out = units("probe", program, Access::Outbound).unwrap().service;
    let lines: Vec<&str> = out.lines().collect();
    for expected in
        ["IPAddressDeny=link-local multicast", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "LimitCORE=0"]
    {
        assert!(lines.contains(&expected) && !own.lines().any(|line| line == expected), "{expected}");
    }
    assert!(!out.contains("PrivateNetwork") && !out.contains("IPAddressAllow"));
}

#[test]
fn fetch_access_is_outbound_with_a_folder_in_memory_and_a_file_limit() {
    let program = "/usr/lib/porthmos-node/probe";
    let out = units("probe", program, Access::Outbound).unwrap().service;
    let fetch = units("probe", program, Access::Fetch).unwrap().service;
    let added: Vec<&str> = fetch.lines().filter(|line| !out.lines().any(|other| other == *line)).collect();
    assert_eq!(
        added,
        ["RuntimeDirectory=porthmos-module-probe", "RuntimeDirectoryMode=0700", "LimitFSIZE=32M", "OOMPolicy=continue"]
    );
    assert!(out.lines().all(|line| fetch.lines().any(|other| other == line)));
}

/// The package ships these files; they must say what `units` says.
#[test]
fn the_packaged_units_are_the_ones_units_writes() {
    let access = [
        ("discovery", Access::ReadHost),
        ("metrics", Access::Nothing),
        ("proxy", Access::Caddy),
        ("scrape", Access::Loopback),
        ("notify", Access::Outbound),
        ("checks", Access::Outbound),
        ("repo", Access::Fetch),
        ("logs", Access::Logs),
    ];
    assert_eq!(access.map(|(name, _)| name), porthmos_node::MODULES);
    for (name, access) in access {
        let units = units(name, &format!("/usr/bin/porthmos-module-{name}"), access).unwrap();
        // One sysusers file for the package: its postinst applies only the one named after it.
        assert!(include_str!("../debian/porthmos-node.sysusers").contains(&units.sysusers));
        for (file, expected) in [("service", units.service), ("socket", units.socket)] {
            let path = format!("{}/debian/porthmos-module-{name}.{file}", env!("CARGO_MANIFEST_DIR"));
            if std::env::var_os("WRITE_UNITS").is_some() {
                std::fs::write(&path, &expected).unwrap();
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), expected, "{path}; rewrite with WRITE_UNITS=1");
        }
    }
}

#[test]
fn the_nodes_unit_keeps_its_memory_off_the_disk_and_its_key_apart() {
    let lines: Vec<&str> = include_str!("../debian/porthmos-node.service").lines().collect();
    for expected in ["LimitCORE=0", "MemorySwapMax=0", "StateDirectory=porthmos-node porthmos-node-key"] {
        assert!(lines.contains(&expected), "no {expected}");
    }
}

/// The one unit that may gain privileges: rootless Docker needs the setuid `newuidmap`.
#[test]
fn only_the_build_unit_may_gain_privileges_and_it_reaches_no_private_network() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/debian");
    let mut open = Vec::new();
    for file in std::fs::read_dir(directory).unwrap() {
        let file = file.unwrap().path();
        if file.extension().is_some_and(|extension| extension == "service")
            && !std::fs::read_to_string(&file).unwrap().lines().any(|line| line == "NoNewPrivileges=yes")
        {
            open.push(file.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert_eq!(open, ["porthmos-node.porthmos-build.service"]);
    let lines: Vec<&str> = include_str!("../debian/porthmos-node.porthmos-build.service").lines().collect();
    for expected in [
        "User=porthmos-build",
        "NoNewPrivileges=no",
        "MemoryMax=2G",
        "CPUQuota=100%",
        "RuntimeMaxSec=45min",
        "KillMode=mixed",
        "IPAddressAllow=10.0.2.3",
        "ProtectSystem=strict",
    ] {
        assert!(lines.contains(&expected), "no {expected}");
    }
    assert!(lines.iter().any(|line| line.starts_with("IPAddressDeny=link-local ") && line.contains(" 10.0.0.0/8 ")));
    assert_eq!(lines.iter().filter(|line| line.starts_with("IPAddressAllow")).count(), 1);
}
