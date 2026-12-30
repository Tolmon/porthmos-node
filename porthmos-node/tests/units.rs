use porthmos_node::module::units;

#[test]
fn a_unit_gives_a_module_its_own_user_its_limits_and_no_network() {
    let units = units("probe", "/usr/lib/porthmos-node/probe").unwrap();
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
        assert!(units(name, program).is_err(), "{name:?}");
    }
    assert!(units("abcdefghijklmno", program).is_ok());
    for program in
        ["module", "/bin/sh", "/usr/bin/a b", "/usr/bin/a\nUser=root", "/usr/../bin/sh", "/usr/bin/%h", "+/usr/bin/a"]
    {
        assert!(units("a", program).is_err(), "{program:?}");
    }
}

#[test]
fn the_nodes_unit_keeps_its_memory_off_the_disk_and_its_key_apart() {
    let lines: Vec<&str> = include_str!("../debian/porthmos-node.service").lines().collect();
    for expected in ["LimitCORE=0", "MemorySwapMax=0", "StateDirectory=porthmos-node porthmos-node-key"] {
        assert!(lines.contains(&expected), "no {expected}");
    }
}
