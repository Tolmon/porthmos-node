#![cfg(target_os = "linux")]

use std::{sync::Arc, time::Duration};

use porthmos_exec::{Command, CommandOutput, Exec};
use porthmos_monitor::{
    Check, CheckKind, CheckOutcome, ContainerRef, ContainerVerb, LineSplitter, LogSource, Nice, Parsed,
    ParsedContainers, ParsedPorts, ParsedServices, Privilege, READ_AUTHORIZED_KEYS, ResourceKind, SHELL_COMMAND,
    Signal, SudoFallback, Token, change_script, check_script, container_command, containers_command, log_script, parse,
    parse_check, parse_containers, parse_ports, parse_resources, parse_services, parse_stats, ports_command,
    probe_command, renice_command, resources_command, services_command, signal_command, stats_command,
    write_authorized_keys_command,
};
use porthmos_ssh::{SshExec, testing::SshServer};
use tokio::{io::AsyncReadExt, time::timeout};

const FAKE_DOCKER: &str = r#"docker() {
  case $1 in
    ps) printf 'abc\tweb\tnginx\trunning\tUp\t\tnull\n' ;;
    volume) printf 'data\tlocal\n' ;;
    stats) printf 'abc\t1%%\t2MiB / 4MiB\t50%%\n' ;;
    restart) echo "restarted $2" ;;
  esac
}
"#;

async fn connect() -> (SshServer, SshExec) {
    let server = SshServer::start(Default::default()).await;
    let exec = SshExec::new(Arc::new(server.session().await));
    (server, exec)
}

async fn run(exec: &SshExec, script: &str) -> CommandOutput {
    let shell = Command::shell(SHELL_COMMAND);
    timeout(Duration::from_secs(60), exec.run_with_input(&shell, script.as_bytes()))
        .await
        .expect("the script ends")
        .unwrap()
}

#[tokio::test]
async fn the_probe_services_and_ports_scripts_read_a_real_server() {
    let (server, exec) = connect().await;
    let token = Token::new();

    let output = run(&exec, &probe_command(&token)).await;
    assert!(matches!(parse(&output.stdout, &token, None, Duration::ZERO), Parsed::Linux { .. }));

    let output = run(&exec, &services_command(&token)).await;
    let services = parse_services(&output.stdout, &token);
    assert!(matches!(services, ParsedServices::Linux(_) | ParsedServices::NoInit), "{services:?}");

    let output = run(&exec, &ports_command(&token)).await;
    let ParsedPorts::Linux(ports) = parse_ports(&output.stdout, &token) else { panic!("not read") };
    let own = format!(":{}", server.target().port);
    assert!(ports.listening.iter().any(|socket| socket.local.ends_with(&own)), "{:?}", ports.listening);
}

#[tokio::test]
async fn the_port_check_script_finds_the_listening_server() {
    let (server, exec) = connect().await;
    let check = Check::new(CheckKind::Port, "127.0.0.1", &server.target().port.to_string()).unwrap();

    let output = run(&exec, &check_script(&check)).await;

    let outcome = parse_check(&check, &output.stdout);
    assert!(matches!(outcome, Some(CheckOutcome::Open { .. })), "{outcome:?}");
}

#[tokio::test]
async fn the_docker_scripts_run_against_a_stand_in_docker() {
    let (_server, exec) = connect().await;
    let token = Token::new();
    let with_docker = |script: String| format!("{FAKE_DOCKER}{script}\n");

    let output = run(&exec, &with_docker(containers_command(&token, SudoFallback::Never))).await;
    let ParsedContainers::Linux(snapshot) = parse_containers(&output.stdout, &token) else { panic!("not listed") };
    assert_eq!(snapshot.containers[0].name, "web");

    let output = run(&exec, &with_docker(resources_command(&token, ResourceKind::Volumes))).await;
    let list = parse_resources(&output.stdout, &token, ResourceKind::Volumes);
    assert!(format!("{list:?}").contains("data"), "{list:?}");

    let output = run(&exec, &with_docker(stats_command(Privilege::Direct))).await;
    assert_eq!(parse_stats(&output.stdout)[0].cpu, "1%");

    let container = ContainerRef::new("abc").unwrap();
    let restart = container_command(ContainerVerb::Restart, &container, Privilege::Direct);
    let output = run(&exec, &with_docker(change_script(&restart))).await;
    assert_eq!(output.stdout, b"restarted abc\n");
}

#[tokio::test]
async fn the_process_commands_change_a_real_process() {
    let (_server, exec) = connect().await;
    let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();

    let renice = renice_command(child.id(), Nice::new(5).unwrap()).unwrap();
    assert_eq!(run(&exec, &change_script(&renice)).await.status, Some(0));
    let kill = signal_command(child.id(), Signal::Kill).unwrap();
    assert_eq!(run(&exec, &change_script(&kill)).await.status, Some(0));

    assert!(!child.wait().unwrap().success());
}

#[tokio::test]
async fn authorized_keys_are_written_and_read_back() {
    let (_server, exec) = connect().await;
    let text = "ssh-ed25519 AAAA one\n'quoted' $HOME\n";

    let written = exec.run(&Command::shell(write_authorized_keys_command(text))).await.unwrap();
    assert_eq!(written.status, Some(0), "{}", String::from_utf8_lossy(&written.stderr));

    let read = exec.run(&Command::shell(READ_AUTHORIZED_KEYS)).await.unwrap();
    assert_eq!(read.stdout, text.as_bytes());
}

#[tokio::test]
async fn a_followed_log_file_streams_its_lines() {
    let (_server, exec) = connect().await;
    run(&exec, "printf 'first\\nsecond\\n' > \"$HOME/app.log\"").await;
    let script = log_script(&LogSource::File("~/app.log".into()), 10).unwrap();

    let mut stream = exec.open_stream(&Command::shell(SHELL_COMMAND), script.as_bytes()).await.unwrap();
    let mut splitter = LineSplitter::new();
    let mut lines = Vec::new();
    let mut buffer = [0; 1024];
    while lines.len() < 2 {
        let count = timeout(Duration::from_secs(20), stream.output.read(&mut buffer)).await.unwrap().unwrap();
        assert!(count > 0, "the stream ended early: {lines:?}");
        splitter.feed(&buffer[..count], &mut lines);
    }

    assert_eq!(lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>(), ["first", "second"]);
}
