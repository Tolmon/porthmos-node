use std::time::Duration;

use porthmos_exec::{Command, CommandOutput, Exec, FakeExec, StreamEnd};
use porthmos_monitor::{
    Check, CheckKind, CheckOutcome, ContainerRef, LineSplitter, LogSource, Parsed, ParsedContainers, ParsedPorts,
    ParsedServices, Privilege, READ_AUTHORIZED_KEYS, ResourceKind, SHELL_COMMAND, SudoFallback, Token, check_script,
    containers_command, log_script, parse, parse_check, parse_containers, parse_ports, parse_resources, parse_services,
    parse_stats, ports_command, probe_command, resources_command, services_command, stats_command,
};
use tokio::io::AsyncReadExt;

fn token() -> Token {
    Token::from_hex("00112233445566778899aabbccddeeff").unwrap()
}

fn marked(fixture: &str) -> String {
    fixture.replace("@@T:", &format!("@@{}:", token().as_str()))
}

async fn through_fake(command: Command, script: &str, answer: &str) -> Vec<u8> {
    let exec = FakeExec::new();
    exec.push(Ok(CommandOutput { stdout: answer.as_bytes().to_vec(), stderr: Vec::new(), status: Some(0) }));
    let output = exec.run_with_input(&command, script.as_bytes()).await.unwrap();
    assert_eq!(exec.calls()[0].command, command);
    assert_eq!(exec.calls()[0].input, script.as_bytes());
    output.stdout
}

async fn scripted(script: String, answer: &str) -> Vec<u8> {
    through_fake(Command::shell(SHELL_COMMAND), &script, answer).await
}

#[tokio::test]
async fn the_probe_services_and_ports_readers_parse_what_the_exec_returns() {
    let output = scripted(probe_command(&token()), &marked(include_str!("fixtures/debian.txt"))).await;
    assert!(matches!(parse(&output, &token(), None, Duration::ZERO), Parsed::Linux { .. }));

    let output = scripted(services_command(&token()), &marked(include_str!("fixtures/services_debian.txt"))).await;
    assert!(matches!(parse_services(&output, &token()), ParsedServices::Linux(_)));

    let output = scripted(ports_command(&token()), &marked(include_str!("fixtures/ports_debian.txt"))).await;
    assert!(matches!(parse_ports(&output, &token()), ParsedPorts::Linux(_)));
}

#[tokio::test]
async fn the_check_reader_parses_what_the_exec_returns() {
    let check = Check::new(CheckKind::Port, "example.org", "443").unwrap();

    let output = scripted(check_script(&check), "@porthmos bash 0 1000000 3000000\n").await;

    assert_eq!(parse_check(&check, &output), Some(CheckOutcome::Open { millis: Some(2) }));
}

#[tokio::test]
async fn the_docker_readers_parse_what_the_exec_returns() {
    let answer =
        marked("@@T:os\nLinux\n@@T:access\ndirect\n@@T:containers\nabc\tweb\tnginx\trunning\tUp\t\tnull\n@@T:end\n");
    let output = scripted(containers_command(&token(), SudoFallback::Never), &answer).await;
    let ParsedContainers::Linux(snapshot) = parse_containers(&output, &token()) else { panic!("not listed") };
    assert_eq!(snapshot.containers[0].name, "web");

    let answer = marked("@@T:os\nLinux\n@@T:access\ndirect\n@@T:resources\ndata\tlocal\n@@T:end\n");
    let output = scripted(resources_command(&token(), ResourceKind::Volumes), &answer).await;
    let list = parse_resources(&output, &token(), ResourceKind::Volumes);
    assert!(format!("{list:?}").contains("data"), "{list:?}");

    let command = Command::shell(stats_command(Privilege::Direct));
    let output = through_fake(command, "", "abc\t1%\t2MiB / 4MiB\t50%\n").await;
    assert_eq!(parse_stats(&output)[0].id, ContainerRef::new("abc").unwrap());
}

#[tokio::test]
async fn the_authorized_keys_read_goes_through_the_exec() {
    let output = through_fake(Command::shell(READ_AUTHORIZED_KEYS), "", "ssh-ed25519 AAAA one\n").await;

    assert_eq!(output, b"ssh-ed25519 AAAA one\n");
}

#[tokio::test]
async fn followed_log_output_is_split_into_lines() {
    let script = log_script(&LogSource::File("/var/log/syslog".into()), 10).unwrap();
    let exec = FakeExec::new();
    exec.push_stream(b"first\nsecond\n".to_vec(), StreamEnd { status: Some(0), stderr: Vec::new() });

    let mut stream = exec.open_stream(&Command::shell(SHELL_COMMAND), script.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    stream.output.read_to_end(&mut bytes).await.unwrap();
    let mut lines = Vec::new();
    LineSplitter::new().feed(&bytes, &mut lines);

    assert_eq!(lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>(), ["first", "second"]);
    assert_eq!(exec.calls()[0].input, script.as_bytes());
}
