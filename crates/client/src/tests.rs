use std::sync::Arc;

use porthmos_exec::FakeExec;

use super::*;

const HELLO: &str =
    r#"{"type":"hello","api_versions":{"start":1,"end":1},"product_version":"porthmos-node 1","capabilities":["x"]}"#;

fn says(exec: &FakeExec, stdout: &str) {
    exec.push(Ok(CommandOutput { stdout: stdout.into(), stderr: Vec::new(), status: Some(0) }));
}

fn server(answers: &[&str]) -> Arc<FakeExec> {
    let exec = FakeExec::new();
    for answer in answers {
        says(&exec, &format!("{HELLO}\n{answer}\n"));
    }
    exec
}

#[tokio::test]
async fn pages_are_followed_until_the_last_a_cut_or_the_most() {
    for (answers, max, whole) in [(["1", "last"], 5, true), (["1", "cut"], 5, false), (["1", "2"], 2, false)] {
        let exec = server(&answers);
        let client = Client::new(exec.as_ref(), "test 1");
        let mut read = Vec::new();
        let done = client
            .pages(
                Some("x"),
                max,
                |after: Option<String>| Some(after.unwrap_or_else(|| "0".into()).into_bytes()),
                |line| {
                    let line = String::from_utf8(line.to_vec()).ok()?;
                    read.push(line.clone());
                    Some(match line.as_str() {
                        "last" => Page::Last,
                        "cut" => Page::Cut,
                        _ => Page::More(line),
                    })
                },
            )
            .await;
        assert_eq!(done, Ok(whole));
        assert_eq!(read, answers);
        let sent = exec.calls().remove(1);
        assert_eq!(sent.command, bridge());
        assert!(sent.input.ends_with(b"\n1\n"), "the cursor is asked from");
    }
}

#[tokio::test]
async fn a_question_without_an_answer_says_why() {
    let refused = r#"{"type":"refused","code":"node.denied"}"#;
    let long = "x".repeat(MAX_MESSAGE_BYTES + 1);
    let cases = [
        (refused, "x", Failure::Refused("node.denied".into())),
        ("{}", "y", Failure::NotOffered),
        (long.as_str(), "x", Failure::NoAnswer),
    ];
    for (answer, capability, failure) in cases {
        let exec = server(&[answer]);
        let asked = Client::new(exec.as_ref(), "test 1").ask(Some(capability), b"{}").await;
        assert_eq!(asked, Err(failure));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn the_socket_carries_both_ways_and_tells_a_missing_node() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    let folder = tempfile::tempdir().unwrap();
    let socket = Socket(folder.path().join("node.sock"));
    assert_eq!(Client::new(&socket, "test 1").hello().await, Err(Unusable::Absent));

    let listener = UnixListener::bind(&socket.0).unwrap();
    let node = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut sent = String::new();
        client.read_to_string(&mut sent).await.unwrap();
        client.write_all(format!("{HELLO}\n{{}}\n").as_bytes()).await.unwrap();
        sent
    });
    let reply = Client::new(&socket, "test 1").exchange(b"question").await.expect("a reply");
    assert_eq!(reply.hello().expect("a hello").product_version, "porthmos-node 1");
    assert_eq!(reply.answer(), Some(&b"{}"[..]));
    assert!(node.await.unwrap().ends_with("\nquestion\n"));
}
