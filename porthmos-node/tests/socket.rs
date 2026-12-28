use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use nix::unistd::{Uid, User};
use porthmos_api::{Hello, MAX_MESSAGE_BYTES, Message, decode, encode};
use porthmos_error::Error;
use porthmos_ops::{Subject, SubjectKind};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

const LIMIT: Duration = Duration::from_secs(5);

fn line(message: &Message) -> Vec<u8> {
    let mut bytes = encode(message).unwrap();
    bytes.push(b'\n');
    bytes
}

fn hello() -> Vec<u8> {
    line(&Message::Hello(Hello::new("porthmos 0.1.0")))
}

/// What the Node sends back and how it ends, when a peer sends `bytes` and then stops writing.
async fn exchange(bytes: &[u8]) -> (Vec<u8>, Result<(), Error>) {
    let (mut peer, node) = UnixStream::pair().unwrap();
    let task = tokio::spawn(porthmos_node::handle(node, LIMIT));
    // The Node may close before it has read everything.
    let _ = peer.write_all(bytes).await;
    let _ = peer.shutdown().await;
    let mut reply = Vec::new();
    let _ = peer.read_to_end(&mut reply).await;
    (reply, task.await.unwrap())
}

async fn refusal(bytes: &[u8]) -> String {
    exchange(bytes).await.1.unwrap_err().code.into_owned()
}

fn me() -> String {
    User::from_uid(Uid::effective()).unwrap().unwrap().name
}

fn asking(subject: Subject) -> Vec<u8> {
    [hello(), line(&Message::Asking { subject })].concat()
}

#[tokio::test]
async fn an_oversized_message_is_refused_without_a_reply() {
    let (reply, end) = exchange(&vec![b' '; MAX_MESSAGE_BYTES + 100]).await;
    assert_eq!(end.unwrap_err().code, "api.message_too_large");
    assert!(reply.is_empty());
}

#[tokio::test]
async fn a_malformed_or_unterminated_message_is_refused_without_a_reply() {
    for bytes in [&b"not json\n"[..], b"{\"type\":\"shell\"}\n", b"\n", &hello()[..10], &hello()[..hello().len() - 1]] {
        let (reply, end) = exchange(bytes).await;
        assert_eq!(end.unwrap_err().code, "api.invalid_message", "{bytes:?}");
        assert!(reply.is_empty());
    }
}

#[tokio::test]
async fn a_wrong_version_gets_our_hello_and_is_refused() {
    let newer = Hello { api_versions: 7..=9, ..Hello::new("porthmos 9.0.0") };
    let (reply, end) = exchange(&line(&Message::Hello(newer))).await;
    assert_eq!(end.unwrap_err().code, "api.peer_too_new");
    assert!(matches!(decode(reply.trim_ascii_end()), Ok(Message::Hello(_))));
}

#[tokio::test]
async fn the_first_message_must_be_hello() {
    let message = line(&Message::Asking { subject: Subject::user(me()) });
    assert_eq!(refusal(&message).await, "node.hello_expected");
    assert_eq!(refusal(&[hello(), hello()].concat()).await, "node.unexpected_message");
}

#[tokio::test]
async fn a_peer_claiming_roles_is_refused() {
    let subject = Subject::user(me()).with_roles(["owner"]);
    let message = serde_json::to_vec(&Message::Asking { subject }).unwrap();
    assert_eq!(refusal(&[hello(), message, b"\n".to_vec()].concat()).await, "api.invalid_message");
}

#[tokio::test]
async fn a_peer_cannot_claim_to_be_someone_else() {
    let me = me();
    for claim in [
        Subject::user(format!("not-{me}")),
        Subject::system(),
        Subject::new(SubjectKind::ApiClient, &me),
        Subject::user(&me).on_behalf_of("ann"),
        Subject::user(&me).on_device("laptop"),
    ] {
        assert_eq!(refusal(&asking(claim.clone())).await, "node.identity_mismatch", "{claim:?}");
    }
}

#[tokio::test]
async fn hello_is_answered_and_the_true_identity_accepted() {
    let (reply, end) = exchange(&asking(Subject::user(me()))).await;
    end.unwrap();
    let Ok(Message::Hello(hello)) = decode(reply.trim_ascii_end()) else { panic!("{reply:?}") };
    assert!(hello.product_version.starts_with("porthmos-node "));
}

#[tokio::test]
async fn a_silent_or_slow_peer_is_cut_off() {
    for sent in [Vec::new(), b"{".to_vec(), hello()] {
        let (mut peer, node) = UnixStream::pair().unwrap();
        peer.write_all(&sent).await.unwrap();
        let end = porthmos_node::handle(node, Duration::from_millis(50)).await;
        assert_eq!(end.unwrap_err().code, "node.timeout");
    }
}

fn private_dir(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
    dir
}

#[tokio::test]
async fn the_socket_is_closed_to_other_users() {
    let dir = private_dir(0o750);
    let path = dir.path().join("node.sock");
    let _listener = porthmos_node::bind(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o660);
}

#[tokio::test]
async fn a_directory_open_to_others_is_refused() {
    for mode in [0o755, 0o770, 0o701] {
        let dir = private_dir(mode);
        assert!(porthmos_node::bind(&dir.path().join("node.sock")).is_err(), "{mode:o}");
    }
}

#[tokio::test]
async fn a_stale_socket_is_replaced_but_not_a_live_one_or_a_file() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.sock");
    let first = porthmos_node::bind(&path).unwrap();
    assert!(porthmos_node::bind(&path).is_err());
    drop(first);
    porthmos_node::bind(&path).unwrap();
    let file = dir.path().join("file");
    fs::write(&file, "keep").unwrap();
    assert!(porthmos_node::bind(&file).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
}

#[tokio::test]
async fn a_served_socket_answers_after_refusing_a_peer() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.sock");
    tokio::spawn(porthmos_node::serve::<()>(porthmos_node::bind(&path).unwrap(), LIMIT));
    for (sent, answered) in [(b"junk\n".to_vec(), false), (hello(), true)] {
        let mut peer = UnixStream::connect(&path).await.unwrap();
        peer.write_all(&sent).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = peer.read_to_end(&mut reply).await;
        assert_eq!(!reply.is_empty(), answered);
    }
}
