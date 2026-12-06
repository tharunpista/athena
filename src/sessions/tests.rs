use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::json;

use super::*;
use crate::cli::parse_session_id;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "athena-sess-{}-{nanos}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    /// A sessions dir that does not exist yet.
    fn store(&self) -> PathBuf {
        self.0.join("sessions")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn msgs() -> Vec<Value> {
    vec![
        json!({"role": "user", "content": "hi"}),
        json!({"role": "assistant", "content": "yo", "tool_calls": []}),
        json!({"role": "user", "content": "again"}),
    ]
}

fn set_mtime(dir: &Path, id: &str, secs: u64) {
    let file = fs::File::options()
        .write(true)
        .open(dir.join(format!("{id}.jsonl")))
        .unwrap();
    file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

#[test]
fn save_then_load_round_trips_messages_in_order() {
    let t = TempDir::new("rt");
    save_session(&t.store(), "s1", &msgs()).unwrap();
    assert_eq!(load_session(&t.store(), "s1").unwrap(), msgs());
}

#[test]
fn save_overwrites_a_prior_transcript_and_leaves_no_temp_files() {
    let t = TempDir::new("over");
    save_session(&t.store(), "s1", &msgs()).unwrap();
    save_session(&t.store(), "s1", &msgs()[..1]).unwrap();
    assert_eq!(load_session(&t.store(), "s1").unwrap().len(), 1);
    let names: Vec<_> = fs::read_dir(t.store()).unwrap().collect();
    assert_eq!(names.len(), 1);
}

#[test]
fn loading_a_missing_session_is_a_config_error_naming_the_id() {
    let t = TempDir::new("missing");
    let err = load_session(&t.store(), "ghost").unwrap_err();
    assert!(
        matches!(&err, AppError::Config(m) if m.contains("ghost")),
        "{err}"
    );
}

#[test]
fn a_corrupt_line_is_a_config_error_that_does_not_echo_file_contents() {
    let t = TempDir::new("corrupt");
    fs::create_dir_all(t.store()).unwrap();
    fs::write(
        t.store().join("bad.jsonl"),
        "{\"role\":\"user\"}\nSECRET-PAYLOAD not json\n",
    )
    .unwrap();
    let err = load_session(&t.store(), "bad").unwrap_err();
    let shown = err.to_string();
    assert!(matches!(err, AppError::Config(_)));
    assert!(
        shown.contains("bad") && !shown.contains("SECRET-PAYLOAD"),
        "{shown}"
    );
}

#[test]
fn latest_session_id_picks_the_most_recently_modified_and_breaks_ties_by_name() {
    let t = TempDir::new("latest");
    for id in ["a", "b", "c"] {
        save_session(&t.store(), id, &msgs()).unwrap();
    }
    set_mtime(&t.store(), "a", 3000);
    set_mtime(&t.store(), "b", 1000);
    set_mtime(&t.store(), "c", 3000);
    assert_eq!(latest_session_id(&t.store()).unwrap().as_deref(), Some("c"));
    set_mtime(&t.store(), "b", 9000);
    assert_eq!(latest_session_id(&t.store()).unwrap().as_deref(), Some("b"));
}

#[test]
fn latest_and_list_on_a_missing_dir_are_empty_and_create_nothing() {
    let t = TempDir::new("nodir");
    assert_eq!(latest_session_id(&t.store()).unwrap(), None);
    assert!(list_sessions(&t.store()).unwrap().is_empty());
    assert!(!t.store().exists());
}

#[test]
fn list_reports_counts_and_skips_files_that_are_not_session_ids() {
    let t = TempDir::new("list");
    save_session(&t.store(), "s1", &msgs()).unwrap();
    save_session(&t.store(), "s2", &msgs()[..1]).unwrap();
    fs::write(t.store().join("not a session.jsonl"), "{}\n").unwrap();
    fs::write(t.store().join("notes.txt"), "x").unwrap();
    let list = list_sessions(&t.store()).unwrap();
    let got: Vec<(&str, usize)> = list.iter().map(|s| (s.id.as_str(), s.messages)).collect();
    assert_eq!(got, [("s1", 3), ("s2", 1)]);
}

#[test]
fn export_wraps_id_and_messages_and_missing_is_an_error() {
    let t = TempDir::new("export");
    save_session(&t.store(), "s1", &msgs()).unwrap();
    let value = export_session(&t.store(), "s1").unwrap();
    assert_eq!(value["id"], "s1");
    assert_eq!(value["messages"].as_array().unwrap().len(), 3);
    assert!(matches!(
        export_session(&t.store(), "nope"),
        Err(AppError::Config(_))
    ));
}

#[test]
fn delete_removes_the_session_and_a_second_delete_is_a_config_error() {
    let t = TempDir::new("delete");
    save_session(&t.store(), "s1", &msgs()).unwrap();
    delete_session(&t.store(), "s1").unwrap();
    assert!(load_session(&t.store(), "s1").is_err());
    assert!(matches!(
        delete_session(&t.store(), "s1"),
        Err(AppError::Config(_))
    ));
}

#[test]
fn path_like_ids_are_rejected_before_any_file_is_touched() {
    let t = TempDir::new("traversal");
    fs::write(t.0.join("x.jsonl"), "{}\n").unwrap();
    for id in ["../x", "a/b", "..", ""] {
        assert!(
            matches!(load_session(&t.store(), id), Err(AppError::Config(_))),
            "{id}"
        );
        assert!(
            matches!(delete_session(&t.store(), id), Err(AppError::Config(_))),
            "{id}"
        );
        assert!(
            matches!(export_session(&t.store(), id), Err(AppError::Config(_))),
            "{id}"
        );
        assert!(
            matches!(
                save_session(&t.store(), id, &msgs()),
                Err(AppError::Config(_))
            ),
            "{id}"
        );
    }
    assert!(
        !t.store().exists(),
        "save must not create the dir for a bad id"
    );
    assert!(t.0.join("x.jsonl").exists());
}

#[test]
fn new_ids_are_valid_and_distinct_even_when_created_back_to_back() {
    let t = TempDir::new("ids");
    let first = new_session_id(&t.store());
    let second = new_session_id(&t.store());
    assert!(parse_session_id(&first).is_ok(), "{first}");
    assert!(parse_session_id(&second).is_ok(), "{second}");
    assert_ne!(first, second);
    assert!(!t.store().exists(), "choosing an id writes nothing");
}
