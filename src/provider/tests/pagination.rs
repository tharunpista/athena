//! Cursor pagination of model discovery against a loopback mock.

use super::super::pagination::{encode_query_value, CYCLE_NOTE, LIMIT_NOTE, MAX_PAGES};
use super::*;

const KEY: &str = "sk-test-PLANTED-0001";

fn page(ids: &[&str], tail: &str) -> String {
    let data: Vec<String> = ids
        .iter()
        .map(|id| format!("{{\"id\":\"{id}\"}}"))
        .collect();
    http(
        "200 OK",
        &format!("{{\"data\":[{}]{tail}}}", data.join(",")),
    )
}

type Listed = (
    Result<(Vec<String>, Option<&'static str>), AppError>,
    Vec<String>,
);

fn list(provider: &str, responses: Vec<String>) -> Listed {
    let (base, handle) = serve_seq(responses);
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(KEY.into());
    let listed = list_models_noted(&Route::unchecked(&agent, provider, &base), Some(&key));
    (listed, handle.join().unwrap())
}

fn request_line(head: &str) -> &str {
    head.lines().next().unwrap()
}

#[test]
fn anthropic_has_more_pages_with_after_id_on_the_second_request() {
    let first = page(&["claude-b"], ",\"has_more\":true,\"last_id\":\"claude-b\"");
    let second = page(
        &["claude-a"],
        ",\"has_more\":false,\"last_id\":\"claude-a\"",
    );
    let (listed, heads) = list("anthropic", vec![first, second]);
    let (ids, note) = listed.unwrap();
    assert_eq!(
        (ids, note),
        (vec!["claude-a".into(), "claude-b".into()], None)
    );
    assert!(request_line(&heads[0]).starts_with("GET /v1/models HTTP"));
    assert!(request_line(&heads[1]).starts_with("GET /v1/models?after_id=claude-b HTTP"));
}

#[test]
fn the_cursor_is_percent_encoded_and_the_key_never_reaches_a_query_string() {
    let odd = "m/1 &x=y#z";
    let first = page(&["a"], &format!(",\"has_more\":true,\"last_id\":\"{odd}\""));
    let (listed, heads) = list(
        "anthropic",
        vec![first, page(&["b"], ",\"has_more\":false")],
    );
    assert_eq!(listed.unwrap().0, ["a", "b"]);
    assert!(request_line(&heads[1]).contains("?after_id=m%2F1%20%26x%3Dy%23z "));
    assert_eq!(encode_query_value("Az09-._~"), "Az09-._~");
    for head in &heads {
        assert!(!request_line(head).contains(KEY), "{head}");
    }
}

#[test]
fn a_repeated_cursor_stops_paging_with_a_fixed_note() {
    let again = || page(&["x"], ",\"has_more\":true,\"last_id\":\"same\"");
    let (listed, heads) = list("anthropic", vec![again(), again()]);
    let (ids, note) = listed.unwrap();
    assert_eq!((ids, note), (vec!["x".into()], Some(CYCLE_NOTE)));
    assert_eq!(heads.len(), 2);
}

#[test]
fn paging_stops_at_ten_pages() {
    let pages: Vec<String> = (0..MAX_PAGES)
        .map(|n| {
            page(
                &[&format!("m{n:02}")],
                &format!(",\"has_more\":true,\"last_id\":\"c{n}\""),
            )
        })
        .collect();
    let (listed, heads) = list("anthropic", pages);
    let (ids, note) = listed.unwrap();
    assert_eq!((ids.len(), note), (10, Some(LIMIT_NOTE)));
    assert_eq!(heads.len(), 10);
}

#[test]
fn openai_style_cursor_tokens_use_the_name_they_came_in() {
    for name in ["next_page", "next", "next_cursor"] {
        let first = page(&["a"], &format!(",\"{name}\":\"tok 1\""));
        let (listed, heads) = list(
            "openai",
            vec![first, page(&["b"], &format!(",\"{name}\":\"\""))],
        );
        assert_eq!(listed.unwrap().0, ["a", "b"], "{name}");
        let want = format!("GET /v1/models?{name}=tok%201 HTTP");
        assert!(request_line(&heads[1]).starts_with(&want), "{}", heads[1]);
    }
}

#[test]
fn a_single_page_without_cursor_fields_makes_one_request() {
    let (listed, heads) = list("openai", vec![page(&["a"], ",\"has_more\":true")]);
    assert_eq!(listed.unwrap().0, ["a"]);
    assert_eq!(heads.len(), 1);
}

#[test]
fn a_malformed_second_page_fails_without_echoing_its_body() {
    let first = page(&["a"], ",\"has_more\":true,\"last_id\":\"a\"");
    let bad = http("200 OK", "{\"nodata\":\"TOPSECRET-BODY\"}");
    let msg = list("anthropic", vec![first, bad])
        .0
        .unwrap_err()
        .to_string();
    assert!(
        !msg.contains("TOPSECRET-BODY") && !msg.contains(KEY),
        "{msg}"
    );
}
