use serde_json::{Value, json};

use super::*;

pub(in crate::local::agent) const ENDPOINT: &str = "https://models.example/v1/chat/completions";
pub(in crate::local::agent) const MODEL_A: &str = "example-model-a";
pub(in crate::local::agent) const MODEL_B: &str = "example-model-b";

/// Two models: the first for every role, the second for batch contributor
/// work only, with a header of its own and two requests at a time.
pub(in crate::local::agent) fn list() -> Value {
    json!({
        "version": 1,
        "endpoint": ENDPOINT,
        "models": [
            {"id": MODEL_A, "roles": ["interactive", "contributor", "teacher"]},
            {"id": MODEL_B, "roles": ["contributor"],
             "headers": {"X-Example-Route": "batch"}, "max_in_flight": 2},
        ],
    })
}

pub(in crate::local::agent) fn models(value: &Value) -> Models {
    Models::parse(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn refusal(value: &Value) -> String {
    Models::parse(&serde_json::to_vec(value).unwrap())
        .unwrap_err()
        .0
}

fn header(name: &str, value: Value) -> Value {
    let mut headers = serde_json::Map::new();
    headers.insert(name.into(), value);
    Value::Object(headers)
}

fn with(change: impl FnOnce(&mut Value)) -> Value {
    let mut value = list();
    change(&mut value);
    value
}

#[test]
fn a_list_keeps_file_order_roles_headers_and_request_limits() {
    let models = models(&list());
    assert_eq!(models.endpoint().url(), ENDPOINT);
    assert_eq!(models.endpoint().protocol(), "=https");
    assert_eq!(models.key_file(), None);
    for role in ModelRole::ALL {
        assert_eq!(models.key_file_for(role), None);
    }
    assert_eq!(models.max_in_flight(), None);
    let ids: Vec<_> = models.models().iter().map(Model::id).collect();
    assert_eq!(ids, [MODEL_A, MODEL_B]);
    let [first, second] = models.models() else {
        panic!("two models");
    };
    for role in ModelRole::ALL {
        assert!(first.has(role));
    }
    assert!(second.has(ModelRole::Contributor));
    assert!(!second.has(ModelRole::Interactive) && !second.has(ModelRole::Teacher));
    assert!(first.contributes() && second.contributes());
    assert_eq!(first.max_in_flight(), 1);
    assert_eq!(second.max_in_flight(), 2);
    assert!(first.headers().is_empty());
    assert_eq!(
        second.headers(),
        [("X-Example-Route".to_owned(), "batch".to_owned())]
    );
    assert_eq!(models.model(MODEL_B), Some(second));
    assert_eq!(models.model("example-model-c"), None);

    let teacher = self::models(&with(|value| {
        value["models"] = json!([{"id": MODEL_A, "roles": ["teacher"], "max_in_flight": 8}]);
    }));
    assert!(!teacher.models()[0].contributes());
    assert_eq!(teacher.models()[0].max_in_flight(), 8);
}

#[test]
fn unknown_missing_and_repeated_fields_refuse_the_file_by_name() {
    let message = refusal(&with(|value| value["budget"] = json!(4)));
    assert!(message.contains("unknown field `budget`"), "{message}");
    let message = refusal(&with(|value| value["models"][1]["price"] = json!(1)));
    assert!(message.contains("`models[1]`"), "{message}");
    assert!(message.contains("unknown field `price`"), "{message}");
    for field in ["version", "endpoint", "models"] {
        let message = refusal(&with(|value| {
            value.as_object_mut().unwrap().remove(field);
        }));
        assert!(message.contains(&format!("`{field}`")), "{message}");
    }
    for field in ["id", "roles"] {
        let message = refusal(&with(|value| {
            value["models"][0].as_object_mut().unwrap().remove(field);
        }));
        assert!(message.contains(&format!("`{field}`")), "{message}");
    }
    for version in [json!(2), json!(0), json!("1"), json!(1.5)] {
        let message = refusal(&with(|value| value["version"] = version.clone()));
        assert!(message.contains("`version`"), "{message}");
    }
    let repeated = format!(
        r#"{{"version":1,"endpoint":"{ENDPOINT}","endpoint":"{ENDPOINT}","models":[{{"id":"{MODEL_A}","roles":["teacher"]}}]}}"#
    );
    let message = Models::parse(repeated.as_bytes()).unwrap_err().0;
    assert!(message.contains("repeats a field name"), "{message}");
    let message = Models::parse(b"{\"version\":1,").unwrap_err().0;
    assert!(message.contains("not valid JSON"), "{message}");
    let message = Models::parse(b"[]").unwrap_err().0;
    assert!(message.contains("one JSON object"), "{message}");

    // The person sees the field and how to fix or remove the file.
    let Failure::StatusRead { code, hint, .. } = Invalid(message).failure() else {
        panic!("status refusal");
    };
    assert_eq!(code, Code::InvalidArgument);
    assert!(
        hint.starts_with("models.json must hold one JSON object."),
        "{hint}"
    );
    assert!(hint.contains("remove it to turn the built-in model client off"));
}

#[test]
fn endpoints_are_https_or_http_on_the_loopback_names() {
    for url in [
        ENDPOINT,
        "https://models.example:8443/v1/chat/completions",
        "https://192.0.2.10/v1/chat/completions",
        "https://[2001:db8::1]/v1/chat/completions",
        "https://models.example/deployments/a-b/chat/completions?version=2024-01-01",
        "https://models.example/v1/chat%2Dcompletions",
        "http://127.0.0.1:8080/v1/chat/completions",
        "http://localhost:11434/v1/chat/completions",
        "http://LOCALHOST/v1/chat/completions",
        "http://[::1]:8000/v1/chat/completions",
    ] {
        let models = models(&with(|value| value["endpoint"] = json!(url)));
        assert_eq!(models.endpoint().url(), url);
        let https = url.starts_with("https://");
        assert_eq!(
            models.endpoint().protocol(),
            if https { "=https" } else { "=http" }
        );
    }
    for url in [
        "http://models.example/v1/chat/completions",
        "http://192.0.2.10/v1/chat/completions",
        "http://127.0.0.2/v1/chat/completions",
        "http://[::2]/v1/chat/completions",
        "ftp://models.example/v1/chat/completions",
        "models.example/v1/chat/completions",
        "https://user@models.example/v1/chat/completions",
        "https://models.example",
        "https://models.example?x=1",
        "https:///v1/chat/completions",
        "https://models.example/v1/chat/completions#fragment",
        "https://models.example/v1/chat completions",
        "https://models.example/v1/{chat}",
        "https://models.example/v1/%zz",
        "https://models.example/v1/caf\u{e9}",
        "https://models.example:0/v1",
        "https://models.example:65536/v1",
        "https://models.example:/v1",
        "https://models.example:+80/v1",
        "https://-models.example/v1",
        "https://models_example/v1",
        "https://[::1%25lo]/v1",
        "https://[::1]x/v1",
        "http://[::1/chat",
        "https://[::1/chat",
        "https://models.example/v1#part",
        "https://models.example/a/../chat",
        "https://models.example/a/./chat",
        "https://models.example/a/%2e%2E/chat",
        "https://models.example/a/.%2e/chat",
        "https://models.example/v1/..",
    ] {
        let message = refusal(&with(|value| value["endpoint"] = json!(url)));
        assert!(message.contains("`endpoint`"), "{url}: {message}");
    }
    let long = format!("https://models.example/{}", "a".repeat(MAX_ENDPOINT_BYTES));
    assert!(refusal(&with(|value| value["endpoint"] = json!(long))).contains("longer than"));
}

#[test]
fn model_ids_roles_and_request_limits_have_fixed_bounds() {
    let longest = "m".repeat(MAX_ID_BYTES);
    let models = models(&with(|value| value["models"][0]["id"] = json!(longest)));
    assert_eq!(models.models()[0].id(), longest);
    for id in [
        json!(""),
        json!("m".repeat(MAX_ID_BYTES + 1)),
        json!("example-model:tag"),
        json!("example model"),
        json!("example-model-\u{e9}"),
        json!(7),
        json!("auto"),
        json!("off"),
        json!("Auto"),
        json!("OFF"),
    ] {
        let message = refusal(&with(|value| value["models"][0]["id"] = id.clone()));
        assert!(message.contains("`models[0].id`"), "{message}");
    }
    let message = refusal(&with(|value| value["models"][1]["id"] = json!(MODEL_A)));
    assert!(message.contains("`models[1].id` repeats"), "{message}");

    for count in [0, MAX_MODELS + 1] {
        let entries: Vec<_> = (0..count)
            .map(|index| json!({"id": format!("example-model-{index}"), "roles": ["teacher"]}))
            .collect();
        let message = refusal(&with(|value| value["models"] = json!(entries)));
        assert!(message.contains("1 to 16 models"), "{message}");
    }

    for roles in [
        json!([]),
        json!(["admin"]),
        json!(["teacher", "teacher"]),
        json!("teacher"),
    ] {
        let message = refusal(&with(|value| value["models"][0]["roles"] = roles.clone()));
        assert!(message.contains("`models[0].roles`"), "{message}");
    }

    for limit in [json!(0), json!(9), json!(1.5), json!("2"), json!(-1)] {
        let message = refusal(&with(|value| {
            value["models"][0]["max_in_flight"] = limit.clone();
        }));
        assert!(message.contains("`models[0].max_in_flight`"), "{message}");
    }
}

#[test]
fn headers_are_bounded_reserved_names_refused_and_values_never_shown() {
    let many: serde_json::Map<_, _> = (0..=MAX_HEADERS)
        .map(|index| (format!("X-Example-{index}"), json!("v")))
        .collect();
    let message = refusal(&with(|value| value["models"][0]["headers"] = json!(many)));
    assert!(message.contains("at most 8 headers"), "{message}");

    for name in [
        "Authorization",
        "host",
        "Content-Length",
        "ACCEPT",
        "Content-Type",
        "Idempotency-Key",
        "Expect",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Authorization",
    ] {
        let message = refusal(&with(|value| {
            value["models"][0]["headers"] = header(name, json!("secret-value"));
        }));
        assert!(message.contains("may not set"), "{name}: {message}");
        assert!(!message.contains("secret-value"));
    }
    for name in ["X Example", "", "X-Example:", "X-\u{e9}"] {
        let message = refusal(&with(|value| {
            value["models"][0]["headers"] = header(name, json!("secret-value"));
        }));
        assert!(message.contains("has a name"), "{message}");
        assert!(!message.contains("secret-value"));
    }
    let message = refusal(&with(|value| {
        value["models"][0]["headers"] = json!({"X-Example": "a", "x-example": "b"});
    }));
    assert!(message.contains("twice"), "{message}");
    for bad in [
        json!(""),
        json!(" secret-value"),
        json!("secret-value "),
        json!("secret\tvalue"),
        json!("secret\r\nvalue"),
        json!("secret-valu\u{e9}"),
        json!("s".repeat(MAX_HEADER_VALUE_BYTES + 1)),
        json!(1),
    ] {
        let message = refusal(&with(|value| {
            value["models"][0]["headers"] = header("X-Example", bad.clone());
        }));
        assert!(
            message.contains("`models[0].headers.X-Example`"),
            "{message}"
        );
        assert!(!message.contains("secret"), "{message}");
    }
    let message = refusal(&with(|value| value["models"][0]["headers"] = json!(["X"])));
    assert!(message.contains("must be an object"), "{message}");
}

#[test]
fn key_files_are_absolute_paths_without_relative_parts() {
    #[cfg(unix)]
    let (good, bad) = (
        "/keys/model-key",
        [
            "keys/model-key",
            "/keys/../model-key",
            "/keys/./model-key",
            "/keys/",
            "/",
        ],
    );
    #[cfg(windows)]
    let (good, bad) = (
        r"C:\keys\model-key",
        [
            r"keys\model-key",
            r"C:\keys\..\model-key",
            r"C:\keys\.\model-key",
            r"C:\keys\",
            r"\keys\model-key",
        ],
    );
    let models = models(&with(|value| value["key_file"] = json!(good)));
    assert_eq!(models.key_file(), Some(Path::new(good)));
    for path in bad {
        let message = refusal(&with(|value| value["key_file"] = json!(path)));
        assert!(message.contains("`key_file`"), "{path}: {message}");
    }
    let message = refusal(&with(|value| value["key_file"] = json!(null)));
    assert!(message.contains("`key_file`"), "{message}");
}

#[test]
fn key_files_name_one_key_per_role_in_place_of_the_shared_key_file() {
    #[cfg(unix)]
    let (shared, teacher, contributor, relative) = (
        "/keys/model-key",
        "/keys/teacher-key",
        "/keys/contributor-key",
        "keys/teacher-key",
    );
    #[cfg(windows)]
    let (shared, teacher, contributor, relative) = (
        r"C:\keys\model-key",
        r"C:\keys\teacher-key",
        r"C:\keys\contributor-key",
        r"keys\teacher-key",
    );
    let both = models(&with(|value| {
        value["key_file"] = json!(shared);
        value["key_files"] = json!({"teacher": teacher});
    }));
    assert_eq!(
        both.key_file_for(ModelRole::Teacher),
        Some(Path::new(teacher))
    );
    // A role without its own entry keeps the shared key file.
    for role in [ModelRole::Interactive, ModelRole::Contributor] {
        assert_eq!(both.key_file_for(role), Some(Path::new(shared)));
    }
    // Without a shared key file, a role without an entry sends no key.
    let split = models(&with(|value| {
        value["key_files"] = json!({"teacher": teacher, "contributor": contributor});
    }));
    assert_eq!(split.key_file(), None);
    assert_eq!(
        split.key_file_for(ModelRole::Contributor),
        Some(Path::new(contributor))
    );
    assert_eq!(
        split.key_file_for(ModelRole::Teacher),
        Some(Path::new(teacher))
    );
    assert_eq!(split.key_file_for(ModelRole::Interactive), None);

    for (paths, field) in [
        (json!({"teacher": relative}), "`key_files.teacher`"),
        (json!({"contributor": null}), "`key_files.contributor`"),
        (json!({"admin": teacher}), "`key_files` may name only"),
        (json!({}), "`key_files` must name at least one role"),
        (json!([teacher]), "`key_files` must be an object"),
    ] {
        let message = refusal(&with(|value| value["key_files"] = paths.clone()));
        assert!(message.contains(field), "{paths}: {message}");
        assert!(!message.contains("teacher-key"), "{message}");
    }
    let repeated = format!(
        r#"{{"version":1,"endpoint":"{ENDPOINT}","key_files":{{"teacher":"{}","teacher":"{}"}},"models":[{{"id":"{MODEL_A}","roles":["teacher"]}}]}}"#,
        teacher.replace('\\', "\\\\"),
        shared.replace('\\', "\\\\"),
    );
    let message = Models::parse(repeated.as_bytes()).unwrap_err().0;
    assert!(message.contains("repeats a field name"), "{message}");
}

#[test]
fn a_list_wide_request_limit_is_optional_and_bounded() {
    let largest = MAX_IN_FLIGHT * MAX_MODELS as u64;
    for limit in [1, largest] {
        let models = models(&with(|value| value["max_in_flight"] = json!(limit)));
        assert_eq!(models.max_in_flight(), Some(limit as usize));
    }
    for limit in [
        json!(0),
        json!(largest + 1),
        json!(1.5),
        json!("1"),
        json!(-1),
        json!(null),
    ] {
        let message = refusal(&with(|value| value["max_in_flight"] = limit.clone()));
        assert!(message.starts_with("`max_in_flight` must be"), "{message}");
    }
}

#[cfg(unix)]
#[test]
fn the_list_is_read_only_through_the_private_config_reader() {
    use std::{io::Write, os::unix::fs::PermissionsExt};

    use crate::local::agent::tests::{TestTree, put};

    let tree = TestTree::new();
    let config = tree.root();
    assert_eq!(Models::read(&config).unwrap(), None);
    let bytes = serde_json::to_vec(&list()).unwrap();
    put(&config, FILE, &bytes);
    assert_eq!(Models::read(&config).unwrap(), Some(models(&list())));

    let path = tree.0.join(FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Models::read(&config).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let alias = tree.0.join("models-alias.json");
    std::fs::hard_link(&path, &alias).unwrap();
    assert!(Models::read(&config).is_err());
    std::fs::remove_file(&alias).unwrap();

    std::fs::rename(&path, &alias).unwrap();
    std::os::unix::fs::symlink(&alias, &path).unwrap();
    assert!(Models::read(&config).is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(&alias).unwrap();

    let mut large = bytes.clone();
    large.pop();
    large.extend(std::iter::repeat_n(b' ', MAX_FILE_BYTES as usize));
    large.push(b'}');
    config
        .create_private(FILE)
        .unwrap()
        .write_all(&large)
        .unwrap();
    let Err(Failure::StatusRead { hint, .. }) = Models::read(&config) else {
        panic!("a large list is refused");
    };
    assert!(hint.contains("larger than 65536 bytes"), "{hint}");

    std::fs::remove_file(&path).unwrap();
    put(&config, FILE, br#"{"version":1}"#);
    let Err(Failure::StatusRead { hint, .. }) = Models::read(&config) else {
        panic!("an incomplete list is refused");
    };
    assert!(hint.contains("`endpoint`"), "{hint}");
}

#[test]
fn without_the_file_the_client_is_off() {
    let Failure::StatusRead { code, message, .. } = off() else {
        panic!("status refusal");
    };
    assert_eq!(code, Code::Unavailable);
    assert_eq!(message, "The built-in model client is off.");
}

#[test]
fn steering_names_only_models_with_the_contributor_role() {
    let models = models(&with(|value| {
        value["models"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "example-teacher", "roles": ["interactive", "teacher"]}));
    }));
    let planners: Vec<_> = models.planners().map(Model::id).collect();
    assert_eq!(planners, [MODEL_A, MODEL_B]);
    for (choice, expected) in [
        (None, "auto"),
        (Some("auto"), "auto"),
        (Some("off"), "off"),
        (Some(MODEL_B), MODEL_B),
        // A teacher-only or interactive-only model, or one no longer listed,
        // counts as "auto", as the dashboard shows it.
        (Some("example-teacher"), "auto"),
        (Some("example-model-gone"), "auto"),
        (Some("constructor"), "auto"),
    ] {
        assert_eq!(steering(choice, Some(&models)), expected, "{choice:?}");
    }
    assert_eq!(steering(Some(MODEL_A), None), "auto");
    assert_eq!(steering(Some("off"), None), "off");
    for choice in ["auto", "off", MODEL_A, MODEL_B] {
        assert!(steering_choice(choice, Some(&models)), "{choice}");
    }
    for choice in ["example-teacher", "example-model-gone", "Auto", ""] {
        assert!(!steering_choice(choice, Some(&models)), "{choice}");
    }
}
