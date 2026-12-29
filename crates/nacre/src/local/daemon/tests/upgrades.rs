use super::*;
use crate::local::{auth::Peer, http::Request};
use hyper::http::{HeaderMap, Method, header};

/// Upgrade proposal and preference checks through the foreground node's bearer HTTP path.
#[tokio::test]
async fn signal_window_through_the_foreground_node() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let network = definition.genesis.network.id();
    let net = Net::new(network, 0).unwrap();
    let scope = [
        "node/status",
        "upgrade/my-signals",
        "upgrade/proposals",
        "upgrade/set-signals",
        "upgrade/show",
    ];
    let grant = json!({"version":1,"grants":[{"principal":"operator","client":"cli",
        "network":network,"fork":0,"operations":scope}]});
    private::replace(
        launcher.config(),
        "grants.json",
        grant.to_string().as_bytes(),
    )
    .unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let journal = Journal::open(data).unwrap();
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    let invoking = Invoker {
        principal: "operator",
        client: Client::Cli,
    };
    let token = launcher.bootstrap_token().unwrap();
    let request = json!({"principal":"operator","client":"cli","network":network,"fork":0,
        "operations":scope,"seconds":600});
    let handle = admission
        .update(|auth, _| {
            auth.dispatch(
                "/v1/auth/attach",
                request.to_string().as_bytes(),
                Peer::test_launcher(invoking),
                Some(&token),
            )
        })
        .unwrap()
        .unwrap();
    let attached: serde_json::Value = serde_json::from_slice(&handle).unwrap();
    let bearer = attached["data"]["handle"]
        .as_str()
        .expect("attach upgrade grant");
    let post = |operation: &str, input: serde_json::Value| {
        let path = format!("/v1/{operation}");
        let raw = input.to_string();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "localhost".parse().unwrap());
        headers.insert(header::ACCEPT, "application/json".parse().unwrap());
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        headers.insert(
            header::CONTENT_LENGTH,
            raw.len().to_string().parse().unwrap(),
        );
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );
        #[cfg(unix)]
        let request = Request::validate(&Method::POST, "HTTP/1.1", &path, &headers, "localhost");
        // A Windows request without a browser origin.
        #[cfg(windows)]
        let request = Request::validate_with_origin(
            &Method::POST,
            "HTTP/1.1",
            &path,
            &headers,
            "localhost",
            None,
        );
        let reply = request.unwrap().dispatch(&admission, None, raw.as_bytes());
        serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()
    };

    let head = admission
        .update(|_, node| node.checked_head().unwrap())
        .unwrap();
    let at = json!({
        "network": head.network,
        "fork": head.fork,
        "height": head.height.to_string(),
        "block_id": blake3::Hash::from_bytes(head.block_id).to_hex().to_string(),
    });
    let account = "ab".repeat(32);

    // No live proposal on the genesis branch: an empty page, a missing
    // proposal and no lock warning.
    let page = post("upgrade/proposals", json!({"source":{"head":true}}));
    assert_eq!(page["ok"], true, "{page}");
    assert_eq!(page["data"]["items"], json!([]), "{page}");
    let missing = post("upgrade/show", json!({"id":"cd".repeat(32)}));
    assert_eq!(missing["error"]["code"], "not-found", "{missing}");
    let status = post("node/status", json!({}));
    assert!(
        !status["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("Upgrade"),
        "{status}"
    );

    // A preference bit must name a votable proposal at the checked point.
    let refused = post(
        "upgrade/set-signals",
        json!({"account":account,"signals":1,"at":at}),
    );
    assert_eq!(refused["error"]["code"], "invalid-argument", "{refused}");
    let mut unknown = at.clone();
    unknown["block_id"] = json!("ef".repeat(32));
    let stale = post(
        "upgrade/set-signals",
        json!({"account":account,"signals":0,"at":unknown}),
    );
    assert_eq!(stale["ok"], false, "{stale}");
    let cleared = post(
        "upgrade/set-signals",
        json!({"account":account,"signals":0,"at":at}),
    );
    assert_eq!(cleared["data"]["accepted"], true, "{cleared}");
    let mine = post("upgrade/my-signals", json!({"account":account}));
    assert_eq!(mine["data"], 0, "{mine}");
}
