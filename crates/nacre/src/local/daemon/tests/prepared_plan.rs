use super::*;
use crate::local::{
    fixture_daemon::event,
    human_tx::op40::tests::{at_json, hex},
};

pub(in crate::local) fn serve(root: &Path) {
    let path = root.join("data");
    let config = Root::test_approved(&root.join("account/.nacre"));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let object = |id| fs::read(path.join("objects").join(hex(id))).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, ..) = local_definition(data).unwrap();
    let options = Options::from_fields(&super::object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let (anchor, opening) = node
        .0
        .fixture_exam_plan(
            &bundle.rules,
            &object(bundle.genesis.pool),
            &object(bundle.genesis.guards),
        )
        .unwrap();
    let net = Net::new(opening.network, opening.fork).unwrap();
    let auth = Auth::start_locked(data, config, net, lock).unwrap();
    let journal = Journal::open(data).unwrap();
    let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
    runtime().unwrap().block_on(async {
        let listeners = Listeners::bind(0, data, &path, &path).await.unwrap();
        event(json!({"tcp":listeners.tcp_addr().to_string(),"anchor":at_json(anchor),"opening":at_json(opening)}));
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let limit = listeners.connection_limit(None).unwrap();
        let serve = listeners.serve_host(limit, admission, shutdown);
        let wait_for_eof = async {
            use tokio::io::AsyncReadExt as _;
            let mut input = Vec::new();
            tokio::io::stdin().read_to_end(&mut input).await.unwrap();
            stop.send(true).unwrap();
        };
        let (result, ()) = tokio::join!(serve, wait_for_eof);
        result.unwrap();
    });
}
