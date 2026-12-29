use super::*;
use crate::local::{
    serve_reads::tests::tab_open,
    service_fixture::{announcement, ed_part},
};
use nacre_order::node::Failure;

pub(super) fn command(market: &mut Market, node: &mut Node, data: &Root, fields: &[&str]) -> Json {
    match fields {
        ["quote", epoch, valid_until] => {
            let epoch = epoch.parse().unwrap();
            let release = node.0.read(Select::Head).unwrap().release();
            let quote = announcement(
                market.net,
                market.provider.account,
                epoch,
                ed_part(2),
                &[release],
                [3, 9],
                valid_until.parse().unwrap(),
                6 + u8::try_from(epoch).unwrap(),
            );
            json!(URL_SAFE_NO_PAD.encode(quote))
        }
        ["rotate-provider"] => {
            post(
                node,
                data,
                market.net,
                &mut market.provider,
                provider_fields(52, 2, 7, market.stake),
            );
            at_json(head(node))
        }
        ["open-read-tab", amount] => {
            let action = tab_open(market.provider.account, 5_000_000, 20, 13);
            let tx = post(node, data, market.net, &mut market.client, action);
            let tab = nacre_state::object_id(&tx, 0, 0, 12);
            let held = signed_total_on(market.net, tab, 3, amount.parse().unwrap(), 13);
            let service = data.open_dir("service").unwrap();
            let totals = service.create_dir("totals").unwrap();
            private::replace(&totals, &format!("{}.nbe", hex(tab)), &held).unwrap();
            json!(hex(tab))
        }
        ["stop-finality"] => {
            let tip = head(node);
            let ancestor = node.0.read(Select::Head).unwrap().ancestor(3).unwrap();
            assert!(node.0.checkpoint().0 > ancestor.height);
            stage_empty(node, ancestor, tip.height + 1, [0x68; 32]);
            assert!(matches!(node.0.follow([]), Err(Failure::Conflict(_))));
            assert!(node.0.conflict().is_some());
            at_json(tip)
        }
        _ => panic!("unknown tab fixture command"),
    }
}
