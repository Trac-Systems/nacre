use nacre_codec::{Decode, Encode, Hash, Reader, VarU64, merkle_root};
use nacre_ledger::Receipt;
use nacre_order::{BlockHeader, proofs::Settlement};
use nacre_rules::ParameterTable;

const VECTORS: &[u8] =
    include_bytes!("../../../reference/py/tests/fixtures/node-settlement-proofs.nbe");

fn blob<'a>(reader: &mut Reader<'a>) -> &'a [u8] {
    let len = VarU64::decode(reader).unwrap().0;
    reader.take(len as usize).unwrap()
}

fn list<T>(reader: &mut Reader<'_>, read: impl Fn(&mut Reader<'_>) -> T) -> Vec<T> {
    let len = VarU64::decode(reader).unwrap().0;
    (0..len).map(|_| read(reader)).collect()
}

#[test]
fn shared_settlement_proofs() {
    let table = ParameterTable::private_tiny();
    let mut vectors = Reader::new(VECTORS);
    assert_eq!(u16::decode(&mut vectors).unwrap(), 1);
    assert_eq!(VarU64::decode(&mut vectors).unwrap().0, 3);
    for (expected_tag, expected_index) in [(0, 2), (55, 0), (57, 0)] {
        let index = u64::decode(&mut vectors).unwrap();
        let mut header = BlockHeader::decode_exact(blob(&mut vectors)).unwrap();
        let signed = blob(&mut vectors);
        let ids = list(&mut vectors, |r| Hash::decode(r).unwrap());
        let witnesses = list(&mut vectors, |r| Hash::decode(r).unwrap());
        let receipts = list(&mut vectors, |r| Receipt::decode_exact(blob(r)).unwrap());
        let tx = blob(&mut vectors);
        let full = blob(&mut vectors);
        assert_eq!(index, expected_index);
        let id = ids[index as usize];
        let verify = Settlement::new(&header).unwrap();
        let included = verify.verify_tx(tx, id, index).unwrap();
        assert_eq!(included.tags(), [expected_tag]);
        assert_eq!(included.wire, signed);
        assert_eq!(
            verify.verify_receipt(full, id, index).unwrap(),
            receipts[index as usize]
        );
        assert_eq!(
            Settlement::with_parameters(&header, &table)
                .unwrap()
                .verify_receipt(full, id, index)
                .unwrap(),
            receipts[index as usize]
        );
        assert_eq!(
            verify
                .build(signed, &ids, &witnesses, &receipts, index)
                .unwrap(),
            (tx.to_vec(), full.to_vec())
        );
        assert!(verify.verify_tx(tx, id, index ^ 1).is_err());
        assert!(verify.verify_tx(tx, [0; 32], index).is_err());
        assert!(verify.verify_tx(&[tx, &[0]].concat(), id, index).is_err());
        assert!(
            verify
                .verify_receipt(&[full, &[0]].concat(), id, index)
                .is_err()
        );
        assert!(
            verify
                .verify_receipt(&full[..full.len() - 1], id, index)
                .is_err()
        );
        let mut wrong_witness = tx.to_vec();
        wrong_witness[34 + signed.len() - 2] ^= 1;
        assert!(verify.verify_tx(&wrong_witness, id, index).is_err());

        if expected_tag == 57 {
            // Commit a structurally valid success receipt without its required event.
            let mut receipt = receipts[0].clone();
            receipt.outcome = nacre_ledger::Outcome::Success;
            let raw_receipt = receipt.encode_to_vec();
            header.receipt_root = merkle_root(&[&raw_receipt]);
            let mut wire = full.to_vec();
            wire[4..36].copy_from_slice(&header.id());
            wire.splice(
                2 + tx.len()..2 + tx.len() + receipts[0].encode_to_vec().len(),
                raw_receipt,
            );
            assert!(
                Settlement::new(&header)
                    .unwrap()
                    .verify_receipt(&wire, id, index)
                    .is_err()
            );
        }
    }
    assert_eq!(vectors.remaining(), 0);
}
