"""A stand-in for the isolated signer: prints the CALLS line the training
probe's signing glue prints (sign_prepared for the commitment, sign_opening
for the opening)."""
import json
import os
import sys

phase = sys.argv[1]
state = os.environ["NACRE_CONTRIBUTOR_STATE"]
if phase == "commit":
    prepared = json.load(open(os.environ["NACRE_CONTRIBUTOR_PREPARED"]))["data"]
    commit = os.environ.get("MOCK_COMMIT", "c0" * 32)
    json.dump({"commit": commit, "payload": prepared["payload"]}, open(state, "w"))
    print("CALLS " + json.dumps({
        "commit": commit, "register_by": prepared["register_by"],
        "commit_ref": {"type": "Commitment", "id": commit, "bytes": "900"}, "prepared": prepared["prepared"],
        "authority": "QUJD", "budget": {"account": "aa" * 32, "key_id": 0, "requests": 20, "expiry": "1000",
                                        "fee_cap": "0", "spend_cap": "0"}}))
else:
    saved = json.load(open(state))
    print("CALLS " + json.dumps({
        "opening": "0e" * 32, "opening_ref": {"type": "Reveal", "id": "0e" * 32, "bytes": "700"},
        "payload": {"type": "EditPayload", "id": saved["payload"], "bytes": "9"},
        "budget": {"account": "aa" * 32, "key_id": 0, "requests": 20, "expiry": "1000", "fee_cap": "0",
                   "spend_cap": "0"}}))
