# Synthetic policy 3 test catalog

[text_catalog.rs](text_catalog.rs) generates a wholly synthetic exam catalog in the Pool policy 3
form (the text founding base) for offline private replay with the production profile. Each loss
kind holds exactly its policy 3 quota of families (333, 222, 133, 133, 111, 0 and 68 for kinds
0..6), kind 5 is empty and the Suites hold the eighteen empty buckets 7..24. The symbols come from
the trace catalog's generator (05 "Fixture replay only"), whose generator inputs and fixture marker
are pinned in each Source's Blobs.

All objects, chains and genesis values derived from it are test-only. Keep them out of training,
public catalogs, public pools and live networks.
