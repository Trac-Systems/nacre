# Nacre specification

The chapters below define the protocol. Chapters 00-15 list their open questions at the end under "Open".

| Chapter | Topic |
|---|---|
| [00 Conventions](00-conventions.md) | Words, numbers, NBE encoding, hashes, identifiers, time, limits and format constants |
| [01 Model](01-model.md) | Small genesis, staged growth, tokenizer and first legal write |
| [02 Manifest and model versions](02-manifest.md) | Chunks, manifests, model hash, tensor mapping, versions, patches |
| [03 Integer scorer](03-scorer.md) | Integer scorer contract, fixed-point math, determinism, cost |
| [04 Edits](04-edits.md) | Edit operations, declarations, recipes, kinds, prune credit and growth charge |
| [05 Exam, guards and freshness](05-exam.md) | Base pool, sealed posts, views, guards, behavior and statistics |
| [06 Work chain and improvements](06-consensus.md) | RandomX work chain, trials, improvements, settlement, disputes, finality and parameters |
| [07 Rewards, supply and fees](07-rewards.md) | Block pay, improvement split, fees, score collateral and maturity |
| [08 Transactions, accounts and state](08-transactions.md) | Accounts, authorization, actions, built-ins, fees, receipts and contracts |
| [09 Cryptography, keys and the wallet keystore](09-crypto.md) | Signatures, keys, wallet keystore, KEM, agility |
| [10 Upgrades](10-upgrades.md) | Rule upgrades, signaling, splits, migrations |
| [11 Peer-to-peer network](11-p2p.md) | Intercom channels, Hypercore data, relay, sidecar interface |
| [12 Node kinds, storage, sync and exports](12-node.md) | Node kinds, storage, pruning, sync, archive, exports |
| [13 Interfaces](13-interfaces.md) | Daemon API, CLI, MCP tools, dashboard, AgentHub |
| [14 Inference market](14-inference-market.md) | Providers, tabs, sampling checks, spot checks, disputes |
| [15 Incentive analysis](15-incentives.md) | Every dishonest strategy, its counter-rule and its test |
| [16 Safety](16-safety.md) | Founding safety profile, with its [conformance inputs](16-safety-vectors.md) |

[`traces/`](traces/README.md) holds worked traces of the first blocks from an empty network.
