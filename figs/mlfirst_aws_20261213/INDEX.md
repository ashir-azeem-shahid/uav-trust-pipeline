# Figures from AWS run 20261213T045352Z (commit d278c44)
All numbers read from the verified run files in ../aws_mlfirst_20261213T045352Z/results/ and from the uploaded _decisions Parquet (decisions_20261213.tar).
Decisions check: recomputing the live metrics of all 15 lanes (rec, recfault, s28 x 5 models) from the Parquet gives JSON identical to results_mlfirst_live_<m>_<ds>.json; the rebuilt caches (cache_live_s28, cache_rec, cache_recfault) have the same SHA-256 as the run's MANIFEST. Held-out and fault-tolerance isolations also match.

- G1G2_recorded_{live,offline}_grid: 5 recorded flights, live 1x vs offline
- G3_s28_47feat_{online,offline}_grid, G4_s28_19feat_{online,offline}_grid: S28 full test (240 sessions), offline harness on EC2
- G5_s28_live_{live,offline}_grid: S28 live subset (30 sessions, 5x)
- G6_{recorded,s28}_{live,offline}_over_time: share of attacked nodes isolated vs seconds since onset, live (from _decisions) and offline (post-hoc, with the run's bundles from bundles_20261213.tar, SHA-256 equal to SHA256SUMS; recomputed online and offline results equal the run JSONs for all 10 model x set pairs); per-node delays in G6_delays.json.
- C1 live vs online-simulated vs offline; C2 synthetic vs real; C3 clean vs fault; C4 held-out clean flight; C5 47 vs 19 features; C6 scaling; C7 fault tolerance table
Scripts: scripts/ (run with the pipeline venv).
- G1G2_recorded_{live,offline}_f1_grid: recorded flights, F1 per attack class (ML type), so false isolations lower the score; replaces the flat detection-rate grid for the recorded set
