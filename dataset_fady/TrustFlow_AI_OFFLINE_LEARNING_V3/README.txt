TrustFlow AI Offline Learning V3 — AI Track delivery

Contents
- dataset/packetin_window_4class_22features.csv: full 4-class dataset
- dataset/splits/: run-disjoint train, validation, and test CSVs
- config/: exact 22-feature Ryu packetin_window contract
- docs/: detailed model comparison and reproduction notes
- reports/: Validation-only comparisons for RF/XGBoost/ExtraTrees, HGB, and ensembles
- scripts/: dataset builder, run splitter, and validation-only model scripts
- SHA256SUMS: integrity hashes for the delivered files

Target: label. Keep run_id for grouping/aggregation; do not use run_id or
observation_id as model features. The model input must use exactly the 22 fields
in config/model_features_packetin_22_v1.json, with the categorical encodings
and run-based weighting described in the model comparison report.

Important evaluation note: run-level splits prevent run_id leakage. The current
V3 model scripts did not read/score test.csv. The Test split was evaluated in
older 20-feature development experiments, so it is not a pristine final holdout.
Generations 550-709 are excluded from this dataset. Treat reported Validation
scores as development results, not guaranteed deployment performance.

The model-comparison scripts save metrics, not fitted models. Fitting a final
model and saving deployable artifacts must be performed and documented separately.
