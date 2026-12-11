# Optional fixed-point scoring

This API accepts canonical schema-2.0 artifacts and caller-verified feature IDs.
It is not imported by the default report classifier. No weights are shipped here.

```python
from fxapk.calibration.artifact import load_calibrated_weights, score

model = load_calibrated_weights(sealed_bytes)
primary, review = score(model, active_feature_ids)
```

Loading checks canonical bytes, the content digest, integer bounds and 16–64 embedded test vectors. The digest is not an author signature. Both results are advisory and do not create leads.

Use `fxapk.calibration.prefit.run_prefit_separability_probe` on an independently labeled challenge and a full pre-fit bucket census. A passing probe is not a measured false-positive rate.

`fxapk.calibration.unified_proof.certify_unified` takes the sealed bytes or a path (never an in-memory scoring object) and an explicit receipt/sparse policy. It checks score bounds, plane guards, protected profiles and non-vacuous class reachability. Z3 is optional for scoring; a missing solver, timeout or failed obligation is not a certificate.
