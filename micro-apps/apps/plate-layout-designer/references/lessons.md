# Lessons Learned: Plate Layout Designer

- **Never infer missing wells as empty in JSON**: Silent omission hides row-shift errors when transferring layouts between liquid handlers and plate readers. Always serialize all 24, 96, or 384 wells in row order.
- **Zero standards belong in `blank`, not `standard`**: Standard concentrations must be strictly positive (`> 0`) because downstream log-concentration fits (`log10(x)`) cannot place zero on a logarithmic axis.
- **Separate biological unit (`unitId`) from technical repeats (`replicateGroup`)**: Pooling duplicate wells as independent observations inflates sample size and invalidates downstream inference.
- **Color is never the sole channel**: The plate grid pairs the 6-color CVD-safe `okabe-ito` palette with explicit single-character role marks (`S`, `C`, `B`, `+`, `−`).
