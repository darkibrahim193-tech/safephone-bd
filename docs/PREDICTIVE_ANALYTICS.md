# Predictive Analytics (Phase 31)

Deterministic statistics over stored history only. No LLM, no
generative model, no synthetic operational statistics.

## Data requirements

A forecast requires at least 14 daily points and at least 10 total
events in the stored series (findings + events per day from stored
records). Otherwise the result is an explicit `INSUFFICIENT_DATA`
status with the requirement stated and no projection produced.
Empty databases therefore never receive manufactured history.

## Methods (when data is sufficient)

- 7-day moving average.
- Exponential smoothing (alpha = 0.3).
- Least-squares linear trend; 7-day projection from the trend line,
  floored at zero.
- Uncertainty: +/-1.96 residual standard deviations.
- Anomaly flags: points whose trend residual exceeds 2.5 residual
  standard deviations (z-score reported).
- Evaluation: holdout of the last 7 real points; MAE and RMSE of
  exponential smoothing trained on the earlier points.
- Backlog context: open count and resolved-in-window count from
  stored records; withheld as INSUFFICIENT_DATA when the series is
  too short.

Historical facts (trend analytics) are always shown separately from
projections. Projections carry model version
(`si-forecast-1.0.0`) and are never presented as guaranteed future
events.
