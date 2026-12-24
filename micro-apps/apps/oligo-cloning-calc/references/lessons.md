# Lessons Learned: Oligo & Cloning Calc

- **Never re-implement SantaLucia or Owczarzy tables in UI calculators**: Drift between quick bench calculators and the main cloning planner (`pstash`) produces conflicting annealing temperatures for the same primers. Always import or call pStash directly.
- **Polymerase choice changes Tm and Ta materially**: NEB Q5 uses a different empirical salt/annealing offset (`min(Tm) + 1 °C`, capped at 72 °C) than Taq (`min(Tm) - 5 °C`, capped at 68 °C). Always display the active polymerase profile next to every Tm/Ta.
- **Flag sub-0.5 µL pipetting volumes**: Mathematically exact Gibson recipes frequently ask for 0.15 µL of a concentrated insert, which cannot be pipetted accurately without an intermediate 1:10 dilution.
- **Single-primer runs must refuse pair metrics instead of outputting 0 °C**: Reporting `0` for `recommendedTa` or `tmDiff` when only one primer is entered misleads downstream parsers.
