### Fixed: a sensor finishes pairing when the platform's answer is lost

- When the answer to a pairing step does not arrive, the sensor repeats that step, also after a restart. Before, a single-use enrollment token could be used up without a sensor to show for it.
- Repeating the first step needs platform v0.36.2 or later. An older platform refuses the used token, as before; create a new one there.
