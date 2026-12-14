## Note
An approval card lists the steps it shows, by connector and operation. One approval covers the steps on its card, up to `dangerous`; the card names the steps that may ask for their own approval. A run approved on v0.49 does not go on after the upgrade: MEHO answers `release_changed_while_waiting`, and no call is sent. Its waiting steps end at the first start of 0.50.

## Action
Ask for the run with a new request on 0.50, so that its card lists the steps.
