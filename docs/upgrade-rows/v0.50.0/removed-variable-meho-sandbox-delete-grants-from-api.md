## Note
MEHO no longer reads the install variable `MEHO_SANDBOX_DELETE_GRANTS_FROM_API`: MEHO makes no delete grant, and a standing grant covers a call up to `dangerous`. The web console has no sandbox banner, and the grants page no longer shows delete grants or the form to renew them. An install that still sets the variable starts and writes one warning.

## Action
Take `MEHO_SANDBOX_DELETE_GRANTS_FROM_API` out of the install settings, also where you set it by hand in the environment of the backplane.
