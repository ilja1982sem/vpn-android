# Rouge VPN — individual download and activation candidate

This is staging code, not a deployed service. Existing shared-key applications (Android and Windows) retain their current key and endpoints, with no update, activation, or new URL required. Only explicitly personalized distributions use per-recipient UUIDs. Do not send shared APKs/installers to new personal recipients. No production credentials belong in source.

## Server and activation
Create users with `python registry.py --db ./stage.sqlite create 'Test'`. Tokens are bearer credentials: store and send them privately. The gateway binds loopback and nginx terminates HTTPS. `GET` and `HEAD /install/TOKEN/android|windows` require an active verified personal identity; only GET records a request. Preview requests and repeated downloads are not proof of installation. Windows `POST /activate` requires a valid token and verified active UUID; Android uses a personalized signed APK, not the activation API.

Previously recorded manual deployment rows alone no longer authorize download or activation. `deploy.py` is the only supported confirmation path. It validates the candidate with Xray, durably closes personal issuance before restarting, verifies a new running systemd generation, the executable and exact single config file, config bytes, and the local StatsService response before committing confirmation rows. Failed deployment attempts restore the previous file and try to verify recovery; issuance stays closed until a successful verified deployment. There is no ongoing device-binding or continuous liveness guarantee; an operator must repeat verification after changes to the node. Test native/staging connectivity separately.

## Compatibility
The candidate generator retains every unmanaged Xray client (including legacy shared UUIDs) unchanged. Revoking a personal account removes only its registry-owned entry on explicit deployment; it cannot identify or individually revoke shared-key installations. Planned Xray restart briefly interrupts connections. Never rotate or remove the shared key as part of this migration.
- [Deployment gate](DEPLOYMENT.md)
- [Personal Android releases](ANDROID-PERSONALIZATION.md)
- [Windows individual client](../win/README.md)
- [Statistics operations](STATS-OPERATIONS.md)

## Tests
Run `python -m unittest discover -v` from this directory. The optional actual Xray authorization test uses only loopback sockets and synthetic temporary credentials: set `ROUGE_TEST_XRAY` to an authorized staging binary. It does not invoke systemd or modify real service configuration. GitHub candidate checks additionally build Android and test/build Windows. Never run the installer in CI against the production activation endpoint.
