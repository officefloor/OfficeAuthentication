# OfficeAuthentication

The ways of signing in to an OfficeCloud application, as plug ins of `officecloud_cognito`, and what they share: the base for providers, the test kit each plug in runs, and the guide every provider shares.

Public repository: https://github.com/officefloor/OfficeAuthentication. Licence: Apache 2.0.

## Read first

* Step 18 of Building it in OfficeAssistant's `docs/lifecycle.md`, locally `~/OfficeAssistant/docs/lifecycle.md`, which says how signing in is made of plug ins.
* Plug ins in OfficeBuild's `docs/design.md`, and Plug ins for components in OfficeCloud's `docs/decisions.md`, for the installer, needs and values.

## Where this fits

* OfficeCloud's `officecloud_cognito` is the base. It holds the contract each plug in meets, `SignInPlugIn`, and names no plug in. OfficeAuthentication and every plug in depend on it, never the other way, so OfficeCloud builds first.
* Each way of signing in OfficeFloor supports is a module here, with Maven artifacts in lower case: `officeauthentication_password`, `_google`, `_facebook`, `_apple`, `_amazon` and `_linkedin`. They are released together, in this repository's `bom`, which OfficeBuild's platform imports, so the catalogue lists each. A plug in made by others has a repository of its own, depending on `officeauthentication_provider` and `officeauthentication_test`.
* Cognito charges for a provider through OpenID Connect, such as LinkedIn, beyond 50 monthly active users, `SignInProvider.isChargedPerUser()`. Its guide tells the AI to have the person approve the cost first. The others count in the free 10,000.
* The stand in for Cognito's hosted sign in, the page listing the seed users to sign in as, is the base's, as it is the same for every provider. Each provider names itself on it, by `SignInProvider.getLabel()`.
* A password needs no stand in, as signing in with one only calls Cognito's API, which AWS Emulator serves.

## Modules

| Module | Holds |
| --- | --- |
| `officeauthentication_provider` | `ProviderInstaller`, the installer of a provider's plug in: the user pool's `domain` and each secret the provider issues as needs, `callback.url` set if not yet, and the provider console's redirect address and the application's address as values. `META-INF/officeauthentication/provider.md`, the guide every provider includes |
| `officeauthentication_password` | `PasswordSignIn`, its endpoints, `PasswordLogin` and `PasswordSessions`: signing in, MFA, invitations, sign up, `Recaptcha` guarding every email sent to someone not signed in, with `RecaptchaLocal` standing in for Google locally, and resetting and changing a password. Its policy, MFA and AWS WAF rules on the user pool |
| `officeauthentication_google`, `_facebook`, `_apple`, `_amazon`, `_linkedin` | Each provider, its installer naming where each secret and address is in that provider's console, and its guide of the steps there |
| `bom` | The modules, for the platform to import, with `officecloud.catalogue` so the catalogue reads their descriptions |
| `officeauthentication_test` | `SignInPlugInCheck`, the checks: found on the class path, a valid id, the user pool's fixed settings and the app client's kept, and endpoints not clashing with the base's. `SignInPlugInTest` runs them. `ProviderPlugInTest` adds the installer's checks and signing in through the stand in against AWS Emulator |

## Rules

The rules of OfficeCloud apply here: see `~/OfficeCloud/CLAUDE.md`. In particular:

* Java 17, with tabs. Match the surrounding style.
* No dependency beyond OfficeCloud's BOM, and all Apache 2.0 compatible.
* Secrets never appear in logs, error messages, `toString` output, code or repositories.
* A plug in never changes what the base fixes once a user pool exists, so adding or removing it never loses the pool's people. The test kit checks this.
* The same writing style for documents and replies: short sentences, no dashes in prose, plain words.

## Building

* `./build-local.sh` installs into the local Maven repository without testing. `./test-local.sh` tests, against AWS Emulator in Docker.
* OfficeBootstrap's `build-all.sh` runs both, after OfficeCloud.
* CI is `.github/workflows/ci.yml`, which takes OfficeCloud from Maven Central, or builds its latest while the version named is not there, with `.github/unreleased.sh`. It fails when the latest has moved on from the version named. `.github/workflows/release.yml`, run by hand on `main`, releases to Maven Central, after OfficeCloud and before OfficeBuild. It refuses to while `officecloud-version` is a snapshot, or what it depends on has a known flaw, checked by `.github/known-flaws.py`: see Known flaws in OfficeCloud's `docs/build-and-release.md`.
* The `bom` has no parent, so importing it brings nothing else. So the release profile is in both `pom.xml` and `bom/pom.xml`, and so is `revision`, which the release moves in both.
* Tests against AWS Emulator need Docker, which the sandbox can not reach, so run Maven outside it.
* Each module's guide is built from `description.md` by `officecloud-maven-plugin`, compiling its example application in `src/test`, with an API path in `src/test/example`, as WoOF starts an HTTP server only for an application with one.

## Status

Built on 20 December 2026: the provider base, the test kit, the password and each provider, moved from `officecloud_cognito` in step 18.4. 132 tests pass, the emulator's included.
On GitHub, not yet published to Maven Central.

Commit directly to `main`, only when asked.
