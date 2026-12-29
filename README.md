# OfficeAuthentication

The ways of signing in to an [OfficeCloud](https://github.com/officefloor/OfficeCloud) application, and what they share.

OfficeCloud's `officecloud_cognito` is the base for signing in: the user pool, the session and its cookie, signing out, roles, and the code flow through a provider.
It knows no way of signing in by itself.
Each way is a plug in, and works by being on the application's class path.

Each way OfficeFloor supports is a module here:

| Module | Signs in with | Cost |
| --- | --- | --- |
| `officeauthentication_password` | A user name and password, with codes from an authenticator app, invitations, sign up, and resetting a forgotten password by email | In Cognito's free 10,000 monthly active users |
| `officeauthentication_google` | Google | In the free 10,000 |
| `officeauthentication_facebook` | Facebook | In the free 10,000 |
| `officeauthentication_apple` | Apple, which needs a paid Apple Developer account | In the free 10,000 |
| `officeauthentication_amazon` | Amazon | In the free 10,000 |
| `officeauthentication_linkedin` | LinkedIn, through OpenID Connect | Only 50 free a month, then charged for each person |

Each describes itself for the AI, and OfficeBuild's catalogue lists it through the platform, which imports this repository's `bom`.
A plug in made by others has a repository of its own, built on the same two modules.

What the plug ins share:

* **`officeauthentication_provider`,** the base for signing in through a provider such as Google, Facebook or Apple. Its `ProviderInstaller` says what is collected, the user pool's domain and each secret the provider issues, and gives the addresses the provider's console asks for. Its guide, shared by every provider, is included in each provider's own guide as it builds, with `%{include|resource=META-INF/officeauthentication/provider.md}`.
* **`officeauthentication_test`,** the test kit every plug in runs, so each is proven the same way. A plug in's test extends `SignInPlugInTest`, or `ProviderPlugInTest` for a provider, which also signs in against AWS Emulator through the stand in for Cognito's hosted sign in and the provider.

Each has a page, for developers and their AI, at [authentication.officefloor.net](https://authentication.officefloor.net). The page is the guide it carries, published from `site/site.json` by the Site workflow, before each release and after it. A new way is added there, with its page as its `pom.xml`'s `<url>`.

## Building

`./build-local.sh` installs it into the local Maven repository, and `./test-local.sh` tests it, against AWS Emulator in Docker.
OfficeBootstrap's `build-all.sh` runs both, after OfficeCloud.

## Licence

[Apache 2.0](LICENSE.txt)
