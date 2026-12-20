# Sign in with Apple

Signs people in with their Apple account, as a way of signing in of `cognito`, the base of signing in.
It needs a paid Apple Developer account, which the person makes and pays for themselves, so tell them before setting it up, and only go on if they want it. Its people count in Cognito's free 10,000 monthly active users.

## Adding it

Add it with `add_component`, naming `apple`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Apple to the user pool and serves `GET /api/auth/login/apple`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Apple issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Apple's:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/apple/example/Application.java}

The settings are kept in `app/src/main/resources/officecloud/cognito.properties`, as `cognito` reads them, such as:

%{snippet|file=src/test/example/officecloud/cognito.properties}

Never give them in Java, and never put a secret in code or a file. OfficeCloud keeps each secret in the person's AWS account.

## Setting it up with Apple

The person does each step themselves in the web window, signed in to their own account, and agrees to Apple's terms themselves. Guide them through it.

1. The person signs in to their Apple Developer account, which must be paid for. Tell them first that it costs a yearly fee they pay to Apple themselves, and go on only if they want it.
2. Under Identifiers, they make an App ID with Sign in with Apple, then a Services ID, whose identifier they type into the page when asked for `client-id`, never to you.
3. In the Services ID's Sign in with Apple settings, they give the `user-pool-domain` from `component_values` under Domains and Subdomains, and the `redirect-address` under Return URLs.
4. Under Keys, they make a key with Sign in with Apple, then download its file, `AuthKey_<Key ID>.p8`, which Apple offers only once. They give the file when asked for `private-key`, and type the Key ID for `key-id`.
5. They type the Team ID, under Membership details, for `team-id`.

%{include|resource=META-INF/officeauthentication/provider.md}
