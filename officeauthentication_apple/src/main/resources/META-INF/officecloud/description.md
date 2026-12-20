# Sign in with Apple

Signs people in with their Apple account, as a way of signing in of `cognito`, the base of signing in.
It needs a paid Apple Developer account, which the person makes and pays for themselves, so tell them before setting it up, and only go on if they want it. Its people count in Cognito's free 10,000 monthly active users.

## Adding it

Add `cognito` first, as its guide says, then this dependency to `app/pom.xml`, without a version, as the platform names it:

```xml
<dependency>
	<groupId>net.officefloor.authentication</groupId>
	<artifactId>officeauthentication_apple</artifactId>
</dependency>
```

Being on the class path is all the back end needs: it adds Apple to the user pool and serves `GET /api/auth/login/apple`.
Give the user pool's `domain`, shared by every provider, and `callback.url`, inside the braces of `addCognitoSecurity` in `Application.java`:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/apple/example/Application.java}

The secrets Apple issues are kept by OfficeCloud, and typed by the person into the page, never to you. Never put one in code or a file.

## Setting it up with Apple

The person does each step themselves in the web window, signed in to their own account, and agrees to Apple's terms themselves. Guide them through it.

1. The person signs in to their Apple Developer account, which must be paid for. Tell them first that it costs a yearly fee they pay to Apple themselves, and go on only if they want it.
2. Under Identifiers, they make an App ID with Sign in with Apple, then a Services ID, whose identifier they type into the page when asked for `client-id`, never to you.
3. In the Services ID's Sign in with Apple settings, they give the `user-pool-domain` from `component_values` under Domains and Subdomains, and the `redirect-address` under Return URLs.
4. Under Keys, they make a key with Sign in with Apple, then download its file, `AuthKey_<Key ID>.p8`, which Apple offers only once. They give the file when asked for `private-key`, and type the Key ID for `key-id`.
5. They type the Team ID, under Membership details, for `team-id`.

%{include|resource=META-INF/officeauthentication/provider.md}
