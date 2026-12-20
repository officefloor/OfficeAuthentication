# Sign in with Amazon

Signs people in with their Amazon account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add `cognito` first, as its guide says, then this dependency to `app/pom.xml`, without a version, as the platform names it:

```xml
<dependency>
	<groupId>net.officefloor.authentication</groupId>
	<artifactId>officeauthentication_amazon</artifactId>
</dependency>
```

Being on the class path is all the back end needs: it adds Amazon to the user pool and serves `GET /api/auth/login/amazon`.
Give the user pool's `domain`, shared by every provider, and `callback.url`, inside the braces of `addCognitoSecurity` in `Application.java`:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/amazon/example/Application.java}

The secrets Amazon issues are kept by OfficeCloud, and typed by the person into the page, never to you. Never put one in code or a file.

## Setting it up with Amazon

The person does each step themselves in the web window, signed in to their own account, and agrees to Amazon's terms themselves. Guide them through it.

1. In the Amazon Developer console, under Login with Amazon, the person makes a security profile, giving the application's name, a description, and the address of the privacy policy page, `<application-address>/privacy`.
2. Under its Web Settings, they give the `user-pool-address` from `component_values` under Allowed Origins, and the `redirect-address` under Allowed Return URLs.
3. They type the Client ID and Client Secret into the page when asked for `client-id` and `client-secret`, never to you.

%{include|resource=META-INF/officeauthentication/provider.md}
