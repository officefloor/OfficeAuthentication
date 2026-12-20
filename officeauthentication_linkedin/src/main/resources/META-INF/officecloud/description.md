# Sign in with LinkedIn

Signs people in with their LinkedIn account, as a way of signing in of `cognito`, the base of signing in.
Cognito treats LinkedIn as an OpenID Connect provider, whose people are free only up to 50 monthly active users. Each person beyond that costs money each month. Tell the person this before adding it, and add it only once they approve the cost.

## Adding it

Add `cognito` first, as its guide says, then this dependency to `app/pom.xml`, without a version, as the platform names it:

```xml
<dependency>
	<groupId>net.officefloor.authentication</groupId>
	<artifactId>officeauthentication_linkedin</artifactId>
</dependency>
```

Being on the class path is all the back end needs: it adds LinkedIn to the user pool and serves `GET /api/auth/login/linkedin`.
Give the user pool's `domain`, shared by every provider, and `callback.url`, inside the braces of `addCognitoSecurity` in `Application.java`:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/linkedin/example/Application.java}

The secrets LinkedIn issues are kept by OfficeCloud, and typed by the person into the page, never to you. Never put one in code or a file.

## Setting it up with LinkedIn

The person does each step themselves in the web window, signed in to their own account, and agrees to LinkedIn's terms themselves. Guide them through it.

1. In LinkedIn's developer portal, the person makes an app, naming the business's LinkedIn page, which they make first if they have none, and the address of the privacy policy page, `<application-address>/privacy`.
2. Under Products, they add Sign In with LinkedIn using OpenID Connect.
3. Under Auth, they give the `redirect-address` from `component_values` under Authorized redirect URLs for your app.
4. They type the Client ID and Primary Client Secret into the page when asked for `client-id` and `client-secret`, never to you.

%{include|resource=META-INF/officeauthentication/provider.md}
