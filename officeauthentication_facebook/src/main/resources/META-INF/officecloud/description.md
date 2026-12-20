# Sign in with Facebook

Signs people in with their Facebook account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add `cognito` first, as its guide says, then this dependency to `app/pom.xml`, without a version, as the platform names it:

```xml
<dependency>
	<groupId>net.officefloor.authentication</groupId>
	<artifactId>officeauthentication_facebook</artifactId>
</dependency>
```

Being on the class path is all the back end needs: it adds Facebook to the user pool and serves `GET /api/auth/login/facebook`.
Give the user pool's `domain`, shared by every provider, and `callback.url`, inside the braces of `addCognitoSecurity` in `Application.java`:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/facebook/example/Application.java}

The secrets Facebook issues are kept by OfficeCloud, and typed by the person into the page, never to you. Never put one in code or a file.

## Setting it up with Facebook

The person does each step themselves in the web window, signed in to their own account, and agrees to Facebook's terms themselves. Guide them through it.

1. In Meta for Developers, the person makes an app, choosing to authenticate people with Facebook Login, and a business portfolio if asked.
2. Under Facebook Login, Settings, they give the `redirect-address` from `component_values` as a Valid OAuth Redirect URI.
3. Under App settings, Basic, they give the address of the privacy policy page, `<application-address>/privacy`, and of the page saying how a person has their data deleted, `<application-address>/data-deletion`, as Facebook asks for both.
4. They type the App ID and App secret into the page when asked for `client-id` and `client-secret`, never to you.
5. They switch the app to Live, so people outside the business may sign in.

%{include|resource=META-INF/officeauthentication/provider.md}

## A page for deleting a person's data

Facebook asks every app for the address of a page saying how a person has their data deleted. Add a page at `/data-deletion`, linked from the privacy policy page, saying how to ask the business to delete what the application keeps about them, such as by email. Ask the person what to say.
