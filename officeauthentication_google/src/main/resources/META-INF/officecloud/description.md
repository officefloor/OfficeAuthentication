# Sign in with Google

Signs people in with their Google account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add `cognito` first, as its guide says, then this dependency to `app/pom.xml`, without a version, as the platform names it:

```xml
<dependency>
	<groupId>net.officefloor.authentication</groupId>
	<artifactId>officeauthentication_google</artifactId>
</dependency>
```

Being on the class path is all the back end needs: it adds Google to the user pool and serves `GET /api/auth/login/google`.
Give the user pool's `domain`, shared by every provider, and `callback.url`, inside the braces of `addCognitoSecurity` in `Application.java`:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/google/example/Application.java}

The secrets Google issues are kept by OfficeCloud, and typed by the person into the page, never to you. Never put one in code or a file.

## Setting it up with Google

The person does each step themselves in the web window, signed in to their own account, and agrees to Google's terms themselves. Guide them through it.

1. In Google Cloud's console, the person makes a project for the application, or chooses one.
2. Under Google Auth Platform, Branding, they give the application's name, their support email, and the address of the privacy policy page, `<application-address>/privacy`. Under Audience, they choose External, so their customers may sign in.
3. Under Clients, they make an OAuth client of type Web application. Give them the values from `component_values`: the `application-address` for Authorised JavaScript origins, and the `redirect-address` for Authorised redirect URIs.
4. They type the Client ID and Client secret into the page when asked for `client-id` and `client-secret`, never to you.
5. Under Audience, they publish the application, so people outside the business may sign in. Until then only the test users they name can.

%{include|resource=META-INF/officeauthentication/provider.md}
