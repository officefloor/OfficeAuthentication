# Sign in with Facebook

Signs people in with their Facebook account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add it with `add_component`, naming `facebook`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Facebook to the user pool and serves `GET /api/auth/login/facebook`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Facebook issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Facebook's:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/facebook/example/Application.java}

The settings are kept in `app/src/main/resources/officecloud/cognito.properties`, as `cognito` reads them, such as:

%{snippet|file=src/test/example/officecloud/cognito.properties}

Never give them in Java, and never put a secret in code or a file. OfficeCloud keeps each secret in the person's AWS account.

## Setting it up with Facebook

The person does each step themselves in the web window, signed in to their own account, and agrees to Facebook's terms themselves. Guide them through it.

1. In Meta for Developers, the person makes an app, choosing to authenticate people with Facebook Login, and a business portfolio if asked. Under Use cases, Customize, they add the `email` permission.
2. Under Facebook Login, Settings, which may be under Use cases, Customize, they give the `redirect-address` from `component_values` as a Valid OAuth Redirect URI.
3. Under App settings, Basic, they give the `user-pool-domain` from `component_values` under App Domains, and add the Website platform with `https://` and the same domain as its Site URL. Without these, signing in shows "Can't load URL", as the domain isn't included in the app's domains.
4. There too, they give the address of the privacy policy page, `<application-address>/privacy`, and of the page saying how a person has their data deleted, `<application-address>/data-deletion`, as Facebook asks for both.
5. They type the App ID and App secret into the page when asked for `client-id` and `client-secret`, never to you.
6. They switch the app to Live, so people outside the business may sign in. Until then only those given a role in the app may. Facebook may ask to verify the business, and for Advanced Access to `email`, first.

%{include|resource=META-INF/officeauthentication/provider.md}

## A page for deleting a person's data

Facebook asks every app for the address of a page saying how a person has their data deleted. Add a page at `/data-deletion`, linked from the privacy policy page, saying how to ask the business to delete what the application keeps about them, such as by email. Ask the person what to say.
