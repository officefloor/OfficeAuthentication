# Sign in with Google

Signs people in with their Google account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add it with `add_component`, naming `google`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Google to the user pool and serves `GET /api/auth/login/google`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Google issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Google's:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/google/example/Application.java}

The settings are kept in `app/src/main/resources/officecloud/cognito.properties`, as `cognito` reads them, such as:

%{snippet|file=src/test/example/officecloud/cognito.properties}

Never give them in Java, and never put a secret in code or a file. OfficeCloud keeps each secret in the person's AWS account.

## Setting it up with Google

The person does each step themselves in the web window, signed in to their own account, and agrees to Google's terms themselves. Guide them through it.

1. In Google Cloud's console, the person makes a project for the application, or chooses one.
2. Under Google Auth Platform, Branding, they give the application's name, their support email, and the address of the privacy policy page, `<application-address>/privacy`. Under Audience, they choose External, so their customers may sign in.
3. Under Clients, they make an OAuth client of type Web application. Give them the values from `component_values`: the `application-address` for Authorised JavaScript origins, and the `redirect-address` for Authorised redirect URIs.
4. They type the Client ID and Client secret into the page when asked for `client-id` and `client-secret`, never to you.
5. Under Audience, they publish the application, so people outside the business may sign in. Until then only the test users they name can.

%{include|resource=META-INF/officeauthentication/provider.md}
