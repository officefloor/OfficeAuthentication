# Sign in with LinkedIn

Signs people in with their LinkedIn account, as a way of signing in of `cognito`, the base of signing in.
Cognito treats LinkedIn as an OpenID Connect provider, whose people are free only up to 50 monthly active users. Each person beyond that costs money each month. Tell the person this before adding it, and add it only once they approve the cost.

## Adding it

Add it with `add_component`, naming `linkedin`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds LinkedIn to the user pool and serves `GET /api/auth/login/linkedin`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret LinkedIn issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of LinkedIn's:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/linkedin/example/Application.java}

The settings are kept in `app/src/main/resources/officecloud/cognito.properties`, as `cognito` reads them, such as:

%{snippet|file=src/test/example/officecloud/cognito.properties}

Never give them in Java, and never put a secret in code or a file. OfficeCloud keeps each secret in the person's AWS account.

## Setting it up with LinkedIn

The person does each step themselves in the web window, signed in to their own account, and agrees to LinkedIn's terms themselves. Guide them through it.

1. In LinkedIn's developer portal, the person makes an app, naming the business's LinkedIn page, which they make first if they have none, and the address of the privacy policy page, `<application-address>/privacy`.
2. Under Products, they add Sign In with LinkedIn using OpenID Connect.
3. Under Auth, they give the `redirect-address` from `component_values` under Authorized redirect URLs for your app.
4. They type the Client ID and Primary Client Secret into the page when asked for `client-id` and `client-secret`, never to you.

%{include|resource=META-INF/officeauthentication/provider.md}
