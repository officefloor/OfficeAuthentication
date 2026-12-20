# Sign in with Amazon

Signs people in with their Amazon account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add it with `add_component`, naming `amazon`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Amazon to the user pool and serves `GET /api/auth/login/amazon`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Amazon issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Amazon's:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/amazon/example/Application.java}

The settings are kept in `app/src/main/resources/officecloud/cognito.properties`, as `cognito` reads them, such as:

%{snippet|file=src/test/example/officecloud/cognito.properties}

Never give them in Java, and never put a secret in code or a file. OfficeCloud keeps each secret in the person's AWS account.

## Setting it up with Amazon

The person does each step themselves in the web window, signed in to their own account, and agrees to Amazon's terms themselves. Guide them through it.

1. In the Amazon Developer console, under Login with Amazon, the person makes a security profile, giving the application's name, a description, and the address of the privacy policy page, `<application-address>/privacy`.
2. Under its Web Settings, they give the `user-pool-address` from `component_values` under Allowed Origins, and the `redirect-address` under Allowed Return URLs.
3. They type the Client ID and Client Secret into the page when asked for `client-id` and `client-secret`, never to you.

%{include|resource=META-INF/officeauthentication/provider.md}
