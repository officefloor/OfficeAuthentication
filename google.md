# Sign in with Google

> **When to use it.** People already have a Google account, such as Gmail, and would sooner not make a password. Its people count in Cognito's free 10,000 a month.
>
> This is the guide an AI reads of `google` through OfficeBuild's MCP server, so it speaks to the AI. The person is whoever the application is for.

Signs people in with their Google account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add it with `add_component`, naming `google`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Google to the user pool and serves `GET /api/auth/login/google`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Google issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Google's:

```java
// Signs people in, with a session held on the server
CognitoHttpSecurity.addCognitoSecurity("SIGN_IN", context.getHttpSecurityArchitect(), office, (signIn) -> {
});
```

The settings are kept in `app/src/main/resources/officecloud/cognito.properties`, as `cognito` reads them, such as:

```properties
domain=my-shop
callback.url=/api/auth/callback
```

Never give them in Java, and never put a secret in code or a file. OfficeCloud keeps each secret in the person's AWS account.

## Setting it up with Google

The person does each step themselves in the web window, signed in to their own account, and agrees to Google's terms themselves. Guide them through it.

1. In Google Cloud's console, the person makes a project for the application, or chooses one.
2. Under Google Auth Platform, Branding, they give the application's name, their support email, and the address of the privacy policy page, `<application-address>/privacy`. Under Audience, they choose External, so their customers may sign in.
3. Under Clients, they make an OAuth client of type Web application. Give them the values from `component_values`: the `application-address` for Authorised JavaScript origins, and the `redirect-address` for Authorised redirect URIs.
4. They type the Client ID and Client secret into the page when asked for `client-id` and `client-secret`, never to you.
5. Under Audience, they publish the application, so people outside the business may sign in. Until then only the test users they name can.

## Signing in through a provider

The back end serves all of it. The front end only places and styles what it serves.

* **Start signing in** by sending the whole page to `GET /api/auth/login/<id>`, such as a link or `window.location.assign`, never `fetch`, as the browser goes to the provider and back. Add `?return=<path>` to come back to a path of the application, such as the page the person was on. Only paths on this site are used.
* **Once back,** the page is at the return path, or `/`. It is signed in when `GET /api/auth/me` answers `200`. When signing in failed or was cancelled, `signin=failed` is added to the address: say plainly that signing in did not work, and offer to try again.
* **The button** says Sign in with the provider, as the provider's own rules for its button ask, beside any other way of signing in.
* **What it gives of the person,** their email and name, is in `GET /api/auth/me` and `CognitoClaims`, as `cognito`'s guide says. It gives no phone number, so ask for one only when the application needs it.
* **A privacy policy page is needed,** as every provider asks for its address before people outside the business can sign in. Add a page at `/privacy`, linked from the footer, saying what the application keeps about a person and why. Ask the person what to say, and never make up what the business does.
* **Locally,** pressing the button shows a page standing in for the provider, with a drop down of the seed users to sign in as, each with their roles, so no account with the provider is needed to try it.
