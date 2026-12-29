# Sign in with Facebook

> **When to use it.** The business's customers use Facebook, and would sooner not make a password. Its people count in Cognito's free 10,000 a month.
>
> This is the guide an AI reads of `facebook` through OfficeBuild's MCP server, so it speaks to the AI. The person is whoever the application is for.

Signs people in with their Facebook account, as a way of signing in of `cognito`, the base of signing in.
Its people count in Cognito's free 10,000 monthly active users, so it costs nothing more for a small business.

## Adding it

Add it with `add_component`, naming `facebook`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Facebook to the user pool and serves `GET /api/auth/login/facebook`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Facebook issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Facebook's:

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

## Setting it up with Facebook

The person does each step themselves in the web window, signed in to their own account, and agrees to Facebook's terms themselves. Guide them through it.

1. In Meta for Developers, the person makes an app, choosing to authenticate people with Facebook Login, and a business portfolio if asked. Under Use cases, Customize, they add the `email` permission.
2. Under Facebook Login, Settings, which may be under Use cases, Customize, they give the `redirect-address` from `component_values` as a Valid OAuth Redirect URI.
3. Under App settings, Basic, they give the `user-pool-domain` from `component_values` under App Domains, and add the Website platform with `https://` and the same domain as its Site URL. Without these, signing in shows "Can't load URL", as the domain isn't included in the app's domains.
4. There too, they give the address of the privacy policy page, `<application-address>/privacy`, and of the page saying how a person has their data deleted, `<application-address>/data-deletion`, as Facebook asks for both.
5. They type the App ID and App secret into the page when asked for `client-id` and `client-secret`, never to you.
6. They switch the app to Live, so people outside the business may sign in. Until then only those given a role in the app may. Facebook may ask to verify the business, and for Advanced Access to `email`, first.

## Signing in through a provider

The back end serves all of it. The front end only places and styles what it serves.

* **Start signing in** by sending the whole page to `GET /api/auth/login/<id>`, such as a link or `window.location.assign`, never `fetch`, as the browser goes to the provider and back. Add `?return=<path>` to come back to a path of the application, such as the page the person was on. Only paths on this site are used.
* **Once back,** the page is at the return path, or `/`. It is signed in when `GET /api/auth/me` answers `200`. When signing in failed or was cancelled, `signin=failed` is added to the address: say plainly that signing in did not work, and offer to try again.
* **The button** says Sign in with the provider, as the provider's own rules for its button ask, beside any other way of signing in.
* **What it gives of the person,** their email and name, is in `GET /api/auth/me` and `CognitoClaims`, as `cognito`'s guide says. It gives no phone number, so ask for one only when the application needs it.
* **A privacy policy page is needed,** as every provider asks for its address before people outside the business can sign in. Add a page at `/privacy`, linked from the footer, saying what the application keeps about a person and why. Ask the person what to say, and never make up what the business does.
* **Locally,** pressing the button shows a page standing in for the provider, with a drop down of the seed users to sign in as, each with their roles, so no account with the provider is needed to try it.

## A page for deleting a person's data

Facebook asks every app for the address of a page saying how a person has their data deleted. Add a page at `/data-deletion`, linked from the privacy policy page, saying how to ask the business to delete what the application keeps about them, such as by email. Ask the person what to say.
