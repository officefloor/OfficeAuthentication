# Sign in with Apple

> **When to use it.** Many of the business's customers use an iPhone or a Mac, and would sooner not make a password. It needs a paid Apple Developer account, which the person makes and pays for themselves. Its people count in Cognito's free 10,000 a month.
>
> This is the guide an AI reads of `apple` through OfficeBuild's MCP server, so it speaks to the AI. The person is whoever the application is for.

Signs people in with their Apple account, as a way of signing in of `cognito`, the base of signing in.
It needs a paid Apple Developer account, which the person makes and pays for themselves, so tell them before setting it up, and only go on if they want it. Its people count in Cognito's free 10,000 monthly active users.

## Adding it

Add it with `add_component`, naming `apple`. That adds `cognito` first, if the application has no sign in yet, and its dependency to `app/pom.xml`. Being on the class path is all the back end needs: it adds Apple to the user pool and serves `GET /api/auth/login/apple`.

Then give each need `describe_component` lists as missing, with `provide`:

* `domain`, the start of the user pool's own sign in address, shared by every provider. Choose it from the application's name, such as `my-shop`, in lower case letters, digits and hyphens, never containing aws, amazon or cognito.
* Each secret Apple issues. The person types each into the page when asked, never to you.

Sign in is in `Application.java` as `cognito`'s guide says, with nothing of Apple's:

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

## Setting it up with Apple

The person does each step themselves in the web window, signed in to their own account, and agrees to Apple's terms themselves. Guide them through it.

1. The person signs in to their Apple Developer account, which must be paid for. Tell them first that it costs a yearly fee they pay to Apple themselves, and go on only if they want it.
2. Under Identifiers, they make an App ID with Sign in with Apple, then a Services ID, whose identifier they type into the page when asked for `client-id`, never to you.
3. In the Services ID's Sign in with Apple settings, they give the `user-pool-domain` from `component_values` under Domains and Subdomains, and the `redirect-address` under Return URLs.
4. Under Keys, they make a key with Sign in with Apple, then download its file, `AuthKey_<Key ID>.p8`, which Apple offers only once. They give the file when asked for `private-key`, and type the Key ID for `key-id`.
5. They type the Team ID, under Membership details, for `team-id`.

## Signing in through a provider

The back end serves all of it. The front end only places and styles what it serves.

* **Start signing in** by sending the whole page to `GET /api/auth/login/<id>`, such as a link or `window.location.assign`, never `fetch`, as the browser goes to the provider and back. Add `?return=<path>` to come back to a path of the application, such as the page the person was on. Only paths on this site are used.
* **Once back,** the page is at the return path, or `/`. It is signed in when `GET /api/auth/me` answers `200`. When signing in failed or was cancelled, `signin=failed` is added to the address: say plainly that signing in did not work, and offer to try again.
* **The button** says Sign in with the provider, as the provider's own rules for its button ask, beside any other way of signing in.
* **What it gives of the person,** their email and name, is in `GET /api/auth/me` and `CognitoClaims`, as `cognito`'s guide says. It gives no phone number, so ask for one only when the application needs it.
* **A privacy policy page is needed,** as every provider asks for its address before people outside the business can sign in. Add a page at `/privacy`, linked from the footer, saying what the application keeps about a person and why. Ask the person what to say, and never make up what the business does.
* **Locally,** pressing the button shows a page standing in for the provider, with a drop down of the seed users to sign in as, each with their roles, so no account with the provider is needed to try it.
