# Sign in with a password

Signs people in with a user name and password, as a way of signing in of `cognito`, the base of signing in.
Cognito keeps each password, never the application. Each person may add an authenticator app, and resets a forgotten password through an emailed code.

## Adding it

Add `cognito` first, as its guide says, then this dependency to `app/pom.xml`, without a version, as the platform names it:

```xml
<dependency>
	<groupId>net.officefloor.authentication</groupId>
	<artifactId>officeauthentication_password</artifactId>
</dependency>
```

Add it with `add_component`, naming `password`. That adds `cognito` first, if the application has no sign in yet. Being on the class path is all the back end needs. Sign in is in `Application.java` as `cognito`'s guide says, with nothing of the password's:

%{snippet|id=signin|file=src/test/java/net/officefloor/authentication/password/example/Application.java}

Its settings are kept in `app/src/main/resources/officeauthentication/password.properties`, never in Java, such as the application's name shown in authenticator apps:

%{snippet|file=src/test/example/officeauthentication/password.properties}

## The password's endpoints

The front end signs in through these, beside the base's `GET /api/auth/me` and `POST /api/auth/logout`. Each body is JSON. Call each with `send` in `web/src/api.ts`, as every call with a body is.

| Call | Does |
| --- | --- |
| `POST /api/auth/login` | Signs in with `{"username", "password"}`. Answers `200` with the person, `401` if refused, or `202` with `{"challenge": "MFA"}` or `{"challenge": "NEW_PASSWORD"}` when a further step is needed |
| `POST /api/auth/login/mfa` | Finishes signing in with `{"code"}` from the person's authenticator app |
| `POST /api/auth/login/password` | Sets a password on first signing in after an invitation |
| `POST /api/auth/password/forgot`, `/password/reset` and `/password/change` | Resets a forgotten password through an emailed code, or changes it |
| `POST /api/auth/users` | An administrator invites a person with `{"username", "email"}`. Cognito emails them a temporary password |
| `POST /api/auth/signup`, `/signup/confirm` and `/signup/resend` | When `sign.up` is `true`, a person signs themselves up, after solving `GET /api/auth/captcha` |
| `GET /api/auth/mfa`, `POST /api/auth/mfa/setup`, `/mfa/confirm` and `/mfa/disable` | The signed in person manages their authenticator app |

Signing in, sending email and checking codes are each limited for each address by AWS WAF, so guessing passwords is slowed.

## The pages

* A sign in form, with a link to reset a forgotten password. Show the same message for a wrong user name as for a wrong password, as the endpoint does, so nobody learns who has an account.
* A page to set a password on first signing in, and one for the authenticator app's code when asked for.
* A page where the signed in person adds or removes their authenticator app.
* For an administrator, a page inviting a person by user name and email.
* A password needs at least 12 characters, of any kind. Say so beside the field, and never ask for kinds of characters.

## Rules

* Never log, show or keep a password or code.
* Others are invited with `POST /api/auth/users`, unless `sign.up` lets people sign themselves up.
