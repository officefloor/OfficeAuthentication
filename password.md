# Sign in with a password

> **When to use it.** People sign in with a user name and password, such as staff or customers without an account elsewhere. It costs nothing more: its people count in Cognito's free 10,000 a month, and reCAPTCHA is free for 10,000 checks a month.
>
> This is the guide an AI reads of `password` through OfficeBuild's MCP server, so it speaks to the AI. The person is whoever the application is for.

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

```java
// Signs people in, with a session held on the server
CognitoHttpSecurity.addCognitoSecurity("SIGN_IN", context.getHttpSecurityArchitect(), office, (signIn) -> {
});
```

Its settings are kept in `app/src/main/resources/officeauthentication/password.properties`, never in Java, such as the application's name shown in authenticator apps:

```properties
mfa.issuer=My Application
```

## Checking it is a person, with reCAPTCHA

Every request that has an email sent to someone not signed in needs Google's reCAPTCHA: signing up, sending the sign up code again, and a forgotten password. So nobody can have the application send emails to addresses of their choosing. It can not be turned off. Each takes the token of the "I'm not a robot" checkbox as `captcha`, and refuses without it.

Copy this into `web/src/Recaptcha.tsx`. It asks `GET /api/auth/captcha` which key and script to use, so never write either in the page:

```tsx
import { useEffect, useRef } from 'react';

type Settings = { siteKey: string; script: string };

type Grecaptcha = {
  ready: (callback: () => void) => void;
  render: (container: HTMLElement, options: Record<string, unknown>) => number;
};

declare global {
  interface Window {
    grecaptcha?: Grecaptcha;
  }
}

let loading: Promise<{ grecaptcha: Grecaptcha; siteKey: string }> | undefined;

/** Loads reCAPTCHA once for the page, trying again the next time should it fail. */
function load() {
  loading ??= (async () => {
    const response = await fetch('/api/auth/captcha', { credentials: 'same-origin' });
    if (!response.ok) {
      throw new Error(`/api/auth/captcha answered ${response.status}`);
    }
    const { siteKey, script } = (await response.json()) as Settings;
    await new Promise<void>((resolve, reject) => {
      const element = document.createElement('script');
      element.src = `${script}?render=explicit`;
      element.async = true;
      element.onload = () => resolve();
      element.onerror = () => reject(new Error('reCAPTCHA did not load'));
      document.head.append(element);
    });
    const grecaptcha = window.grecaptcha;
    if (!grecaptcha) {
      throw new Error('reCAPTCHA did not load');
    }
    await new Promise<void>((resolve) => grecaptcha.ready(resolve));
    return { grecaptcha, siteKey };
  })();
  loading.catch(() => {
    loading = undefined;
  });
  return loading;
}

/**
 * Google's "I'm not a robot" checkbox. Gives the token to send as `captcha`, or
 * null while there is none, such as once it expires. A token is good for one
 * request, so show a new checkbox after each by changing its `key`.
 */
export function Recaptcha({ onToken, onFailed }: { onToken: (token: string | null) => void; onFailed: () => void }) {
  const place = useRef<HTMLDivElement>(null);
  const latest = useRef({ onToken, onFailed });
  useEffect(() => {
    latest.current = { onToken, onFailed };
  });
  useEffect(() => {
    let isShown = true;
    // Drawn in an element of its own, as reCAPTCHA draws in each only once
    const box = document.createElement('div');
    place.current?.append(box);
    const none = () => isShown && latest.current.onToken(null);
    load().then(
      ({ grecaptcha, siteKey }) => {
        if (isShown) {
          grecaptcha.render(box, {
            sitekey: siteKey,
            callback: (token: string) => isShown && latest.current.onToken(token),
            'expired-callback': none,
            'error-callback': none
          });
        }
      },
      () => isShown && latest.current.onFailed()
    );
    return () => {
      isShown = false;
      box.remove();
    };
  }, []);
  return <div ref={place} />;
}
```

Then show it in each form that has an email sent, such as this one for a forgotten password:

```tsx
import { type FormEvent, useState } from 'react';
import { send } from './api';
import { Recaptcha } from './Recaptcha';

export function ForgotPassword({ onSent }: { onSent: (username: string) => void }) {
  const [username, setUsername] = useState('');
  const [captcha, setCaptcha] = useState<string | null>(null);
  const [tries, setTries] = useState(0);
  const [said, setSaid] = useState('');

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      await send<undefined>('POST', '/api/auth/password/forgot', { username, captcha });
      onSent(username);
    } catch {
      setSaid('The code could not be sent. Please tick the box and try again.');
      setCaptcha(null);
      setTries(tries + 1);
    }
  };

  return (
    <form onSubmit={submit}>
      <label>
        Your user name or email <input value={username} onChange={(event) => setUsername(event.target.value)} required />
      </label>
      <Recaptcha
        key={tries}
        onToken={setCaptcha}
        onFailed={() => setSaid('The check that you are a person did not load. Please reload the page.')}
      />
      <button type="submit" disabled={!captcha}>
        Send me a code
      </button>
      {said && <p role="alert">{said}</p>}
    </form>
  );
}
```

* The button stays disabled until the box is ticked.
* A token is good for one request, for two minutes. After each request, sent or refused, show a new checkbox by changing its `key`.
* `400` means the person was not checked, so ask them to tick the box again. `503` means Google could not be asked, so ask them to try again later.
* The content security policy already allows reCAPTCHA. Add nothing for it.
* Say on the privacy policy page, if there is one, that Google's reCAPTCHA checks people signing up or resetting a password.

Run locally, a stand in shows the same checkbox and never goes to Google, so no key is needed to try or test the application. In a test of the page, tick the checkbox named `I'm not a robot`. In a test of the API, `POST /.local/recaptcha/token` answers `{"token"}`, sent as `captcha`.

### Making its keys

Going live needs two keys, `recaptcha-site-key` and `recaptcha-secret-key`. The person makes them in the web window, signed in to their own Google account, agrees to Google's terms themselves, and types each into the page when asked, never to you. Guide them through it.

1. In Google Cloud's console, the person makes a project for the application, or chooses one. No billing account is needed: 10,000 checks a month are free. Past that, the emails stop until the next month, unless they turn billing on.
2. Under Security, Fraud Defense, Keys, they press Create key, name it after the application, and choose Web.
3. They turn on Disable domain verification, as the application has no address before it is first live. The application itself refuses a check made on any other site.
4. Under the next step, they turn on Will you use challenges, and choose the checkbox. Then they press Create key.
5. The key's ID is the `recaptcha-site-key`. Under the key's Integration tab, Use legacy key shows its legacy secret key, the `recaptcha-secret-key`.

## The password's endpoints

The front end signs in through these, beside the base's `GET /api/auth/me` and `POST /api/auth/logout`. Each body is JSON. Call each with `send` in `web/src/api.ts`, as every call with a body is.

| Call | Does |
| --- | --- |
| `POST /api/auth/login` | Signs in with `{"username", "password"}`. Answers `200` with the person, `401` if refused, or `202` with `{"challenge": "MFA"}` or `{"challenge": "NEW_PASSWORD"}` when a further step is needed |
| `POST /api/auth/login/mfa` | Finishes signing in with `{"code"}` from the person's authenticator app |
| `POST /api/auth/login/password` | Sets a password on first signing in after an invitation |
| `GET /api/auth/captcha` | Answers `{"siteKey", "script"}`, what `Recaptcha.tsx` needs to show the checkbox |
| `POST /api/auth/password/forgot` | Emails a code to reset a forgotten password, with `{"username", "captcha"}`. Answers `202` whether or not there is such a person |
| `POST /api/auth/password/reset` | Resets it with `{"username", "code", "password"}` |
| `POST /api/auth/password/change` | Changes the signed in person's with `{"password", "newPassword"}` |
| `POST /api/auth/users` | An administrator invites a person with `{"username", "email"}`. Cognito emails them a temporary password |
| `POST /api/auth/signup` | When `sign.up` is `true`, a person signs themselves up with `{"username", "password", "email", "captcha"}`, and is emailed a code |
| `POST /api/auth/signup/confirm` | Confirms their email with `{"username", "code"}`. Answers `204`, `400` for a wrong code, or `409` when the email already has an account |
| `POST /api/auth/signup/resend` | Emails another code, with `{"username", "captcha"}` |
| `GET /api/auth/mfa`, `POST /api/auth/mfa/setup`, `/mfa/confirm` and `/mfa/disable` | The signed in person manages their authenticator app |

Guessing passwords is slowed by Cognito, which locks a person out for a while after 5 wrong tries. AWS WAF limits the requests from each address, though on CloudFront's Free plan only to 1,000 of any kind in five minutes, so it does not limit emails by itself. Cognito sends at most 50 emails a day.

## The pages

* A sign in form, with a link to reset a forgotten password. Show the same message for a wrong user name as for a wrong password, as the endpoint does, so nobody learns who has an account.
* Where people sign themselves up, a page for the code emailed. Signing up with an email that already has an account is only found out here, as `409`, once the code shows the email is theirs. Say "You already have an account with that email", with a button to sign in and one to reset the password, never that the code did not work. Where the application has other ways of signing in, say they may have used one of those.
* A page to set a password on first signing in, and one for the authenticator app's code when asked for.
* A page where the signed in person adds or removes their authenticator app.
* For an administrator, a page inviting a person by user name and email.
* A password needs at least 12 characters, of any kind. Say so beside the field, and never ask for kinds of characters.

## Rules

* Never log, show or keep a password or code.
* Others are invited with `POST /api/auth/users`, unless `sign.up` lets people sign themselves up.

## Configuration

| Property | Is |
| --- | --- |
| `mfa.issuer` | The application's name, shown in authenticator apps. |
| `sign.up` | true lets people sign themselves up, after reCAPTCHA checks they are a person. false by default, so only an administrator invites people. |
