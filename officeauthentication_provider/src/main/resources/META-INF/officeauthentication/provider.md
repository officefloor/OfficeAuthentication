## Signing in through a provider

The back end serves all of it. The front end only places and styles what it serves.

* **Start signing in** by sending the whole page to `GET /api/auth/login/<id>`, such as a link or `window.location.assign`, never `fetch`, as the browser goes to the provider and back. Add `?return=<path>` to come back to a path of the application, such as the page the person was on. Only paths on this site are used.
* **Once back,** the page is at the return path, or `/`. It is signed in when `GET /api/auth/me` answers `200`. When signing in failed or was cancelled, `signin=failed` is added to the address: say plainly that signing in did not work, and offer to try again.
* **The button** says Sign in with the provider, as the provider's own rules for its button ask, beside any other way of signing in.
* **What it gives of the person,** their email and name, is in `GET /api/auth/me` and `CognitoClaims`, as `cognito`'s guide says. It gives no phone number, so ask for one only when the application needs it.
* **A privacy policy page is needed,** as every provider asks for its address before people outside the business can sign in. Add a page at `/privacy`, linked from the footer, saying what the application keeps about a person and why. Ask the person what to say, and never make up what the business does.
* **Locally,** pressing the button shows a page standing in for the provider, with a drop down of the seed users to sign in as, each with their roles, so no account with the provider is needed to try it.
