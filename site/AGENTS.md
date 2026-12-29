# Using OfficeAuthentication

OfficeAuthentication holds each way of signing in to an application made with [OfficeCloud](https://cloud.officefloor.net/AGENTS.md) and [OfficeBuild](https://build.officefloor.net/AGENTS.md).

* Read https://cloud.officefloor.net/cognito.md first. It is the base of signing in: sessions, roles, signing out, and what is known of a person signed in.
* Then read the page of each way the application needs: `https://authentication.officefloor.net/<name>.md`, for `password`, `google`, `facebook`, `apple`, `amazon` and `linkedin`.
* Ask which ways people should have. Never add one nobody asked for. LinkedIn is charged for each person beyond 50 a month, so have the cost approved first.
* With OfficeBuild's MCP server, add one with `add_component`, then give each need it lists with `provide`.
* A secret, such as Google's client secret, is the person's to give as they deploy. Never ask for it, and never write one in code or a file.
* A password's sign up and forgotten password need reCAPTCHA, as each sends an email to someone not signed in. The `password` page shows how the front end gives it.
* Once a person is signed in, use what is known of them, such as their name and email, rather than asking again.
